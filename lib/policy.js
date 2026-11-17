// What a table's policies let an API role do, per command, as Postgres
// combines them [S55][S56]:
//   - a policy applies to a role when the role, or public, is in its TO list;
//   - select and delete rows pass the OR of the permissive policies' USING,
//     and every restrictive one's;
//   - insert rows pass the OR of the permissive policies' check, and every
//     restrictive one's, where a policy's check is its WITH CHECK, else its
//     USING; a policy with neither adds nothing, and with nothing added no
//     row passes;
//   - update: both, USING for the row before and the check for the row after;
//   - no applicable permissive policy: denied.
//
// Expressions are not parsed in full. Each conjunct or disjunct is matched
// against a few shapes:
//   open     true, 1 = 1, auth.uid() is not null, auth.role() = 'anon' or
//            'authenticated', auth.jwt() is not null; and any test of
//            user_metadata, which the user can set [S33]
//   deny     false
//   owner    auth.uid() = <owner column> (either side, (select auth.uid()),
//            ::text or ::uuid casts)
//   via      exists (select ... from <parent> [as] p where p.<key> =
//            <column> and <owner shape on p.<parent owner>>)
//   tenant   exists (select ... from <members> [as] m where m.<tenant> =
//            <tenant column> and m.<user> = auth.uid())
// owner, via and tenant count only as the brief declares them for the
// table. Anything else is unknown. An AND is as narrow as its narrowest
// known part; an OR as wide as its widest.

import { render } from './sql.js';

const UID = /^\(?(?:select )?auth\.uid\(\)(?:::(?:text|uuid))?\)?(?:::(?:text|uuid))?$/;
const OPEN = [
  /^true$/, /^\(?1=1\)?$/,
  /^\(?(?:select )?auth\.uid\(\)\)? is not null$/,
  /^\(?(?:select )?auth\.jwt\(\)\)? is not null$/,
  /^\(?(?:select )?auth\.role\(\)\)?='(?:anon|authenticated)'$/,
  /^'(?:anon|authenticated)'=\(?(?:select )?auth\.role\(\)\)?$/,
];
const METADATA = /user_metadata|raw_user_meta_data/;

const isPunct = (t, v) => t?.type === 'punct' && t.value === v;

function strip(tokens) {
  let t = tokens;
  for (;;) {
    if (t.length < 2 || !isPunct(t[0], '(') || !isPunct(t[t.length - 1], ')')) return t;
    let depth = 0;
    let whole = true;
    for (let i = 0; i < t.length; i++) {
      if (isPunct(t[i], '(')) depth++;
      if (isPunct(t[i], ')')) depth--;
      if (depth === 0 && i < t.length - 1) { whole = false; break; }
    }
    if (!whole) return t;
    t = t.slice(1, -1);
  }
}

// Splits at a top-level word (and, or) or operator (=).
function split(tokens, word, type = 'word') {
  const out = [[]];
  let depth = 0;
  for (const t of tokens) {
    if (isPunct(t, '(')) depth++;
    if (isPunct(t, ')')) depth--;
    if (depth === 0 && t.type === type && t.value === word) { out.push([]); continue; }
    out[out.length - 1].push(t);
  }
  return out;
}

// A column reference: { qualifier, column } or null. Casts are dropped.
function column(tokens) {
  const s = render(strip(tokens)).replace(/::(?:text|uuid|varchar)$/, '');
  const m = s.match(/^(?:([a-z_][a-z0-9_$]*)\.)?([a-z_][a-z0-9_$]*)$/);
  return m ? { qualifier: m[1] ?? null, column: m[2] } : null;
}

// auth.uid() = col, either side: the column, or null.
function ownerColumn(tokens) {
  const sides = split(strip(tokens), '=', 'op');
  if (sides.length !== 2) return null;
  const [a, b] = sides.map((x) => render(strip(x)));
  if (UID.test(a)) return column(sides[1]);
  if (UID.test(b)) return column(sides[0]);
  return null;
}

// Classifies an expression for a table, given its brief entry (or null):
// { kind: 'open' | 'deny' | 'ok' | 'unknown', why }.
export function judge(tokens, entry, table, ctx) {
  const t = strip(tokens);
  const ors = split(t, 'or');
  if (ors.length > 1) {
    const parts = ors.map((x) => judge(x, entry, table, ctx));
    return parts.find((p) => p.kind === 'open') ?? parts.find((p) => p.kind === 'unknown') ?? parts.find((p) => p.kind === 'ok') ?? parts[0];
  }
  const ands = split(t, 'and');
  if (ands.length > 1) {
    const parts = ands.map((x) => judge(x, entry, table, ctx));
    return parts.find((p) => p.kind === 'deny') ?? parts.find((p) => p.kind === 'ok') ?? parts.find((p) => p.kind === 'unknown') ?? parts[0];
  }
  const s = render(t);
  if (METADATA.test(s)) return { kind: 'open', why: 'it tests user_metadata, which every user can set for themselves' };
  if (s === 'false') return { kind: 'deny', why: 'false' };
  for (const re of OPEN) if (re.test(s)) return { kind: 'open', why: s === 'true' || /^\(?1=1\)?$/.test(s) ? 'it is always true' : `${s} holds for every ${/anon/.test(s) ? 'caller' : 'signed-in user'}` };
  const own = ownerColumn(t);
  if (own) {
    if (entry?.access === 'owner' && entry.owner && own.column === entry.owner && (!own.qualifier || own.qualifier === table.name)) return { kind: 'ok', why: `owner column ${own.column}` };
    return { kind: 'unknown', why: `compares auth.uid() with ${own.column}, which the brief does not name as this table's owner column` };
  }
  const sub = subquery(t);
  if (sub) return sub(entry, table, ctx);
  return { kind: 'unknown', why: `${s.length > 80 ? `${s.slice(0, 77)}...` : s} is not a shape KERCKHOFFS can judge` };
}

// exists (select ... from <table> [as] alias where <conditions>): returns a
// judge for the via and tenant shapes, or null.
function subquery(t) {
  if (!(t[0]?.type === 'word' && t[0].value === 'exists')) return null;
  const inner = strip(t.slice(1));
  const s = render(inner);
  const m = s.match(/^select .+? from ([a-z_][a-z0-9_$]*(?:\.[a-z_][a-z0-9_$]*)?)(?: as)?(?: ([a-z_][a-z0-9_$]*))? where (.*)$/);
  if (!m || /\b(?:join|union|from .*,)\b/.test(s)) return null;
  const whereAt = inner.findIndex((x) => x.type === 'word' && x.value === 'where');
  const conds = split(inner.slice(whereAt + 1), 'and');
  const from = m[1].includes('.') ? m[1] : `public.${m[1]}`;
  const alias = m[2] && m[2] !== 'where' ? m[2] : m[1].split('.').pop();
  const eqs = conds.map((c) => split(strip(c), '=', 'op')).filter((x) => x.length === 2).map(([a, b]) => [column(a), column(b), a, b]);
  return (entry, table, ctx) => {
    const unknown = { kind: 'unknown', why: `exists (${s.length > 60 ? `${s.slice(0, 57)}...` : s}) is not a shape KERCKHOFFS can judge for this table's brief` };
    if (entry?.access === 'owner' && entry.via) {
      const parent = ctx.brief?.tables?.[entry.via.parent];
      if (from !== entry.via.parent || parent?.access !== 'owner' || !parent.owner) return unknown;
      const key = entry.via.key ?? 'id';
      const linked = eqs.some(([a, b]) => a && b && ((a.qualifier === alias && a.column === key && b.column === entry.via.column && b.qualifier !== alias) || (b.qualifier === alias && b.column === key && a.column === entry.via.column && a.qualifier !== alias)));
      if (!linked) return { kind: 'open', why: `the subquery finds a row of ${from} but does not tie it to ${entry.via.column}` };
      const owned = conds.some((c) => { const o = ownerColumn(c); return o && o.column === parent.owner && (o.qualifier === alias || (!o.qualifier && alias === from.split('.').pop())); });
      return owned ? { kind: 'ok', why: `via ${from}.${parent.owner}` } : { kind: 'open', why: `the subquery checks that the ${from} row exists but not who owns it` };
    }
    if (entry?.access === 'tenant' && entry.members) {
      if (from !== entry.members.table) return unknown;
      const tenant = eqs.some(([a, b]) => a && b && ((a.qualifier === alias && a.column === entry.members.tenant && b.column === entry.tenant && b.qualifier !== alias) || (b.qualifier === alias && b.column === entry.members.tenant && a.column === entry.tenant && a.qualifier !== alias)));
      const user = conds.some((c) => { const o = ownerColumn(c); return o && o.column === entry.members.user && (o.qualifier === alias || !o.qualifier); });
      if (tenant && user) return { kind: 'ok', why: `membership in ${from}` };
      return { kind: 'open', why: `the subquery on ${from} does not tie the caller to this row's ${entry.tenant}` };
    }
    return unknown;
  };
}

const COMMANDS = ['select', 'insert', 'update', 'delete'];
const applies = (p, role, cmd) => (p.cmd === 'all' || p.cmd === cmd) && (p.roles.includes(role) || p.roles.includes('public'));

// What role may do with cmd on a table with RLS on: { state: 'denied' |
// 'ok' | 'open' | 'unknown', why, policies } where policies are the ones
// that made it so (for open and unknown) or that allow it (for ok).
export function evaluate(table, entry, role, cmd, ctx) {
  const policies = [...table.policies.values()].filter((p) => applies(p, role, cmd));
  const gates = cmd === 'update' ? ['using', 'check'] : cmd === 'insert' ? ['check'] : ['using'];
  const out = { state: 'denied', why: 'no policy allows it', policies: [] };
  for (const gate of gates) {
    const exprOf = (p) => (gate === 'using' ? p.using : (p.check ?? p.using));
    const permissive = policies.filter((p) => p.permissive && exprOf(p));
    if (!permissive.length) return { state: 'denied', why: gate === 'check' && policies.some((p) => p.permissive) ? 'its permissive policies give no check, so no row passes' : 'no policy allows it', policies: [] };
    const restrictive = policies.filter((p) => !p.permissive && exprOf(p)).map((p) => ({ p, j: judge(exprOf(p), entry, table, ctx) }));
    const judged = permissive.map((p) => ({ p, j: judge(exprOf(p), entry, table, ctx) }));
    const narrowed = restrictive.find((r) => r.j.kind === 'ok' || r.j.kind === 'deny');
    const open = judged.filter((x) => x.j.kind === 'open');
    const unknown = judged.filter((x) => x.j.kind === 'unknown');
    if (narrowed) { if (out.state !== 'open' && out.state !== 'unknown') Object.assign(out, { state: narrowed.j.kind === 'deny' ? 'denied' : 'ok', why: narrowed.j.why, policies: [narrowed.p] }); continue; }
    if (open.length) return { state: 'open', why: open[0].j.why, policies: open.map((x) => x.p), gate };
    if (unknown.length) return { state: 'unknown', why: unknown[0].j.why, policies: unknown.map((x) => x.p), gate };
    if (judged.every((x) => x.j.kind === 'deny')) return { state: 'denied', why: 'every policy is false', policies: [] };
    if (out.state === 'denied' || out.state === 'ok') Object.assign(out, { state: 'ok', why: judged.find((x) => x.j.kind === 'ok').j.why, policies: judged.filter((x) => x.j.kind === 'ok').map((x) => x.p) });
  }
  return out;
}

export { COMMANDS };
