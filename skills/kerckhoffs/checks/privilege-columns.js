// privilege-column-writable (INP-03, AUZ-06): a column that grants power,
// which users may write on rows a policy lets them write.
//
// An owner policy (using (auth.uid() = id)) decides which rows a user may
// change, not which columns: with Supabase's default grants, authenticated
// may update every column [S118], so a user sets role or credits on their
// own row through the Data API, where no route sees it. Reads each Supabase
// project's migrations (lib/migrations.js), and reports a table with
// row-level security on when, for update or insert:
//   - anon or authenticated holds the privilege on a protected column it
//     has (table-wide, or by column [S114][S112]);
//   - a permissive policy for that command admits the role; and
//   - not every such policy's check (with check, or using for an update
//     with none) pins the column, and no restrictive one does: compares it
//     with a constant, a list of constants or a subquery, in a check
//     without or.
// A before trigger may reset the value [S115]: one that names the column
// (before update of role) or whose function sets new.role makes the finding
// info, can't verify, since Kerckhoffs does not follow what it does. Any
// other trigger, such as one that stamps updated_at, changes nothing.
// Protected columns: supabase.protectedColumns in the brief, or else
// DEFAULT_PROTECTED. Tables with row-level security off are rls-disabled's.

import { projects } from '../lib/supabase.js';
import { read, reachable, writableColumns } from '../lib/migrations.js';
import { briefFor } from '../lib/brief.js';
import { perFile } from '../lib/isolate.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked } from '../lib/extension.js';
import { who } from './rls-disabled.js';

export const CHECK = 'privilege-column-writable';
export const DEFAULT_PROTECTED = ['role', 'is_admin', 'admin', 'plan', 'tier', 'credits', 'balance', 'verified', 'subscription_status', 'stripe_customer_id'];
const ROLES = ['anon', 'authenticated'];

// Whether a check pins col: compares it for equality with a constant, a
// list of constants, or a subquery (its stored value), as col = 'member',
// col in ('a', 'b'), col = (select ...). Naming it any other way (col is
// not null, f(col)) pins nothing.
// Only a conjunct counts: a check with or, or with not before a bracket,
// may hold without the comparison, so it pins nothing. A name inside a
// subquery, or qualified by another table, is another table's column.
function pins(tokens, col, table) {
  const ts = tokens ?? [];
  const constant = (t) => t && (t.type === 'string' || t.type === 'number' || (t.type === 'word' && ['true', 'false', 'null'].includes(t.value)));
  const frames = [];
  const sub = [];
  for (let k = 0; k < ts.length; k++) {
    const t = ts[k];
    if (t.type === 'punct' && t.value === '(') { frames.push(ts[k + 1]?.type === 'word' && ts[k + 1].value === 'select'); continue; }
    if (t.type === 'punct' && t.value === ')') { frames.pop(); continue; }
    sub[k] = frames.includes(true);
    if (sub[k]) continue;
    if (t.type === 'word' && (t.value === 'or' || (t.value === 'not' && ts[k + 1]?.type === 'punct' && ts[k + 1].value === '('))) return false;
  }
  for (let k = 0; k < ts.length; k++) {
    const t = ts[k];
    if (sub[k] !== false) continue;
    if (!((t.type === 'word' || t.type === 'ident') && t.value === col)) continue;
    if (ts[k - 1]?.type === 'punct' && ts[k - 1].value === '.' && ts[k - 2]?.value !== table) continue;
    const op = ts[k + 1];
    const rhs = ts[k + 2];
    if (op?.type === 'op' && op.value === '=') {
      if (constant(rhs)) return true;
      if (rhs?.type === 'punct' && rhs.value === '(' && ts[k + 3]?.value === 'select') return true;
    }
    if (op?.type === 'word' && op.value === 'in' && rhs?.type === 'punct' && rhs.value === '(' && ts[k + 3] && (constant(ts[k + 3]))) return true;
  }
  return false;
}

// Whether trigger tr may reset col: it fires before the command on that
// column by name (update of col), or its function's body assigns new.col.
function mayReset(state, tr, cmd, col) {
  if (tr.timing !== 'before') return false;
  const ev = tr.events.find((e) => e.event === cmd);
  if (!ev) return false;
  if (ev.columns?.includes(col)) return true;
  // Exactly the function the trigger names: a same-named one in another
  // schema is not the one that runs.
  const fn = tr.function && state.functions.get(tr.function);
  if (!fn?.body) return false;
  const body = fn.body.replace(/--[^\n]*/g, ' ').replace(/\/\*[\s\S]*?\*\//g, ' ');
  const name = `new\\s*\\.\\s*"?${col.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"?`;
  // := always assigns; = assigns only where a statement starts, since in
  // if new.role = 'admin' then it compares.
  return new RegExp(`\\b${name}\\s*:=`, 'i').test(body)
    || new RegExp(`(?:^|;|\\bbegin\\b|\\bthen\\b|\\belse\\b|\\bloop\\b)\\s*${name}\\s*=`, 'i').test(body);
}

export function run(root) {
  const findings = [];
  const notes = [];
  const gaps = [];
  const seen = [];
  for (const p of projects(root)) perFile(gaps, p.dir || '.', () => {
    gaps.push(...p.gaps);
    const { brief, file: briefFile, gaps: briefGaps } = briefFor(root, p.base);
    gaps.push(...briefGaps);
    const protectedCols = brief?.supabase?.protectedColumns ?? DEFAULT_PROTECTED;
    const listFrom = brief?.supabase?.protectedColumns ? `${briefFile} (supabase.protectedColumns)` : 'Kerckhoffs\'s default list';
    const state = read(root, p);
    gaps.push(...state.gaps);
    notes.push(...state.notes);
    seen.push({ supabase: p.dir || '.', protectedColumns: protectedCols.length, from: listFrom });
    for (const t of state.tables.values()) perFile(gaps, t.created.file, () => {
      if (!t.rls.on) return;
      const id = `${t.schema}.${t.name}`;
      for (const cmd of ['update', 'insert']) {
        const hits = new Map();
        const policies = new Set();
        const triggered = new Map();
        for (const role of ROLES) {
          if (!reachable(p, state.schemaUsage, t, role, [cmd])) continue;
          const writable = writableColumns(t, role, cmd);
          const cols = protectedCols.filter((c) => t.columns.has(c) && (writable === '*' || writable.has(c)));
          if (!cols.length) continue;
          const applies = (x) => (x.cmd === cmd || x.cmd === 'all') && (x.roles.includes(role) || x.roles.includes('public'));
          const checkOf = (x) => x.check ?? (cmd === 'update' ? x.using : null);
          // An insert policy with no check refuses every row (AUZ-06): it lets nothing in.
          const permissive = [...t.policies.values()].filter((x) => x.permissive && applies(x) && checkOf(x));
          if (!permissive.length) continue;
          const restrictive = [...t.policies.values()].filter((x) => !x.permissive && applies(x));
          const open = cols.filter((c) => !permissive.every((x) => pins(checkOf(x), c, t.name)) && !restrictive.some((x) => pins(checkOf(x), c, t.name)));
          if (!open.length) continue;
          for (const c of open) hits.set(c, [...(hits.get(c) ?? []), role]);
          for (const x of permissive) if (!open.every((c) => pins(checkOf(x), c, t.name))) policies.add(x);
          for (const tr of t.triggers ?? []) if (open.some((c) => mayReset(state, tr, cmd, c))) triggered.set(tr.name, tr);
        }
        if (!hits.size) continue;
        const cols = [...hits.keys()];
        const roles = ROLES.filter((r) => [...hits.values()].some((rs) => rs.includes(r)));
        const pols = [...policies];
        const locations = pols.map((x) => ({ file: x.at.file, line: x.at.line }));
        locations.push({ file: t.created.file, line: t.created.line });
        const keep = [...t.columns].filter((c) => !protectedCols.includes(c) && !['id', 'user_id', 'owner_id', 'created_at'].includes(c));
        const verb = cmd === 'update' ? 'update' : 'insert';
        const example = cmd === 'update' ? `PATCH /rest/v1/${t.name}?id=eq.<their own id> with {"${cols[0]}": ...}` : `POST /rest/v1/${t.name} with {"${cols[0]}": ...}`;
        const trig = [...triggered.values()];
        const reset = cols.every((c) => trig.some((tr) => mayReset(state, tr, cmd, c)));
        const trigger = trig.length ? ` A before ${cmd} trigger (${trig.map((x) => x.name).join(', ')}) may reset ${cols.filter((c) => trig.some((tr) => mayReset(state, tr, cmd, c))).join(', ')}; Kerckhoffs does not follow what a trigger does, so ${reset ? 'this is info' : 'the others keep this an error'}: check that it resets the value for every caller but the server.` : '';
        findings.push(finding({
          specialist: 'kerckhoffs',
          check: CHECK,
          severity: trig.length && reset ? 'info' : 'error',
          fingerprint: fingerprint(CHECK, p.dir || '.', id, cmd),
          message: `${id} lets ${roles.join(' and ')} ${verb} rows that ${pols.map((x) => `policy "${x.name}"`).join(' and ')} allow, and the ${verb} privilege covers ${cols.join(', ')}, which ${listFrom} names as granting power: ${who(p, roles)} can send ${example} and set ${cols.length === 1 ? 'it' : 'them'} on their own row, since the policy checks which row, not which columns.${trigger} Revoke ${verb} on the table and grant it on the columns users may change; or pin ${cols.length === 1 ? 'the column' : 'each column'} in the policy's with check.`,
          floor: 'security',
          detection: ['static'],
          rules: ['INP-03', 'AUZ-06'],
          where: { locations, resources: [{ kind: 'table', name: id }] },
          extension: checked({ strength: 'MUST', cwe: ['CWE-269', 'CWE-915'], top10: ['A01:2025'], supabase: p.dir || '.', table: id, roles, commands: [cmd], columns: cols, policies: pols.map((x) => x.name), ...(trig.length && reset ? { unverified: `a before ${cmd} trigger (${trig.map((x) => x.name).join(', ')}) may reset the columns` } : {}), fix: { kind: 'guided', locations, note: `In a new migration: revoke ${verb} on table ${id} from ${roles.join(', ')};${keep.length ? ` grant ${verb} (${keep.join(', ')}) on table ${id} to ${roles.join(', ')};` : ''} set ${cols.join(', ')} only from the server (the service role, or a security definer function that checks the caller).` } }, id),
        }));
      }
    });
  });
  return { findings, run: { read: seen, notes }, incomplete: gaps };
}
