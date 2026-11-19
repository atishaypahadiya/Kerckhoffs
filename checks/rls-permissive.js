// rls-permissive (AUZ-06) and brief-missing (AUZ-10): policies judged
// against what the owner says each table is for.
//
// The owner declares, in kerckhoffs.brief.json beside supabase/ (or in a
// directory above it), who may reach each table: owner, tenant, public-read,
// public or server (schema/brief.schema.json). For each table with
// row-level security on that anon or authenticated can reach, and for each
// command they hold a privilege for, lib/policy.js works out what the
// policies let the role do, as Postgres combines them [S55][S56]. Then:
//   owner, tenant   every row the role can reach, or write, must be scoped to
//                   the caller (by the owner column, the parent row's owner,
//                   or membership in the row's tenant);
//   public-read     reads are free; no write may pass;
//   server          nothing may pass;
//   public          not judged: the owner has said anyone may do anything.
// A command that lets the role past that is one finding, at the policies
// responsible. An expression KERCKHOFFS cannot judge on a briefed table is a
// gap, and the report is partial. A command that an applicable policy
// reading auth.users guards fails closed for a role that cannot read that
// table (in Supabase, every client role): every such request errors. It is
// a note, not a finding, unless the migrations grant the role auth.users.
//
// A reachable table the brief does not name is a brief-missing warning, and
// is checked only for shapes that are open whatever the intent: a write
// check that is always true, and any test of user_metadata. With no brief at
// all, every reachable table is undeclared; the report stays complete.
//
// Tables with row-level security off are rls-disabled's.

import { readFileSync } from 'node:fs';
import { projects } from '../lib/supabase.js';
import { read, reachable, qualified } from '../lib/migrations.js';
import { evaluate, failsClosed, COMMANDS } from '../lib/policy.js';
import { briefFor, BRIEF, halfFor, isSplit, declaredHalves } from '../lib/brief.js';
import { render } from '../lib/sql.js';
import { perFile } from '../lib/isolate.js';
import { finding, fingerprint } from '../core/finding.js';
import { who } from './rls-disabled.js';
import { checked } from '../lib/extension.js';
import { scoped, policyFix } from '../lib/fix.js';

export const CHECK = 'rls-permissive';
export const MISSING = 'brief-missing';
export const CHECKS = [CHECK, MISSING];
const ROLES = ['anon', 'authenticated'];
const WRITES = ['insert', 'update', 'delete'];
const METADATA = /user_metadata|raw_user_meta_data/;

// What the declared access lets through, for a command's state.
function breaks(access, cmd, state) {
  if (access === 'public') return false;
  if (access === 'server') return state !== 'denied';
  if (access === 'public-read') return cmd !== 'select' && state !== 'denied';
  return state === 'open';
}

const DECLARED = {
  owner: 'only the row\'s owner may reach it',
  tenant: 'only members of the row\'s tenant may reach it',
  'public-read': 'anyone may read it and no client may write it',
  server: 'no client may reach it',
};
// Read and write declared separately: what each half lets through.
const READ_SAID = { owner: 'only the row\'s owner may read it', tenant: 'only members of the row\'s tenant may read it', public: 'anyone may read it', server: 'no client may read it' };
const WRITE_SAID = { owner: 'only the row\'s owner may write it', tenant: 'only members of the row\'s tenant may write it', public: 'anyone may write it', server: 'no client may write it' };
// A publicWhen flag adds the rows anyone may read.
const flagSaid = (e) => (e?.publicWhen ? `, except that anyone may read a row whose ${e.publicWhen.column} is ${typeof e.publicWhen.equals === 'string' ? `'${e.publicWhen.equals}'` : e.publicWhen.equals}` : '');
const declaredText = (entry) => (isSplit(entry)
  ? `${READ_SAID[entry.read.access]}${flagSaid(entry.read)} and ${WRITE_SAID[entry.write.access]}`
  : `${DECLARED[entry.access]}${flagSaid(entry)}`);
const FIX = {
  owner: (e, brief, t) => (e.via ? `scope it through ${e.via.parent}${e.publicWhen ? ' and the public rows' : ''}: ${scoped(e, brief, t)}` : `scope it to the owner${e.publicWhen ? ' and the public rows' : ''}: ${scoped(e, brief, t)}`),
  tenant: (e, brief, t) => `scope it to members${e.publicWhen ? ' and the public rows' : ''}: ${scoped(e, brief, t)}`,
  'public-read': () => 'drop the write policy; writes belong on the server, with the secret key',
  server: () => 'drop the policy; the server reaches it with the secret key, which bypasses row-level security',
};
const ACTION = { select: 'read', insert: 'insert', update: 'update', delete: 'delete' };

const placeOf = (p) => ({ file: p.at.file, line: p.at.line });
// A name among names that differs from it only by case, or null.
const caseOf = (name, among) => [...among].find((x) => x !== name && x.toLowerCase() === name.toLowerCase()) ?? null;
const names = (ps) => [...new Set(ps.map((p) => p.name))];
const quoteList = (ps) => names(ps).map((n) => `"${n}"`).join(', ');

export function run(root) {
  const findings = [];
  const notes = [];
  const gaps = [];
  const judged = [];
  // Isolated per Supabase project and per table, as in rls-disabled.
  for (const p of projects(root)) perFile(gaps, p.dir || '.', () => {
    const state = read(root, p);
    gaps.push(...p.gaps, ...state.gaps);
    const { brief, file: briefFile, gaps: briefGaps } = briefFor(root, p.base);
    gaps.push(...briefGaps);
    const dir = p.dir || '.';
    const ctx = { brief, tables: state.tables, authUsers: state.authUsers };
    if (!brief && !briefGaps.length) notes.push(`${dir}: no ${BRIEF} in ${p.base || 'the subject\'s root'} or above, so every table is undeclared and only shapes that are open whatever the intent are checked (AUZ-10)`);
    for (const name of Object.keys(brief?.tables ?? {})) if (!state.tables.has(name)) notes.push(`${briefFile}: ${name} is not a table the migrations in ${dir} create${caseOf(name, state.tables.keys()) ? `; ${caseOf(name, state.tables.keys())} differs only by case (an unquoted name is folded to lower case, a quoted one keeps its case)` : ''}`);
    // A column the brief names that the table does not have, when one
    // differs only by case: the brief compares names exactly.
    for (const [name, e] of Object.entries(brief?.tables ?? {})) {
      const t = state.tables.get(name);
      if (!t?.columnsKnown) continue;
      for (const c of [e, e.read, e.write].flatMap((x) => [x?.owner, x?.tenant, x?.via?.column]).filter(Boolean)) {
        const near = !t.columns.has(c) && caseOf(c, t.columns);
        if (near) notes.push(`${briefFile}: ${name} has no column ${c}; ${near} differs only by case (an unquoted name is folded to lower case, a quoted one keeps its case), and the brief compares names exactly`);
      }
    }
    let count = 0;
    for (const t of state.tables.values()) perFile(gaps, t.created.file, () => {
      const id = qualified(t);
      const roles = ROLES.filter((r) => reachable(p, state.schemaUsage, t, r));
      if (!roles.length) return;
      const entry = brief?.tables?.[id] ?? null;
      if (!entry && !briefGaps.length) {
        findings.push(finding({
          specialist: 'kerckhoffs',
          check: MISSING,
          severity: 'warning',
          fingerprint: fingerprint(MISSING, dir, id),
          message: `${id} is reachable over the Data API by ${roles.join(' and ')}, and ${briefFile ?? BRIEF} does not say who may reach it, so its policies cannot be judged against an intent. Add it to ${briefFile ?? `${BRIEF} (beside ${dir})`} as owner, tenant, public-read, public or server.`,
          floor: 'security',
          detection: ['static'],
          rules: ['AUZ-10'],
          where: { locations: [placeOf({ at: t.created })], resources: [{ kind: 'table', name: id }] },
          extension: checked({ strength: 'MUST', cwe: [], top10: ['A06:2025'], asvs: ['v5.0.0-8.1.1'], supabase: dir, table: id, access: 'undeclared', roles }, id),
        }));
      }
      if (!t.rls.on) return;
      count++;
      for (const cmd of COMMANDS) {
        const hit = [];
        const closed = [];
        for (const role of roles) {
          if (!reachable(p, state.schemaUsage, t, role, [cmd])) continue;
          const v = verdict(t, halfFor(entry, cmd === 'select'), role, cmd, ctx);
          if (v.gap) gaps.push(v.gap);
          if (v.hit) hit.push({ role, r: v.hit });
          if (v.closed) closed.push({ role, policies: v.closed });
        }
        if (hit.length) findings.push(permissive(p, t, entry, cmd, hit, brief));
        if (closed.length) {
          const ps = [...new Set(closed.flatMap((c) => c.policies))];
          notes.push(`${id}, ${cmd} (as ${closed.map((c) => c.role).join(' and ')}): policy ${quoteList(ps)} at ${ps.map((x) => `${x.at.file}:${x.at.line}`).join(', ')} reads auth.users and fails closed: no client role can read auth.users, so every request this policy guards errors`);
        }
      }
    });
    judged.push({ supabase: dir, brief: briefFile, tables: count });
  });
  return { findings, run: { judged, notes }, incomplete: gaps };
}

// Whether role, doing cmd on a table with row-level security on, gets past
// what the brief declares for it (entry, or null when it is undeclared; for
// an entry with reads and writes declared separately, cmd's half):
// { hit: { state, why, policies, gate? } | null, gap: string | null,
// closed?: the policies that make every such request error }.
// Shared with public-key-open-table, which asks the same of the roles a
// publishable key gives.
export function verdict(t, entry, role, cmd, ctx) {
  const id = qualified(t);
  // A policy reading auth.users makes every such request error: closed,
  // not open, whatever the brief says.
  const closed = failsClosed(t, role, cmd, ctx.authUsers);
  if (closed.length) return { hit: null, gap: null, closed };
  if (entry) {
    if (entry.access === 'public') return { hit: null, gap: null };
    const r = evaluate(t, entry, role, cmd, ctx);
    if (r.state === 'unknown' && (entry.access === 'owner' || entry.access === 'tenant')) {
      return { hit: null, gap: `${id}: ${cmd} for ${role} could not be judged against the brief (${entry.access}): policy ${quoteList(r.policies)} at ${r.policies.map((x) => `${x.at.file}:${x.at.line}`).join(', ')}: ${r.why}` };
    }
    return { hit: breaks(entry.access, cmd, r.state) ? r : null, gap: null };
  }
  // Undeclared: only what is open whatever the intent.
  const applies = (x) => (x.cmd === 'all' || x.cmd === cmd) && (x.roles.includes(role) || x.roles.includes('public'));
  if ([...t.policies.values()].some((x) => !x.permissive && applies(x))) return { hit: null, gap: null };
  const applying = [...t.policies.values()].filter((x) => x.permissive && applies(x));
  const meta = applying.filter((x) => [x.using, x.check].some((e) => e && METADATA.test(render(e))));
  if (meta.length) return { hit: { state: 'open', why: 'it tests user_metadata, which every user can set for themselves', policies: meta }, gap: null };
  const alwaysTrue = WRITES.includes(cmd) ? applying.filter((x) => { const e = x.check ?? x.using; return e && render(e) === 'true'; }) : [];
  if (alwaysTrue.length) return { hit: { state: 'open', why: 'its check is always true', policies: alwaysTrue, gate: 'check' }, gap: null };
  return { hit: null, gap: null };
}

function permissive(p, t, entry, cmd, hit, brief = null) {
  const id = qualified(t);
  const dir = p.dir || '.';
  const roles = hit.map((h) => h.role);
  const policies = [];
  for (const h of hit) for (const x of h.r.policies) if (!policies.includes(x)) policies.push(x);
  const first = hit[0].r;
  const half = halfFor(entry, cmd === 'select');
  const access = half?.access ?? 'undeclared';
  const action = ACTION[cmd];
  const by = policies.length ? `policy ${quoteList(policies)}` : 'no policy';
  const what = first.gate === 'check'
    ? `${who(p, roles)} can ${cmd === 'update' ? 'change a row so that it belongs to someone else' : 'insert rows that belong to someone else'}: ${by} lets the new row through because ${first.why}`
    : first.state === 'ok' ? `${who(p, roles)} can ${action} rows through ${by}`
      : `${who(p, roles)} can ${action} rows that are not theirs: ${by} lets them through because ${first.why}`;
  const intent = entry ? ` The brief says ${declaredText(entry)}.` : '';
  // A write half of server beside a read some client may make reads as
  // public-read does: only the writes go.
  const fixKey = isSplit(entry) && access === 'server' && cmd !== 'select' && entry.read.access !== 'server' ? 'public-read' : access;
  const fix = entry ? ` To fix it, ${FIX[fixKey](half, brief, t)}${first.gate === 'check' ? ' in its with check' : ''}.` : ' Scope it to the caller, and add the table to the brief.';
  const tenant = access === 'tenant';
  const fixOf = policyFix(p, t, entry, brief, cmd, policies);
  return finding({
    specialist: 'kerckhoffs',
    check: CHECK,
    severity: 'error',
    fingerprint: fingerprint(CHECK, dir, id, cmd),
    message: `${id}, ${cmd} (as ${roles.join(' and ')}): ${what}.${intent}${fix}`,
    floor: 'security',
    detection: ['static'],
    rules: ['AUZ-06'],
    where: { locations: policies.length ? policies.map(placeOf) : [placeOf({ at: t.created })], resources: [{ kind: 'table', name: id }] },
    extension: checked({
      strength: 'MUST',
      cwe: tenant ? ['CWE-863'] : ['CWE-639', 'CWE-863'],
      asvs: tenant ? ['v5.0.0-8.2.2', 'v5.0.0-8.4.1'] : ['v5.0.0-8.2.2'],
      top10: ['A01:2025'],
      supabase: dir,
      table: id,
      access,
      ...declaredHalves(entry),
      roles,
      commands: [cmd],
      policies: names(policies),
      ...(fixOf ? { fix: fixOf } : {}),
    }, id),
  });
}
