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
// gap, and the report is partial.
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
import { evaluate, COMMANDS } from '../lib/policy.js';
import { briefFor, BRIEF } from '../lib/brief.js';
import { render } from '../lib/sql.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked, who } from './rls-disabled.js';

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
const FIX = {
  // The outer column is always qualified with its table: bare, it would
  // name the subquery's own column if it had one of that name.
  owner: (e, brief, t) => (e.via ? `scope it through ${e.via.parent}: exists (select 1 from ${e.via.parent} p where p.${e.via.key ?? 'id'} = ${t.name}.${e.via.column} and p.${brief?.tables?.[e.via.parent]?.owner ?? '<owner column>'} = (select auth.uid()))` : `scope it to the owner: (select auth.uid()) = ${e.owner}`),
  tenant: (e, brief, t) => `scope it to members: exists (select 1 from ${e.members.table} m where m.${e.members.tenant} = ${t.name}.${e.tenant} and m.${e.members.user} = (select auth.uid()))`,
  'public-read': () => 'drop the write policy; writes belong on the server, with the secret key',
  server: () => 'drop the policy; the server reaches it with the secret key, which bypasses row-level security',
};
const ACTION = { select: 'read', insert: 'insert', update: 'update', delete: 'delete' };

const placeOf = (p) => ({ file: p.at.file, line: p.at.line });
const names = (ps) => [...new Set(ps.map((p) => p.name))];
const quoteList = (ps) => names(ps).map((n) => `"${n}"`).join(', ');

export function run(root) {
  const findings = [];
  const notes = [];
  const gaps = [];
  const judged = [];
  for (const p of projects(root)) {
    const state = read(root, p);
    gaps.push(...p.gaps, ...state.gaps);
    const { brief, file: briefFile, gaps: briefGaps } = briefFor(root, p.base);
    gaps.push(...briefGaps);
    const dir = p.dir || '.';
    const ctx = { brief, tables: state.tables };
    if (!brief && !briefGaps.length) notes.push(`${dir}: no ${BRIEF} in ${p.base || 'the subject\'s root'} or above, so every table is undeclared and only shapes that are open whatever the intent are checked (AUZ-10)`);
    for (const name of Object.keys(brief?.tables ?? {})) if (!state.tables.has(name)) notes.push(`${briefFile}: ${name} is not a table the migrations in ${dir} create`);
    let count = 0;
    for (const t of state.tables.values()) {
      const id = qualified(t);
      const roles = ROLES.filter((r) => reachable(p, state.schemaUsage, t, r));
      if (!roles.length) continue;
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
      if (!t.rls.on) continue;
      count++;
      for (const cmd of COMMANDS) {
        const hit = [];
        for (const role of roles) {
          if (!reachable(p, state.schemaUsage, t, role, [cmd])) continue;
          const v = verdict(t, entry, role, cmd, ctx);
          if (v.gap) gaps.push(v.gap);
          if (v.hit) hit.push({ role, r: v.hit });
        }
        if (hit.length) findings.push(permissive(p, t, entry, cmd, hit, brief));
      }
    }
    judged.push({ supabase: dir, brief: briefFile, tables: count });
  }
  return { findings, run: { judged, notes }, incomplete: gaps };
}

// Whether role, doing cmd on a table with row-level security on, gets past
// what the brief declares for it (entry, or null when it is undeclared):
// { hit: { state, why, policies, gate? } | null, gap: string | null }.
// Shared with public-key-open-table, which asks the same of the roles a
// publishable key gives.
export function verdict(t, entry, role, cmd, ctx) {
  const id = qualified(t);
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
  const access = entry?.access ?? 'undeclared';
  const action = ACTION[cmd];
  const by = policies.length ? `policy ${quoteList(policies)}` : 'no policy';
  const what = first.gate === 'check'
    ? `${who(p, roles)} can ${cmd === 'update' ? 'change a row so that it belongs to someone else' : 'insert rows that belong to someone else'}: ${by} lets the new row through because ${first.why}`
    : first.state === 'ok' ? `${who(p, roles)} can ${action} rows through ${by}`
      : `${who(p, roles)} can ${action} rows that are not theirs: ${by} lets them through because ${first.why}`;
  const intent = entry ? ` The brief says ${DECLARED[access]}.` : '';
  const fix = entry ? ` To fix it, ${FIX[access](entry, brief, t)}${first.gate === 'check' ? ' in its with check' : ''}.` : ' Scope it to the caller, and add the table to the brief.';
  const tenant = access === 'tenant';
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
      roles,
      commands: [cmd],
      policies: names(policies),
    }, id),
  });
}
