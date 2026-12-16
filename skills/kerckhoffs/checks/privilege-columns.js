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
//     with none) names the column, and no restrictive one does.
// A before trigger on that command (and column) may reset the value [S115],
// which Kerckhoffs does not read: then the finding is info, can't verify.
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

const names = (tokens, col) => (tokens ?? []).some((t) => (t.type === 'word' || t.type === 'ident') && t.value === col);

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
        let triggered = [];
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
          const open = cols.filter((c) => !permissive.every((x) => names(checkOf(x), c)) && !restrictive.some((x) => names(checkOf(x), c)));
          if (!open.length) continue;
          for (const c of open) hits.set(c, [...(hits.get(c) ?? []), role]);
          for (const x of permissive) if (!open.every((c) => names(checkOf(x), c))) policies.add(x);
          triggered = (t.triggers ?? []).filter((tr) => tr.timing === 'before' && tr.events.some((e) => e.event === cmd && (!e.columns || e.columns.some((c) => open.includes(c)))));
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
        const trigger = triggered.length ? ` A before ${cmd} trigger (${triggered.map((x) => x.name).join(', ')}) may reset ${cols.length === 1 ? 'it' : 'them'}; Kerckhoffs does not read trigger bodies, so this is info: check that it does, for every caller but the server.` : '';
        findings.push(finding({
          specialist: 'kerckhoffs',
          check: CHECK,
          severity: triggered.length ? 'info' : 'error',
          fingerprint: fingerprint(CHECK, p.dir || '.', id, cmd),
          message: `${id} lets ${roles.join(' and ')} ${verb} rows that ${pols.map((x) => `policy "${x.name}"`).join(' and ')} allow, and the ${verb} privilege covers ${cols.join(', ')}, which ${listFrom} names as granting power: ${who(p, roles)} can send ${example} and set ${cols.length === 1 ? 'it' : 'them'} on their own row, since the policy checks which row, not which columns.${trigger} Revoke ${verb} on the table and grant it on the columns users may change; or pin ${cols.length === 1 ? 'the column' : 'each column'} in the policy's with check.`,
          floor: 'security',
          detection: ['static'],
          rules: ['INP-03', 'AUZ-06'],
          where: { locations, resources: [{ kind: 'table', name: id }] },
          extension: checked({ strength: 'MUST', cwe: ['CWE-269', 'CWE-915'], top10: ['A01:2025'], supabase: p.dir || '.', table: id, roles, commands: [cmd], columns: cols, policies: pols.map((x) => x.name), ...(triggered.length ? { unverified: `a before ${cmd} trigger (${triggered.map((x) => x.name).join(', ')}) may reset the columns` } : {}), fix: { kind: 'guided', locations, note: `In a new migration: revoke ${verb} on table ${id} from ${roles.join(', ')};${keep.length ? ` grant ${verb} (${keep.join(', ')}) on table ${id} to ${roles.join(', ')};` : ''} set ${cols.join(', ')} only from the server (the service role, or a security definer function that checks the caller).` } }, id),
        }));
      }
    });
  });
  return { findings, run: { read: seen, notes }, incomplete: gaps };
}
