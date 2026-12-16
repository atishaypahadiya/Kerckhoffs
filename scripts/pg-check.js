// The row-level security fixtures against Postgres's own policy engine
// (fixtures/CATALOGUE.md, "Database for row-level security"). Every planted row
// and decoy of rls-disabled and rls-permissive carries a probe, one
// request ({ service: 'postgrest', path, method, as, seed?, data?, expect? }
// in defects.json). For each twin, its migrations are applied as the
// Supabase CLI applies them to a database with a stub of Supabase's auth
// schema and grants (scripts/pg-probe.js), and the request is made as the
// caller. A planted row's request must be allowed on the vulnerable twin
// and denied on the clean one (unless the row says otherwise); a decoy's
// must give its expect on both. So the Postgres semantics Kerckhoffs
// assumes (USING as the check when there is no WITH CHECK, an insert
// policy with neither refusing every row, permissive policies ORed and
// restrictive ones ANDed, a bare name in a subquery resolving to the inner
// table) are checked against Postgres itself, and every migration in the
// fixtures is applied by it.
//
// Development and CI only. Usage: bash scripts/pg-check.sh

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { copyTwin } from './fixture-test.js';
import { runProbe } from './pg-probe.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'dist', 'pg', 'work');
const CHECKS = ['rls-disabled', 'rls-permissive'];
const container = process.env.KERCKHOFFS_PG_CONTAINER;
if (!container) {
  console.error('pg-check: no Postgres container; use bash scripts/pg-check.sh, which starts one');
  process.exit(2);
}

let failed = 0;
let checked = 0;
const ok = (name, cond, detail = '') => { if (!cond) failed++; checked++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`); };

for (const check of CHECKS) {
  const spec = JSON.parse(readFileSync(join(ROOT, 'fixtures', check, 'defects.json'), 'utf8'));
  console.log(`\n${check}`);
  const twins = {};
  for (const twin of ['vulnerable', 'clean']) { twins[twin] = join(OUT, check, twin); copyTwin(check, twin, twins[twin]); }
  const rows = [...spec.defects.map((d) => ({ ...d, kind: 'planted' })), ...spec.decoys.map((d) => ({ ...d, kind: 'decoy' })), ...(spec.expected ?? []).map((d) => ({ ...d, kind: 'expected' }))];
  for (const row of rows) {
    if (!row.probe) { ok(`${row.id}: has a probe`, false, 'every planted, decoy and expected row is checked against Postgres'); continue; }
    const p = row.probe;
    const want = (twin) => (row.kind !== 'planted'
      ? (typeof p.expect === 'string' ? p.expect : p.expect?.[twin])
      : (p.expect?.[twin] ?? (twin === 'vulnerable' ? 'allow' : 'deny')));
    for (const twin of ['vulnerable', 'clean']) {
      const label = `${row.id} (${twin}): ${p.as} ${p.method} ${p.path}`;
      let got;
      try { got = runProbe(container, join(twins[twin], p.project ?? '.'), p); } catch (e) { ok(label, false, e.message); continue; }
      ok(`${label} is ${want(twin) === 'allow' ? 'allowed' : 'denied'}`, got === want(twin), `Postgres says ${got}`);
    }
  }
}
console.log(failed ? `\n${failed} of ${checked} Postgres probe(s) disagree with the fixtures` : `\nall ${checked} Postgres probes agree with the fixtures`);
process.exit(failed ? 1 : 0);
