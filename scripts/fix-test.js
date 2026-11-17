// Every suggested fix is tested (fixtures/PLAN.md, ground rule 7). For each
// built check's fixture pair:
//   - every planted defect's finding carries a fix (kerckhoffs.fix), unless
//     its check is exempt below, with the reason;
//   - one at a time: the fix is applied to a fresh copy of the vulnerable
//     twin and the check runs again. The report must be complete, the
//     finding gone, and no finding there that was not there before;
//   - all together: every fix in the report is applied to one copy, and
//     the check must come back clean (only exempt findings left).
// Copies go to dist/fix/.
//
// Usage: node scripts/fix-test.js            exit 0 when every fix holds

import { readFileSync, rmSync, cpSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CHECKS } from '../fixtures/make.js';
import { copyTwin } from './fixture-test.js';
import { scan } from '../bin/kerckhoffs.js';
import { catches } from '../core/fixture-score.js';
import { apply } from '../lib/fix.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'dist', 'fix');

// Checks whose findings name no edit, and why.
export const EXEMPT = {
  'brief-missing': 'which access a table has is the owner\'s to declare; the check cannot choose it',
};

let failed = 0;
const ok = (name, cond, detail = '') => {
  if (!cond) failed++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
};

rmSync(OUT, { recursive: true, force: true });
for (const c of CHECKS) {
  const spec = JSON.parse(readFileSync(join(ROOT, 'fixtures', c.check, 'defects.json'), 'utf8'));
  const only = spec.checks ?? [c.check];
  const base = join(OUT, c.check, 'base');
  copyTwin(c.check, 'vulnerable', base);
  const before = scan(base, { only });
  const fps = new Set(before.findings.map((f) => f.fingerprint));
  console.log(`\n${c.check} (${c.plan})`);
  for (const d of spec.defects) {
    const f = before.findings.find((x) => catches(x, d));
    if (!f) { ok(`${d.id}: found before any fix`, false); continue; }
    const fix = f.kerckhoffs?.fix;
    if (EXEMPT[d.check]) { ok(`${d.id}: ${d.check} names no edit: ${EXEMPT[d.check]}`, !fix); continue; }
    if (!fix) { ok(`${d.id}: the finding carries a fix`, false); continue; }
    const dir = join(OUT, c.check, d.id);
    cpSync(base, dir, { recursive: true });
    let after;
    try { apply(dir, [fix]); after = scan(dir, { only }); } catch (e) { ok(`${d.id}: the fix applies`, false, e.message); continue; }
    const now = after.findings.map((x) => x.fingerprint);
    const added = now.filter((x) => !fps.has(x));
    ok(`${d.id}: after its fix the check no longer reports it, and reports nothing new`,
      after.status === 'complete' && !now.includes(f.fingerprint) && !added.length,
      `${after.status}${now.includes(f.fingerprint) ? ', still reported' : ''}${added.length ? `, new: ${added.join(', ')}` : ''}`);
  }
  const all = join(OUT, c.check, 'all');
  cpSync(base, all, { recursive: true });
  try {
    apply(all, before.findings.map((f) => f.kerckhoffs?.fix).filter(Boolean));
    const after = scan(all, { only });
    const left = after.findings.filter((f) => !EXEMPT[f.check]).map((f) => f.fingerprint);
    ok(`all ${before.findings.filter((f) => f.kerckhoffs?.fix).length} fixes together: the check comes back clean`, after.status === 'complete' && !left.length, `${after.status}${left.length ? `, left: ${left.join(', ')}` : ''}`);
  } catch (e) {
    ok('all fixes together apply', false, e.message);
  }
}
console.log(failed ? `\n${failed} fix test(s) failed` : '\nevery suggested fix holds');
process.exit(failed ? 1 : 0);
