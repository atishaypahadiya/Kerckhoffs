// Runs KERCKHOFFS on the fixture twins and scores the reports, in the manner
// of ITTEN's fixture-test: every planted defect must be caught, and nothing
// else reported on either twin, decoys included.
//
//   1. fixtures/make.js --check: the twins and defects.json match the table.
//   2. Each twin is copied to dist/fixtures/work/<twin>, and only there are
//      package.fixture.json files renamed to package.json. Nothing is
//      installed.
//   3. Each copy is scanned; the report/1 is written to
//      dist/fixtures/<twin>/report.json and validated, with each finding's
//      kerckhoffs extension, and searched for the fixture's fake values,
//      which must never appear in a report.
//   4. core/fixture-score.js scores the pair; the result goes to
//      dist/fixtures/result.json.
//
// Usage: node scripts/fixture-test.js      exit 0 only when everything passes

import { readFileSync, writeFileSync, cpSync, rmSync, mkdirSync, readdirSync, renameSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../bin/kerckhoffs.js';
import { write, check } from '../core/report.js';
import { validate } from '../core/schema.js';
import { score, format, passed } from '../core/fixture-score.js';
import { diff } from '../fixtures/make.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'dist', 'fixtures');
const MARK = 'KERCKHOFFS_FIXTURE_NOT_A_KEY';
const extensionSchema = JSON.parse(readFileSync(join(ROOT, 'schema', 'finding-kerckhoffs.schema.json'), 'utf8'));

function copyTwin(twin) {
  const to = join(OUT, 'work', twin);
  rmSync(to, { recursive: true, force: true });
  cpSync(join(ROOT, 'fixtures', twin), to, { recursive: true });
  for (const e of readdirSync(to, { recursive: true, withFileTypes: true })) {
    if (!e.isFile()) continue;
    const real = { 'package.fixture.json': 'package.json', 'package-lock.fixture.json': 'package-lock.json' }[e.name];
    if (real) renameSync(join(e.parentPath, e.name), join(e.parentPath, real));
  }
  return to;
}

function problemsOf(r, twin) {
  const out = check(r).map((e) => `${twin}: report/1: ${e}`);
  for (const f of r.findings) {
    if (f.kerckhoffs) out.push(...validate(extensionSchema, f.kerckhoffs).map((e) => `${twin}: ${f.fingerprint}: kerckhoffs extension: ${e}`));
  }
  if (JSON.stringify(r).includes(MARK)) out.push(`${twin}: the report contains a fixture value (${MARK}); no report may carry a secret's value`);
  return out;
}

export function run() {
  const problems = diff().map((d) => `fixtures out of date: ${d} (run node fixtures/make.js)`);
  const spec = JSON.parse(readFileSync(join(ROOT, 'fixtures', 'defects.json'), 'utf8'));
  const reports = {};
  for (const twin of ['vulnerable', 'clean']) {
    const dir = copyTwin(twin);
    const prev = process.cwd();
    process.chdir(OUT);
    try { reports[twin] = scan(join('work', twin)); } finally { process.chdir(prev); }
    write(join(OUT, twin, 'report.json'), reports[twin]);
    problems.push(...problemsOf(reports[twin], twin));
    void dir;
  }
  const result = { ...score(spec, { planted: reports.vulnerable, clean: reports.clean }), problems };
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, 'result.json'), JSON.stringify(result, null, 2) + '\n');
  return result;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const r = run();
  for (const line of format(r)) console.log(line);
  for (const p of r.problems) console.log(`problem: ${p}`);
  console.log('Reports: dist/fixtures/vulnerable/report.json, dist/fixtures/clean/report.json; result: dist/fixtures/result.json');
  process.exit(passed(r) && !r.problems.length ? 0 : 1);
}
