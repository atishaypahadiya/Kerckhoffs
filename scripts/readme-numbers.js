// The checked numbers in the README and docs/. A number written as
//   <!--n:key-->value<!--/n-->
// must equal what its source in this repository says today; this script
// recomputes each one and fails when any differs, when a key is unknown, or
// when a check id the tool can report is named on none of the pages.
//
// Sources, by key, are in SOURCES below. Numbers that are measured and not
// recomputable here (timings, test counts, held-out figures) are not marked,
// and the page says so beside them. The README's held-out sentence is held
// to the first row of the evidence page's table instead.
//
// Usage: node scripts/readme-numbers.js [PAGE.md ...]   exit 0 only when every marked number matches
//   default pages: README.md and every page in docs/ outside docs/reference/

import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

// The repository root: where package.json is, upward from this file. The
// script works both in scripts/ and in a draft folder under dist/.
let ROOT = dirname(fileURLToPath(import.meta.url));
while (!existsSync(join(ROOT, 'package.json')) && dirname(ROOT) !== ROOT) ROOT = dirname(ROOT);
const given = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const PAGES = given.length ? given.map((p) => resolve(p)) : [join(ROOT, 'README.md'), ...readdirSync(join(ROOT, 'docs'), { recursive: true })
  .filter((f) => f.endsWith('.md') && !f.startsWith('reference')).sort().map((f) => join(ROOT, 'docs', f))];

const { CHECKS } = await import(join(ROOT, 'bin', 'kerckhoffs.js'));
const live = await import(join(ROOT, 'checks', 'live.js'));
const namesOf = (c) => c.CHECKS ?? [c.CHECK];
const staticIds = new Set(CHECKS.flatMap(namesOf));
const liveIds = new Set(live.LIVE_CHECKS);
const allIds = new Set([...staticIds, ...liveIds]);

const fixtures = readdirSync(join(ROOT, 'fixtures'), { withFileTypes: true })
  .filter((d) => d.isDirectory() && existsSync(join(ROOT, 'fixtures', d.name, 'defects.json')))
  .map((d) => ({ name: d.name, ...JSON.parse(readFileSync(join(ROOT, 'fixtures', d.name, 'defects.json'), 'utf8')) }));
const sum = (list, key) => list.reduce((n, f) => n + (f[key]?.length ?? 0), 0);
const staticPairs = fixtures.filter((f) => f.name !== 'live-shop');
const livePairs = fixtures.filter((f) => f.name === 'live-shop');

const rules = readdirSync(join(ROOT, 'reference')).filter((f) => /^\d\d-.*\.md$/.test(f))
  .reduce((n, f) => n + (readFileSync(join(ROOT, 'reference', f), 'utf8').match(/^### [A-Z]{3}-\d+ /gm) ?? []).length, 0);
const sources = (readFileSync(join(ROOT, 'reference', 'SOURCES.md'), 'utf8').match(/^\| S\d+ /gm) ?? []).length;
const contract = readFileSync(join(ROOT, 'docs', 'CONTRACT.md'), 'utf8');
const exitCodes = (contract.slice(contract.indexOf('## Exit codes'), contract.indexOf('## Network')).match(/^\| \d+ \|/gm) ?? []).length;

// key: [value today, where it comes from].
const SOURCES = {
  'checks': [allIds.size, 'check ids exported by bin/kerckhoffs.js (CHECKS) and LIVE_CHECKS in checks/live.js'],
  'checks-static': [staticIds.size, 'check ids exported by bin/kerckhoffs.js (CHECKS)'],
  'checks-live': [liveIds.size, 'LIVE_CHECKS in checks/live.js'],
  'checks-live-only': [[...liveIds].filter((id) => !staticIds.has(id)).length, 'ids in checks/live.js that no static check reports'],
  'check-modules': [CHECKS.length, 'modules in CHECKS, bin/kerckhoffs.js'],
  'fixture-pairs': [fixtures.length, 'fixtures/*/defects.json'],
  'fixture-pairs-static': [staticPairs.length, 'fixtures/*/defects.json, without live-shop'],
  'planted': [sum(fixtures, 'defects'), 'defects in fixtures/*/defects.json'],
  'planted-static': [sum(staticPairs, 'defects'), 'defects in fixtures/*/defects.json, without live-shop'],
  'planted-live': [sum(livePairs, 'defects'), 'defects in fixtures/live-shop/defects.json'],
  'decoys': [sum(fixtures, 'decoys'), 'decoys in fixtures/*/defects.json'],
  'decoys-static': [sum(staticPairs, 'decoys'), 'decoys in fixtures/*/defects.json, without live-shop'],
  'decoys-live': [sum(livePairs, 'decoys'), 'decoys in fixtures/live-shop/defects.json'],
  'rules': [rules, 'rule headings (### XXX-NN) in reference/0*.md'],
  'sources': [sources, 'rows of reference/SOURCES.md'],
  'exit-codes': [exitCodes, 'rows of the exit-code table in docs/CONTRACT.md'],
};

if (process.argv.includes('--list')) {
  for (const [key, [value, from]] of Object.entries(SOURCES)) console.log(`${key}\t${value}\t${from}`);
  process.exit(0);
}

const problems = [];
const seen = new Set();
let all = '';
const markRe = /<!--n:([a-z0-9-]+)-->([^<]*)<!--\/n-->/g;
for (const page of PAGES) {
  const name = relative(ROOT, page);
  const text = readFileSync(page, 'utf8');
  all += text;
  for (const m of text.matchAll(markRe)) {
    const [, key, written] = m;
    seen.add(key);
    if (!(key in SOURCES)) { problems.push(`${name}: ${key} is marked, and this script has no source for it`); continue; }
    const [value, from] = SOURCES[key];
    if (written.trim() !== String(value)) problems.push(`${name}: ${key} is written ${written.trim()}, the source says ${value} (${from})`);
  }
  // An opening mark with no close would hide a number from the check.
  const opens = (text.match(/<!--n:/g) ?? []).length;
  const closes = (text.match(/<!--\/n-->/g) ?? []).length;
  if (opens !== closes || opens !== [...text.matchAll(markRe)].length) problems.push(`${name}: a number mark is not closed, or holds markup`);
}
if (!seen.size) problems.push('no marked number found: <!--n:key-->value<!--/n-->');
// Every check the tool can report is named, in code style, on some page.
for (const id of allIds) if (!all.includes(`\`${id}\``)) problems.push(`check ${id} is named on no page`);

// The README's held-out sentence and the evidence page's first row say the
// same thing: "Tested on N held-out cases. ... it caught M." and "M of N".
if (!given.length) {
  const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
  const evidence = readFileSync(join(ROOT, 'docs', 'explanation', 'evidence.md'), 'utf8');
  const said = readme.match(/Tested on (\d+) held-out cases\.[^.]*\bit caught (\d+)\./);
  const row = evidence.match(/^\| Recall, strict \| Brief \| (\d+) of (\d+) /m);
  if (!said || !row) problems.push(`the held-out figures: ${!said ? 'no "Tested on N held-out cases. ... it caught M." in README.md' : 'no "Recall, strict | Brief" row in docs/explanation/evidence.md'}`);
  else if (said[1] !== row[2] || said[2] !== row[1]) problems.push(`the held-out figures: README.md says ${said[2]} of ${said[1]}, docs/explanation/evidence.md says ${row[1]} of ${row[2]}`);
}

for (const p of problems) console.log(`FAIL  numbers: ${p}`);
if (!problems.length) console.log(`PASS  numbers: ${seen.size} marked numbers on ${PAGES.length} pages match their sources, all ${allIds.size} checks are named, and the README's held-out figures match the evidence page`);
process.exit(problems.length ? 1 : 0);
