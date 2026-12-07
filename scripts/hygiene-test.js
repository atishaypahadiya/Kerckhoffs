// hygiene.sh against a terms list of made-up words, in a scratch repository:
// a term must fail whether it is written plainly or split by regex syntax, in
// a file, a path or a commit message, and ordinary text must pass. A baseline
// of blob ids skips exactly those contents in history mode and nowhere else.
//
// Usage: node scripts/hygiene-test.js     exit 0 when every case holds
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SCRATCH = join(ROOT, 'dist', 'hygiene-test');
let failed = 0;
const ok = (name, cond, detail = '') => { if (!cond) failed++; console.log(`${cond ? 'PASS' : 'FAIL'}  hygiene-test: ${name}${detail && !cond ? `  (${detail})` : ''}`); };

rmSync(SCRATCH, { recursive: true, force: true });
mkdirSync(join(SCRATCH, 'scripts'), { recursive: true });
copyFileSync(join(ROOT, 'scripts', 'hygiene.sh'), join(SCRATCH, 'scripts', 'hygiene.sh'));
writeFileSync(join(SCRATCH, '.kerckhoffs-private-terms'), '# made-up terms\nsubject zorblax\nquintar\nplonk (with|by)\n');
const git = (...a) => execFileSync('git', ['-C', SCRATCH, '-c', 'core.hooksPath=/dev/null', '-c', 'user.name=hygiene-test', '-c', 'user.email=hygiene-test@example.invalid', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
git('init', '-q');
writeFileSync(join(SCRATCH, '.git', 'info', 'exclude'), '.kerckhoffs-private-terms\n');
git('add', 'scripts/hygiene.sh');
git('commit', '-q', '-m', 'the check');
// The owner's own baseline must never decide a case here.
const BASELINE = join(SCRATCH, '.git', 'test-baseline');
const hygiene = (...a) => spawnSync('bash', [join(SCRATCH, 'scripts', 'hygiene.sh'), ...a], { cwd: SCRATCH, encoding: 'utf8', env: { ...process.env, KERCKHOFFS_HYGIENE_BASELINE: BASELINE } });

// Each spelling alone in a staged file: the check must refuse it.
const refused = {
  'written plainly': 'a zorblax here',
  'in capitals': 'a ZORBLAX here',
  'with a letter in brackets': "tokens: ['Zor[b]lax']",
  'with a capital in brackets': 'C: Z[O]RBLAX',
  'with an escape': 'zorb\\lax',
  'with a non-capturing group': 'zorb(?:l)ax',
  'with a lookbehind': '(?<=z)orblax',
  'with a counted repeat': 'zor{1}blax',
  'with an optional letter': 'zorbl?ax',
  'with an alternation bar': 'zorb|lax',
  'with a dot': 'zorb.lax',
  'with a plain pattern term split': 'quin[t]ar',
};
const passed = {
  'two words with a space between': 'the zorb and the lax',
  'an ordinary line': 'Scan only directories you have the right to read.',
  'regex that spells no term': "tokens: ['co-authored-by', '\\bA[G]ENTS\\.md']",
  'two sentences that would form a phrase if joined': 'It is a plonk. Without it, nothing runs.',
};
const stage = (file, content) => {
  git('reset', '-q');
  writeFileSync(join(SCRATCH, file), `${content}\n`);
  git('add', '--', file);
  return hygiene('staged');
};
for (const [label, content] of Object.entries(refused)) {
  const r = stage('case.txt', content);
  ok(`a staged line ${label} is refused`, r.status !== 0 && /case\.txt:1 matches a private term/.test(r.stderr), `exit ${r.status}: ${r.stderr.trim()}`);
}
for (const [label, content] of Object.entries(passed)) {
  const r = stage('case.txt', content);
  ok(`a staged line of ${label} passes`, r.status === 0, `exit ${r.status}: ${r.stderr.trim()}`);
}

// The path alone spells the term, split; its content is ordinary.
rmSync(join(SCRATCH, 'case.txt'));
git('reset', '-q');
mkdirSync(join(SCRATCH, 'notes'), { recursive: true });
const p = stage('notes/Zor[b]lax.txt', 'an ordinary line');
ok('a staged path with the term in brackets is refused', p.status !== 0 && /notes\/Zor\[b\]lax\.txt: path matches a private term/.test(p.stderr), `exit ${p.status}: ${p.stderr.trim()}`);
rmSync(join(SCRATCH, 'notes'), { recursive: true });
git('reset', '-q');

const msg = join(SCRATCH, 'msg.txt');
writeFileSync(msg, 'Tidy the rules\n\nThe zorb(?:l)ax token moves.\n');
const m = hygiene('msg', msg);
ok('a commit message with the term split is refused', m.status !== 0 && /commit message:3 matches a private term/.test(m.stderr), `exit ${m.status}: ${m.stderr.trim()}`);
writeFileSync(msg, 'Tidy the rules\n\nThe zorb and the lax stay apart.\n');
ok('an ordinary commit message passes', hygiene('msg', msg).status === 0);
rmSync(msg);

// A committed split spelling: every tracked file and every commit are read.
writeFileSync(join(SCRATCH, 'rule.yml'), "tokens:\n  - 'Zor[b]lax'\n");
git('add', 'rule.yml');
git('commit', '-q', '-m', 'a rule');
const all = hygiene('all');
ok('all: a tracked file with the term split is refused', all.status !== 0 && /rule\.yml:2 matches a private term/.test(all.stderr), `exit ${all.status}: ${all.stderr.trim()}`);
const hist = hygiene('history', 'HEAD~1..HEAD');
ok('history: a commit with the term split is refused', hist.status !== 0 && /:rule\.yml:2 matches a private term/.test(hist.stderr), `exit ${hist.status}: ${hist.stderr.trim()}`);
ok('history: a range without it passes', hygiene('history', 'HEAD~1').status === 0);

// The committed rule.yml is baselined by its blob id.
const kept = git('rev-parse', 'HEAD:rule.yml').trim();
writeFileSync(BASELINE, `# test baseline\n${kept}  # rule.yml\n`);
const base = hygiene('history', 'HEAD~1..HEAD');
ok('baseline: history skips the listed blob and says so', base.status === 0 && /1 in the baseline skipped/.test(base.stderr), `exit ${base.status}: ${base.stderr.trim()}`);
const tree = hygiene('all');
ok('baseline: all ignores it, so the listed version in the tree is refused', tree.status !== 0 && /rule\.yml:2 matches a private term/.test(tree.stderr), `exit ${tree.status}: ${tree.stderr.trim()}`);
writeFileSync(join(SCRATCH, 'rule.yml'), "tokens:\n  - 'Zor[b]lax'\n  - 'another'\n");
git('commit', '-q', '-am', 'another version');
const other = hygiene('history', 'HEAD~1..HEAD');
ok('baseline: another version of the same file is still refused', other.status !== 0 && /:rule\.yml:2 matches a private term/.test(other.stderr), `exit ${other.status}: ${other.stderr.trim()}`);
writeFileSync(join(SCRATCH, 'rule.yml'), 'tokens:\n');
git('commit', '-q', '-am', 'the line goes');
writeFileSync(join(SCRATCH, 'rule.yml'), "tokens:\n  - 'more'\n  - 'Zor[b]lax'\n");
git('commit', '-q', '-am', 'the line comes back');
const back = hygiene('history', 'HEAD~1..HEAD');
ok('baseline: a new commit bringing the line back is refused', back.status !== 0 && /:rule\.yml:3 matches a private term/.test(back.stderr), `exit ${back.status}: ${back.stderr.trim()}`);
writeFileSync(join(SCRATCH, 'rule.yml'), "tokens:\n  - 'Zor[b]lax'\n");
git('add', 'rule.yml');
const restored = hygiene('staged');
ok('baseline: staged ignores it, so the listed version restored byte for byte is refused at commit time', git('rev-parse', ':rule.yml').trim() === kept && restored.status !== 0 && /rule\.yml:2 matches a private term/.test(restored.stderr), `exit ${restored.status}: ${restored.stderr.trim()}`);
git('reset', '-q');
git('checkout', '--', 'rule.yml');
rmSync(BASELINE);
const none = hygiene('history', 'HEAD~4..HEAD~3');
ok('baseline: without it, the listed blob is refused again', none.status !== 0 && /:rule\.yml:2 matches a private term/.test(none.stderr), `exit ${none.status}: ${none.stderr.trim()}`);

rmSync(SCRATCH, { recursive: true, force: true });
if (failed) { console.error(`hygiene-test: ${failed} case(s) failed`); process.exit(1); }
