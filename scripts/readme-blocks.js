// Runs every fenced bash block in README.md, in order, in one sandbox, and
// checks the text blocks that show a command's output against a fresh run.
//
// The sandbox is a scratch HOME under dist/readme-blocks/ in which
//   ~/kerckhoffs         is a clone of this checkout's HEAD, as the
//                        tutorial's network-only clone step would give, and
//   ~/code/your-app      is a copy of the planted twin of the
//                        jwt-unverified fixture, as the fixture test scans it,
// so the tutorial's commands run as a reader types them. Blocks share the
// sandbox, not a shell: each block runs in its own bash -o pipefail, from
// the sandbox HOME, and is judged by its last command's exit code, as a
// reader typing it into a terminal would see it.
//
// A comment on the line before a block controls it:
//   <!-- run: needs=network -->      not run (or needs=docker); the only skips
//   <!-- run: expect=1 -->           the exit code the block must end with (default 0)
//   <!-- run: stdout=REGEX -->       a line of its standard output must match
//   <!-- run: output-of=COMMAND -->  on a text block: COMMAND, run from this
//                                    checkout, must print exactly the block's
//                                    lines after its first ("$ COMMAND")
//
// Usage: node scripts/readme-blocks.js [README.md]     exit 0 only when every block behaves

import { readFileSync, rmSync, mkdirSync, cpSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { realNames } from '../fixtures/make.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const README = resolve(process.argv[2] ?? join(ROOT, 'README.md'));
const SANDBOX = join(ROOT, 'dist', 'readme-blocks');
const text = readFileSync(README, 'utf8');

// Fenced blocks with the directive comment just before each.
const blocks = [];
const re = /(?:<!--\s*run:\s*([^>]*?)\s*-->\s*\n)?```(\w+)?\n([\s\S]*?)\n```/g;
for (const m of text.matchAll(re)) {
  const opts = Object.fromEntries([...(m[1] ?? '').matchAll(/(\w[\w-]*)=("([^"]*)"|\S+)/g)].map((x) => [x[1], x[3] ?? x[2]]));
  blocks.push({ lang: m[2] ?? '', body: m[3], opts, line: text.slice(0, m.index).split('\n').length + (m[1] ? 1 : 0) });
}

rmSync(SANDBOX, { recursive: true, force: true });
const HOME = join(SANDBOX, 'home');
mkdirSync(join(HOME, 'code'), { recursive: true });
// A clone, not a symlink: bin/kerckhoffs.js runs only when it is invoked by
// its real path.
const clone = spawnSync('git', ['clone', '--quiet', '--shared', ROOT, join(HOME, 'kerckhoffs')], { encoding: 'utf8' });
if (clone.status !== 0) { console.log(`FAIL  readme blocks: could not clone the checkout into the sandbox: ${clone.stderr.trim()}`); process.exit(1); }
cpSync(join(ROOT, 'fixtures', 'jwt-unverified', 'vulnerable'), join(HOME, 'code', 'your-app'), { recursive: true });
realNames(join(HOME, 'code', 'your-app'));
const env = { ...process.env, HOME, NO_COLOR: '1' };

let failed = 0;
let ran = 0;
const ok = (name, cond, detail = '') => { if (!cond) failed++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`); };

for (const b of blocks) {
  const where = `README.md:${b.line}`;
  if (b.opts['output-of']) {
    const cmd = b.opts['output-of'];
    const lines = b.body.split('\n');
    const r = spawnSync('bash', ['-c', cmd], { cwd: ROOT, env, encoding: 'utf8' });
    const want = lines.slice(1).join('\n').trimEnd();
    const got = (r.stdout + r.stderr).trimEnd();
    ok(`readme block ${where}: the shown output is what ${cmd} prints`, lines[0] === `$ ${cmd}` && want === got, lines[0] !== `$ ${cmd}` ? `first line is not "$ ${cmd}"` : want === got ? '' : 'output differs; run the command and paste its output');
    continue;
  }
  if (!/^(bash|sh|shell)$/.test(b.lang)) continue;
  if (b.opts.needs) { console.log(`SKIP  readme block ${where}: needs ${b.opts.needs}`); continue; }
  ran++;
  const r = spawnSync('bash', ['-o', 'pipefail', '-c', b.body], { cwd: HOME, env, encoding: 'utf8', timeout: 120000 });
  const expect = Number(b.opts.expect ?? 0);
  const stdoutOk = !b.opts.stdout || r.stdout.split('\n').some((l) => new RegExp(b.opts.stdout).test(l));
  ok(`readme block ${where}: exits ${expect}${b.opts.stdout ? ` and prints a line matching /${b.opts.stdout}/` : ''}`, r.status === expect && stdoutOk, r.status === expect && stdoutOk ? '' : `exit ${r.status}; ${(r.stderr || r.stdout).trim().split('\n').slice(-3).join(' / ').slice(0, 300)}`);
}
ok('readme blocks: at least one bash block ran', ran > 0, `${ran} ran`);
rmSync(SANDBOX, { recursive: true, force: true });
console.log(failed ? `\n${failed} README block(s) did not behave` : '\nevery README block behaves');
process.exit(failed ? 1 : 0);
