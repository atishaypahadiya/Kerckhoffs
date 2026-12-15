// secret-in-history (SEC-04): a key that was committed and is no longer in
// the files. Deleting it from the files leaves it in every clone, fork and
// cached copy of the repository; GitHub's own guidance is to "first revoke
// or rotate the secret" [S81].
//
// Reads the history in .git through lib/gitobjects.js (no git process):
// every commit the branches, tags and remote branches reach, oldest first,
// and every file in their trees that secret-in-repo would read (by name:
// source, config and environment files; not build output), once per
// distinct content. A key is reported at the oldest commit that has it, by
// path. Not reported: a key that is still in the files (secret-in-repo's),
// a public key, a test key under a test, fixture, example or docs path, and
// files the scan excludes.
//
// Bounded: 20000 commits, 64 MB an object (a file version, a commit, a tree
// or a delta's base), 1 GB of lockfile versions and 256 MB of every other
// file's. Lockfiles get their own budget because they are most of a busy
// project's history (a monorepo measured 635 MB of package-lock.json
// against 183 MB of everything else), yet can hold a private registry's
// token in a resolved URL, so they are read, not skipped. A version is
// inflated no further than the size its header declares, and one over 1 MB
// is searched in overlapping windows (findKeysWindowed). A version over
// 64 MB is skipped without being inflated, and the run is partial, naming
// each one; past a budget, the versions it covers are not read and the
// others still are; past any other bound, what it leads to is not read.
// Either way the run is partial, naming the bound.
//
// secret-in-repo does not read a current file over 1 MB, nor yarn.lock or
// bun.lock, so a key still in one is reported here, saying where it still
// is. A shallow clone's history ends where the clone does, and an info
// finding says so, with how to fetch the rest: the history that is there
// was read, so the run is not partial.

import { readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { walk, isEnvFile } from '../lib/env.js';
import { OUTPUT_DIRS } from '../lib/refs.js';
import { findKeys, findKeysWindowed, keyPhrase, rotation, issuerOf } from '../lib/keys.js';
import { resolver } from '../lib/issuers.js';
import { open, parseCommit, parseTree, tagTarget, MAX_OBJECT } from '../lib/gitobjects.js';
import { excluded } from '../lib/scope.js';
import { decode } from '../lib/isolate.js';
import { TEXT, NAMED, TESTY } from './secret-in-repo.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked } from '../lib/extension.js';

export const CHECK = 'secret-in-history';
const MAX_COMMITS = 20000;
const MAX_FILE = 1024 * 1024;
// Mutable so the unit test can exercise them without writing a gigabyte.
export const BUDGETS = { lockfiles: 1024 * 1024 * 1024, other: 256 * 1024 * 1024 };
export const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock']);
const isLockfile = (path) => LOCKFILES.has(basename(path));
const size = (n) => (n >= 1024 ** 3 ? `${+(n / 1024 ** 3).toFixed(1)} GB` : n >= 1024 * 1024 ? `${+(n / 1024 / 1024).toFixed(1)} MB` : `${+(n / 1024).toFixed(1)} KB`);

const wanted = (path) => {
  const name = basename(path);
  return (TEXT.test(name) || NAMED.test(name) || isEnvFile(name) || LOCKFILES.has(name)) && !path.split('/').some((p) => OUTPUT_DIRS.has(p));
};

export function run(root) {
  const findings = [];
  const notes = [];
  const gaps = [];
  const repo = open(root);
  if (repo.reason) return { findings, run: { commits: 0, files: 0, notes: [`history not read: ${repo.reason}`] }, incomplete: gaps };
  notes.push(...repo.notes);
  const resolve = resolver(root);
  try {
    // Commits, from every ref, then oldest first.
    const commits = new Map();
    const queue = [];
    let missing = false;
    let oversized = 0;
    for (let id of repo.refs()) {
      let o = repo.read(id);
      while (o?.type === 'tag' && o.data) { id = tagTarget(o.data); o = id ? repo.read(id) : null; }
      if (o && !o.data) { oversized++; continue; }
      if (o?.type === 'commit' && !commits.has(id)) { commits.set(id, parseCommit(o.data)); queue.push(id); }
    }
    while (queue.length) {
      if (commits.size > MAX_COMMITS) { gaps.push(`${CHECK}: the history has more than ${MAX_COMMITS} commits; the oldest were not read`); break; }
      for (const p of commits.get(queue.pop()).parents) {
        if (commits.has(p)) continue;
        const o = repo.read(p);
        if (!o) { if (!repo.shallow?.length) missing = true; continue; }
        if (!o.data) { oversized++; continue; }
        commits.set(p, parseCommit(o.data));
        queue.push(p);
      }
    }
    if (missing) gaps.push(`${CHECK}: a parent commit is not in .git and the clone is not marked shallow, so history before it was not read`);
    if (repo.shallow?.length) {
      const locations = [{ file: '.git/shallow' }];
      findings.push(finding({
        specialist: 'kerckhoffs',
        check: CHECK,
        severity: 'info',
        fingerprint: fingerprint(CHECK, '.git/shallow'),
        message: `History was not read past ${repo.shallow.length === 1 ? 'the commit' : `the ${repo.shallow.length} commits`} in .git/shallow: this is a shallow clone, so its earlier commits were never fetched, and a key committed in them was not looked for. In CI, fetch the whole history (actions/checkout with fetch-depth: 0); in a local clone, run git fetch --unshallow.`,
        floor: 'security',
        detection: ['static'],
        rules: ['SEC-04'],
        where: { locations },
        extension: checked({
          strength: 'MUST',
          cwe: ['CWE-798', 'CWE-540'],
          asvs: ['v5.0.0-13.3.1'],
          top10: ['A07:2025', 'A01:2025'],
          fix: { kind: 'guided', locations, note: 'Fetch the whole history before the scan: with: fetch-depth: 0 on actions/checkout, or git fetch --unshallow.' },
        }, '.git/shallow'),
      }));
    }
    const order = [...commits].sort((a, b) => a[1].time - b[1].time || (a[0] < b[0] ? -1 : 1));

    // Every value still in the files: secret-in-repo reports those, except
    // in a file it does not read (unread: value -> where the key still is).
    const current = new Set();
    const unread = new Map();
    for (const file of walk(root, (n) => TEXT.test(n) || NAMED.test(n) || isEnvFile(n) || LOCKFILES.has(n))) {
      try {
        const bytes = statSync(join(root, file)).size;
        const readByRepo = TEXT.test(basename(file)) || NAMED.test(basename(file)) || isEnvFile(basename(file));
        if (bytes <= MAX_FILE && readByRepo) for (const k of findKeys(decode(readFileSync(join(root, file))))) current.add(k.value);
        else if (bytes <= MAX_OBJECT) {
          const where = readByRepo ? `${file}, a file over 1 MB that secret-in-repo does not read` : `${file}, a lockfile secret-in-repo does not read`;
          for (const k of findKeysWindowed(decode(readFileSync(join(root, file))))) if (!unread.has(k.value)) unread.set(k.value, where);
        }
      } catch { /* unreadable now: its history is still read */ }
    }

    const seenTrees = new Set();
    const seenBlobs = new Set();
    const reported = new Set();
    const counts = {};
    const used = { lockfiles: 0, other: 0 };
    const passed = { lockfiles: 0, other: 0 };
    let files = 0;
    const large = [];
    for (const [commit, c] of order) {
      const stack = [[c.tree, '']];
      while (stack.length) {
        const [tree, prefix] = stack.pop();
        if (!tree || seenTrees.has(tree)) continue;
        seenTrees.add(tree);
        const o = repo.read(tree);
        if (!o) continue;
        if (!o.data) { oversized++; continue; }
        for (const e of parseTree(o.data)) {
          const path = `${prefix}${e.name}`;
          if (e.mode === '40000') { if (!excluded(join(root, path))) stack.push([e.id, `${path}/`]); continue; }
          if (!/^100(?:644|755)$/.test(e.mode) || seenBlobs.has(e.id) || !wanted(path) || excluded(join(root, path))) continue;
          seenBlobs.add(e.id);
          const budget = isLockfile(path) ? 'lockfiles' : 'other';
          if (passed[budget]) { passed[budget]++; continue; }
          const blob = repo.read(e.id, MAX_OBJECT);
          if (!blob) continue;
          // Over 64 MB by its own size: named. Built on a base too large to
          // read, so its size is not known: a gap, as it may be small.
          if (!blob.data) { if (blob.size === null) oversized++; else large.push(`${path} (${commit.slice(0, 12)}, ${(blob.size / 1024 / 1024).toFixed(1)} MB)`); continue; }
          used[budget] += blob.data.length;
          if (used[budget] > BUDGETS[budget]) { passed[budget] = 1; continue; }
          files++;
          const text = decode(blob.data);
          for (const found of findKeysWindowed(text)) {
            const k = { ...found, key: resolve(found.key, { file: path, text }) };
            if (k.key.public || current.has(k.value) || reported.has(k.value)) continue;
            if (k.key.test && TESTY.test(path)) continue;
            reported.add(k.value);
            const tag = `${k.key.issuer}-${k.key.kind}`;
            counts[`${path}|${tag}`] = (counts[`${path}|${tag}`] ?? 0) + 1;
            const date = new Date(c.time * 1000).toISOString().slice(0, 10);
            const locations = [{ file: path }];
            findings.push(finding({
              specialist: 'kerckhoffs',
              check: CHECK,
              severity: 'error',
              fingerprint: fingerprint(CHECK, path, tag, String(counts[`${path}|${tag}`])),
              message: `${path} held ${keyPhrase(k.key)}${k.key.test ? ' (a test key)' : ''} in commit ${commit.slice(0, 12)} (${date}), and the key is ${unread.has(k.value) ? `still in ${unread.get(k.value)}` : 'no longer in the files'}. It is still in the repository's history, so anyone with a clone, a fork, or the commit's id on the host can read it. ${rotation(k.key)}. Removing it from history does not undo the copies already made.`,
              floor: 'security',
              detection: ['static'],
              rules: ['SEC-04'],
              where: { locations },
              extension: checked({
                strength: 'MUST',
                cwe: ['CWE-798', 'CWE-540'],
                asvs: ['v5.0.0-13.3.1'],
                top10: ['A07:2025', 'A01:2025'],
                basis: 'value',
                commit,
                secret: { issuer: issuerOf(k.key), kind: k.key.kind, ...(k.key.test !== undefined ? { test: k.key.test } : {}), ...(k.key.prefix ? { prefix: k.key.prefix } : {}), ...(k.key.role ? { role: k.key.role } : {}), length: k.length },
                fix: { kind: 'guided', locations, note: `Do this first: ${rotation(k.key).replace(/^./, (c) => c.toLowerCase())}. The key was in commit ${commit.slice(0, 12)}, so every clone and fork has it. Then, if you want it out of history too, rewrite history (git filter-repo) and ask the host to drop cached views; that does not reach copies already made, which is why the key is replaced first.` },
              }, path),
            }, { forbidden: [k.value] }));
          }
        }
      }
    }
    if (passed.lockfiles) gaps.push(`${CHECK}: the lockfile budget (${size(BUDGETS.lockfiles)} of ${[...LOCKFILES].join(', ')} versions) was passed; ${passed.lockfiles} lockfile version${passed.lockfiles === 1 ? '' : 's'} not read`);
    if (passed.other) gaps.push(`${CHECK}: the budget for files other than lockfiles (${size(BUDGETS.other)}) was passed; ${passed.other} file version${passed.other === 1 ? '' : 's'} not read`);
    if (oversized) gaps.push(`${CHECK}: ${oversized} object${oversized === 1 ? '' : 's'} not read: a commit or tree over 64 MB, or a file stored as a change to an object over 64 MB; what is below them is not read either`);
    if (large.length) gaps.push(`${CHECK}: ${large.length} file version${large.length === 1 ? '' : 's'} over 64 MB in history not read: ${large.slice(0, 10).join(', ')}${large.length > 10 ? `, and ${large.length - 10} more` : ''}`);
    return { findings, run: { commits: commits.size, files, notes }, incomplete: gaps };
  } finally {
    repo.close();
  }
}
