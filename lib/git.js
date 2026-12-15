// What git would keep out of, or has put into, a repository at the scan
// root, read from files only: a scan starts no processes (CONTRACT.md,
// Network), so git itself is never run.
//
// ignoredBy(root): .gitignore files under root (not above it: the scan root
// is the project), with git's rules for the common forms: blank lines and
// # comments, ! to re-include, a trailing / for directories only, a / at
// the start or in the middle anchoring the pattern to its .gitignore's
// directory, *, ?, [...] and **, matched without regular expressions (see
// compile below). A file inside an ignored directory is
// ignored, whatever a later ! says, as in git. Not read: .git/info/exclude
// and the user's global excludes file, which differ by machine.
//
// tracked(root): the paths in root/.git/index, the files git has committed
// or staged, for index versions 2 and 3. Version 4 (prefix-compressed), a
// .git file pointing elsewhere (a worktree or submodule), or an index that
// cannot be read gives null and a reason: the caller falls back to the
// ignore rules.

import { readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { walk } from './env.js';
import { decode } from './isolate.js';

// A .gitignore pattern as tokens, matched by a table over (token, character)
// pairs, filled from the end, rather than by a regular expression: matching
// costs at most pattern length times path length, however many wildcards a
// pattern has, so a .gitignore in the scanned tree cannot stall a scan.
// Patterns and paths past the caps are skipped (1024 is macOS's PATH_MAX).
const MAX_PATTERN = 1024;
const MAX_PATH = 1024;

function compile(glob) {
  const toks = [];
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      let n = 1;
      while (glob[i + n] === '*') n++;
      i += n - 1;
      if (n === 1) toks.push({ t: 'star' });
      else if (glob[i + 1] === '/') { toks.push({ t: 'dirs' }); i++; } else toks.push({ t: 'all' });
    } else if (c === '?') toks.push({ t: 'one' });
    else if (c === '[' && glob.indexOf(']', i + 2) > 0) {
      const end = glob.indexOf(']', i + 2);
      let body = glob.slice(i + 1, end);
      const neg = body[0] === '!' || body[0] === '^';
      if (neg) body = body.slice(1);
      const ranges = [];
      for (let k = 0; k < body.length; k++) {
        if (body[k + 1] === '-' && k + 2 < body.length) { ranges.push([body[k], body[k + 2]]); k += 2; } else ranges.push([body[k], body[k]]);
      }
      toks.push({ t: 'class', ranges, neg });
      i = end;
    } else if (c === '\\' && i + 1 < glob.length) toks.push({ t: 'lit', c: glob[++i] });
    else toks.push({ t: 'lit', c });
  }
  return toks;
}

// Whether toks match all of path. Column s+1 of the table is kept while
// column s is filled; next[p] is whether toks[p..] match path[s+1..].
function matches(toks, path) {
  const m = toks.length;
  const n = path.length;
  let next = new Uint8Array(m + 1);
  let nextRun = new Uint8Array(m + 1);
  for (let s = n; s >= 0; s--) {
    const cur = new Uint8Array(m + 1);
    const run = new Uint8Array(m + 1);
    cur[m] = s === n ? 1 : 0;
    const c = path[s];
    for (let p = m - 1; p >= 0; p--) {
      const tok = toks[p];
      const more = s < n;
      switch (tok.t) {
        case 'lit': cur[p] = more && c === tok.c && next[p + 1]; break;
        case 'one': cur[p] = more && c !== '/' && next[p + 1]; break;
        case 'class': cur[p] = more && c !== '/' && tok.ranges.some(([a, b]) => c >= a && c <= b) !== tok.neg && next[p + 1]; break;
        case 'star': cur[p] = cur[p + 1] || (more && c !== '/' && next[p]); break;
        case 'all': cur[p] = cur[p + 1] || (more && next[p]); break;
        // **/: nothing, or a run of characters ending in a slash. run[p]:
        // such a run starts at s and what follows it matches toks[p+1..].
        case 'dirs':
          run[p] = more && ((c === '/' && next[p + 1]) || nextRun[p]) ? 1 : 0;
          cur[p] = cur[p + 1] || run[p];
          break;
      }
      cur[p] = cur[p] ? 1 : 0;
    }
    next = cur;
    nextRun = run;
  }
  return next[0] === 1;
}

const matchRule = (rule, path) => path.length <= MAX_PATH && matches(rule.toks, path);

// One glob as a test on a whole path, with the same tokens and caps: *
// and ? stop at a slash, ** crosses them. For pattern files that are not
// .gitignore, such as .dockerignore.
export function globMatcher(pattern) {
  if (pattern.length > MAX_PATTERN) return () => false;
  const toks = compile(pattern);
  return (path) => path.length <= MAX_PATH && matches(toks, path);
}

// The rules of one .gitignore in directory base ('' for the root).
function rulesOf(text, base) {
  const rules = [];
  for (let line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    line = line.replace(/(?<!\\)\s+$/, '');
    let negate = false;
    if (line.startsWith('!')) { negate = true; line = line.slice(1); }
    else if (line.startsWith('\\!') || line.startsWith('\\#')) line = line.slice(1);
    let dirOnly = false;
    if (line.endsWith('/')) { dirOnly = true; line = line.slice(0, -1); }
    if (!line) continue;
    if (line.length > MAX_PATTERN) continue;
    const anchored = line.includes('/');
    if (line.startsWith('/')) line = line.slice(1);
    // Not anchored: it may match after any slash, as if it began with **/.
    rules.push({ base, toks: anchored ? compile(line) : [{ t: 'dirs' }, ...compile(line)], negate, dirOnly });
  }
  return rules;
}

export function ignoredBy(root) {
  const rules = [];
  for (const file of walk(root, (n) => n === '.gitignore')) {
    let text;
    try { text = decode(readFileSync(join(root, file))); } catch { continue; }
    const base = posix.dirname(file) === '.' ? '' : posix.dirname(file);
    rules.push(...rulesOf(text, base));
  }
  // Shallower files first, so a deeper .gitignore's rules come later and win.
  rules.sort((a, b) => (a.base ? a.base.split('/').length : 0) - (b.base ? b.base.split('/').length : 0));
  const hits = (path, isDir) => {
    let hit = false;
    for (const r of rules) {
      if (r.base && !path.startsWith(`${r.base}/`)) continue;
      if (r.dirOnly && !isDir) continue;
      const rel = r.base ? path.slice(r.base.length + 1) : path;
      if (matchRule(r, rel)) hit = !r.negate;
    }
    return hit;
  };
  return (path) => {
    const parts = path.split('/');
    for (let k = 1; k < parts.length; k++) if (hits(parts.slice(0, k).join('/'), true)) return true;
    return hits(path, false);
  };
}

export function tracked(root) {
  const git = join(root, '.git');
  let st;
  try { st = statSync(git); } catch { return { paths: null, reason: 'no .git at the scan root' }; }
  if (!st.isDirectory()) return { paths: null, reason: '.git is a file (a worktree or submodule), not read' };
  let buf;
  try { buf = readFileSync(join(git, 'index')); } catch { return { paths: new Set(), reason: null }; }
  if (buf.length < 12 || buf.toString('latin1', 0, 4) !== 'DIRC') return { paths: null, reason: '.git/index is not an index file' };
  const version = buf.readUInt32BE(4);
  if (version !== 2 && version !== 3) return { paths: null, reason: `.git/index is version ${version}, which is not read` };
  const count = buf.readUInt32BE(8);
  const paths = new Set();
  let at = 12;
  for (let n = 0; n < count; n++) {
    if (at + 62 > buf.length) return { paths: null, reason: '.git/index ends early' };
    const flags = buf.readUInt16BE(at + 60);
    const extended = version === 3 && (flags & 0x4000) !== 0;
    const start = at + 62 + (extended ? 2 : 0);
    const end = buf.indexOf(0, start);
    if (end < 0) return { paths: null, reason: '.git/index ends early' };
    paths.add(buf.toString('utf8', start, end));
    const length = end - at;
    at += length + (8 - (length % 8));
  }
  return { paths, reason: null };
}
