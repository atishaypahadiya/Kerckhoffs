// What git would keep out of, or has put into, a repository at the scan
// root, read from files only: a scan starts no processes (CONTRACT.md,
// Network), so git itself is never run.
//
// ignoredBy(root): .gitignore files under root (not above it: the scan root
// is the project), with git's rules for the common forms: blank lines and
// # comments, ! to re-include, a trailing / for directories only, a / at
// the start or in the middle anchoring the pattern to its .gitignore's
// directory, *, ?, [...] and **. A file inside an ignored directory is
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

function globToRegex(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        // **/ any leading directories, /** everything inside, a/**/b.
        if (glob[i + 2] === '/') { re += '(?:.*/)?'; i += 2; } else { re += '.*'; i += 1; }
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else if (c === '[') {
      const end = glob.indexOf(']', i + 1);
      if (end < 0) re += '\\[';
      else { re += `[${glob.slice(i + 1, end).replace(/^!/, '^').replace(/\\/g, '\\\\')}]`; i = end; }
    } else if (c === '\\' && i + 1 < glob.length) { re += glob[i + 1].replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'); i++; } else re += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  }
  return re;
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
    const anchored = line.includes('/');
    if (line.startsWith('/')) line = line.slice(1);
    const body = globToRegex(line);
    const re = new RegExp(anchored ? `^${body}$` : `^(?:.*/)?${body}$`);
    rules.push({ base, re, negate, dirOnly });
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
  const matches = (path, isDir) => {
    let hit = false;
    for (const r of rules) {
      if (r.base && !path.startsWith(`${r.base}/`)) continue;
      if (r.dirOnly && !isDir) continue;
      const rel = r.base ? path.slice(r.base.length + 1) : path;
      if (r.re.test(rel)) hit = !r.negate;
    }
    return hit;
  };
  return (path) => {
    const parts = path.split('/');
    for (let k = 1; k < parts.length; k++) if (matches(parts.slice(0, k).join('/'), true)) return true;
    return matches(path, false);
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
