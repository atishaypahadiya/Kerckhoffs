// Reading .env files: where they are, and the variables they define.

import { readdirSync, readFileSync, lstatSync, realpathSync } from 'node:fs';
import { join, relative, sep, isAbsolute } from 'node:path';
import { decode } from './isolate.js';
import { excluded } from './scope.js';

// .env, .env.local, .env.production, .env.production.local, .env.example ...
// but not .envrc.
export const isEnvFile = (name) => /^\.env(\.[A-Za-z0-9_-]+)*$/.test(name);

// Directories never walked: dependencies and version control. Symbolic links
// are never followed, so a walk cannot leave the subject.
const SKIP = new Set(['node_modules', '.git']);

// Whether path p, under root, is really inside it: root is resolved with
// realpath first, so a symlink at or above the root is fine; below it,
// no component of p may be a symlink, and the last must be of the kind asked
// for. For paths a scanned file names, such as a sourceMappingURL, which
// must never lead a read outside the tree being checked.
export function within(root, p, kind = 'file') {
  const rel = relative(root, p);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel) || excluded(p)) return false;
  try {
    let at = realpathSync(root);
    let st;
    for (const part of rel.split(sep)) {
      at = join(at, part);
      st = lstatSync(at);
      if (st.isSymbolicLink()) return false;
    }
    return kind === 'dir' ? st.isDirectory() : st.isFile();
  } catch {
    return false;
  }
}

// Every file under root, as paths relative to root with / separators. root
// is resolved with realpath first; below it, symlinks are never followed.
// Paths the scan excludes (lib/scope.js) are not walked.
export function walk(root, keep = () => true, links = null) {
  const out = [];
  let real;
  const visit = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const p = join(dir, e.name);
      if (excluded(p)) continue;
      if (e.isSymbolicLink()) { links?.push(relative(real, p).split(sep).join('/')); continue; }
      if (e.isDirectory()) { if (!SKIP.has(e.name)) visit(p); continue; }
      if (e.isFile() && keep(e.name)) out.push(relative(real, p).split(sep).join('/'));
    }
  };
  try { real = realpathSync(root); } catch { return out; }
  if (lstatSync(real).isDirectory() && !excluded(real)) visit(real);
  return out;
}

// The variables a dotenv file defines, in order: { name, value, line }.
// Follows the common dotenv syntax: an optional "export ", NAME=value, single
// or double quotes, # comments on their own line or after an unquoted value
// (with a space before the #). Commented-out definitions are not variables.
export function parse(text) {
  const out = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/);
    if (!m) return;
    let value = m[2].trim();
    const q = value[0];
    if ((q === '"' || q === "'" || q === '`') && value.indexOf(q, 1) > 0) value = value.slice(1, value.indexOf(q, 1));
    else value = value.replace(/\s+#.*$/, '').trim();
    out.push({ name: m[1], value, line: i + 1 });
  });
  return out;
}

// Throws on a file that cannot be read or is binary; callers record
// it as unread or skipped (lib/isolate.js).
export const read = (root, file) => parse(decode(readFileSync(join(root, file)), true));
