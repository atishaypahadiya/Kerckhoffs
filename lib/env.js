// Reading .env files: where they are, and the variables they define.

import { readdirSync, readFileSync, lstatSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

// .env, .env.local, .env.production, .env.production.local, .env.example ...
// but not .envrc.
export const isEnvFile = (name) => /^\.env(\.[A-Za-z0-9_-]+)*$/.test(name);

// Directories never walked: dependencies and version control. Symbolic links
// are never followed, so a walk cannot leave the subject.
const SKIP = new Set(['node_modules', '.git']);

// Every file under root, as paths relative to root with / separators.
export function walk(root, keep = () => true) {
  const out = [];
  const visit = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const p = join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (!SKIP.has(e.name)) visit(p); continue; }
      if (e.isFile() && keep(e.name)) out.push(relative(root, p).split(sep).join('/'));
    }
  };
  if (lstatSync(root).isDirectory()) visit(root);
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

export const read = (root, file) => parse(readFileSync(join(root, file), 'utf8'));
