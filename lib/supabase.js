// Supabase projects in a tree, as the Supabase CLI lays them out: a
// supabase/ directory holding config.toml and migrations/.
//
// Migrations: supabase/migrations/<digits>_<name>.sql, applied in byte order
// of their names; a file not matching the pattern is skipped by the CLI, and
// so here, with a note [S57][S58].
// config.toml: api.schemas, default ["public", "storage", "graphql_public"],
// "public and storage are always included"; auth.enable_signup, default true
// [S59].

import { readFileSync, existsSync } from 'node:fs';
import { join, posix } from 'node:path';
import { walk, within } from './env.js';

export const MIGRATION = /^[0-9]+_.*\.sql$/;
const DEFAULT_SCHEMAS = ['public', 'storage', 'graphql_public'];
const ALWAYS_EXPOSED = ['public', 'storage'];

// Byte order of UTF-8 names, as the CLI sorts them.
const byBytes = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));

// Every supabase/ directory under root that has a migrations/ directory or a
// config.toml: [{ dir, base, migrations: [path], skipped: [path], config,
// notes, gaps }]. dir is the supabase/ directory and base its parent, both
// relative to root ('' for the root itself).
export function projects(root) {
  const links = [];
  const files = walk(root, (name) => name === 'config.toml' || name.endsWith('.sql'), links);
  const dirs = new Set();
  for (const f of files) {
    const m = f.match(/^(.*?(?:^|\/)supabase)\/(?:config\.toml|migrations\/[^/]+\.sql)$/);
    if (m) dirs.add(m[1]);
  }
  // Symlinks are never followed; one that could hold a Supabase project's
  // settings or migrations is a gap, not silence.
  const linked = new Map();
  for (const l of links) {
    const m = l.match(/^(.*?(?:^|\/)supabase)(?:\/(?:config\.toml|migrations(?:\/[^/]+\.sql)?))?$/);
    if (!m) continue;
    dirs.add(m[1]);
    if (!linked.has(m[1])) linked.set(m[1], []);
    linked.get(m[1]).push(l);
  }
  return [...dirs].sort(byBytes).map((dir) => {
    const base = posix.dirname(dir) === '.' ? '' : posix.dirname(dir);
    const all = files.filter((f) => posix.dirname(f) === posix.join(dir, 'migrations')).sort(byBytes);
    const notes = [];
    const gaps = (linked.get(dir) ?? []).map((l) => `${l}: a symlink, not followed; what it holds is not read`);
    const skipped = all.filter((f) => !MIGRATION.test(posix.basename(f)));
    for (const s of skipped) notes.push(`${s}: not named <digits>_<name>.sql, so the Supabase CLI does not apply it; not read`);
    let config = { schemas: DEFAULT_SCHEMAS, signup: true, found: false };
    const cfg = posix.join(dir, 'config.toml');
    if (existsSync(join(root, cfg))) {
      if (!within(root, join(root, cfg))) gaps.push(`${cfg}: not read, a symlink on the way`);
      else {
        try { config = { ...readConfig(readFileSync(join(root, cfg), 'utf8')), found: true }; } catch (e) { gaps.push(`${cfg}: could not be read (${e.message})`); }
      }
    } else notes.push(`${dir}: no config.toml; the Supabase defaults are assumed (schemas ${DEFAULT_SCHEMAS.join(', ')}; sign-ups on)`);
    return { dir, base, migrations: all.filter((f) => MIGRATION.test(posix.basename(f))), skipped, config, exposed: [...new Set([...config.schemas, ...ALWAYS_EXPOSED])], notes, gaps };
  });
}

// The two settings read from config.toml. A small TOML reader: tables
// ([api], [[x]], quoted or dotted names), key = value with bare, quoted or
// dotted keys, strings, booleans, numbers and arrays of strings (arrays may
// span lines), # comments. Anything else in the file is skipped, unless it
// could set one of the two keys in a form this reader does not follow (an
// inline table, say), which throws: the caller records a gap rather than
// assume a default.
const OURS = ['api.schemas', 'auth.enable_signup'];
export function readConfig(text) {
  const out = { schemas: DEFAULT_SCHEMAS, signup: true };
  let table = [];
  const lines = text.split('\n');
  let multi = null; // the closing delimiter of a multi-line string being skipped
  for (let i = 0; i < lines.length; i++) {
    if (multi) { if (lines[i].includes(multi)) multi = null; continue; }
    const line = stripComment(lines[i]).trim();
    if (!line) continue;
    if (line.startsWith('[')) {
      const t = line.match(/^\[\[?(.*?)\]\]?$/);
      const path = t && keyPath(t[1]);
      if (!path) throw new Error(`line ${i + 1}: a table header that cannot be read`);
      table = path;
      continue;
    }
    const eq = keyEnd(line);
    const path = eq > 0 ? keyPath(line.slice(0, eq)) : null;
    const full = path && [...table, ...path].join('.');
    const mentions = /\b(?:schemas|enable_signup)\b/.test(line);
    // A key that cannot be read, or a key above ours (api = { ... }), may
    // set ours; another key (auth.email.enable_signup) does not.
    const above = full && OURS.some((k) => k.startsWith(`${full}.`));
    // A quoted key with escapes is not decoded, so it may be ours.
    if (!path && eq > 0 && line.slice(0, eq).includes('\\')) throw new Error(`line ${i + 1}: a quoted key with escapes, which this reader does not decode`);
    if (!path || !OURS.includes(full)) {
      if (mentions && (!path || above)) throw new Error(`line ${i + 1}: may set ${OURS.join(' or ')} in a form this reader does not follow`);
      // Skip the rest of another key's value when it spans lines, so a line
      // inside it is never read as a header or a key.
      const rest = line.slice(eq + 1).trim();
      const delim = rest.startsWith('"""') ? '"""' : rest.startsWith("'''") ? "'''" : null;
      if (delim && rest.indexOf(delim, 3) < 0) multi = delim;
      else if (rest.startsWith('[')) { let v = rest; while (!balanced(v) && i + 1 < lines.length) v += ' ' + stripComment(lines[++i]).trim(); }
      continue;
    }
    const key = full;
    let value = line.slice(eq + 1).trim();
    while (value.startsWith('[') && !balanced(value) && i + 1 < lines.length) value += ' ' + stripComment(lines[++i]).trim();
    if (key === 'api.schemas') {
      const m = value.match(/^\[(.*)\]$/);
      if (!m) throw new Error('api.schemas is not an array');
      const items = m[1].split(',').map((s) => s.trim()).filter(Boolean);
      out.schemas = items.map((s) => {
        const q = s.match(/^"((?:[^"\\]|\\.)*)"$|^'([^']*)'$/);
        if (!q) throw new Error('api.schemas holds something other than strings');
        return q[1] ?? q[2];
      });
    } else {
      if (value !== 'true' && value !== 'false') throw new Error('auth.enable_signup is not true or false');
      out.signup = value === 'true';
    }
  }
  return out;
}

// Where a key = value line's key ends (the = outside quotes), or -1.
function keyEnd(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) { if (c === quote) quote = null; continue; }
    if (c === '"' || c === '\'') quote = c;
    else if (c === '=') return i;
  }
  return -1;
}

// A TOML key, bare, quoted or dotted, as its parts; null if it cannot be read.
function keyPath(s) {
  const parts = [];
  const re = /\s*(?:([A-Za-z0-9_-]+)|"((?:[^"\\]|\\.)*)"|'([^']*)')\s*(\.|$)/y;
  let m;
  let last = '.';
  while (last === '.' && (m = re.exec(s))) {
    // Escapes in a quoted name (\u0073...) are not decoded; such a name
    // cannot be compared, so the line is treated as unreadable.
    if (m[2]?.includes('\\')) return null;
    parts.push(m[1] ?? m[2] ?? m[3]); last = m[4]; if (last === '') break;
  }
  return parts.length && last === '' && re.lastIndex === s.length ? parts : null;
}

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) { if (c === '\\' && quote === '"') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === '\'') quote = c;
    else if (c === '#') return line.slice(0, i);
  }
  return line;
}

const balanced = (s) => (s.match(/\[/g) ?? []).length === (s.match(/\]/g) ?? []).length;

// The nearest Supabase project for a path: the one whose base is the path's
// directory or its closest ancestor. null when none is.
export function nearest(list, path) {
  let best = null;
  for (const p of list) {
    if (p.base === '' || path === p.base || path.startsWith(p.base + '/')) {
      if (!best || p.base.length > best.base.length) best = p;
    }
  }
  return best;
}
