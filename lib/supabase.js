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
  const files = walk(root, (name) => name === 'config.toml' || name.endsWith('.sql'));
  const dirs = new Set();
  for (const f of files) {
    const m = f.match(/^(.*?(?:^|\/)supabase)\/(?:config\.toml|migrations\/[^/]+\.sql)$/);
    if (m) dirs.add(m[1]);
  }
  return [...dirs].sort(byBytes).map((dir) => {
    const base = posix.dirname(dir) === '.' ? '' : posix.dirname(dir);
    const all = files.filter((f) => posix.dirname(f) === posix.join(dir, 'migrations')).sort(byBytes);
    const notes = [];
    const gaps = [];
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
// ([api]), key = value with strings, booleans, numbers and arrays of strings
// (arrays may span lines), # comments. Anything else in the file is skipped
// unless it is under one of the two keys, which then throws.
export function readConfig(text) {
  const out = { schemas: DEFAULT_SCHEMAS, signup: true };
  let table = '';
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = stripComment(lines[i]).trim();
    if (!line) continue;
    const t = line.match(/^\[\s*([A-Za-z0-9_.-]+)\s*\]$/);
    if (t) { table = t[1]; continue; }
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.*)$/);
    if (!kv) continue;
    const key = `${table}.${kv[1]}`;
    if (key !== 'api.schemas' && key !== 'auth.enable_signup') continue;
    let value = kv[2];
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
