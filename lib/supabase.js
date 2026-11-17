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
import { describe, Plain } from './isolate.js';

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
        try { config = { ...readConfig(readFileSync(join(root, cfg), 'utf8')), found: true }; } catch (e) { gaps.push(`${cfg}: not read (${describe(e)})`); }
      }
    } else notes.push(`${dir}: no config.toml; the Supabase defaults are assumed (schemas ${DEFAULT_SCHEMAS.join(', ')}; sign-ups on)`);
    return { dir, base, migrations: all.filter((f) => MIGRATION.test(posix.basename(f))), skipped, config, exposed: [...new Set([...config.schemas, ...ALWAYS_EXPOSED])], notes, gaps };
  });
}

// The two settings read from config.toml, api.schemas and
// auth.enable_signup, by a small TOML reader that scans the whole file:
// [table] and [[array]] headers; bare, quoted and dotted keys (escapes in
// quoted keys decoded); basic and literal strings, single- and multi-line,
// with escapes; arrays, nested and across lines; inline tables; and bare
// values (booleans, numbers, dates) as text. Comments are skipped outside
// strings. Anything it cannot read throws, and the caller records a gap
// rather than assume a default.
const OURS = ['api.schemas', 'auth.enable_signup'];
export function readConfig(text) {
  const values = tomlPaths(text);
  const out = { schemas: DEFAULT_SCHEMAS, signup: true };
  if (values.has('api.schemas')) {
    const v = values.get('api.schemas');
    if (!Array.isArray(v) || v.some((x) => typeof x?.s !== 'string')) throw new Plain('api.schemas is not an array of strings');
    out.schemas = v.map((x) => x.s);
  }
  if (values.has('auth.enable_signup')) {
    const v = values.get('auth.enable_signup');
    if (v !== 'true' && v !== 'false') throw new Plain('auth.enable_signup is not true or false');
    out.signup = v === 'true';
  }
  return out;
}

const SQ3 = "'''";
const DQ3 = '"""';

// The values of the keys in OURS, by dotted path: strings as { s }, arrays
// as arrays, bare values as text.
function tomlPaths(text) {
  let i = 0;
  let line = 1;
  const n = text.length;
  const fail = (m) => { throw new Plain(`line ${line}: ${m}`); };
  const peek = (k = 0) => text[i + k];
  const at = (s) => text.startsWith(s, i);
  const step = (k = 1) => { for (let j = 0; j < k; j++) if (text[i + j] === '\n') line++; i += k; };
  const blank = (newlines) => {
    for (;;) {
      const c = peek();
      if (c === ' ' || c === '\t' || c === '\r' || (newlines && c === '\n')) step();
      else if (c === '#') { while (i < n && peek() !== '\n') step(); }
      else return;
    }
  };
  const SIMPLE = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\', e: '\x1b' };
  const escape = (multi) => {
    step();
    const c = peek();
    if (c in SIMPLE) { step(); return SIMPLE[c]; }
    if (c === 'u' || c === 'U' || c === 'x') {
      const len = c === 'u' ? 4 : c === 'U' ? 8 : 2;
      const hex = text.slice(i + 1, i + 1 + len);
      if (hex.length !== len || !/^[0-9A-Fa-f]+$/.test(hex)) fail('a bad escape');
      step(1 + len);
      return String.fromCodePoint(parseInt(hex, 16));
    }
    // A backslash at the end of a line in a multi-line string trims the
    // whitespace and newlines after it; # there is text, not a comment.
    if (multi && /[ \t\r\n]/.test(c)) {
      let k = i;
      while (k < n && /[ \t\r]/.test(text[k])) k++;
      if (text[k] !== '\n') fail('a backslash followed by spaces and then text');
      while (k < n && /[ \t\r\n]/.test(text[k])) k++;
      step(k - i);
      return '';
    }
    return fail('a bad escape');
  };
  const string = () => {
    if (at(DQ3) || at(SQ3)) {
      const q = text.slice(i, i + 3);
      step(3);
      if (peek() === '\n') step();
      let s = '';
      for (;;) {
        if (i >= n) fail('a multi-line string is never closed');
        if (q === DQ3 && peek() === '\\') { s += escape(true); continue; }
        if (at(q)) {
          // Up to two more quotes may come before the closing three.
          let k = 3;
          while (k < 5 && text[i + k] === q[0]) k++;
          s += q[0].repeat(k - 3);
          step(k);
          return { s };
        }
        s += peek();
        step();
      }
    }
    const q = peek();
    step();
    let s = '';
    for (;;) {
      if (i >= n || peek() === '\n') fail('a string is never closed');
      if (q === '"' && peek() === '\\') { s += escape(false); continue; }
      if (peek() === q) { step(); return { s }; }
      s += peek();
      step();
    }
  };
  const key = () => {
    const parts = [];
    for (;;) {
      blank(false);
      const c = peek();
      if (c === '"' || c === '\'') {
        if (at(DQ3) || at(SQ3)) fail('a multi-line key');
        parts.push(string().s);
      } else {
        const m = /^[A-Za-z0-9_-]+/.exec(text.slice(i, i + 256));
        if (!m) fail('a key that cannot be read');
        parts.push(m[0]);
        step(m[0].length);
      }
      blank(false);
      if (peek() !== '.') return parts;
      step();
    }
  };
  // Reads one value; emit(path, value) is called for it, or for each key of
  // an inline table with the key appended to path.
  const value = (path, emit) => {
    blank(false);
    const c = peek();
    if (c === '"' || c === '\'') return emit(path, string());
    if (c === '[') {
      step();
      const arr = [];
      for (;;) {
        blank(true);
        if (peek() === ']') { step(); break; }
        value(null, (_, v) => arr.push(v));
        blank(true);
        if (peek() === ',') { step(); continue; }
        if (peek() === ']') { step(); break; }
        fail('an array that cannot be read');
      }
      return emit(path, arr);
    }
    if (c === '{') {
      step();
      blank(false);
      if (peek() === '}') { step(); return emit(path, {}); }
      for (;;) {
        const k = key();
        if (peek() !== '=') fail('an inline table that cannot be read');
        step();
        value(path && [...path, ...k], emit);
        blank(false);
        if (peek() === ',') { step(); continue; }
        if (peek() === '}') { step(); return undefined; }
        fail('an inline table that cannot be read');
      }
    }
    const m = /^[A-Za-z0-9_+\-.:]+(?: [0-9][0-9:.+\-Z]*)?/.exec(text.slice(i, i + 256));
    if (!m) fail('a value that cannot be read');
    step(m[0].length);
    return emit(path, m[0]);
  };
  const found = new Map();
  const keep = (path, v) => {
    if (!path || !OURS.includes(path.join('.'))) return;
    // TOML forbids defining a key twice; a reader that kept either one
    // could disagree with the CLI's.
    if (found.has(path.join('.'))) fail(`${path.join('.')} is defined twice`);
    found.set(path.join('.'), v);
  };
  let table = [];
  for (;;) {
    blank(true);
    if (i >= n) break;
    if (peek() === '[') {
      const double = at('[[');
      step(double ? 2 : 1);
      table = key();
      if (!at(double ? ']]' : ']')) fail('a table header that cannot be read');
      step(double ? 2 : 1);
    } else {
      const k = key();
      if (peek() !== '=') fail('a line that is neither a header nor key = value');
      step();
      value([...table, ...k], keep);
    }
    blank(false);
    if (i < n && peek() !== '\n') fail('more after a value on the same line');
  }
  return found;
}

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
