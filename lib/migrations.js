// A Supabase project's migrations, read in the order the CLI applies them,
// into the final state of each table: where it lives, whether row-level
// security is on, its policies and its grants to the API roles. Every fact
// keeps the file and line of the statement that set it, so a finding can
// name the line to change.
//
// Read: create schema; create table; alter table ... enable | disable |
// force | no force row level security, rename to, set schema, add column;
// drop table; create, alter and drop policy; grant and revoke on tables and
// on schemas (usage); alter default privileges ... on tables; set
// search_path. Everything else is skipped, except where skipping could hide
// a change to row-level security: then the reader records a gap, and the
// report says it is partial. Those are: a statement of one of the kinds
// above that cannot be followed, and a do block or function body that
// mentions row-level security or policies (it may run them as dynamic SQL).
//
// Assumptions, from Supabase's documentation: a new table in public is
// granted to anon and authenticated [S32]; anon and authenticated may use
// the public schema; unqualified names are in public unless search_path is
// set.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { statements, Cursor, commaSplit, render, SqlError } from './sql.js';
import { within } from './env.js';
import { decode, unread, stopped } from './isolate.js';

const API_ROLES = ['anon', 'authenticated'];
const RLS_TALK = /row\s+level\s+security|\b(?:create|alter|drop)\s+policy\b/i;
// The role the Supabase CLI runs migrations as; default privileges set for
// another role apply only to tables that role creates.
const MIGRATOR = 'postgres';
const PRIVS = ['select', 'insert', 'update', 'delete', 'truncate', 'references', 'trigger', 'maintain'];

export const qualified = (t) => `${t.schema}.${t.name}`;

// Reads one Supabase project (from lib/supabase.js): { tables: Map id ->
// table, gaps, notes }. A table: { schema, name, created: at, columns: Set,
// rls: { on, at }, force, policies: Map name -> policy, grants: { role:
// Map priv -> at }, opened: at }, `at` being { file, line }. opened is the
// last statement that left the table readable by an API role with
// row-level security off, if any: its creation in an exposed schema with
// default grants, a grant, a move into an exposed schema or a disable.
export function read(root, project) {
  const state = {
    tables: new Map(),
    schemaUsage: new Map([['public', new Set(API_ROLES)]]),
    // Default privileges for tables created later, per schema ('*' for all).
    defaults: new Map([['public', new Map(API_ROLES.map((r) => [r, new Set(PRIVS)]))]]),
    searchPath: ['public'],
    // Grants on auth.users, which Supabase makes and no migration creates:
    // role -> Set of privileges. Supabase grants none to the API roles.
    authUsers: new Map(API_ROLES.concat('public').map((r) => [r, new Set()])),
    sessionPath: ['public'],
    storage: storageModel(),
    gaps: [],
    notes: [],
  };
  for (const file of project.migrations) {
    // A session set search_path carries into later files on the same
    // connection; set local lasts to the end of its transaction, at most
    // this file.
    if (state.sessionPath.join() !== 'public') state.notes.push(`${file}: read with search_path ${state.sessionPath.join(', ')}, set by an earlier migration`);
    state.searchPath = state.sessionPath;
    let text;
    if (!within(root, join(root, file))) { state.gaps.push(`${file}: not read, a symlink on the way`); continue; }
    try { text = decode(readFileSync(join(root, file)), true); } catch (e) { stopped(state.gaps, file, e); continue; }
    let stmts;
    try { stmts = statements(text); } catch (e) {
      state.gaps.push(e instanceof SqlError ? `${file}: not read, it could not be split into statements (${e.message})` : unread(file, e));
      continue;
    }
    for (const s of stmts) {
      const at = { file, line: s.line };
      // A statement this reader cannot follow, or an error of its own, is a
      // gap (the report is partial) and reading goes on with the next one.
      try { apply(state, s.tokens, at); } catch (e) {
        state.gaps.push(e instanceof Unreadable ? `${file}:${s.line}: ${e.message}` : unread(`${file}:${s.line}`, e));
      }
    }
  }
  return { tables: state.tables, gaps: state.gaps, notes: state.notes, schemaUsage: state.schemaUsage, authUsers: state.authUsers, storage: state.storage };
}

// Supabase Storage, which Supabase creates and no migration does:
// storage.objects, one row per file, with row-level security on and
// granted to the API roles, so its policies say who may read, upload,
// change and delete each bucket's files; and the buckets the migrations
// insert into storage.buckets, by id: { id, public, at }. A public bucket's
// files are served by URL to anyone, whatever the policies say. Kept out
// of tables: the checks judge it bucket by bucket.
function storageModel() {
  return {
    objects: {
      schema: 'storage', name: 'objects', created: null, builtin: true,
      columns: new Set(['id', 'bucket_id', 'name', 'owner', 'owner_id', 'metadata', 'created_at', 'updated_at', 'last_accessed_at', 'version', 'path_tokens']),
      columnsKnown: true, rls: { on: true, at: null }, force: false, policies: new Map(),
      grants: new Map([...API_ROLES.map((r) => [r, new Map(PRIVS.map((x) => [x, null]))]), ['public', new Map()]]), opened: null,
    },
    buckets: new Map(),
  };
}

// A bucket value as written: a string, or a boolean in any spelling
// Postgres takes (true, 't', 'yes', 'on', '1' and their opposites, cast or
// not), else undefined.
function literalOf(tokens) {
  let ts = tokens;
  if (ts.length === 3 && ts[1].type === 'op' && ts[1].value === '::' && ts[2].type === 'word') ts = ts.slice(0, 1);
  if (ts.length !== 1) return undefined;
  if (ts[0].type === 'string') return ts[0].value;
  if (ts[0].type === 'word' && ['true', 'false'].includes(ts[0].value)) return ts[0].value === 'true';
  return undefined;
}
const BOOL = { true: true, t: true, tr: true, tru: true, y: true, ye: true, yes: true, on: true, 1: true, false: false, f: false, fa: false, fal: false, fals: false, n: false, no: false, off: false, of: false, 0: false };
const boolOf = (v) => (typeof v === 'boolean' ? v : typeof v === 'string' && Object.hasOwn(BOOL, v.trim().toLowerCase()) ? BOOL[v.trim().toLowerCase()] : undefined);
const WRITES_ANY = /\b(?:insert|update|merge|copy|upsert)\b/i;
const isBuckets = (state, n) => n && n.name === 'buckets' && (n.schema === 'storage' || (!n.schema && state.searchPath.includes('storage')));

// insert into storage.buckets (id, name, public, ...) values (...), ...
// [on conflict ...]: each row's id and public flag (default false).
function insertStmt(state, c, at) {
  const n = c.name();
  if (!isBuckets(state, n)) return;
  const cols = c.group();
  // What cannot be read could make a bucket public: a gap, not a note.
  if (!cols || !c.words('values')) fail('an insert into storage.buckets that is not a column list and values; whether its buckets are public is not known');
  const names = commaSplit(cols).map((x) => (x.length === 1 ? x[0].value : null));
  const rows = [];
  for (;;) {
    const row = c.group();
    if (!row) break;
    const vals = commaSplit(row).map(literalOf);
    const id = vals[names.indexOf('id')];
    const pub = names.includes('public') ? boolOf(vals[names.indexOf('public')]) : false;
    if (typeof id !== 'string' || typeof pub !== 'boolean') fail('a storage.buckets row whose id or public flag is not a literal; whether it is public is not known');
    rows.push({ id, public: pub, at });
    if (!c.punct(',')) break;
  }
  // on conflict do nothing keeps the row there; any other tail (do update,
  // returning, a select) may set public otherwise.
  const keep = !c.done;
  if (keep && !(c.words('on', 'conflict') && (c.group() || true) && c.words('do', 'nothing') && c.done)) fail('an insert into storage.buckets with on conflict do update or another tail; whether its buckets are public is not known');
  // On conflict do nothing, a bucket an earlier insert made keeps its flag.
  // One known only from an update may or may not be there: public if
  // either says so.
  for (const r of rows) {
    const b = state.storage.buckets.get(r.id);
    if (keep && b && !b.phantom) continue;
    if (keep && b?.phantom) { b.public = b.public || r.public; b.phantom = false; if (r.public) b.at = r.at; continue; }
    state.storage.buckets.set(r.id, r);
  }
}

// update [only] storage.buckets [[as] alias] set public = true|false
// where [alias.]id = '...'. Any other update that names public outside a
// string (a row constructor, a quoted name, an expression) is a gap; one
// that does not leaves every flag as it was.
function updateStmt(state, c, at) {
  c.words('only');
  const n = c.name();
  if (!isBuckets(state, n)) return;
  const restTokens = c.rest();
  const rest = render(restTokens);
  const m = rest.match(/^(?:(?:as )?([a-z_][a-z0-9_$]*) )?set public=(true|false|'[^']*')(?:::boolean)? where (?:(?:buckets|[a-z_][a-z0-9_$]*)\.)?id='((?:[^']|'')*)'$/);
  const pub = m ? boolOf(m[2].startsWith("'") ? m[2].slice(1, -1) : m[2] === 'true') : undefined;
  if (!m || pub === undefined) {
    // The column is named by a word or a quoted name, never inside a string.
    if (!restTokens.some((t) => (t.type === 'word' || t.type === 'ident') && t.value === 'public')) return;
    fail('an update of storage.buckets that sets public other than as public = true or false where id = \'...\'; whether a bucket is public is not known');
  }
  const id = m[3].replaceAll("''", "'");
  const b = state.storage.buckets.get(id);
  // A bucket no migration inserted may be in config.toml or the dashboard,
  // or nowhere (then the update does nothing): kept, marked phantom.
  if (b) { b.public = pub; b.at = at; } else state.storage.buckets.set(id, { id, public: pub, at, phantom: true });
}

class Unreadable extends Error {}
const fail = (msg) => { throw new Unreadable(msg); };

function resolve(state, n) {
  return n.schema ? { schema: n.schema, name: n.name } : { schema: state.searchPath[0] ?? 'public', name: n.name };
}

function find(state, n) {
  if (n.schema) return state.tables.get(`${n.schema}.${n.name}`) ?? (n.schema === 'storage' && n.name === 'objects' ? state.storage.objects : null);
  for (const s of state.searchPath) {
    const t = state.tables.get(`${s}.${n.name}`) ?? (s === 'storage' && n.name === 'objects' ? state.storage.objects : null);
    if (t) return t;
  }
  return null;
}

function apply(state, tokens, at) {
  // Bodies that may run row-level-security statements as dynamic SQL: $$
  // bodies anywhere, and quoted bodies of do blocks, functions and
  // procedures.
  const lead = tokens.slice(0, 4).map((t) => t.value);
  const bodied = lead[0] === 'do' || (lead[0] === 'create' && (['function', 'procedure'].includes(lead[1]) || (lead[1] === 'or' && ['function', 'procedure'].includes(lead[3]))));
  if (tokens.some((t) => (t.type === 'dollar' || (bodied && t.type === 'string')) && RLS_TALK.test(t.value))) {
    const kind = tokens[0]?.value === 'do' ? 'a do block' : 'a function body';
    fail(`${kind} mentions row-level security or policies; what it runs cannot be followed`);
  }
  // A write to storage.buckets any other way (in a with, a merge, a copy,
  // a trigger, a do block or a function body, qualified or by the search
  // path, comments and all) could make a bucket public: any such statement
  // that names buckets beside a write is a gap.
  if (!['insert', 'update'].includes(lead[0]) && /\bbuckets\b/i.test(tokens.map((t) => t.value).join(' ')) && WRITES_ANY.test(tokens.map((t) => t.value).join(' '))) fail('a statement that writes storage.buckets other than as a plain insert or update; whether a bucket is public is not known');
  const c = new Cursor(tokens);
  if (c.words('set')) return setStmt(state, c);
  if (c.words('create')) {
    c.words('or', 'replace');
    if (c.words('schema')) { c.words('if', 'not', 'exists'); const n = c.ident(); if (n && !state.schemaUsage.has(n)) state.schemaUsage.set(n, new Set()); return; }
    for (const w of ['global', 'local']) c.words(w);
    if (c.words('temp') || c.words('temporary')) return; // session-only
    c.words('unlogged');
    if (c.words('table')) return createTable(state, c, at);
    if (c.words('policy')) return createPolicy(state, c, at);
    return;
  }
  if (c.words('alter')) {
    if (c.words('table')) return alterTable(state, c, at);
    if (c.words('policy')) return alterPolicy(state, c, at);
    if (c.words('default', 'privileges')) return defaultPrivileges(state, c, at);
    return;
  }
  if (c.words('drop')) {
    if (c.words('table')) return dropTable(state, c);
    if (c.words('policy')) return dropPolicy(state, c, at);
    return;
  }
  if (c.words('insert', 'into')) return insertStmt(state, c, at);
  if (c.words('update')) return updateStmt(state, c, at);
  if (c.words('grant')) return grantRevoke(state, c, at, true);
  if (c.words('revoke')) return grantRevoke(state, c, at, false);
}

function setStmt(state, c) {
  const local = c.words('local');
  if (!local) c.words('session');
  if (c.words('role') || c.words('session', 'authorization')) fail('set role changes who creates tables, and with it their owner and default privileges; not followed');
  if (!c.words('search_path')) return;
  if (!(c.words('to') || (c.peek()?.value === '=' && c.i++ >= 0))) fail('set search_path that cannot be read');
  let path;
  if (c.words('default')) path = ['public'];
  else {
    const items = commaSplit(c.rest()).map((x) => (x.length === 1 && ['word', 'ident', 'string'].includes(x[0].type) ? x[0].value : null));
    if (items.some((x) => x === null)) fail('set search_path that cannot be read');
    path = items.filter((x) => x !== '$user');
  }
  state.searchPath = path;
  if (!local) state.sessionPath = path;
}

function createTable(state, c, at) {
  c.words('if', 'not', 'exists');
  const n = c.name();
  if (!n) fail('create table whose name cannot be read');
  const { schema, name } = resolve(state, n);
  const id = `${schema}.${name}`;
  const columns = new Set();
  // Whether columns holds every column: not after like, inherits, as select
  // or partition of, which take columns from elsewhere.
  let columnsKnown = false;
  const next = c.peek();
  if (next?.type === 'punct' && next.value === '(') {
    columnsKnown = true;
    for (const item of commaSplit(c.group() ?? [])) {
      const first = item[0];
      if (first?.type === 'word' && first.value === 'like') columnsKnown = false;
      if (!first || (first.type === 'word' && ['constraint', 'primary', 'unique', 'check', 'foreign', 'exclude', 'like'].includes(first.value))) continue;
      if (first.type === 'word' || first.type === 'ident') columns.add(first.value);
    }
    if (c.words('inherits')) columnsKnown = false;
  }
  if (state.tables.has(id)) return; // if not exists, or a re-run: the first definition stands
  const t = {
    schema, name, created: at, columns, columnsKnown, rls: { on: false, at: null }, force: false,
    policies: new Map(), grants: new Map(API_ROLES.concat('public').map((r) => [r, new Map()])), opened: null,
  };
  for (const key of [schema, '*']) {
    for (const [role, privs] of state.defaults.get(key) ?? []) {
      for (const p of privs) t.grants.get(role)?.set(p, at);
    }
  }
  state.tables.set(id, t);
  touch(t, at);
}

// After a change to grants, schema or row-level security. opening: the
// change is one that can open the table (its creation, a grant, a move to
// another schema, a disable); then, if the table is granted to an API role
// with RLS off, this statement is the one that left it open. Any change that
// leaves it closed clears it.
function touch(t, at, opening = true) {
  const granted = [...t.grants.values()].some((m) => m.size > 0);
  if (t.rls.on || !granted) t.opened = null;
  else if (opening) t.opened = at;
}

function alterTable(state, c, at) {
  c.words('if', 'exists');
  c.words('only');
  const n = c.name();
  if (!n) fail('alter table whose name cannot be read');
  if (c.peek()?.type === 'op' && c.peek().value === '*') c.i++;
  const t = find(state, n);
  if (c.words('rename', 'to')) {
    const to = c.ident();
    if (!to) fail('alter table rename whose new name cannot be read');
    if (!t) return;
    state.tables.delete(qualified(t));
    t.name = to;
    state.tables.set(qualified(t), t);
    return;
  }
  if (c.words('set', 'schema')) {
    const to = c.ident();
    if (!to) fail('alter table set schema whose schema cannot be read');
    if (!t) return;
    state.tables.delete(qualified(t));
    t.schema = to;
    state.tables.set(qualified(t), t);
    t.moved = at;
    touch(t, at);
    return;
  }
  const rest = c.rest();
  for (const action of commaSplit(rest)) {
    const words = action.map((x) => x.value).join(' ');
    const rls = /row level security/.test(words);
    if (!rls) {
      const a = new Cursor(action);
      if (!t) continue;
      if (a.words('add')) { a.words('column'); a.words('if', 'not', 'exists'); const col = a.ident(); if (col && !['constraint', 'primary', 'unique', 'check', 'foreign', 'exclude'].includes(col)) t.columns.add(col); continue; }
      if (a.words('drop')) {
        if (a.words('constraint')) continue;
        a.words('column'); a.words('if', 'exists');
        const col = a.ident();
        if (col) t.columns.delete(col); else t.columnsKnown = false;
        continue;
      }
      if (a.words('rename')) {
        if (a.words('constraint')) continue;
        a.words('column');
        const from = a.ident();
        const to = a.words('to') ? a.ident() : null;
        if (from && to && t.columns.has(from)) { t.columns.delete(from); t.columns.add(to); } else t.columnsKnown = false;
        continue;
      }
      continue;
    }
    if (!t) { state.notes.push(`${at.file}:${at.line}: alter table on ${n.schema ? `${n.schema}.` : ''}${n.name}, which no earlier migration creates`); continue; }
    if (words === 'enable row level security') { t.rls = { on: true, at }; touch(t, at); continue; }
    if (words === 'disable row level security') { t.rls = { on: false, at }; t.disabled = at; touch(t, at); continue; }
    if (words === 'force row level security') { t.force = true; continue; }
    if (words === 'no force row level security') { t.force = false; continue; }
    fail(`alter table ${qualified(t)}: "${words}" cannot be read`);
  }
}

function dropTable(state, c) {
  c.words('if', 'exists');
  for (const item of commaSplit(c.rest())) {
    const n = new Cursor(item).name();
    if (!n) fail('drop table whose name cannot be read');
    const t = find(state, n);
    if (t) state.tables.delete(qualified(t));
  }
}

// create policy name on table [as permissive|restrictive] [for cmd] [to
// roles] [using (expr)] [with check (expr)]
function createPolicy(state, c, at) {
  const name = c.ident();
  if (name === null || !c.words('on')) fail('create policy that cannot be read');
  const n = c.name();
  if (!n) fail('create policy whose table cannot be read');
  const p = { name, permissive: true, cmd: 'all', roles: ['public'], using: null, check: null, at };
  if (c.words('as')) {
    if (c.words('permissive')) p.permissive = true;
    else if (c.words('restrictive')) p.permissive = false;
    else fail(`create policy ${name}: "as" without permissive or restrictive`);
  }
  if (c.words('for')) {
    const cmd = c.ident();
    if (!['all', 'select', 'insert', 'update', 'delete'].includes(cmd)) fail(`create policy ${name}: unknown command`);
    p.cmd = cmd;
  }
  if (c.words('to')) p.roles = roles(c, name);
  if (c.words('using')) { p.using = c.group(); if (!p.using) fail(`create policy ${name}: using without (...)`); }
  if (c.words('with', 'check')) { p.check = c.group(); if (!p.check) fail(`create policy ${name}: with check without (...)`); }
  if (!c.done) fail(`create policy ${name}: unexpected "${render(c.rest()).slice(0, 40)}"`);
  if (p.cmd === 'insert' && p.using) fail(`create policy ${name}: an insert policy with using, which Postgres refuses`);
  if (p.cmd === 'select' && p.check) fail(`create policy ${name}: a select policy with with check, which Postgres refuses`);
  const t = find(state, n);
  if (!t) { state.notes.push(`${at.file}:${at.line}: policy ${name} on a table no earlier migration creates`); return; }
  t.policies.set(name, p);
}

function roles(c, policy) {
  const list = [];
  do {
    const r = c.ident();
    if (r === null) fail(`policy ${policy}: a role that cannot be read`);
    list.push(r);
  } while (c.punct(','));
  return list;
}

// alter policy name on table rename to new | [to roles] [using (expr)]
// [with check (expr)]
function alterPolicy(state, c, at) {
  const name = c.ident();
  if (name === null || !c.words('on')) fail('alter policy that cannot be read');
  const n = c.name();
  if (!n) fail('alter policy whose table cannot be read');
  const t = find(state, n);
  const p = t?.policies.get(name);
  if (c.words('rename', 'to')) {
    const to = c.ident();
    if (!to) fail(`alter policy ${name}: rename without a name`);
    if (p) { t.policies.delete(name); p.name = to; t.policies.set(to, p); }
    return;
  }
  const change = {};
  if (c.words('to')) change.roles = roles(c, name);
  if (c.words('using')) { change.using = c.group(); if (!change.using) fail(`alter policy ${name}: using without (...)`); }
  if (c.words('with', 'check')) { change.check = c.group(); if (!change.check) fail(`alter policy ${name}: with check without (...)`); }
  if (!c.done) fail(`alter policy ${name}: unexpected "${render(c.rest()).slice(0, 40)}"`);
  if (!p) { state.notes.push(`${at.file}:${at.line}: alter policy ${name}, which no earlier migration creates`); return; }
  Object.assign(p, change, { at });
}

function dropPolicy(state, c, at) {
  c.words('if', 'exists');
  const name = c.ident();
  if (name === null || !c.words('on')) fail('drop policy that cannot be read');
  const n = c.name();
  if (!n) fail('drop policy whose table cannot be read');
  const t = find(state, n);
  if (t?.policies.has(name)) t.policies.delete(name);
  else state.notes.push(`${at.file}:${at.line}: drop policy ${name}, which is not there`);
}

// The privileges of a grant or revoke: a set of names, all for "all".
function privileges(tokens, what) {
  const words = commaSplit(tokens).map((x) => x.map((y) => y.value).join(' '));
  if (words.length === 1 && /^all( privileges)?$/.test(words[0])) return new Set(PRIVS);
  const out = new Set();
  for (const w of words) {
    const p = w.split(' ')[0];
    if (!PRIVS.includes(p) && p !== 'usage' && p !== 'create') fail(`${what}: privilege "${w}" cannot be read`);
    out.add(p);
  }
  return out;
}

// grant privs on [table] t1, t2 | all tables in schema s1, s2 | schema s to
// roles; revoke [grant option for] privs on ... from roles
function grantRevoke(state, c, at, grant) {
  const what = grant ? 'grant' : 'revoke';
  if (!grant) c.words('grant', 'option', 'for');
  const toks = c.rest();
  const onAt = toks.findIndex((t) => t.type === 'word' && t.value === 'on');
  if (onAt < 0) return; // role membership (grant role to role): not read
  const rolesAt = toks.findIndex((t, i) => i > onAt && t.type === 'word' && t.value === (grant ? 'to' : 'from'));
  if (rolesAt < 0) fail(`${what} without ${grant ? 'to' : 'from'}`);
  const privs = privileges(toks.slice(0, onAt), what);
  const target = new Cursor(toks.slice(onAt + 1, rolesAt));
  const roleToks = toks.slice(rolesAt + 1).filter((t) => !(t.type === 'word' && ['with', 'grant', 'option', 'cascade', 'restrict', 'granted', 'by'].includes(t.value)));
  const roleList = commaSplit(roleToks).map((x) => x[0]?.value).filter(Boolean);
  const affected = roleList.filter((r) => [...API_ROLES, 'public'].includes(r));
  if (target.words('schema')) {
    for (const item of commaSplit(target.rest())) {
      const s = item[0]?.value;
      if (!s || !privs.has('usage')) continue;
      if (!state.schemaUsage.has(s)) state.schemaUsage.set(s, new Set());
      for (const r of affected) (grant ? state.schemaUsage.get(s).add(r) : state.schemaUsage.get(s).delete(r));
    }
    return;
  }
  if (target.words('all', 'tables', 'in', 'schema')) {
    const schemas = commaSplit(target.rest()).map((x) => x[0]?.value);
    for (const t of state.tables.values()) if (schemas.includes(t.schema)) setGrants(t, affected, privs, at, grant);
    if (schemas.includes('auth')) authUsersGrant(state, affected, privs, grant);
    return;
  }
  const first = target.peek();
  if (first?.type === 'word' && ['function', 'functions', 'sequence', 'sequences', 'all', 'database', 'domain', 'foreign', 'language', 'large', 'parameter', 'procedure', 'procedures', 'routine', 'routines', 'tablespace', 'type'].includes(first.value)) return;
  target.words('table');
  for (const item of commaSplit(target.rest())) {
    const n = new Cursor(item).name();
    if (!n) fail(`${what} on a table whose name cannot be read`);
    const t = find(state, n);
    if (t) setGrants(t, affected, privs, at, grant);
    else if (n.schema === 'auth' && n.name === 'users') authUsersGrant(state, affected, privs, grant);
  }
}

function authUsersGrant(state, roleList, privs, grant) {
  for (const r of roleList) for (const p of privs) (grant ? state.authUsers.get(r).add(p) : state.authUsers.get(r).delete(p));
}

function setGrants(t, roleList, privs, at, grant) {
  if (!roleList.length) return;
  for (const r of roleList) for (const p of privs) (grant ? t.grants.get(r).set(p, at) : t.grants.get(r).delete(p));
  touch(t, at, grant);
}

// alter default privileges [for role r] [in schema s, ...] grant|revoke
// privs on tables to|from roles
function defaultPrivileges(state, c, at) {
  if (c.words('for', 'role') || c.words('for', 'user')) {
    const owners = [];
    do { const quoted = c.peek()?.type === 'ident'; owners.push({ name: c.ident(), quoted }); } while (c.punct(','));
    // current_user and its kin, unquoted, are the role running the migration;
    // "current_user" in quotes is a role of that name.
    const self = (o) => o.name === MIGRATOR || (!o.quoted && ['current_user', 'current_role', 'session_user'].includes(o.name));
    if (!owners.some(self)) { state.notes.push(`${at.file}:${at.line}: alter default privileges for ${owners.map((o) => (o.quoted ? `"${o.name}"` : o.name)).join(', ')}, which applies to tables that role creates; migrations create them as ${MIGRATOR}; not applied`); return; }
  }
  let schemas = ['*'];
  if (c.words('in', 'schema')) { schemas = []; do schemas.push(c.ident()); while (c.punct(',')); }
  const grant = c.words('grant');
  if (!grant && !c.words('revoke')) fail('alter default privileges that cannot be read');
  if (!grant) c.words('grant', 'option', 'for');
  const toks = c.rest();
  const onAt = toks.findIndex((t) => t.type === 'word' && t.value === 'on');
  if (onAt < 0 || toks[onAt + 1]?.value !== 'tables') return; // functions, sequences, types: not read
  const rolesAt = toks.findIndex((t, i) => i > onAt && t.type === 'word' && t.value === (grant ? 'to' : 'from'));
  if (rolesAt < 0) fail('alter default privileges without roles');
  const privs = privileges(toks.slice(0, onAt), 'alter default privileges');
  const roleList = commaSplit(toks.slice(rolesAt + 1)).map((x) => x[0]?.value).filter((r) => [...API_ROLES, 'public'].includes(r));
  for (const s of schemas) {
    if (!state.defaults.has(s)) state.defaults.set(s, new Map());
    const m = state.defaults.get(s);
    for (const r of roleList) {
      if (!m.has(r)) m.set(r, new Set());
      for (const p of privs) (grant ? m.get(r).add(p) : m.get(r).delete(p));
    }
  }
}

// Whether an API role can reach a table over the Data API at all: an exposed
// schema it may use, and a privilege on the table (directly or via public).
export function reachable(project, schemaUsage, t, role, privs = PRIVS) {
  if (!project.exposed.includes(t.schema)) return false;
  const usage = schemaUsage.get(t.schema);
  if (!usage || !(usage.has(role) || usage.has('public'))) return false;
  return privs.some((p) => t.grants.get(role)?.has(p) || t.grants.get('public')?.has(p));
}
