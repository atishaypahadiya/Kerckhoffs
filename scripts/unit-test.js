// Unit tests for the parts the fixtures cannot pin down alone: the Base64
// VLQ decoder against known values, and the source-map lookup against
// Node's own implementation (node:module SourceMap) on every fixture map, so
// the decoder is checked by code KERCKHOFFS did not write. Also key
// classification, the hash-free file names fingerprints use, and the
// command line's exit codes.
//
// Usage: node scripts/unit-test.js      exit 0 only when everything passes

import { readFileSync, readdirSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SourceMap } from 'node:module';
import { decodeVlq, parse, originalPosition } from '../lib/sourcemap.js';
import { classify, findKeys } from '../lib/keys.js';
import { unhashed } from '../lib/bundle.js';
import { fixtureJwt } from '../fixtures/make.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let failed = 0;
const ok = (name, cond, detail = '') => { if (!cond) failed++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Base64 VLQ: values from the encoding's definition (5 bits per digit, the
// 6th bit continues, the lowest bit of the first digit is the sign).
const VECTORS = { A: [0], C: [1], D: [-1], e: [15], f: [-15], gB: [16], hB: [-16], '2H': [123], AAAA: [0, 0, 0, 0], AACA: [0, 0, 1, 0], 'gBACA': [16, 0, 1, 0] };
for (const [text, want] of Object.entries(VECTORS)) ok(`vlq ${text}`, same(decodeVlq(text), want), `got ${decodeVlq(text)}`);
let threw = false; try { decodeVlq('g'); } catch { threw = true; }
ok('vlq: a number cut off mid-way is an error', threw);

// Source-map lookups against node:module SourceMap, at every column of every
// fixture bundle's first line.
const maps = readdirSync(join(ROOT, 'fixtures'), { recursive: true }).filter((f) => f.endsWith('.js.map'));
ok('fixture maps found', maps.length > 0, `${maps.length}`);
for (const f of maps) {
  const json = readFileSync(join(ROOT, 'fixtures', f), 'utf8');
  const ours = parse(json);
  const node = new SourceMap(JSON.parse(json));
  const width = readFileSync(join(ROOT, 'fixtures', f.replace(/\.map$/, '')), 'utf8').split('\n')[0].length;
  let compared = 0;
  let differ = 0;
  let mapped = 0;
  for (let col = 0; col < width; col++) {
    const a = originalPosition(ours, 0, col);
    const e = node.findEntry(0, col);
    const b = e && e.originalSource !== undefined ? { source: e.originalSource, line: e.originalLine, column: e.originalColumn } : null;
    // Node resolves source names to URLs; compare by the name's tail.
    const match = (!a && !b) || (a && b && b.source.endsWith(a.source.replace(/^(\.\.\/)+/, '')) && a.line === b.line && a.column === b.column);
    compared++;
    if (a && b) mapped++;
    if (!match) differ++;
  }
  ok(`lookup matches node:module on ${relative(ROOT, join(ROOT, 'fixtures', f))}`, differ === 0 && mapped > compared / 2, `${compared} columns, ${mapped} mapped by both, ${differ} differ`);
}

// Keys.
ok('classify: Stripe secret', classify('sk_live_x')?.kind === 'secret key' && classify('sk_live_x').public === false);
ok('classify: Stripe publishable is public', classify('pk_test_x')?.public === true);
ok('classify: service_role JWT by role claim', classify(fixtureJwt('service_role'))?.role === 'service_role' && classify(fixtureJwt('service_role')).public === false);
ok('classify: anon JWT is public', classify(fixtureJwt('anon'))?.public === true);
ok('classify: a JWT with another role is not a key', classify(fixtureJwt('authenticated')) === null);
ok('classify: not a JWT payload', classify('eyJhbGciOiJub25lIn0.eyJub3QganNvbg.x') === null);
ok('findKeys: risk_test_level is not sk_test_', findKeys('var risk_test_level=3').length === 0);
ok('findKeys: a key after a quote is found', findKeys('a="sk_test_abc"').length === 1);
ok('findKeys: never returns more than it matched', findKeys(`x=${fixtureJwt('service_role')};`)[0]?.length === fixtureJwt('service_role').length);

// Hash-free names.
const U = { 'dist/assets/app-3f9a1c2e.js': 'dist/assets/app-*.js', 'dist/assets/app-3f9a1c2e.js.map': 'dist/assets/app-*.js.map', 'build/static/js/main.4d5e6f7a.js': 'build/static/js/main.*.js', '_astro/checkout.B1c2D3e4.js': '_astro/checkout.*.js', 'nodes/2.Ab12Cd34.js': 'nodes/2.*.js', 'dist/assets/checkout-flow.js': 'dist/assets/checkout-flow.js', 'dist/index.html': 'dist/index.html' };
for (const [a, b] of Object.entries(U)) ok(`unhashed ${a}`, unhashed(a) === b, unhashed(a));

// SQL: the lexer, the splitter, config.toml, the migration reader.
{
  const { lex, statements, render } = await import('../lib/sql.js');
  const { readConfig } = await import('../lib/supabase.js');
  const kinds = (t) => lex(t).map((x) => `${x.type}:${x.value}`).join(' ');
  ok('lex: nested block comments are skipped', kinds('a /* x /* y */ z */ b') === 'word:a word:b');
  ok('lex: line comments are skipped', kinds('a -- b; c\nd') === 'word:a word:d');
  ok("lex: '' inside a string", kinds("'it''s'") === "string:it's");
  ok("lex: E'' strings take backslash escapes", kinds("E'a\\'b'") === "string:a'b");
  ok('lex: a $tag$ body holds ; and quotes', kinds("$f$ a; 'b $$ $f$") === "dollar: a; 'b $$ ");
  ok('lex: $1 is a parameter, not a body', kinds('$1') === 'param:$1');
  ok('lex: "quoted" identifiers keep case and "" is a quote', kinds('"Ab""c"') === 'ident:Ab"c');
  ok('lex: words fold to lower case', kinds('CREATE Table') === 'word:create word:table');
  ok('statements: ; inside strings, bodies and comments does not split', statements("select ';'; do $$ a; b $$; -- c;\nselect 1").length === 3);
  ok('statements: lines are the first token\'s', JSON.stringify(statements('\n\n  select 1;\nselect 2').map((x) => x.line)) === '[3,4]');
  ok('render: spacing is normalised', render(lex('( select  auth.uid( ) ) =  user_id')) === '(select auth.uid())=user_id');
  let threw = false; try { lex("select 'x"); } catch { threw = true; }
  ok('lex: an unclosed string is an error', threw);
  const c = readConfig('[api]\nenabled = true # on\nschemas = [\n  "public", # main\n  "api"\n]\n[auth]\nenable_signup = false\n');
  ok('config.toml: a multi-line array with comments, and a boolean', JSON.stringify(c) === '{"schemas":["public","api"],"signup":false}', JSON.stringify(c));
  const cfg = (s) => { try { return JSON.stringify(readConfig(s)); } catch { return 'throws'; } };
  ok('config.toml: a dotted key at the top level', cfg('api.schemas = ["x"]') === '{"schemas":["x"],"signup":true}');
  ok('config.toml: quoted table and key names', cfg('["api"]\n"schemas" = ["y"]') === '{"schemas":["y"],"signup":true}');
  ok('config.toml: auth.email.enable_signup is another key', cfg('[auth]\nenable_signup = false\n[auth.email]\nenable_signup = true') === '{"schemas":["public","storage","graphql_public"],"signup":false}');
  ok('config.toml: a header-like line inside another key\'s multi-line string is not a header', cfg('[api]\nnote = """\n[db]\n"""\nschemas = ["q"]') === '{"schemas":["q"],"signup":true}');
  ok('config.toml: a header-like line inside another key\'s multi-line array is not a header', cfg('[api]\nx = [\n[1],\n]\nschemas = ["s"]') === '{"schemas":["s"],"signup":true}');
  ok('config.toml: escapes in a quoted key are decoded', cfg('[api]\n"sch\\u0065mas" = ["r"]') === '{"schemas":["r"],"signup":true}');
  ok('config.toml: a bracket inside a string in another array does not end it early', cfg('[api]\nx = ["]",\n"[db]"]\nschemas = ["t"]') === '{"schemas":["t"],"signup":true}');
  ok('config.toml: an escaped quote does not close a multi-line string', cfg('[api]\nnote = """a \\""" b\n[db]\n"""\nschemas = ["u"]') === '{"schemas":["u"],"signup":true}');
  ok('config.toml: an inline table that sets the key is read', cfg('api = { schemas = ["z"] }') === '{"schemas":["z"],"signup":true}');
  ok('config.toml: a value never closed throws', cfg('[api]\nnote = """\nschemas = ["v"]') === 'throws');
  ok('config.toml: # after a line-ending backslash in a multi-line string is text, not a comment', cfg('[api]\nnote = """\\\n#"""\nschemas = ["w"]') === '{"schemas":["w"],"signup":true}');
  ok('config.toml: a key of ours defined twice throws', cfg('[api]\nschemas = ["a"]\nschemas = ["b"]') === 'throws');
  ok('config.toml: defaults when the keys are absent', JSON.stringify(readConfig('[db]\nport = 54322\n')) === '{"schemas":["public","storage","graphql_public"],"signup":true}');
}
{
  const { read, reachable } = await import('../lib/migrations.js');
  const dir = join(ROOT, 'dist', 'unit', 'migrations');
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(join(dir, 'supabase', 'migrations'), { recursive: true });
  const sql = [
    'create table orders (id int, user_id uuid);',
    'set search_path to app, public;',
    'create schema app;',
    'create table things (id int);',
    'alter table public.orders rename to purchases;',
    'alter default privileges in schema app grant select on tables to anon;',
    'create table app.later (id int);',
    'create policy "p" on purchases for select to authenticated using (true);',
    'alter policy "p" on purchases rename to "q";',
    'alter table purchases enable row level security, add column note text;',
  ].join('\n');
  writeFileSync(join(dir, 'supabase', 'migrations', '1_a.sql'), sql);
  const project = { migrations: ['supabase/migrations/1_a.sql'], exposed: ['public', 'storage', 'app'] };
  const st = read(dir, project);
  const t = st.tables;
  ok('migrations: rename follows the table', t.has('public.purchases') && !t.has('public.orders'));
  ok('migrations: set search_path decides where an unqualified table goes', t.has('app.things'));
  ok('migrations: a policy follows its rename', t.get('public.purchases')?.policies.has('q'));
  ok('migrations: one action of a multi-action alter table is read', t.get('public.purchases')?.rls.on === true && t.get('public.purchases').columns.has('note'));
  ok('migrations: alter default privileges grants later tables', t.get('app.later')?.grants.get('anon').has('select') && !t.get('app.things').grants.get('anon').has('select'));
  ok('migrations: a schema without usage is not reachable', !reachable(project, st.schemaUsage, t.get('app.later'), 'anon'));
  ok('migrations: nothing here is a gap', st.gaps.length === 0, st.gaps.join('; '));
  const two = (a, b) => {
    writeFileSync(join(dir, 'supabase', 'migrations', '1_a.sql'), a);
    writeFileSync(join(dir, 'supabase', 'migrations', '2_b.sql'), b);
    return read(dir, { migrations: ['supabase/migrations/1_a.sql', 'supabase/migrations/2_b.sql'], exposed: ['public'] });
  };
  let s2 = two('create schema app; set local search_path to app; create table x (id int);', 'create table y (id int);');
  ok('migrations: set local search_path ends with its file', s2.tables.has('app.x') && s2.tables.has('public.y'));
  s2 = two('create table c (a int, b int); alter table c drop column a, rename column b to d;', 'create table e (like c); create table f (x int) inherits (c);');
  ok('migrations: columns follow drop and rename', [...s2.tables.get('public.c').columns].join() === 'd' && s2.tables.get('public.c').columnsKnown);
  ok('migrations: like and inherits leave a table\'s columns not known', !s2.tables.get('public.e').columnsKnown && !s2.tables.get('public.f').columnsKnown);
  s2 = two('create schema app; set search_path to app;', 'create table y (id int);');
  ok('migrations: a session set search_path carries into later files, with a note', s2.tables.has('app.y') && s2.notes.some((n) => /set by an earlier migration/.test(n)));
  s2 = two('alter default privileges for role other_owner in schema public revoke all on tables from anon, authenticated;', 'create table y (id int);');
  ok('migrations: default privileges for another role do not apply to tables the migrations create', s2.tables.get('public.y').grants.get('anon').size > 0);
  s2 = two("do 'begin execute ''alter table public.y disable row level security''; end';", 'select 1;');
  ok('migrations: a do block with a quoted body that talks about row-level security is a gap', s2.gaps.some((g) => /do block/.test(g)));
  s2 = two('set role other_owner;', 'select 1;');
  ok('migrations: set role is a gap', s2.gaps.some((g) => /set role/.test(g)));
  rmSync(join(dir, 'supabase', 'migrations', '2_b.sql'));
  rmSync(dir, { recursive: true, force: true });
}

// Policy shapes: the via and tenant subqueries are read at depth 0.
{
  const { judge } = await import('../lib/policy.js');
  const { lex } = await import('../lib/sql.js');
  const brief = { tables: { 'public.orders': { access: 'owner', owner: 'user_id' }, 'public.order_items': { access: 'owner', via: { column: 'order_id', parent: 'public.orders' } } } };
  const items = { schema: 'public', name: 'order_items' };
  const tables = new Map([
    ['public.orders', { columns: new Set(['id', 'user_id', 'total_cents']), columnsKnown: true }],
    ['public.memberships', { columns: new Set(['org_id', 'user_id']), columnsKnown: true }],
    ['public.unknown_cols', { columns: new Set(['id']), columnsKnown: false }],
  ]);
  const kind = (sql) => judge(lex(sql), brief.tables['public.order_items'], items, { brief, tables }).kind;
  const tenantEntry = { access: 'tenant', tenant: 'org_id', members: { table: 'public.memberships', tenant: 'org_id', user: 'user_id' } };
  const tkind = (sql, tbl = tables) => judge(lex(sql), tenantEntry, { schema: 'public', name: 'org_notes' }, { brief, tables: tbl }).kind;
  ok('policy: tenant membership with the outer column qualified is ok', tkind('exists (select 1 from public.memberships m where m.org_id = org_notes.org_id and m.user_id = (select auth.uid()))') === 'ok');
  ok('policy: a bare org_id inside the subquery is the membership table\'s own, so it is open', tkind('exists (select 1 from public.memberships m where m.org_id = org_id and m.user_id = (select auth.uid()))') === 'open');
  ok('policy: a bare user_id the inner table lacks is the outer row\'s, so it is not membership', tkind('exists (select 1 from public.memberships m where m.org_id = org_notes.org_id and owner_id = (select auth.uid()))') === 'open');
  ok('policy: bare names with the inner table\'s columns not known are unknown', tkind('exists (select 1 from public.memberships m where m.org_id = org_id and m.user_id = (select auth.uid()))', new Map()) === 'unknown');
  ok('policy: select 1 union select ... is unknown, not ok', kind('exists (select 1 union select 1 from public.orders o where o.id = order_id and o.user_id = (select auth.uid()))') === 'unknown');
  ok('policy: a quoted name with a dot is not a schema-qualified table', kind('exists (select 1 from "public.orders" o where o.id = order_id and o.user_id = (select auth.uid()))') === 'unknown');
  ok('policy: the via shape with the parent\'s owner is ok', kind('exists (select 1 from public.orders o where o.id = order_id and o.user_id = (select auth.uid()))') === 'ok');
  ok('policy: the via shape without the owner is open', kind('exists (select 1 from public.orders o where o.id = order_id)') === 'open');
  ok('policy: a nested from in the select list is not taken for the outer one', kind('exists (select (select 1 from public.orders o where o.user_id = (select auth.uid())) from public.shares o where o.id = order_id)') === 'unknown');
  ok('policy: a where inside a nested group is not taken for the outer one', kind('exists (select 1 from (select * from public.orders where true) o where o.id = order_id)') === 'unknown');
  ok('policy: a top-level or in the subquery\'s where is unknown', kind('exists (select 1 from public.orders o where o.id = order_id and o.user_id = (select auth.uid()) or true)') === 'unknown');
  ok('policy: a join is unknown', kind('exists (select 1 from public.orders o join public.shares s on s.id = o.id where o.id = order_id and o.user_id = (select auth.uid()))') === 'unknown');
}

// The command line's exit codes (research/finding1-requirements.md).
const UNIT = join(ROOT, 'dist', 'unit');
rmSync(UNIT, { recursive: true, force: true });
mkdirSync(join(UNIT, 'empty'), { recursive: true });
const cli = (...args) => spawnSync(process.execPath, [join(ROOT, 'bin', 'kerckhoffs.js'), ...args], { cwd: ROOT, encoding: 'utf8' }).status;
ok('exit 64: no directory given', cli() === 64, `got ${cli()}`);
ok('exit 64: --out without a file', cli(join(UNIT, 'empty'), '--out') === 64);
ok('exit 2: a directory that does not exist is refused', cli(join(UNIT, 'missing'), '--out', join(UNIT, 'missing.json')) === 2);
ok('exit 0: an empty directory, complete with no findings', cli(join(UNIT, 'empty'), '--out', join(UNIT, 'empty.json')) === 0);
rmSync(UNIT, { recursive: true, force: true });

console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exit(failed ? 1 : 0);
