// --live-db (docs/decisions.md D1): what the owner's local Supabase database
// answers about the project in the scanned directory. The connection is
// opened, bounded and closed by the caller (scanLiveDb in bin/kerckhoffs.js);
// this module asks its questions over it.

import { projects } from '../lib/supabase.js';
import * as functions from './functions.js';
import * as columns from './privilege-columns.js';
import { lex } from '../lib/sql.js';

const TIMED_OUT = ['57014', '55P03'];

// Every function in the exposed schemas, with what checks/functions.js
// judges: security definer, search_path set, the body and its language,
// whether it returns trigger, and execute and schema usage for each API
// role (has_*_privilege counts PUBLIC's grants and role membership). A
// begin atomic body is kept parsed, not in prosrc, so it is read back with
// pg_get_function_sqlbody: pg_get_functiondef would add the header, whose
// name (has_orders) or parameter defaults (auth.uid()) would read as the
// body asking who is calling.
// Functions an extension owns are left out, as Supabase's own lints leave
// them out: they are not the project's code. A missing API role answers
// false rather than failing the read (has_*_privilege raises 42704).
// Every operator, function and type in these reads is pg_catalog's by name.
// Postgres picks an operator by search_path, and an exact type match in the
// project's schema (public.& (smallint, integer), public.= (oid, regtype))
// beats pg_catalog's after an implicit cast, as does any match once a
// role's or database's search_path puts the project's schema first. The
// reads run outside a transaction as the signed-in role, so such an operator
// would be the project's code run unguarded.
const OP = (o) => `operator(pg_catalog.${o})`;
const [EQ, NE, AND, LIKE, GT] = ['=', '<>', '&', '~~', '>'].map(OP);
const ROLE_EXISTS = `cross join (select exists (select from pg_catalog.pg_roles where rolname ${EQ} 'anon'::pg_catalog.name) as anon,
  exists (select from pg_catalog.pg_roles where rolname ${EQ} 'authenticated'::pg_catalog.name) as authenticated) r`;
const byRole = (fn, args) => functions.ROLES.map((role) => `case when r.${role} then pg_catalog.${fn}('${role}'::pg_catalog.text, ${args}) else false end`).join(', ');
const SCHEMAS = `n.nspname ${EQ} any ($1::pg_catalog.text[])`;
const FUNCTIONS = `select n.nspname, p.proname, p.prosecdef,
  coalesce((select pg_catalog.bool_or(c ${LIKE} 'search\\_path=%'::pg_catalog.text) from pg_catalog.unnest(p.proconfig) as c), false),
  l.lanname, case when p.prosqlbody is null then p.prosrc else pg_catalog.pg_get_function_sqlbody(p.oid) end,
  p.prorettype ${EQ} 'pg_catalog.trigger'::pg_catalog.regtype::pg_catalog.oid,
  ${byRole('has_function_privilege', "p.oid, 'EXECUTE'::pg_catalog.text")},
  ${byRole('has_schema_privilege', "n.oid, 'USAGE'::pg_catalog.text")},
  pg_catalog.pg_get_function_identity_arguments(p.oid)
from pg_catalog.pg_proc p
join pg_catalog.pg_namespace n on n.oid ${EQ} p.pronamespace
join pg_catalog.pg_language l on l.oid ${EQ} p.prolang
${ROLE_EXISTS}
where ${SCHEMAS} and p.prokind ${EQ} 'f'::pg_catalog."char"
  and not exists (select from pg_catalog.pg_depend d where d.classid ${EQ} 'pg_catalog.pg_proc'::pg_catalog.regclass::pg_catalog.oid and d.objid ${EQ} p.oid and d.deptype ${EQ} 'e'::pg_catalog."char")
order by n.nspname, p.proname, p.oid`;

// A text[] literal, each element quoted, so any schema name travels as data.
const textArray = (xs) => `{${xs.map((x) => `"${x.replace(/[\\"]/g, '\\$&')}"`).join(',')}}`;
const bool = (v) => v === 't';
const RANK = { info: 0, warning: 1, error: 2 };

// The project the database is matched to: the only one, or with several the
// one at the root's supabase/, which is the one supabase start runs there.
function projectOf(root, notes) {
  const all = projects(root);
  if (all.length === 1) return all[0];
  if (!all.length) { notes.push('no Supabase project was found, so nothing in the database was compared with it'); return null; }
  const p = all.find((x) => x.dir === 'supabase');
  if (p) { notes.push(`${all.length} Supabase projects were found; the database was compared with supabase/ only`); return p; }
  notes.push(`${all.length} Supabase projects were found and none is at supabase/, so the database was compared with none of them`);
  return null;
}

// { findings, attempts, skipped, contradicted, notes, gaps }: gaps make the
// report partial, notes do not.
export async function probe(root, { db, brief = null, only = null } = {}) {
  const out = { findings: [], attempts: [], skipped: [], contradicted: [], notes: [], gaps: [] };
  const p = projectOf(root, out.notes);
  if (!p) return out;
  if (!only || functions.CHECKS.some((c) => only.includes(c))) await g03(root, p, db, out, only);
  if (!only || only.includes(columns.CHECK)) await g05(root, p, db, out);
  return out;
}

// G03: each function judged by checks/functions.js on the catalogue's values.
// A finding the migrations also give merges with it in scan(); a static
// finding on a function read here that the database doesn't bear out is
// contradicted. One the database could not decide (a body in a language not
// read, or a function that could not be judged) is not: nothing disproved it.
async function g03(root, p, db, out, only) {
  let rows;
  try {
    ({ rows } = await db.execute(FUNCTIONS, [textArray(p.exposed)]));
  } catch (e) {
    if (!TIMED_OUT.includes(e.code)) throw e;
    out.notes.push(`the catalogue read of functions timed out (${e.code}), so no function finding is read live`);
    return;
  }
  const read = new Map();
  const undecided = new Set();
  for (const [schema, name, prosecdef, searchPath, language, body, trigger, exA, exU, usA, usU, args] of rows) {
    const id = `${schema}.${name}`;
    const catalogue = { prosecdef: bool(prosecdef), searchPath: bool(searchPath), execute: { anon: bool(exA), authenticated: bool(exU) }, usage: { anon: bool(usA), authenticated: bool(usU) } };
    const f = { schema, name, definer: catalogue.prosecdef, searchPath: catalogue.searchPath, trigger: bool(trigger), language, body };
    const roles = functions.ROLES.filter((r) => catalogue.execute[r] && catalogue.usage[r]);
    if (!read.has(id)) read.set(id, []);
    read.get(id).push({ catalogue, trigger: f.trigger, args });
    try {
      const r = functions.judge(p, f, roles, { where: { resources: [{ kind: 'function', name: id }] }, detection: ['live'], extra: { liveDb: { catalogue, attempts: [] } } });
      if (r.note) {
        out.notes.push(r.note);
        undecided.add(`function-definer-exposed|${id}`);
      }
      // Overloads share a name and so a fingerprint: the most severe stands.
      for (const lf of r.findings) {
        const i = out.findings.findIndex((x) => x.fingerprint === lf.fingerprint);
        if (i < 0) out.findings.push(lf);
        else if (RANK[lf.severity] > RANK[out.findings[i].severity]) out.findings[i] = lf;
      }
    } catch (e) {
      out.gaps.push(`--live-db: ${id} in the database could not be judged (${e.message})`);
      for (const c of functions.CHECKS) undecided.add(`${c}|${id}`);
    }
  }
  const live = new Set(out.findings.map((f) => f.fingerprint));
  for (const s of functions.run(root).findings) {
    const id = s.kerckhoffs.function;
    if (only && !only.includes(s.check)) continue;
    if (s.kerckhoffs.supabase !== (p.dir || '.') || live.has(s.fingerprint) || undecided.has(`${s.check}|${id}`) || !p.exposed.includes(id.slice(0, id.indexOf('.')))) continue;
    out.contradicted.push({ check: s.check, fingerprint: s.fingerprint, why: why(s.check, id, read.get(id)) });
  }
}

// Why the database bears out no finding of this check on id: what it says
// of each function of that name, since none of them earned one.
function why(check, id, read) {
  if (!read) return `the database has no function ${id}`;
  const reasons = read.map(({ catalogue: c, trigger }) => {
    if (!c.prosecdef) return 'is security invoker';
    if (check === 'function-search-path') return 'sets search_path';
    if (!functions.ROLES.some((r) => c.execute[r] && c.usage[r])) return `may be called by neither anon nor authenticated (execute: anon ${c.execute.anon}, authenticated ${c.execute.authenticated}; usage on its schema: anon ${c.usage.anon}, authenticated ${c.usage.authenticated})`;
    if (trigger) return 'returns trigger';
    return 'has a body that asks who is calling or touches no table';
  });
  if (read.length === 1) return `the database says ${id} ${reasons[0]}`;
  return `the database has ${read.length} functions named ${id}, and none is flagged: ${read.map(({ args }, i) => `${id}(${args}) ${reasons[i]}`).join('; ')}`;
}

// G05's reads. Every table in the exposed schemas, with row-level security on
// or off (off is said in a contradiction, never judged), schema usage and
// any-column privilege per API role and command; every column of a table with
// it on, with update and insert per API role (has_column_privilege counts a
// table-wide grant, a column grant and PUBLIC's); their policies, roles as
// JSON so any name reads back; and their before row triggers that fire in an
// ordinary session (tgenabled O or A), with the columns an update of names
// and the function's prosrc.
const TEXT = (v) => `'${v}'::pg_catalog.text`;
const RELKIND = `c.relkind ${EQ} any ('{r,p}'::pg_catalog."char"[])`;
const TABLES = `select n.nspname, c.relname, c.relrowsecurity,
  ${byRole('has_schema_privilege', `n.oid, ${TEXT('USAGE')}`)},
  ${byRole('has_any_column_privilege', `c.oid, ${TEXT('UPDATE')}`)},
  ${byRole('has_any_column_privilege', `c.oid, ${TEXT('INSERT')}`)}
from pg_catalog.pg_class c
join pg_catalog.pg_namespace n on n.oid ${EQ} c.relnamespace
${ROLE_EXISTS}
where ${SCHEMAS} and ${RELKIND}
order by n.nspname, c.relname`;
const COLUMNS = `select n.nspname, c.relname, a.attname,
  ${byRole('has_column_privilege', `c.oid, a.attnum, ${TEXT('UPDATE')}`)},
  ${byRole('has_column_privilege', `c.oid, a.attnum, ${TEXT('INSERT')}`)}
from pg_catalog.pg_class c
join pg_catalog.pg_namespace n on n.oid ${EQ} c.relnamespace
join pg_catalog.pg_attribute a on a.attrelid ${EQ} c.oid and a.attnum ${GT} 0::pg_catalog.int2 and not a.attisdropped
${ROLE_EXISTS}
where ${SCHEMAS} and ${RELKIND} and c.relrowsecurity
order by n.nspname, c.relname, a.attnum`;
const POLICIES = `select p.schemaname, p.tablename, p.policyname, p.permissive, pg_catalog.array_to_json(p.roles)::pg_catalog.text, p.cmd, p.qual, p.with_check
from pg_catalog.pg_policies p
where p.schemaname ${EQ} any ($1::pg_catalog.text[])
order by p.schemaname, p.tablename, p.policyname`;
// tgtype's bits (pg_trigger.h): 1 row, 2 before, 4 insert, 16 update, 64 instead.
const BIT = (b) => `(t.tgtype::pg_catalog.int4 ${AND} ${b}) ${NE} 0`;
const TRIGGERS = `select n.nspname, c.relname, t.tgname, ${BIT(4)}, ${BIT(16)},
  pg_catalog.array_to_json(array(select a.attname from pg_catalog.unnest(t.tgattr::pg_catalog.int2[]) as k join pg_catalog.pg_attribute a on a.attrelid ${EQ} t.tgrelid and a.attnum ${EQ} k))::pg_catalog.text,
  t.tgfoid::pg_catalog.text, f.prosrc
from pg_catalog.pg_trigger t
join pg_catalog.pg_class c on c.oid ${EQ} t.tgrelid
join pg_catalog.pg_namespace n on n.oid ${EQ} c.relnamespace
join pg_catalog.pg_proc f on f.oid ${EQ} t.tgfoid
where ${SCHEMAS} and c.relrowsecurity and not t.tgisinternal
  and ${BIT(1)} and ${BIT(2)} and not ${BIT(64)} and t.tgenabled ${EQ} any ('{O,A}'::pg_catalog."char"[])
order by n.nspname, c.relname, t.tgname`;

// G05: each table with row-level security on, judged by
// checks/privilege-columns.js on the catalogue's privileges, its policies'
// text as Postgres writes it back, and its triggers' bodies. A static finding
// on a table read here that the database doesn't bear out is contradicted,
// unless the table could not be judged.
async function g05(root, p, db, out) {
  const prot = columns.protectedFor(root, p);
  const schemas = [textArray(p.exposed)];
  const reads = {};
  try {
    for (const [k, sql] of Object.entries({ tables: TABLES, columns: COLUMNS, policies: POLICIES, triggers: TRIGGERS })) reads[k] = (await db.execute(sql, schemas)).rows;
  } catch (e) {
    if (!TIMED_OUT.includes(e.code)) throw e;
    out.notes.push(`the catalogue read of tables timed out (${e.code}), so no privilege-column finding is read live`);
    return;
  }
  const tables = new Map();
  for (const [schema, name, rls, usA, usU, upA, upU, inA, inU] of reads.tables) {
    tables.set(`${schema}.${name}`, {
      schema, name, rls: bool(rls), columns: new Set(), privileges: new Map(), policies: [], triggers: [],
      usage: { anon: bool(usA), authenticated: bool(usU) },
      any: { update: { anon: bool(upA), authenticated: bool(upU) }, insert: { anon: bool(inA), authenticated: bool(inU) } },
    });
  }
  for (const [schema, name, col, upA, upU, inA, inU] of reads.columns) {
    const t = tables.get(`${schema}.${name}`);
    if (!t) continue;
    t.columns.add(col);
    t.privileges.set(col, { update: { anon: bool(upA), authenticated: bool(upU) }, insert: { anon: bool(inA), authenticated: bool(inU) } });
  }
  const undecided = new Set();
  const fail = (id, e) => {
    out.gaps.push(`--live-db: ${id} in the database could not be judged (${e.message})`);
    undecided.add(id);
  };
  for (const [schema, name, policy, permissive, roles, cmd, qual, check] of reads.policies) {
    const id = `${schema}.${name}`;
    const t = tables.get(id);
    if (!t?.rls) continue;
    try {
      t.policies.push({ name: policy, permissive: permissive === 'PERMISSIVE', cmd: cmd.toLowerCase(), roles: JSON.parse(roles), using: qual === null ? null : lex(qual), check: check === null ? null : lex(check) });
    } catch (e) { fail(id, e); }
  }
  const bodies = new Map();
  for (const [schema, name, trigger, onInsert, onUpdate, cols, fn, body] of reads.triggers) {
    const t = tables.get(`${schema}.${name}`);
    if (!t) continue;
    const of = JSON.parse(cols);
    const events = [...(bool(onInsert) ? [{ event: 'insert', columns: null }] : []), ...(bool(onUpdate) ? [{ event: 'update', columns: of.length ? of : null }] : [])];
    t.triggers.push({ name: trigger, timing: 'before', events, function: fn });
    bodies.set(fn, { body });
  }
  const live = new Set();
  for (const [id, t] of tables) {
    if (!t.rls || undecided.has(id)) continue;
    const reach = (role, cmd) => t.usage[role] && t.any[cmd][role];
    const writable = (role, cmd) => new Set([...t.privileges].filter(([, v]) => v[cmd][role]).map(([c]) => c));
    const catalogue = (cols) => {
      const any = (cmd, role) => cols.some((c) => t.privileges.get(c)?.[cmd][role] === true);
      return {
        update: { anon: any('update', 'anon'), authenticated: any('update', 'authenticated') },
        insert: { anon: any('insert', 'anon'), authenticated: any('insert', 'authenticated') },
        policies: t.policies.map((x) => ({ cmd: x.cmd, roles: x.roles, permissive: x.permissive })),
      };
    };
    try {
      for (const lf of columns.judge(p, t, {
        protectedCols: prot.cols,
        listFrom: prot.from,
        reach,
        writable,
        functions: bodies,
        detection: ['live'],
        extra: (cmd, cols) => ({ liveDb: { catalogue: catalogue(cols), attempts: [] } }),
      })) {
        out.findings.push(lf);
        live.add(lf.fingerprint);
      }
    } catch (e) { fail(id, e); }
  }
  for (const s of columns.run(root).findings) {
    const id = s.kerckhoffs.table;
    if (s.kerckhoffs.supabase !== (p.dir || '.') || live.has(s.fingerprint) || undecided.has(id) || !p.exposed.includes(id.slice(0, id.indexOf('.')))) continue;
    out.contradicted.push({ check: s.check, fingerprint: s.fingerprint, why: whyColumns(id, s.kerckhoffs.commands[0], s.kerckhoffs.columns, tables.get(id)) });
  }
}

// Why the database bears out no finding on table id for cmd: the first rule
// of checks/privilege-columns.js the catalogue fails, for the columns the
// static finding names.
function whyColumns(id, cmd, cols, t) {
  if (!t) return `the database has no table ${id}`;
  if (!t.rls) return `row-level security is off on ${id} in the database, so it is rls-disabled's to report`;
  const present = cols.filter((c) => t.columns.has(c));
  if (!present.length) return `the database's ${id} has no column ${cols.join(', ')}`;
  const holders = functions.ROLES.filter((r) => t.usage[r] && present.some((c) => t.privileges.get(c)[cmd][r]));
  if (!holders.length) return `the database says neither anon nor authenticated may ${cmd} ${present.join(', ')} on ${id}`;
  const admits = t.policies.some((x) => x.permissive && (x.cmd === cmd || x.cmd === 'all') && holders.some((r) => x.roles.includes(r) || x.roles.includes('public')) && (x.check ?? (cmd === 'update' ? x.using : null)));
  if (!admits) return `the database has no permissive ${cmd} policy on ${id} that admits ${holders.join(' or ')}`;
  return `the database's ${cmd} policies on ${id} pin ${present.join(', ')}`;
}
