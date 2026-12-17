// --live-db (docs/decisions.md D1): what the owner's local Supabase database
// answers about the project in the scanned directory. The connection is
// opened, bounded and closed by the caller (scanLiveDb in bin/kerckhoffs.js);
// this module asks its questions over it.

import { projects } from '../lib/supabase.js';
import * as functions from './functions.js';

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
const FUNCTIONS = `select n.nspname, p.proname, p.prosecdef,
  coalesce((select bool_or(c like 'search\\_path=%') from unnest(p.proconfig) as c), false),
  l.lanname, case when p.prosqlbody is null then p.prosrc else pg_catalog.pg_get_function_sqlbody(p.oid) end, p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype,
  case when r.anon then has_function_privilege('anon', p.oid, 'EXECUTE') else false end,
  case when r.authenticated then has_function_privilege('authenticated', p.oid, 'EXECUTE') else false end,
  case when r.anon then has_schema_privilege('anon', n.oid, 'USAGE') else false end,
  case when r.authenticated then has_schema_privilege('authenticated', n.oid, 'USAGE') else false end,
  pg_catalog.pg_get_function_identity_arguments(p.oid)
from pg_catalog.pg_proc p
join pg_catalog.pg_namespace n on n.oid = p.pronamespace
join pg_catalog.pg_language l on l.oid = p.prolang
cross join (select exists (select from pg_catalog.pg_roles where rolname = 'anon') as anon,
  exists (select from pg_catalog.pg_roles where rolname = 'authenticated') as authenticated) r
where n.nspname = any ($1::text[]) and p.prokind = 'f'
  and not exists (select from pg_catalog.pg_depend d where d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass and d.objid = p.oid and d.deptype = 'e')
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
