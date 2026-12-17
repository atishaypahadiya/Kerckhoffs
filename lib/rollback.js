// A live attempt's rollback (docs/decisions.md D1) keeps the database unchanged
// only when everything the statement reaches is transactional. Which tables
// are foreign, or have a sequence default, is known only from the migrations,
// so the caller passes foreign tables in and checks inserts' defaults itself.

import { statements } from './sql.js';

const READ = new Set(['sql', 'plpgsql']);
const HTTP_EXTENSION = new Set(['http', 'http_get', 'http_post', 'http_put', 'http_patch', 'http_delete', 'http_head']);
const SERVER = {
  pg_terminate_backend: 'pg_terminate_backend ends another backend',
  pg_cancel_backend: 'pg_cancel_backend cancels another backend\'s query',
  pg_reload_conf: 'pg_reload_conf reloads the server\'s configuration',
  pg_rotate_logfile: 'pg_rotate_logfile rotates the server\'s log',
};
const TRUE = new Set(['true', 't', 'on', 'yes', 'y', '1']);
// A statement inside a PL/pgSQL block can follow these, not only a semicolon.
const OPENS = new Set(['begin', 'atomic', 'then', 'else', 'loop']);

// lex() keeps an E'' string's backslash escapes undecoded, so its text is not
// what Postgres would run.
const literal = (t) => t && (t.type === 'dollar' || (t.type === 'string' && !t.escaped));
const name = (t) => t && (t.type === 'word' || t.type === 'ident') ? t.value.toLowerCase() : null;
const punct = (t, v) => t && t.type === 'punct' && t.value === v;

function callReason(fn, schema, args) {
  if (fn === 'nextval' || fn === 'setval') return `${fn} moves a sequence`;
  if (fn === 'dblink' || fn.startsWith('dblink_')) return `${fn} works over a dblink connection`;
  if (schema === 'net' && fn.startsWith('http_')) return `net.${fn} sends HTTP (pg_net)`;
  if ((schema === 'extensions' && fn.startsWith('http')) || HTTP_EXTENSION.has(fn)) return `${fn} sends HTTP`;
  if (fn === 'lo_import' || fn === 'lo_export') return `${fn} moves a large object to or from a server file`;
  if (fn === 'pg_file_write' || fn === 'pg_file_rename' || fn === 'pg_file_unlink') return `${fn} changes a server file`;
  if (/^pg_(try_)?advisory_lock(_shared)?$/.test(fn)) return `${fn} takes a session-level advisory lock`;
  if (Object.hasOwn(SERVER, fn)) return SERVER[fn];
  if (fn === 'set_config') {
    const local = args[2];
    const isTrue = local?.length === 1 && ((local[0].type === 'word' && local[0].value === 'true') || (local[0].type === 'string' && TRUE.has(local[0].value.toLowerCase())));
    if (!isTrue) return 'set_config without is_local true changes a session setting';
  }
  return null;
}

function argsAt(tokens, open) {
  const args = [[]];
  let depth = 0;
  for (let i = open + 1; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type === 'punct' && (t.value === '(' || t.value === '[')) depth++;
    else if (t.type === 'punct' && (t.value === ')' || t.value === ']')) { if (depth === 0) break; depth--; }
    else if (depth === 0 && punct(t, ',')) { args.push([]); continue; }
    args.at(-1).push(t);
  }
  return args;
}

function startsStatement(tokens, i) {
  const p = tokens[i - 1];
  return !p || (p.type === 'word' && OPENS.has(p.value)) || (p.type === 'op' && p.value.endsWith('>>'));
}

function copyReason(tokens, i) {
  let depth = 0;
  for (let k = i + 1; k < tokens.length; k++) {
    const t = tokens[k];
    if (punct(t, '(')) depth++;
    else if (punct(t, ')')) depth--;
    else if (depth === 0 && t.type === 'word' && (t.value === 'to' || t.value === 'from')) {
      const next = tokens[k + 1];
      if (next?.type === 'word' && (next.value === 'stdin' || next.value === 'stdout')) return null;
      if (next?.type === 'word' && next.value === 'program') return `COPY ${t.value.toUpperCase()} PROGRAM runs a server program`;
      return `COPY ${t.value.toUpperCase()} a server file`;
    }
  }
  return null;
}

function qualified(tokens, k) {
  const first = name(tokens[k]);
  if (!first) return null;
  if (punct(tokens[k + 1], '.') && name(tokens[k + 2])) return { target: { schema: first, table: name(tokens[k + 2]) }, end: k + 3 };
  return { target: { schema: null, table: first }, end: k + 1 };
}

// TRUNCATE takes a list of tables, and postgres_fdw sends it to each foreign one.
function writeTargets(tokens, i) {
  const w = tokens[i].value;
  let k = i + 1;
  const skip = (...words) => { while (tokens[k]?.type === 'word' && words.includes(tokens[k].value)) k++; };
  if (w === 'insert' || w === 'merge') skip('into');
  else if (w === 'delete') skip('from');
  else if (w === 'truncate') skip('table');
  else if (w !== 'update') return [];
  const targets = [];
  for (;;) {
    skip('only');
    const q = qualified(tokens, k);
    if (!q) break;
    targets.push(q.target);
    k = q.end;
    if (w !== 'truncate') break;
    if (tokens[k]?.type === 'op' && tokens[k].value === '*') k++;
    if (!punct(tokens[k], ',')) break;
    k++;
  }
  return targets;
}

function isForeign(target, foreign) {
  for (const f of foreign) {
    const [s, t] = f.includes('.') ? f.toLowerCase().split('.') : [null, f.toLowerCase()];
    if (t === target.table && (!target.schema || !s || s === target.schema)) return true;
  }
  return false;
}

function executeReason(tokens, i, foreign) {
  const next = tokens[i + 1];
  if (next?.type === 'word' && (next.value === 'on' || next.value === 'function' || next.value === 'procedure')) return [];
  const after = tokens[i + 2];
  if (next?.type === 'string' && next.escaped) return ['EXECUTE of an E\'\' string with escapes, which cannot be read'];
  const single = literal(next)
    && (!after || (after.type === 'word' && ['into', 'using', 'loop'].includes(after.value)));
  if (!single) return ['EXECUTE of dynamic SQL, which cannot be read'];
  return rollbackUnsafe(next.value, 'sql', { foreignTables: foreign });
}

function doReasons(tokens, i, foreign) {
  let lang = 'plpgsql';
  let body = null;
  for (let k = i + 1; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type === 'word' && t.value === 'language') { lang = tokens[k + 1]?.value ?? ''; k++; }
    else if (body === null && literal(t)) body = t.value;
    else return ['a DO block that cannot be read'];
  }
  if (body === null) return ['a DO block that cannot be read'];
  return rollbackUnsafe(body, lang, { foreignTables: foreign });
}

// A U& identifier can spell any name in escapes, so its name is unknown.
const unicodeEscape = (tokens, i) => {
  const [u, amp, q] = [tokens[i], tokens[i + 1], tokens[i + 2]];
  return u.type === 'word' && u.value === 'u' && amp?.type === 'op' && amp.value === '&' && q?.type === 'ident'
    && amp.index === u.index + 1 && q.index === amp.index + 1;
};

// foreignTables: the project's foreign tables, schema-qualified or not.
export function rollbackUnsafe(body, language = 'plpgsql', { foreignTables = [] } = {}) {
  const lang = String(language ?? '').toLowerCase();
  if (!READ.has(lang)) return [`a body in ${lang || 'an unknown language'}, which is not read`];
  let stmts;
  try { stmts = statements(String(body ?? '')); } catch { return ['a body that cannot be lexed']; }
  const reasons = new Set();
  for (const { tokens } of stmts) {
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      const fn = name(t);
      if (fn && punct(tokens[i + 1], '(')) {
        const schema = punct(tokens[i - 1], '.') ? name(tokens[i - 2]) : null;
        const r = callReason(fn, schema, argsAt(tokens, i + 1));
        if (r) reasons.add(r);
      }
      if (t.type !== 'word') continue;
      if (unicodeEscape(tokens, i)) reasons.add('a U& name, which cannot be read');
      if (t.value === 'execute') for (const r of executeReason(tokens, i, foreignTables)) reasons.add(r);
      // Not only at a statement's start, since a write can sit in a WITH.
      if (writeTargets(tokens, i).some((target) => isForeign(target, foreignTables))) reasons.add(`${t.value.toUpperCase()} of a foreign table, which the remote side keeps`);
      if (!startsStatement(tokens, i)) continue;
      if (t.value === 'copy') { const r = copyReason(tokens, i); if (r) reasons.add(r); }
      // MERGE's "then do nothing" is no DO block.
      if (t.value === 'do' && name(tokens[i + 1]) !== 'nothing') for (const r of doReasons(tokens, i, foreignTables)) reasons.add(r);
      if (t.value === 'set') {
        const next = tokens[i + 1];
        if (!(next?.type === 'word' && ['local', 'transaction', 'constraints'].includes(next.value))) reasons.add('SET without LOCAL changes a session setting');
      }
    }
  }
  return [...reasons];
}
