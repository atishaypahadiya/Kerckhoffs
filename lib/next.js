// Next.js App Router, read as routes (lib/routes.js):
//   - route handlers: app/**/route.{js,mjs,cjs,ts,mts,cts} (also under src/)
//     exporting GET, POST, PUT, PATCH, DELETE, HEAD or OPTIONS, as a
//     function or a const arrow. The path comes from the folders: (group)
//     and @slot folders leave no segment, [id] is :id, [...slug] and
//     [[...slug]] are :slug*, and a folder starting with _ is private (no
//     route under it).
//   - middleware.{js,ts} (proxy.{js,ts} from Next.js 16) beside app/ or in
//     src/, with its config.matcher. It counts as authentication for the
//     route handlers it matches when its function reads a session, token or
//     cookie and refuses without one (a redirect, a 401 or a 403), or when
//     the file exports next-auth's withAuth or calls Clerk's protect().
//   - server actions: each exported async function of a file whose first
//     statement is 'use server', and each function whose body starts with
//     'use server'. An action is a POST anyone can send, so middleware is
//     not counted for it (Next.js: verify the caller inside every action).
//     Its endpoint is named "server action NAME (FILE)": the URL it is
//     posted to is the page's, with an id Next.js makes up at build time.
//
// The checks read Express's shapes (req.params.id, req.body, req.query.x).
// A Next.js handler's idioms are rewritten into them, token for token, each
// new token keeping the position of the token it replaces, so locations and
// source text stay right:
//   (await params).id, await params, params, ctx.params  -> req.params
//   await request.json(), await request.formData()     -> req.body
//   request.nextUrl.searchParams.get('x'),
//   new URL(request.url).searchParams.get('x'), and a name
//   bound to either (const { searchParams } = ...).get('x') -> req.query.x
// and in a server action, its form or argument:
//   formData.get('x') -> req.body.x, Object.fromEntries(formData) and the
//   argument itself -> req.body, a destructured argument ({ a, b }) ->
//   const { a, b } = req.body; at the top of the body.
// req is the handler's first parameter, or a name made up when it has none.
// Not read: handlers re-exported from another file (export { GET } from),
// a handler made by a wrapper call (export const GET = withAuth(fn)), and
// the Pages Router (pages/api), which lib/frameworks.js notes instead.

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tokenize, closing, parts, isName, isPunct } from './js.js';

export const NEXT_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const ROUTE_FILE = /(?:^|\/)(?:src\/)?app\/(?:.*\/)?route\.[cm]?[jt]s$/;

// { path, project } for a route handler file (project: the directory
// holding app/ or src/app/, '' at the root), or null.
export function routeFileOf(file) {
  const m = file.match(ROUTE_FILE);
  if (!m) return null;
  const head = file.slice(0, m.index);
  const rest = file.slice(m.index).replace(/^\//, '').replace(/^src\//, '').replace(/^app\//, '');
  const segs = rest.split('/').slice(0, -1);
  if (segs.some((s) => s.startsWith('_'))) return null;
  const out = [];
  for (const s of segs) {
    if (/^\(.*\)$/.test(s) || s.startsWith('@')) continue;
    const p = s.replace(/^(?:\(\.{1,3}\))+/, '');
    const opt = p.match(/^\[\[\.\.\.(\w+)\]\]$/);
    const all = p.match(/^\[\.\.\.(\w+)\]$/);
    const one = p.match(/^\[(\w+)\]$/);
    out.push(opt ? `:${opt[1]}*` : all ? `:${all[1]}*` : one ? `:${one[1]}` : p);
  }
  return { path: `/${out.join('/')}`, project: head };
}

const tok = (like, type, value) => ({ ...like, type, value });

// A parameter's plain name, past a type annotation (req: Request), an
// optional mark or a default; null for a pattern.
export function paramName(tokens, [a, b]) {
  if (tokens[a]?.type !== 'name') return null;
  if (a === b || isPunct(tokens[a + 1], ':') || isPunct(tokens[a + 1], '?') || isPunct(tokens[a + 1], '=')) return tokens[a].value;
  return null;
}

// Past a return type annotation at j (: Promise<Response>): the index of
// the body's { or the arrow's =>, or -1.
function pastReturnType(tokens, j) {
  if (!isPunct(tokens[j], ':')) return j;
  let angle = 0;
  for (let k = j + 1; k < tokens.length; k++) {
    const t = tokens[k];
    if (isPunct(t, '<')) angle++;
    else if (isPunct(t, '>')) angle--;
    else if (isPunct(t, '>>')) angle -= 2;
    else if (isPunct(t, '>>>')) angle -= 3;
    else if (isPunct(t, '(') || isPunct(t, '[')) { const c = closing(tokens, k); if (c < 0) return -1; k = c; }
    else if (isPunct(t, '{')) {
      const c = closing(tokens, k);
      if (c < 0) return -1;
      // An object type ({ ok: boolean }) is followed by more of the type or
      // by the body's own {.
      if (angle > 0 || ['{', '=>', '|', '&', '['].some((p) => isPunct(tokens[c + 1], p))) { k = c; continue; }
      return k;
    } else if (isPunct(t, '=>') && angle <= 0) return k;
    else if (isPunct(t, ';')) return -1;
  }
  return -1;
}

// A function at i with a braced body (async? function NAME? <T>? (params)
// : Type? { ... }, or async? (params): Type? => { ... }), TypeScript
// annotations allowed: { params: [open, close], from, to, line, async }
// with from..to the inside of its braces; null otherwise.
export function fnAt(tokens, i) {
  let j = i;
  const async = isName(tokens[j], 'async');
  if (async) j++;
  if (isName(tokens[j], 'function')) { j++; if (tokens[j]?.type === 'name') j++; }
  if (isPunct(tokens[j], '<')) { while (j < tokens.length && !isPunct(tokens[j], '>')) j++; j++; }
  if (!isPunct(tokens[j], '(')) return null;
  const pe = closing(tokens, j);
  if (pe < 0) return null;
  let k = pastReturnType(tokens, pe + 1);
  if (k < 0) return null;
  if (isPunct(tokens[k], '=>')) k++;
  if (!isPunct(tokens[k], '{')) return null;
  const be = closing(tokens, k);
  return be < 0 ? null : { params: [j, pe], from: k + 1, to: be - 1, line: tokens[i].line, async };
}

// Top-level exported functions: [{ name, at (the export token), fn }].
function exportedFunctions(tokens) {
  const out = [];
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (isPunct(t, '{') || isPunct(t, '(') || isPunct(t, '[')) depth++;
    else if (isPunct(t, '}') || isPunct(t, ')') || isPunct(t, ']')) depth--;
    if (depth !== 0 || !isName(t, 'export')) continue;
    let j = i + 1;
    if (isName(tokens[j], 'default')) j++;
    const a = isName(tokens[j], 'async') ? 1 : 0;
    if (isName(tokens[j + a], 'function') && tokens[j + a + 1]?.type === 'name') {
      const fn = fnAt(tokens, j);
      if (fn) out.push({ name: tokens[j + a + 1].value, at: i, fn });
    } else if (isName(tokens[j], ['const', 'let']) && tokens[j + 1]?.type === 'name') {
      let k = j + 2;
      if (isPunct(tokens[k], ':')) while (k < tokens.length && !isPunct(tokens[k], '=') && !isPunct(tokens[k], ';')) k++;
      if (!isPunct(tokens[k], '=')) continue;
      const fn = fnAt(tokens, k + 1);
      if (fn) out.push({ name: tokens[j + 1].value, at: i, fn });
    }
  }
  return out;
}

const isUseServer = (t) => (t?.type === 'str' && t.value === 'use server');

// Whether the file's first statement is 'use server'.
export const usesServer = (tokens) => isUseServer(tokens[0]);

// Functions whose body starts with 'use server': [{ name, at, fn }].
function inlineActions(tokens) {
  const out = [];
  for (let i = 1; i < tokens.length; i++) {
    if (!isUseServer(tokens[i]) || !isPunct(tokens[i - 1], '{')) continue;
    let k = i - 2;
    if (isPunct(tokens[k], '=>')) k--;
    if (!isPunct(tokens[k], ')')) continue;
    let d = 0;
    let p = k;
    for (; p >= 0; p--) { if (isPunct(tokens[p], ')')) d++; else if (isPunct(tokens[p], '(') && --d === 0) break; }
    let s = p - 1;
    let name = null;
    if (tokens[s]?.type === 'name' && isName(tokens[s - 1], 'function')) { name = tokens[s].value; s--; }
    if (isName(tokens[s], 'function')) s--;
    if (isName(tokens[s], 'async')) s--;
    if (!name && isPunct(tokens[s], '=') && tokens[s - 1]?.type === 'name') name = tokens[s - 1].value;
    const fn = fnAt(tokens, s + 1);
    if (fn && name && fn.from === i) out.push({ name, at: s + 1, fn });
  }
  return out;
}

// ---- Rewriting ----

// The tokens with from..to rewritten by rules ([{ match(t, i) -> length,
// make(t, i, n) -> tokens }]), and how much longer the body got.
function rewrite(tokens, from, to, rules) {
  const body = [];
  for (let i = from; i <= to;) {
    let done = false;
    for (const r of rules) {
      const n = r.match(tokens, i);
      if (n > 0 && i + n - 1 <= to) { body.push(...r.make(tokens, i, n)); i += n; done = true; break; }
    }
    if (!done) { body.push(tokens[i]); i++; }
  }
  return { tokens: [...tokens.slice(0, from), ...body, ...tokens.slice(to + 1)], shift: body.length - (to - from + 1) };
}

const reqDot = (like, req, field) => [tok(like, 'name', req), tok(like, 'punct', '.'), tok(like, 'name', field)];
const notMember = (t, i) => !isPunct(t[i - 1], '.') && !isPunct(t[i - 1], '?.');
const plain = (t, i) => notMember(t, i) && !isPunct(t[i + 1], ':');

// Rules for a route handler. req: the request's name; params: the name the
// route params are bound to, or null; ctx: the context's name, or null.
function handlerRules(req, params, ctx, searchNames) {
  const P = (t, i) => {
    if (params && isName(t[i], params) && plain(t, i)) return 1;
    if (ctx && isName(t[i], ctx) && notMember(t, i) && isPunct(t[i + 1], '.') && isName(t[i + 2], 'params')) return 3;
    return 0;
  };
  const SP = (t, i) => {
    if (isName(t[i], req) && notMember(t, i) && isPunct(t[i + 1], '.') && isName(t[i + 2], 'nextUrl') && isPunct(t[i + 3], '.') && isName(t[i + 4], 'searchParams')) return 5;
    if (isName(t[i], 'new') && isName(t[i + 1], 'URL') && isPunct(t[i + 2], '(') && isName(t[i + 3], req)) {
      const c = closing(t, i + 2);
      if (c > 0 && isPunct(t[c + 1], '.') && isName(t[c + 2], 'searchParams')) return c + 3 - i;
    }
    if (t[i]?.type === 'name' && searchNames.has(t[i].value) && plain(t, i)) return 1;
    return 0;
  };
  const body = (t, i) => isName(t[i], 'await') && isName(t[i + 1], req) && isPunct(t[i + 2], '.') && isName(t[i + 3], ['json', 'formData']) && isPunct(t[i + 4], '(') && isPunct(t[i + 5], ')');
  return [
    { match: (t, i) => { if (!isPunct(t[i], '(') || !isName(t[i + 1], 'await')) return 0; const n = P(t, i + 2); return n && isPunct(t[i + 2 + n], ')') ? n + 3 : 0; }, make: (t, i) => reqDot(t[i + 2], req, 'params') },
    { match: (t, i) => { if (!isName(t[i], 'await')) return 0; const n = P(t, i + 1); return n ? n + 1 : 0; }, make: (t, i) => reqDot(t[i + 1], req, 'params') },
    { match: P, make: (t, i) => reqDot(t[i], req, 'params') },
    { match: (t, i) => (isPunct(t[i], '(') && body(t, i + 1) && isPunct(t[i + 7], ')') ? 8 : 0), make: (t, i) => reqDot(t[i + 2], req, 'body') },
    { match: (t, i) => (body(t, i) ? 6 : 0), make: (t, i) => reqDot(t[i + 1], req, 'body') },
    { match: (t, i) => { const n = SP(t, i); return n && isPunct(t[i + n], '.') && isName(t[i + n + 1], 'get') && isPunct(t[i + n + 2], '(') && t[i + n + 3]?.type === 'str' && isPunct(t[i + n + 4], ')') ? n + 5 : 0; },
      make: (t, i, n) => [...reqDot(t[i], req, 'query'), tok(t[i + n - 2], 'punct', '.'), tok(t[i + n - 2], 'name', t[i + n - 2].value)] },
  ];
}

// Names bound to search params in a body: const { searchParams } = new
// URL(req.url) or req.nextUrl; const sp = req.nextUrl.searchParams.
function searchNamesIn(tokens, from, to, req) {
  const names = new Set();
  for (let i = from; i <= to; i++) {
    if (!isName(tokens[i], ['const', 'let'])) continue;
    if (isPunct(tokens[i + 1], '{') && isName(tokens[i + 2], 'searchParams') && isPunct(tokens[i + 3], '}') && isPunct(tokens[i + 4], '=')) names.add('searchParams');
    if (tokens[i + 1]?.type === 'name' && isPunct(tokens[i + 2], '=') && isName(tokens[i + 3], req) && isName(tokens[i + 5], 'nextUrl') && isName(tokens[i + 7], 'searchParams') && !isPunct(tokens[i + 8], '.')) names.add(tokens[i + 1].value);
  }
  return names;
}

// Rules for a server action whose form or argument is named arg.
function actionRules(req, arg) {
  return [
    { match: (t, i) => (isName(t[i], arg) && notMember(t, i) && isPunct(t[i + 1], '.') && isName(t[i + 2], ['get', 'getAll']) && isPunct(t[i + 3], '(') && t[i + 4]?.type === 'str' && isPunct(t[i + 5], ')') ? 6 : 0),
      make: (t, i) => [...reqDot(t[i], req, 'body'), tok(t[i + 4], 'punct', '.'), tok(t[i + 4], 'name', t[i + 4].value)] },
    { match: (t, i) => (isName(t[i], 'Object') && isPunct(t[i + 1], '.') && isName(t[i + 2], 'fromEntries') && isPunct(t[i + 3], '(') && isName(t[i + 4], arg) && isPunct(t[i + 5], ')') ? 6 : 0), make: (t, i) => reqDot(t[i + 4], req, 'body') },
    { match: (t, i) => (isName(t[i], arg) && plain(t, i) ? 1 : 0), make: (t, i) => reqDot(t[i], req, 'body') },
  ];
}

// A name for the request not used in tokens from..to.
const freeName = (tokens, from, to) => (tokens.slice(from, to + 1).some((t) => isName(t, 'req')) ? 'request$' : 'req');

// The form argument of a server action: one named for it, else the last
// (useActionState passes the previous state first).
const FORM_NAME = /^(?:formData|form|fd|data|input|values|payload|body)$/;

// For a route handler or server action file: { tokens, routes } with tokens
// rewritten and routes [{ kind, method, path, line, call, handler: { from,
// to, line, name, req, res: null } }] indexing into them; null for any
// other file.
export function readNext(file, tokens) {
  const route = routeFileOf(file);
  const found = [];
  if (route) for (const e of exportedFunctions(tokens)) if (NEXT_METHODS.has(e.name)) found.push({ kind: 'route', ...e });
  if (usesServer(tokens)) for (const e of exportedFunctions(tokens)) if (e.fn.async) found.push({ kind: 'action', ...e });
  for (const e of inlineActions(tokens)) if (!found.some((f) => f.fn.from === e.fn.from)) found.push({ kind: 'action', ...e });
  if (!found.length) return route || usesServer(tokens) ? { tokens, routes: [], project: route?.project ?? null } : null;
  // Rewrite from the last body to the first; each rewrite moves the indexes
  // of the routes after it, which are shifted to match.
  found.sort((a, b) => b.fn.from - a.fn.from);
  let toks = tokens;
  const routes = [];
  for (const f of found) {
    const ps = parts(toks, f.fn.params[0], f.fn.params[1]);
    let from = f.fn.from;
    if (isUseServer(toks[from])) from += isPunct(toks[from + 1], ';') ? 2 : 1;
    let to = f.fn.to;
    let shift = 0;
    let req;
    if (f.kind === 'route') {
      req = (ps[0] && paramName(toks, ps[0])) ?? freeName(toks, from, to);
      let params = null;
      let ctx = null;
      if (ps[1]) {
        const [a] = ps[1];
        if (isPunct(toks[a], '{')) {
          const c = closing(toks, a);
          for (let k = a + 1; k < c; k++) {
            if (!isName(toks[k], 'params') || isPunct(toks[k - 1], ':')) continue;
            if (isPunct(toks[k + 1], ':') && toks[k + 2]?.type === 'name' && !isPunct(toks[k + 3], '<')) params = toks[k + 2].value;
            else params = 'params';
            break;
          }
        } else ctx = paramName(toks, ps[1]);
      }
      ({ tokens: toks, shift } = rewrite(toks, from, to, handlerRules(req, params, ctx, searchNamesIn(toks, from, to, req))));
    } else {
      req = freeName(toks, from, to);
      const names = ps.map((p) => paramName(toks, p));
      const named = names.findIndex((n) => FORM_NAME.test(n ?? ''));
      const p = ps[named >= 0 ? named : ps.length - 1];
      if (p && isPunct(toks[p[0]], '{')) {
        const pattern = toks.slice(p[0], closing(toks, p[0]) + 1);
        const like = toks[p[0]];
        const decl = [tok(like, 'name', 'const'), ...pattern, tok(like, 'punct', '='), ...reqDot(like, req, 'body'), tok(like, 'punct', ';')];
        toks = [...toks.slice(0, from), ...decl, ...toks.slice(from)];
        shift = decl.length;
      } else if (p && paramName(toks, p)) ({ tokens: toks, shift } = rewrite(toks, from, to, actionRules(req, paramName(toks, p))));
    }
    to += shift;
    for (const r of routes) { r.call += shift; r.handler.from += shift; r.handler.to += shift; }
    routes.push({
      kind: f.kind,
      method: f.kind === 'route' ? f.name : 'POST',
      path: f.kind === 'route' ? route.path : `server action ${f.name} (${file})`,
      line: toks[f.at].line, call: f.at,
      handler: { from, to, line: f.fn.line, name: f.name, req, res: null },
    });
  }
  routes.sort((a, b) => a.call - b.call);
  return { tokens: toks, routes, project: route?.project ?? null };
}

// ---- Middleware ----

const MW_FILES = ['middleware.ts', 'middleware.js', 'middleware.mjs', 'proxy.ts', 'proxy.js', 'proxy.mjs'];
// What says the middleware looks for a caller, and what says it refuses.
const AUTH_SIGNAL = /\b(?:auth|getToken|getSession|getServerSession|jwtVerify|verify\w*|session\w*|getUser|currentUser|token)\b|cookies\.get\(|headers\.get\(\s*['"`]authorization/i;
const REFUSAL = /\b(?:NextResponse|Response)\.redirect\(|\bstatus\s*:\s*40[13]\b|\bnew (?:Next)?Response\([^;]*\b40[13]\b/;

// A matcher, as Next.js reads it (path-to-regexp), as a RegExp.
export function matcherRegex(m) {
  let out = '';
  for (let i = 0; i < m.length;) {
    if (m[i] === '/' && m[i + 1] === ':') {
      let j = i + 2;
      while (j < m.length && /\w/.test(m[j])) j++;
      let custom = null;
      if (m[j] === '(') {
        let d = 0;
        let k = j;
        for (; k < m.length; k++) { if (m[k] === '\\') { k++; continue; } if (m[k] === '(') d++; else if (m[k] === ')' && --d === 0) break; }
        custom = m.slice(j + 1, k);
        j = k + 1;
      }
      const mod = /[*+?]/.test(m[j] ?? '') ? m[j++] : '';
      const seg = custom ?? '[^/]+';
      out += mod === '*' ? `(?:/${custom ?? '.*'})?` : mod === '+' ? `/${custom ?? '.+'}` : mod === '?' ? `(?:/${seg})?` : `/${seg}`;
      i = j;
    } else if (m[i] === '(') {
      let d = 0;
      let k = i;
      for (; k < m.length; k++) { if (m[k] === '\\') { k++; continue; } if (m[k] === '(') d++; else if (m[k] === ')' && --d === 0) break; }
      out += m.slice(i, k + 1);
      i = k + 1;
    } else if (m[i] === '*') { out += '.*'; i++; }
    else { out += m[i].replace(/[.+?^${}|[\]\\]/g, '\\$&'); i++; }
  }
  return new RegExp(`^${out}/?$`);
}

// The strings of a matcher value: 'a', ['a', { source: 'b' }]; null when
// it is not a literal.
function matcherStrings(text, at) {
  const rest = text.slice(at).replace(/^matcher\s*:\s*/, '');
  const one = rest.match(/^(['"`])((?:\\.|(?!\1)[^\\])*)\1/);
  if (one) return [one[2]];
  if (!rest.startsWith('[')) return null;
  let d = 0;
  let k = 0;
  for (; k < rest.length; k++) { if (rest[k] === '[') d++; else if (rest[k] === ']' && --d === 0) break; }
  const inner = rest.slice(1, k);
  if (/\$\{|\.\.\./.test(inner)) return null;
  const out = [];
  for (const m of inner.matchAll(/(?:(\w+)\s*:\s*)?(['"`])((?:\\.|(?!\2)[^\\])*)\2/g)) {
    if (m[1] && m[1] !== 'source') continue;
    out.push(m[3].replace(/\\\\/g, '\\'));
  }
  return out;
}

// { file, line, auth, matchers: [RegExp] | null (every path), note }.
export function readMiddleware(file, text) {
  let tokens;
  try { tokens = tokenize(text); } catch { return { file, line: 1, auth: false, matchers: [], note: `${file}: not read as JavaScript; counted as authenticating nothing` }; }
  const fns = exportedFunctions(tokens);
  const fn = fns.find((e) => ['middleware', 'proxy'].includes(e.name)) ?? fns[0];
  const body = fn ? text.slice(tokens[fn.fn.from]?.start ?? 0, tokens[fn.fn.to]?.end ?? 0) : '';
  const wrapped = /export\s+default\s+withAuth\s*\(/.test(text) || (/\bclerkMiddleware\s*\(/.test(text) && /\.protect\s*\(/.test(text));
  const auth = wrapped || (AUTH_SIGNAL.test(body) && REFUSAL.test(body));
  let matchers = null;
  let note = null;
  const at = text.search(/\bmatcher\s*:/);
  if (at >= 0) {
    const list = matcherStrings(text, at);
    if (!list) { matchers = []; note = `${file}: config.matcher is not a literal; counted as matching no route`; }
    else {
      try { matchers = list.map(matcherRegex); } catch { matchers = []; note = `${file}: a matcher that cannot be read; counted as matching no route`; }
    }
  }
  return { file, line: fn ? tokens[fn.at].line : 1, auth, matchers, note };
}

// The middleware of the Next.js project in `project` (a directory under
// root, '' for root itself), or null.
export function middlewareFor(root, project) {
  for (const dir of [project, project ? `${project}/src` : 'src']) {
    for (const name of MW_FILES) {
      const file = dir ? `${dir}/${name}` : name;
      if (existsSync(join(root, file))) return readMiddleware(file, readFileSync(join(root, file), 'utf8'));
    }
  }
  return null;
}

// Whether a middleware runs for a route template (each :param filled in).
export function covers(mw, path) {
  if (!mw) return false;
  if (mw.matchers === null) return true;
  const concrete = path.replace(/:(\w+)\*/g, 'x/y').replace(/:\w+/g, 'x');
  return mw.matchers.some((re) => re.test(concrete));
}
