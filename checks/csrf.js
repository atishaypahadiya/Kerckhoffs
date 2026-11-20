// csrf (HDR-13): a cookie-authenticated app whose state-changing routes
// accept a request from any site. A page elsewhere can post a form to
// them, and the browser sends the user's cookie along.
//
// Per project (the directory with package.json): the app authenticates by
// cookie when its code reads one (req.cookies, req.session, the Cookie
// header, express-session, cookie-session, iron-session) or sets one. An
// app that authenticates by a bearer token in a header only is not
// exposed, and not judged.
// Per route, in such an app, two findings:
//   - POST, PUT, PATCH and DELETE routes that authenticate the caller
//     (lib/routes.js) with no forgery check before them: middleware named
//     for one (csrf, csurf, xsrf, doubleCsrf, lusca, sameOrigin,
//     checkOrigin, fetchSite) or a handler reading Sec-Fetch-Site, Origin,
//     or a CSRF header itself. One finding per file, naming every such
//     route, since one middleware fixes them all;
//   - a GET route that writes (an insert, update or delete, as
//     unauthenticated-write reads them), which no forgery check can
//     protect: a link or an image tag sends it. One finding per route.
// SameSite cookies are a second layer, not the control (HDR-13).
// Next.js: route handlers are judged, and middleware.ts counts as the
// forgery check for the paths it matches when it refuses a request whose
// Sec-Fetch-Site or Origin it tests; server actions are not judged (Next.js
// checks their Origin).

import { notReadFindings } from '../lib/route-frameworks.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { jsFiles, readJs, routesIn, middlewareOf, authenticatedAt } from '../lib/routes.js';
import { projectOf } from '../lib/refs.js';
import { closing, isPunct } from '../lib/js.js';
import { perFile, decode } from '../lib/isolate.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked } from '../lib/extension.js';

export const CHECK = 'csrf';
// Next.js: cookies() from next/headers, request.cookies, and the session
// libraries that keep the session in a cookie (next-auth, Auth.js, Clerk,
// Supabase's SSR client).
const COOKIE_AUTH = /\bcookies\s*\(\s*\)|\.cookies\.(?:get|set|has)\s*\(|['"`](?:next-auth|@auth\/[\w-]+|@clerk\/nextjs[\w/-]*|@supabase\/ssr)['"`]|\breq\.cookies\b|\breq\.session\b|headers\.cookie\b|['"`]cookie['"`]|express-session|cookie-session|cookieSession|iron-session|getIronSession|\bres\.cookie\s*\(|['"`]set-cookie['"`]/i;
const GUARD_NAME = /csrf|xsrf|csurf|lusca|sameOrigin|sameSite|checkOrigin|verifyOrigin|originCheck|fetchSite|secFetch/i;
const GUARD_TEXT = /sec-fetch-site|x-csrf-token|x-xsrf-token|csrf|\bheaders\.origin\b|\[['"`]origin['"`]\]|\.get\(\s*['"`]origin['"`]\s*\)/i;
const WRITE_SQL = /^\s*(?:with\b[\s\S]*?\b)?(?:insert|update|delete)\b/i;
const WRITE_CALL = /^(?:insert|insertOne|insertMany|update|updateOne|updateMany|upsert|delete|deleteOne|deleteMany|remove|destroy|create|save)$/;

function writesIn(tokens, from, to) {
  for (let i = from; i <= to; i++) {
    const t = tokens[i];
    if (t.type !== 'name' || !isPunct(tokens[i + 1], '(') || !isPunct(tokens[i - 1], '.')) continue;
    if (WRITE_CALL.test(t.value)) return i;
    if (['query', 'execute', 'exec', 'run', 'none', 'any', 'one'].includes(t.value) && closing(tokens, i + 1) > 0) {
      const first = tokens[i + 2];
      if (first && (first.type === 'str' || first.type === 'tpl') && WRITE_SQL.test(first.value)) return i;
    }
  }
  return -1;
}

const extension = (locations, note) => checked({ strength: 'MUST', cwe: ['CWE-352'], asvs: ['v5.0.0-3.5.1', 'v5.0.0-3.5.3'], top10: ['A01:2025'], fix: { kind: 'guided', locations, note } });

export function run(root) {
  const findings = [];
  const notes = [];
  const gaps = [];
  const files = jsFiles(root);
  // Which projects authenticate by cookie.
  const cookieProjects = new Set();
  for (const file of files) perFile(gaps, file, () => {
    if (COOKIE_AUTH.test(decode(readFileSync(join(root, file))))) cookieProjects.add(projectOf(root, file) ?? '.');
  });
  for (const file of files) perFile(gaps, file, () => {
    if (!cookieProjects.has(projectOf(root, file) ?? '.')) return;
    const read = readJs(root, file, notes);
    if (!read) return;
    const { text, tokens } = read;
    const { routes, uses } = routesIn(file, text, tokens);
    const open = [];
    for (const r of routes) {
      if (!r.handler) continue;
      // A Next.js server action accepts only POST, and Next.js aborts one
      // whose Origin is not the Host [S64]: the forgery check is the
      // framework's. Route handlers get no such check.
      if (r.kind === 'action') continue;
      const { from, to } = r.handler;
      const guarded = middlewareOf(r, uses).some((m) => m.name && GUARD_NAME.test(m.name)) || GUARD_TEXT.test(text.slice(tokens[from].start, tokens[to].end));
      if (r.method === 'GET') {
        const w = writesIn(tokens, from, to);
        if (w < 0 || !authenticatedAt(r, uses, tokens, w)) continue;
        const locations = [{ file, line: r.line }, ...(tokens[w].line !== r.line ? [{ file, line: tokens[w].line }] : [])];
        findings.push(finding({
          specialist: 'kerckhoffs', check: CHECK, severity: 'error',
          fingerprint: fingerprint(CHECK, file, `GET ${r.path}`),
          message: `GET ${r.path} changes state (${file}:${tokens[w].line}) for the signed-in user, who is known by a cookie. Any page can trigger it with a link or an image tag, and the browser sends the cookie along; no forgery check can protect a GET. Make it a POST (or PUT, PATCH, DELETE) behind the app's forgery check, and keep GET for reads.`,
          floor: 'security', detection: ['static'], rules: ['HDR-13'],
          where: { endpoints: [{ method: 'GET', route: r.path }], locations },
          extension: extension(locations, 'Change the route to POST (a form or fetch from the app), put it behind the forgery check, and make the GET show a page that asks for confirmation.'),
        }));
        continue;
      }
      if (!['POST', 'PUT', 'PATCH', 'DELETE', 'ALL'].includes(r.method) || guarded) continue;
      if (!authenticatedAt(r, uses, tokens, to)) continue;
      open.push(r);
    }
    if (!open.length) return;
    const locations = open.map((r) => ({ file, line: r.line }));
    const listed = open.slice(0, 6).map((r) => `${r.method} ${r.path}`).join(', ') + (open.length > 6 ? `, and ${open.length - 6} more` : '');
    findings.push(finding({
      specialist: 'kerckhoffs', check: CHECK, severity: 'error',
      fingerprint: fingerprint(CHECK, file, 'unguarded'),
      message: `${file}: the app knows the user by a cookie, and ${open.length === 1 ? 'this state-changing route accepts' : `these ${open.length} state-changing routes accept`} a request from any site: ${listed}. A page elsewhere can submit a form to ${open.length === 1 ? 'it' : 'them'}, and the browser sends the cookie along. Check every state-changing request before the routes: refuse when Sec-Fetch-Site is present and not same-origin (or the Origin is not yours), or require a custom header (forcing a CORS preflight) or an anti-forgery token. SameSite cookies are a second layer, not the check.`,
      floor: 'security', detection: ['static'], rules: ['HDR-13'],
      where: { endpoints: open.map((r) => ({ method: r.method === 'ALL' ? 'POST' : r.method, route: r.path })), locations },
      extension: extension(locations, "Add one middleware before the routes that refuses POST, PUT, PATCH and DELETE requests whose Sec-Fetch-Site is present and not 'same-origin' (falling back to an Origin check), or that lack a custom header such as X-Requested-With, or an anti-forgery token. Keep SameSite=Lax on the session cookie as a second layer."),
    }));
  });
  findings.push(...notReadFindings(root, CHECK, { rule: 'HDR-13', strength: 'MUST', cwe: ['CWE-352'], asvs: ['v5.0.0-3.5.1', 'v5.0.0-3.5.3'], top10: ['A01:2025'] }, 'whether its cookie-authenticated routes that change data refuse cross-site requests'));
  return { findings, run: { cookieProjects: cookieProjects.size, notes }, incomplete: gaps };
}
