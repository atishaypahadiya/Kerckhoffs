// secret-in-url (SEC-07): an API key or session token put in a URL. URLs
// are written to server and proxy logs and browser history, and leak to
// third parties in the Referer header.
//
// Read in JavaScript and TypeScript outside tests (lib/js.js tokens), three
// shapes:
//   - a query parameter in a string or template: ?api_key=${...},
//     &token=${...}, ?key=<a secret key>;
//   - url.searchParams.set('key', ...) or .append, and
//     new URLSearchParams({ api_key: ... });
//   - axios's params option ({ params: { api_key: ... } }), which axios
//     writes into the URL.
// The value must be a secret: a secret key literal, an environment
// variable whose name says secret, key or token, or a name that holds one
// (apiKey, accessToken, sessionId, secret, password, jwt). Not reported:
// a variable with a prefix the framework inlines into client code (its
// value is public already: SEC-02 covers a secret under one), a
// publishable or anon key, and a one-time token in a link sent by email
// (reset, verify, invite, magic link), which the flow needs in the URL.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { walk } from '../lib/env.js';
import { OUTPUT_DIRS } from '../lib/refs.js';
import { tokenize, isName, isPunct, closing, parts } from '../lib/js.js';
import { findKeys } from '../lib/keys.js';
import { perFile, decode } from '../lib/isolate.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked } from '../lib/extension.js';

export const CHECK = 'secret-in-url';
const CODE = /\.(?:[cm]?js|[cm]?ts|jsx|tsx|vue|svelte)$/;
const TESTY = /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|examples?|samples?|e2e|cypress|mocks?|__mocks__|stories)\/|[._-](?:test|tests|spec|stories)\.[a-z]+$|\.d\.ts$/i;
const PARAM = /^(?:api[_-]?key|apikey|key|access[_-]?token|token|auth|auth[_-]?token|secret|client[_-]?secret|password|passwd|pwd|session|session[_-]?id|sid|jwt|appid|app[_-]?key)$/i;
const PUBLIC_PREFIX = /^(?:VITE_|NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|VUE_APP_|NUXT_PUBLIC_|GATSBY_)/;
const SECRET_ENV = /SECRET|KEY|TOKEN|PASSWORD|PASSWD|PRIVATE|SESSION/i;
const SAFE_ENV = /PUBLISHABLE|ANON|PUBLIC|_URL$|_ID$/i;
const HOLDS = /^(?:api_?key|apikey|secret|client_?secret|password|passwd|access_?token|auth_?token|token|session_?id|session_?token|jwt|bearer)$/i;
const ONE_TIME = /reset|verif|invite|confirm|magic|unsubscribe|csrf|state|nonce|otp|code/i;
const MAX = 1024 * 1024;

// A query value, percent-decoded where it can be (a malformed escape is
// kept as it is, not thrown).
const unescape = (v) => { try { return decodeURIComponent(v); } catch { return v; } };

// What a value expression (a token list) is, when it is a secret: a
// description, or null.
function secretValue(toks) {
  const flat = toks.filter((t) => t.type !== 'punct' || t.value === '.');
  for (const t of toks) {
    if (t.type === 'str') {
      const k = findKeys(t.value).find((x) => !x.key.public);
      if (k) return { what: `${k.key.issuer === 'stripe' ? 'a Stripe' : 'a Supabase'} ${k.key.kind}`, value: k.value };
    }
  }
  // process.env.NAME, import.meta.env.NAME
  for (let i = 0; i < toks.length; i++) {
    if (isName(toks[i], 'env') && isPunct(toks[i + 1], '.') && toks[i + 2]?.type === 'name') {
      const name = toks[i + 2].value;
      if (PUBLIC_PREFIX.test(name) || SAFE_ENV.test(name) || !SECRET_ENV.test(name)) return null;
      return { what: `the environment variable ${name}`, name };
    }
  }
  // A name, or the last name of a member chain: apiKey, session.token.
  const names = flat.filter((t) => t.type === 'name');
  if (!names.length || toks.some((t) => isPunct(t, '('))) return null;
  const last = names[names.length - 1].value;
  if (ONE_TIME.test(names.map((n) => n.value).join('.'))) return null;
  return HOLDS.test(last) ? { what: `${names.map((n) => n.value).join('.')}, which holds one`, name: last } : null;
}

// Query parameters set in a template or string token: [{ param, toks }].
function queryParams(t) {
  const out = [];
  if (t.type === 'str') {
    for (const m of t.value.matchAll(/[?&]([A-Za-z_][\w-]*)=([^&#\s]*)/g)) out.push({ param: m[1], toks: [{ type: 'str', value: unescape(m[2]) }] });
    return out;
  }
  // A template: the text before each hole ends with ?name= or &name=.
  const pieces = t.value.split('${}');
  for (let h = 0; h < t.holes.length; h++) {
    const m = pieces[h].match(/[?&]([A-Za-z_][\w-]*)=$/);
    if (m) out.push({ param: m[1], toks: t.holes[h] });
  }
  for (const piece of pieces) for (const m of piece.matchAll(/[?&]([A-Za-z_][\w-]*)=([^&#\s$]+)/g)) out.push({ param: m[1], toks: [{ type: 'str', value: m[2] }] });
  return out;
}

export function run(root) {
  const findings = [];
  const notes = [];
  const gaps = [];
  for (const file of walk(root, (n) => CODE.test(n)).filter((f) => !f.split('/').some((p) => OUTPUT_DIRS.has(p)))) perFile(gaps, file, () => {
    if (TESTY.test(file)) return;
    const text = decode(readFileSync(join(root, file)));
    if (text.length > MAX) { notes.push(`${file}: over 1 MB, not read`); return; }
    let tokens;
    try { tokens = tokenize(text, { jsx: /\.[jt]sx$/.test(file) }); } catch (e) { notes.push(`${file}: not read as JavaScript (${e.message})`); return; }
    const counts = {};
    const report = (at, param, v, how) => {
      counts[param] = (counts[param] ?? 0) + 1;
      const locations = [{ file, line: at.line, column: at.column }];
      findings.push(finding({
        specialist: 'kerckhoffs',
        check: CHECK,
        severity: 'error',
        fingerprint: fingerprint(CHECK, file, param, String(counts[param])),
        message: `${file}:${at.line} puts ${v.what} in a URL, as the ${param} parameter ${how}. URLs are written to server and proxy logs and browser history, and are sent to other sites in the Referer header, so the secret leaks to anyone who reads them. Send it in a header instead (Authorization, or the header the API documents, such as x-api-key), or in the request body.`,
        floor: 'security',
        detection: ['static'],
        rules: ['SEC-07'],
        where: { locations },
        extension: checked({
          strength: 'MUST',
          cwe: ['CWE-598'],
          asvs: ['v5.0.0-14.2.1'],
          top10: ['A06:2025'],
          ...(v.name && /^[A-Z][A-Z0-9_]*$/.test(v.name) ? { variable: v.name } : {}),
          fix: { kind: 'guided', locations, note: 'Move the secret out of the URL: into the Authorization header or the header the API documents for keys, or into the body of a POST. For a session, use a cookie (HttpOnly, Secure, SameSite) instead of a token in a link. If the URL was ever logged, rotate the secret.' },
        }, file),
      }, { forbidden: v.value ? [v.value] : [] }));
    };
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.type === 'str' || t.type === 'tpl') {
        for (const q of queryParams(t)) {
          if (!PARAM.test(q.param)) continue;
          const v = secretValue(q.toks);
          if (v) report(t, q.param, v, 'in its query string');
        }
      }
      // x.searchParams.set('key', value) / .append
      if (isName(t, 'searchParams') && isPunct(tokens[i + 1], '.') && isName(tokens[i + 2], ['set', 'append']) && isPunct(tokens[i + 3], '(')) {
        const close = closing(tokens, i + 3);
        const args = close > 0 ? parts(tokens, i + 3, close) : [];
        const key = args[0] && tokens[args[0][0]];
        if (args.length >= 2 && key?.type === 'str' && PARAM.test(key.value)) {
          const v = secretValue(tokens.slice(args[1][0], args[1][1] + 1));
          if (v) report(t, key.value, v, `set with searchParams.${tokens[i + 2].value}`);
        }
      }
      // new URLSearchParams({ ... }) and axios's params: { ... }
      const objectAt = isName(t, 'URLSearchParams') && isPunct(tokens[i + 1], '(') && isPunct(tokens[i + 2], '{') ? i + 2
        : isName(t, 'params') && isPunct(tokens[i + 1], ':') && isPunct(tokens[i + 2], '{') ? i + 2 : -1;
      if (objectAt >= 0) {
        const close = closing(tokens, objectAt);
        for (const [a, b] of close > 0 ? parts(tokens, objectAt, close) : []) {
          const k = tokens[a];
          const name = k?.type === 'name' || k?.type === 'str' ? k.value : null;
          if (!name || !PARAM.test(name)) continue;
          const vt = isPunct(tokens[a + 1], ':') ? tokens.slice(a + 2, b + 1) : [k];
          const v = secretValue(vt);
          if (v) report(t, name, v, isName(t, 'params') ? 'in the params axios writes into the URL' : 'in URLSearchParams');
        }
      }
    }
  });
  return { findings, run: { notes }, incomplete: gaps };
}
