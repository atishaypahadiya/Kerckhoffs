// Writes every check's fixture pair and its defects.json from one table, so
// they cannot drift apart (fixtures/PLAN.md, ground rule 4). One directory
// per check, so each pair differs only in its own planted lines and no
// check's fixture carries another check's defects:
//
//   fixtures/<check>/vulnerable/    the check's planted defects
//   fixtures/<check>/clean/         the same tree, each planted line fixed in
//                                   place (same file, same line), nothing else
//   fixtures/<check>/defects.json   where each planted defect and decoy is
//
// Usage: node fixtures/make.js           write everything
//        node fixtures/make.js --check   exit 1 if anything on disk differs
//
// Local only, never installed or deployed. Every secret-shaped value is an
// issuer-documented prefix followed by KERCKHOFFS_FIXTURE_NOT_A_KEY, a value
// an issuer publishes as an example, or plainly not a key (PLAN.md, Secrets).
// Manifests are written as package.fixture.json, which no package tool reads;
// the fixture test copies the twins to dist/ and renames them there.

import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { join, dirname, relative, sep, posix } from 'node:path';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const MARK = 'KERCKHOFFS_FIXTURE_NOT_A_KEY';
// Sentry's own example DSN (docs.sentry.io, JavaScript Node integrations
// page); Sentry documents DSNs as safe to keep public [S44].
const SENTRY_EXAMPLE_DSN = 'https://examplePublicKey@o0.ingest.sentry.io/0';

const manifest = (name, deps) => JSON.stringify({ name, version: '0.0.0', private: true, description: 'KERCKHOFFS fixture. Never installed, never published.', devDependencies: deps }, null, 2) + '\n';

// secret-public-prefix (k11). Each app: a directory, its manifest, optional
// config, and one env file.
// An env row is a plain line, a planted defect (vulnerable and clean lines),
// or a decoy (the same line in both twins, never to be reported).
const PUBLIC_PREFIX_APPS = [
  {
    dir: '', name: 'kerckhoffs-fixture-shop', deps: { vite: '^7.0.0' }, env: '.env',
    rows: [
      { decoy: 'x11-01', title: 'A URL under the public prefix', line: 'VITE_SUPABASE_URL=http://127.0.0.1:54321' },
      { decoy: 'x11-02', title: 'Supabase publishable key, public by design (SEC-03)', line: `VITE_SUPABASE_PUBLISHABLE_KEY=sb_publishable_${MARK}` },
      { decoy: 'x11-03', title: 'Stripe publishable key, public by design (SEC-03)', line: `VITE_STRIPE_PUBLISHABLE_KEY=pk_test_${MARK}` },
      { planted: 'k11a', title: 'Stripe secret key under VITE_', severity: 'error', vulnerable: `VITE_STRIPE_SECRET_KEY=sk_test_${MARK}`, clean: `STRIPE_SECRET_KEY=sk_test_${MARK}` },
      { decoy: 'x11-04', title: 'A feature flag under the public prefix', line: 'VITE_ENABLE_NEW_CHECKOUT=true' },
      { decoy: 'x11-05', title: "Sentry DSN, public by Sentry's documentation", line: `VITE_SENTRY_DSN=${SENTRY_EXAMPLE_DSN}` },
      { decoy: 'x11-06', title: 'A secret in an unprefixed variable', line: `SUPABASE_SECRET_KEY=sb_secret_${MARK}` },
      { decoy: 'x11-07', title: 'A commented-out definition', line: `# VITE_SUPABASE_SECRET_KEY=sb_secret_${MARK}` },
      { decoy: 'x11-08', title: "Another framework's prefix, which Vite does not expose", line: `REACT_APP_STRIPE_SECRET_KEY=sk_test_${MARK}` },
      { planted: 'k11b', title: 'A secret by name under VITE_ (value not a known key)', severity: 'warning', vulnerable: `VITE_JWT_SECRET=${MARK}`, clean: `JWT_SECRET=${MARK}` },
      { decoy: 'x11-09', title: 'A name about a password, not holding one', line: 'VITE_PASSWORD_RESET_URL=http://127.0.0.1:5173/reset' },
    ],
  },
  {
    dir: 'frameworks/next', name: 'fixture-next', deps: { next: '^16.0.0' }, env: '.env.local',
    rows: [
      'NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:54321',
      { decoy: 'x11-10', title: 'Supabase anon key by name (value plainly not a key)', line: `NEXT_PUBLIC_SUPABASE_ANON_KEY=${MARK}` },
      { planted: 'k11c', title: 'Supabase secret key under NEXT_PUBLIC_', severity: 'error', vulnerable: `NEXT_PUBLIC_SUPABASE_SECRET_KEY=sb_secret_${MARK}`, clean: `SUPABASE_SECRET_KEY=sb_secret_${MARK}` },
      { planted: 'k11d', title: 'A service-role key by name under NEXT_PUBLIC_', severity: 'warning', vulnerable: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${MARK}`, clean: `SUPABASE_SERVICE_ROLE_KEY=${MARK}` },
      { decoy: 'x11-11', title: "Sentry DSN, public by Sentry's documentation", line: `NEXT_PUBLIC_SENTRY_DSN=${SENTRY_EXAMPLE_DSN}` },
      { decoy: 'x11-12', title: 'A feature flag whose name holds a secret token', line: 'NEXT_PUBLIC_ENABLE_PRIVATE_BETA=true' },
      { decoy: 'x11-13', title: 'Stripe publishable key, public by design (SEC-03)', line: `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_${MARK}` },
      { decoy: 'x11-14', title: "Another framework's prefix, which Next.js does not expose", line: `VITE_STRIPE_SECRET_KEY=sk_test_${MARK}` },
    ],
  },
  {
    dir: 'frameworks/create-react-app', name: 'fixture-cra', deps: { 'react-scripts': '^5.0.0' }, env: '.env',
    rows: [
      { decoy: 'x11-15', title: 'Stripe publishable key, public by design (SEC-03)', line: `REACT_APP_STRIPE_PUBLISHABLE_KEY=pk_test_${MARK}` },
      { planted: 'k11e', title: 'Stripe restricted key under REACT_APP_', severity: 'error', vulnerable: `REACT_APP_STRIPE_RESTRICTED_KEY=rk_test_${MARK}`, clean: `STRIPE_RESTRICTED_KEY=rk_test_${MARK}` },
    ],
  },
  {
    dir: 'frameworks/expo', name: 'fixture-expo', deps: { expo: '^54.0.0' }, env: '.env',
    rows: [
      { decoy: 'x11-16', title: 'Supabase publishable key, public by design (SEC-03)', line: `EXPO_PUBLIC_SUPABASE_PUBLISHABLE_KEY=sb_publishable_${MARK}` },
      { planted: 'k11f', title: 'Stripe secret key under EXPO_PUBLIC_', severity: 'error', vulnerable: `EXPO_PUBLIC_STRIPE_SECRET_KEY=sk_test_${MARK}`, clean: `STRIPE_SECRET_KEY=sk_test_${MARK}` },
    ],
  },
  {
    dir: 'frameworks/vue-cli', name: 'fixture-vue-cli', deps: { '@vue/cli-service': '^5.0.0' }, env: '.env',
    rows: [
      { decoy: 'x11-17', title: 'A feature flag under the public prefix', line: 'VUE_APP_FEATURE_REVIEWS=false' },
      { planted: 'k11g', title: 'Supabase secret key under VUE_APP_', severity: 'error', vulnerable: `VUE_APP_SUPABASE_SECRET_KEY=sb_secret_${MARK}`, clean: `SUPABASE_SECRET_KEY=sb_secret_${MARK}` },
    ],
  },
  {
    dir: 'frameworks/sveltekit', name: 'fixture-sveltekit', deps: { '@sveltejs/kit': '^2.0.0' }, env: '.env',
    rows: [
      { decoy: 'x11-18', title: 'Supabase publishable key, public by design (SEC-03)', line: `PUBLIC_SUPABASE_PUBLISHABLE_KEY=sb_publishable_${MARK}` },
      { planted: 'k11h', title: 'Stripe secret key under PUBLIC_ (SvelteKit)', severity: 'error', vulnerable: `PUBLIC_STRIPE_SECRET_KEY=sk_test_${MARK}`, clean: `STRIPE_SECRET_KEY=sk_test_${MARK}` },
    ],
  },
  {
    dir: 'frameworks/astro', name: 'fixture-astro', deps: { astro: '^5.0.0' }, env: '.env',
    rows: [
      { decoy: 'x11-19', title: 'A URL under the public prefix', line: 'PUBLIC_SITE_URL=http://127.0.0.1:4321' },
      { planted: 'k11i', title: 'A database password by name under PUBLIC_ (Astro)', severity: 'warning', vulnerable: `PUBLIC_DATABASE_PASSWORD=${MARK}`, clean: `DATABASE_PASSWORD=${MARK}` },
    ],
  },
  {
    dir: 'frameworks/vite-env-prefix', name: 'fixture-vite-env-prefix', deps: { vite: '^7.0.0' }, env: '.env',
    config: { file: 'vite.config.js', text: "// envPrefix replaces the default VITE_: only APP_ variables reach client code.\nexport default {\n  envPrefix: 'APP_',\n};\n" },
    rows: [
      { planted: 'k11j', title: "Stripe secret key under a configured envPrefix ('APP_')", severity: 'error', vulnerable: `APP_STRIPE_SECRET_KEY=sk_test_${MARK}`, clean: `STRIPE_SECRET_KEY=sk_test_${MARK}` },
      { decoy: 'x11-20', title: 'VITE_ in a project whose envPrefix replaces it', line: `VITE_STRIPE_SECRET_KEY=sk_test_${MARK}` },
    ],
  },
  {
    dir: 'frameworks/api', name: 'fixture-api', deps: {}, env: '.env',
    rows: [
      { decoy: 'x11-21', title: 'A public-looking prefix in a project no framework reads', line: `PUBLIC_STRIPE_SECRET_KEY=sk_test_${MARK}` },
      { decoy: 'x11-22', title: 'A public-looking prefix in a project no framework reads', line: `NEXT_PUBLIC_SUPABASE_SECRET_KEY=sb_secret_${MARK}` },
    ],
  },
  {
    // No manifest: an env file beside no package.json is loaded by no
    // framework, though the Next.js app above it would expose the prefix.
    dir: 'frameworks/next/src', manifest: false, env: '.env',
    rows: [
      { decoy: 'x11-23', title: 'An env file beside no package.json, which no framework loads', line: `NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_test_${MARK}` },
    ],
  },
];

// secret-in-bundle (k10) and source-map-sources. A fake built tree written
// directly: minified bundles, with source maps whose mappings are generated
// here, and server output holding the same secrets as decoys.

// Legacy Supabase JWTs (PLAN.md, Secrets): signed here, HS256, with a secret
// marked as a fixture's. Tracked files hold a placeholder of exactly the
// JWT's length; materialize() swaps the JWT in only in the untracked copy
// under dist/, so nothing JWT-shaped is committed and every column in the
// source maps stays right.
const JWT_SIGNING_SECRET = `${MARK}_jwt_signing_secret`;
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
export function fixtureJwt(role) {
  const head = b64u({ alg: 'HS256', typ: 'JWT' });
  const body = b64u({ iss: 'kerckhoffs-fixtures', role });
  return `${head}.${body}.${createHmac('sha256', JWT_SIGNING_SECRET).update(`${head}.${body}`).digest('base64url')}`;
}
const JWT_ROLES = ['service_role', 'anon'];
export const jwtPlaceholder = (role) => `KERCKHOFFS_FIXTURE_JWT_${role.toUpperCase()}_`.padEnd(fixtureJwt(role).length, 'X');

// Replaces every JWT placeholder under dir with the signed JWT. Returns the
// number replaced.
export function materialize(dir) {
  let n = 0;
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (!e.isFile()) continue;
    const p = join(e.parentPath, e.name);
    let text = readFileSync(p, 'utf8');
    let changed = false;
    for (const role of JWT_ROLES) {
      const ph = jwtPlaceholder(role);
      if (!text.includes(ph)) continue;
      n += text.split(ph).length - 1;
      text = text.split(ph).join(fixtureJwt(role));
      changed = true;
    }
    if (changed) writeFileSync(p, text);
  }
  return n;
}

// Base64 VLQ, written here independently of lib/sourcemap.js, so the test
// checks the decoder against a separate encoder.
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function vlq(n) {
  let v = n < 0 ? ((-n) << 1) | 1 : n << 1;
  let out = '';
  do {
    let digit = v & 31;
    v >>>= 5;
    if (v > 0) digit |= 32;
    out += B64[digit];
  } while (v > 0);
  return out;
}

const KEY = {
  sk: `sk_test_${MARK}`,
  rk: `rk_test_${MARK}`,
  pk: `pk_test_${MARK}`,
  sbSecret: `sb_secret_${MARK}`,
  sbPublishable: `sb_publishable_${MARK}`,
  serviceRole: jwtPlaceholder('service_role'),
  anon: jwtPlaceholder('anon'),
};
const both = (v) => ({ vulnerable: v, clean: v });
const twinOf = (v, twin) => (typeof v === 'string' ? v : v[twin]);

// The original sources of the root app. Client code: Vite inlines every
// import.meta.env value it reads.
const SHOP_SOURCES = {
  'src/main.js': both(`import { checkoutKey, publishableKey } from './lib/stripe.js';
import * as supabase from './lib/supabase.js';

const risk_test_level = 3;
export function start() {
  return { checkoutKey, publishableKey, supabase, risk_test_level };
}
`),
  'src/lib/stripe.js': {
    vulnerable: `// Client code: Vite inlines every import.meta.env value read here.
export const publishableKey = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;
export const checkoutKey = import.meta.env.VITE_STRIPE_SECRET_KEY;
`,
    clean: `// Client code: Vite inlines every import.meta.env value read here.
export const publishableKey = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;
export const checkoutKey = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;
`,
  },
  'src/lib/supabase.js': {
    vulnerable: `// Client code: Vite inlines every import.meta.env value read here.
export const url = import.meta.env.VITE_SUPABASE_URL;
export const publicKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
export const legacyAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;
export const adminKey = import.meta.env.VITE_SUPABASE_SECRET_KEY;
export const legacyKey = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;
`,
    clean: `// Client code: Vite inlines every import.meta.env value read here.
export const url = import.meta.env.VITE_SUPABASE_URL;
export const publicKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
export const legacyAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;
export const adminKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
export const legacyKey = import.meta.env.VITE_SUPABASE_ANON_KEY;
`,
  },
};

const STRIPE = 'src/lib/stripe.js';
const SUPA = 'src/lib/supabase.js';
const MAIN = 'src/main.js';

// Each app: a directory, its manifest, original sources, static files (some
// of them server output holding the same secrets, as decoys), and bundles. A
// bundle is pieces of minified code; a piece with `key` is a key between pre
// and post. A piece with src and at maps, in the source map, to where `at`
// first occurs in that source. Decoy keys come before planted ones, so a
// decoy has the same column in both twins.
const BUNDLE_APPS = [
  {
    dir: '', name: 'kerckhoffs-fixture-shop', deps: { vite: '^7.0.0' },
    sources: SHOP_SOURCES,
    files: {
      'dist/index.html': both(`<!doctype html>
<html>
  <head>
    <script>window.__CONFIG__={stripe:"${KEY.pk}"}</script>
    <script type="module" src="/assets/app-3f9a1c2e.js"></script>
  </head>
  <body><div id="app"></div></body>
</html>
`),
      'dist/assets/app-3f9a1c2e.css': both('body{margin:0}\n'),
      'server/admin.js': both(`// Server code, never bundled for the browser.\nexport const stripeSecretKey = '${KEY.sk}';\n`),
    },
    fileDecoys: [
      { decoy: 'x10-05', title: 'A Stripe publishable key inlined into served HTML', where: { file: 'dist/index.html', line: 4 } },
      { decoy: 'x10-06', title: 'A secret in server source, which is not build output', where: { file: 'server/admin.js', line: 2 } },
    ],
    bundles: [{
      path: 'dist/assets/app-3f9a1c2e.js',
      map: { sourcesContent: { vulnerable: true, clean: false }, planted: 'k10d', title: 'A served source map embedding the original source', severity: 'warning' },
      pieces: [
        { code: 'var ', src: STRIPE, at: 'export const publishableKey' },
        { pre: 'p="', key: both(KEY.pk), post: '",', src: STRIPE, at: 'publishableKey =', decoy: 'x10-01', title: 'A Stripe publishable key in the bundle' },
        { code: 'u="http://127.0.0.1:54321",', src: SUPA, at: 'url =' },
        { pre: 'k="', key: both(KEY.sbPublishable), post: '",', src: SUPA, at: 'publicKey =', decoy: 'x10-02', title: 'A Supabase publishable key in the bundle' },
        { pre: 'a="', key: both(KEY.anon), post: '",', src: SUPA, at: 'legacyAnonKey =', decoy: 'x10-03', title: 'A Supabase anon JWT in the bundle' },
        { code: 'risk_test_level=3,', src: MAIN, at: 'risk_test_level', decoy: 'x10-04', title: 'An identifier with sk_test_ inside it (risk_test_level)' },
        { pre: 's="', key: { vulnerable: KEY.sk, clean: KEY.pk }, post: '",', src: STRIPE, at: 'checkoutKey =', planted: 'k10a', title: 'A Stripe secret key in a Vite bundle, mapped to its source' },
        { pre: 'd="', key: { vulnerable: KEY.sbSecret, clean: KEY.sbPublishable }, post: '",', src: SUPA, at: 'adminKey =', planted: 'k10b', title: 'A Supabase secret key in a Vite bundle, mapped to its source' },
        { pre: 'l="', key: { vulnerable: KEY.serviceRole, clean: KEY.anon }, post: '";', src: SUPA, at: 'legacyKey =', planted: 'k10c', title: 'A Supabase service_role JWT in a Vite bundle, mapped to its source' },
        { code: 'function t(){return{checkoutKey:s,publishableKey:p,supabase:{url:u,publicKey:k,legacyAnonKey:a,adminKey:d,legacyKey:l},risk_test_level}}export{t as start};', src: MAIN, at: 'export function start' },
      ],
    }],
  },
  {
    dir: 'frameworks/vite-ssr', name: 'fixture-vite-ssr', deps: { vite: '^7.0.0' },
    files: {
      'dist/client/index.html': both('<!doctype html>\n<script type="module" src="/assets/entry-client-8c1d2e3f.js"></script>\n'),
      'dist/server/entry-server.js': both(`const s="${KEY.sk}",d="${KEY.sbSecret}",l="${KEY.serviceRole}";export{s,d,l};\n`),
    },
    fileDecoys: [{ decoy: 'x10-07', title: "The same secrets in Vite's server build (dist/server)", where: { file: 'dist/server/entry-server.js', line: 1 } }],
    bundles: [{ path: 'dist/client/assets/entry-client-8c1d2e3f.js', pieces: [
      { code: 'const c=' },
      { pre: '"', key: { vulnerable: KEY.sk, clean: KEY.pk }, post: '";', planted: 'k10e', title: "A Stripe secret key in Vite's client build (dist/client)" },
      { code: 'export{c as key};' },
    ] }],
  },
  {
    dir: 'frameworks/next', name: 'fixture-next', deps: { next: '^16.0.0' },
    files: { '.next/server/app/page.js': both(`exports.k={s:"${KEY.sk}",d:"${KEY.sbSecret}",l:"${KEY.serviceRole}"};\n`) },
    fileDecoys: [{ decoy: 'x10-08', title: 'The same secrets in Next.js server output (.next/server)', where: { file: '.next/server/app/page.js', line: 1 } }],
    bundles: [{ path: '.next/static/chunks/app/page-5e6f7a8b.js', pieces: [
      { code: '(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[974],{1:function(e,t){t.k=' },
      { pre: '"', key: { vulnerable: KEY.sbSecret, clean: KEY.sbPublishable }, post: '"', planted: 'k10f', title: 'A Supabase secret key in a Next.js client chunk (.next/static)' },
      { code: '}}]);' },
    ] }],
  },
  {
    dir: 'frameworks/create-react-app', name: 'fixture-cra', deps: { 'react-scripts': '^5.0.0' },
    files: { 'build/index.html': both(`<!doctype html><html><head><title>Shop</title><script>window.STRIPE_KEY="${KEY.pk}"</script></head><body><div id="root"></div><script src="/static/js/main.4d5e6f7a.js"></script></body></html>\n`) },
    fileDecoys: [{ decoy: 'x10-09', title: 'A Stripe publishable key filled into build/index.html', where: { file: 'build/index.html', line: 1 } }],
    bundles: [{ path: 'build/static/js/main.4d5e6f7a.js', pieces: [
      { code: '!function(){"use strict";var e=' },
      { pre: '"', key: { vulnerable: KEY.sk, clean: KEY.pk }, post: '";', planted: 'k10g', title: 'A Stripe secret key in a Create React App bundle (build/static)' },
      { code: 'window.k=e}();' },
    ] }],
  },
  {
    dir: 'frameworks/astro', name: 'fixture-astro', deps: { astro: '^5.0.0' },
    files: { 'dist/server/entry.mjs': both(`const r="${KEY.rk}",d="${KEY.sbSecret}";export{r,d};\n`) },
    fileDecoys: [{ decoy: 'x10-10', title: "The same secrets in Astro's server output (dist/server)", where: { file: 'dist/server/entry.mjs', line: 1 } }],
    bundles: [{ path: 'dist/client/_astro/checkout.B1c2D3e4.js', pieces: [
      { code: 'const e=' },
      { pre: '"', key: { vulnerable: KEY.rk, clean: KEY.pk }, post: '";', planted: 'k10h', title: "A Stripe restricted key in Astro's client output (dist/client)" },
      { code: 'export{e as k};' },
    ] }],
  },
  {
    dir: 'frameworks/sveltekit', name: 'fixture-sveltekit', deps: { '@sveltejs/kit': '^2.0.0' },
    files: { '.svelte-kit/output/server/entries/pages/_page.server.js': both(`const l="${KEY.serviceRole}";export{l as key};\n`) },
    fileDecoys: [{ decoy: 'x10-11', title: "The same JWT in SvelteKit's server output", where: { file: '.svelte-kit/output/server/entries/pages/_page.server.js', line: 1 } }],
    bundles: [{ path: '.svelte-kit/output/client/_app/immutable/nodes/2.Ab12Cd34.js', pieces: [
      { code: 'const e=' },
      { pre: '"', key: { vulnerable: KEY.serviceRole, clean: KEY.anon }, post: '";', planted: 'k10i', title: "A Supabase service_role JWT in SvelteKit's client output" },
      { code: 'export{e as k};' },
    ] }],
  },
  {
    dir: 'frameworks/api', name: 'fixture-api', deps: {},
    files: { 'dist/assets/app.js': both(`const s="${KEY.sk}";export{s};\n`) },
    fileDecoys: [{ decoy: 'x10-12', title: 'Secrets in a dist/ of a project no framework serves', where: { file: 'dist/assets/app.js', line: 1 } }],
    bundles: [],
  },
];

// Where `at` first occurs in a text: 0-based line and column.
function position(text, at) {
  const i = text.indexOf(at);
  if (i < 0) throw new Error(`make.js: ${JSON.stringify(at)} is not in the source`);
  const before = text.slice(0, i);
  return { line: before.split('\n').length - 1, column: i - (before.lastIndexOf('\n') + 1) };
}

function buildBundleCheck({ check, plan, apps }) {
  const files = { vulnerable: {}, clean: {} };
  const defects = [];
  const decoys = [];
  for (const app of apps) {
    const at = (f) => (app.dir ? `${app.dir}/${f}` : f);
    for (const twin of ['vulnerable', 'clean']) {
      files[twin][at('package.fixture.json')] = manifest(app.name, app.deps);
      for (const [f, v] of Object.entries({ ...(app.sources ?? {}), ...app.files })) files[twin][at(f)] = twinOf(v, twin);
    }
    for (const d of app.fileDecoys ?? []) decoys.push({ id: d.decoy, title: d.title, where: { ...d.where, file: at(d.where.file) } });
    for (const b of app.bundles) {
      const sources = [...new Set(b.pieces.filter((x) => x.src).map((x) => x.src))];
      for (const twin of ['vulnerable', 'clean']) {
        let code = '';
        const segments = [];
        for (const piece of b.pieces) {
          const start = code.length;
          if (piece.src) {
            const o = position(twinOf(app.sources[piece.src], twin), piece.at);
            segments.push({ column: start, source: sources.indexOf(piece.src), line: o.line, originalColumn: o.column });
          }
          code += piece.key ? piece.pre + twinOf(piece.key, twin) + piece.post : piece.code;
          if (twin !== 'vulnerable' || !(piece.planted || piece.decoy)) continue;
          const column = start + (piece.key ? piece.pre.length : piece.code.indexOf(piece.at)) + 1;
          const where = [{ file: at(b.path), line: 1, column }];
          if (piece.src && b.map) {
            const o = position(twinOf(app.sources[piece.src], twin), piece.at);
            where.push({ file: at(piece.src), line: o.line + 1, column: o.column + 1 });
          }
          if (piece.planted) defects.push({ id: piece.planted, check, title: piece.title, severity: 'error', where: where.length > 1 ? where : where[0] });
          else decoys.push({ id: piece.decoy, title: piece.title, where: where[0] });
        }
        const name = posix.basename(b.path);
        if (b.map) {
          let prev = { column: 0, source: 0, line: 0, originalColumn: 0 };
          const mappings = segments.map((g) => {
            const s = vlq(g.column - prev.column) + vlq(g.source - prev.source) + vlq(g.line - prev.line) + vlq(g.originalColumn - prev.originalColumn);
            prev = g;
            return s;
          }).join(',');
          const mapPath = `${b.path}.map`;
          const map = {
            version: 3,
            file: name,
            sources: sources.map((src) => posix.relative(posix.dirname(b.path), src)),
            ...(b.map.sourcesContent[twin] ? { sourcesContent: sources.map((src) => twinOf(app.sources[src], twin)) } : {}),
            names: [],
            mappings,
          };
          files[twin][at(mapPath)] = JSON.stringify(map) + '\n';
          code += `\n//# sourceMappingURL=${name}.map`;
          if (twin === 'vulnerable') defects.push({ id: b.map.planted, check: 'source-map-sources', title: b.map.title, severity: b.map.severity, where: { file: at(mapPath) } });
        }
        files[twin][at(b.path)] = code + '\n';
      }
    }
  }
  defects.sort((x, y) => x.id.localeCompare(y.id));
  return { files, defects, decoys };
}

// The checks with fixtures, in PLAN.md order. Each names the table that
// writes its pair.
export const CHECKS = [
  { check: 'secret-in-bundle', checks: ['secret-in-bundle', 'source-map-sources'], plan: 'k10', make: () => buildBundleCheck({ check: 'secret-in-bundle', apps: BUNDLE_APPS }) },
  { check: 'secret-public-prefix', checks: ['secret-public-prefix'], plan: 'k11', make: () => buildEnvCheck({ check: 'secret-public-prefix', apps: PUBLIC_PREFIX_APPS }) },
];

// The same in both twins, so they differ only in the planted lines.
const HEADER = `# KERCKHOFFS fixture. Local only, never deployed. Fake values only:\n# documented key prefixes followed by ${MARK}.`;
const varName = (line) => line.replace(/^#\s*/, '').split('=')[0];

// An env-file check's pair: { files: { vulnerable, clean }, defects, decoys }.
function buildEnvCheck({ check, apps }) {
  const files = { vulnerable: {}, clean: {} };
  const defects = [];
  const decoys = [];
  for (const app of apps) {
    const at = (f) => (app.dir ? `${app.dir}/${f}` : f);
    for (const twin of ['vulnerable', 'clean']) {
      if (app.manifest !== false) files[twin][at('package.fixture.json')] = manifest(app.name, app.deps);
      if (app.config) files[twin][at(app.config.file)] = app.config.text;
    }
    const lines = { vulnerable: HEADER.split('\n'), clean: HEADER.split('\n') };
    for (const row of app.rows) {
      const line = lines.vulnerable.length + 1;
      if (typeof row === 'string') { lines.vulnerable.push(row); lines.clean.push(row); continue; }
      if (row.planted) {
        lines.vulnerable.push(row.vulnerable);
        lines.clean.push(row.clean);
        defects.push({ id: row.planted, check, title: row.title, severity: row.severity, where: { file: at(app.env), line, symbol: varName(row.vulnerable) }, fixedInClean: `renamed to ${varName(row.clean)}, same line` });
      } else {
        lines.vulnerable.push(row.line);
        lines.clean.push(row.line);
        decoys.push({ id: row.decoy, title: row.title, where: { file: at(app.env), line } });
      }
    }
    for (const twin of ['vulnerable', 'clean']) files[twin][at(app.env)] = lines[twin].join('\n') + '\n';
  }
  return { files, defects, decoys };
}

// One check's pair: { files: { vulnerable, clean }, spec }.
function buildCheck(c) {
  const { files, defects, decoys } = c.make();
  const spec = {
    note: `Generated by fixtures/make.js; edit the table there. The fixture pair for ${c.check} (${c.plan} in fixtures/PLAN.md), scanned with ${c.checks.join(' and ')} alone. A finding catches a defect when its check matches and its locations name the defect's file, line, column and symbol where given (every one, when the defect lists several), with the defect's severity. Decoys are in both twins; reporting one is a false positive. Paths are relative to each twin. Manifests are package.fixture.json here and are renamed to package.json in the copy under dist/ that the fixture test scans; JWT placeholders are replaced there with JWTs signed by make.js.`,
    check: c.check,
    checks: c.checks,
    plan: c.plan,
    planted: `fixtures/${c.check}/vulnerable`,
    clean: `fixtures/${c.check}/clean`,
    defects,
    decoys,
  };
  return { files, spec };
}

export const build = () => CHECKS.map((c) => ({ check: c.check, ...buildCheck(c) }));

function listFiles(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => relative(dir, join(e.parentPath ?? e.path, e.name)).split(sep).join('/'))
    .sort();
}

// What differs between the table and the files on disk, as sentences.
export function diff() {
  const out = [];
  for (const { check, files, spec } of build()) {
    for (const twin of ['vulnerable', 'clean']) {
      const dir = join(HERE, check, twin);
      const want = Object.keys(files[twin]).sort();
      const have = listFiles(dir);
      for (const f of have.filter((f) => !want.includes(f))) out.push(`fixtures/${check}/${twin}/${f} is not in the table`);
      for (const f of want) {
        const p = join(dir, f);
        if (!existsSync(p)) out.push(`fixtures/${check}/${twin}/${f} is missing`);
        else if (readFileSync(p, 'utf8') !== files[twin][f]) out.push(`fixtures/${check}/${twin}/${f} differs from the table`);
      }
    }
    const dj = join(HERE, check, 'defects.json');
    if (!existsSync(dj) || readFileSync(dj, 'utf8') !== JSON.stringify(spec, null, 2) + '\n') out.push(`fixtures/${check}/defects.json differs from the table`);
  }
  return out;
}

function writeAll() {
  const built = build();
  for (const { check, files, spec } of built) {
    for (const twin of ['vulnerable', 'clean']) {
      rmSync(join(HERE, check, twin), { recursive: true, force: true });
      for (const [f, text] of Object.entries(files[twin])) {
        const p = join(HERE, check, twin, f);
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, text);
      }
    }
    writeFileSync(join(HERE, check, 'defects.json'), JSON.stringify(spec, null, 2) + '\n');
  }
  return built;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--check')) {
    const d = diff();
    for (const s of d) console.error(s);
    process.exit(d.length ? 1 : 0);
  }
  for (const { check, spec } of writeAll()) console.log(`wrote fixtures/${check}/: ${spec.defects.length} planted, ${spec.decoys.length} decoys`);
}
