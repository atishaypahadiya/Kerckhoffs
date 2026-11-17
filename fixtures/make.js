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
import { join, dirname, relative, sep } from 'node:path';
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

// The checks with fixtures, in PLAN.md order. Each names the table that
// writes its pair.
export const CHECKS = [
  { check: 'secret-public-prefix', plan: 'k11', apps: PUBLIC_PREFIX_APPS },
];

// The same in both twins, so they differ only in the planted lines.
const HEADER = `# KERCKHOFFS fixture. Local only, never deployed. Fake values only:\n# documented key prefixes followed by ${MARK}.`;
const varName = (line) => line.replace(/^#\s*/, '').split('=')[0];

// One check's pair: { files: { vulnerable, clean }, spec }.
function buildCheck({ check, plan, apps }) {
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
  const spec = {
    note: `Generated by fixtures/make.js; edit the table there. The fixture pair for ${check} (${plan} in fixtures/PLAN.md), scanned with that check alone. A finding catches a defect when its check matches and one of its locations names the defect's file, line and symbol, with the defect's severity. Decoys are in both twins; reporting one is a false positive. Paths are relative to each twin. Manifests are package.fixture.json here and are renamed to package.json in the copy under dist/ that the fixture test scans.`,
    check,
    plan,
    planted: `fixtures/${check}/vulnerable`,
    clean: `fixtures/${check}/clean`,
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
