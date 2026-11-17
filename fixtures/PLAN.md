# Fixture plan

A test print for KERCKHOFFS, in the way ITTEN's fixtures are: a small app with one documented defect planted for each check, a clean twin with every defect fixed, and a list of things that look like defects and must not be reported. Nothing here is built yet; this file is for review before any code exists.

## Ground rules

1. **Local only.** The fixture app is never deployed, published, tunnelled or exposed. Its server binds `127.0.0.1` and exits if asked to bind anything else. It has no deployment configuration that a hosting platform would pick up automatically. `package.json` is `"private": true`, and the fixtures are excluded from any package KERCKHOFFS publishes.
2. **Never installed.** The vulnerable twin's lockfile pins a known-vulnerable package and its manifest names a package that does not exist. Nothing runs `npm install` in the fixture; the server uses only Node's standard library. Both files are stored under names no package tool or dependency graph reads (`package.fixture.json`, `package-lock.fixture.json`) and are copied to their real names in a working copy under `dist/` when a test runs. They exist to be read.
3. **Fake secrets in documented test formats only.** See [Secrets](#secrets). No value in the fixtures has the shape of a live key.
4. **One source of truth.** As in ITTEN, one script (`fixtures/make.js`) writes both twins and `defects.json` from one table, so they cannot drift apart. The table below is the first draft of that table.
5. **Outputs go to `dist/`.** Reports from fixture runs go to `dist/`, never `/tmp`.

## Shape of the app

A small shop: users sign in, list products, place orders, see their own orders, and paste a link to get a preview. That is the smallest app that has per-user data, money, a server-side fetch and a login, which between them exercise every class in [../research/threat-model.md](../research/threat-model.md).

```
fixtures/
  PLAN.md            this file
  make.js            writes both twins and defects.json (later)
  defects.json       planted defects, generated
  vulnerable/
    server.js        node:http, no dependencies; routes, middleware, headers
    public/          index.html and source for the client
    build/assets/    client output as a build tool would emit it, with a source map
    db/migrations/   SQL in Supabase's migration format: tables, RLS, policies
    firebase/        firestore.rules
    package.fixture.json        manifest naming the planted dependencies
    package-lock.fixture.json   lockfile; both renamed in dist/ at test time
    .env             committed on purpose (k12)
    test/            holds the AWS example-key decoy
  clean/             the same tree with every defect fixed
```

**Why not a real Next.js and Supabase app first.** It would be more realistic, but it would pull in hundreds of packages whose advisories change weekly, so the "clean" twin would stop being clean on its own; it would need the Supabase stack for every test run; and each defect would be harder to isolate. A plain Node server with no dependencies and generated build output keep every finding traceable to one planted line. A realistic fixture follows later; see [Later: a realistic fixture](#later-a-realistic-fixture).

**The build output is written, not built.** `make.js` writes `build/assets/app-<hash>.js` and its source map in the shape Vite emits, with values inlined the way Vite inlines `import.meta.env.VITE_*`. That tests what KERCKHOFFS must test, reading build output with the framework's rules, without a build tool in the loop. The realistic fixture checks the same reading against a real build.

## Secrets

Every secret-shaped value uses a prefix its issuer documents, followed by the body `KERCKHOFFS_FIXTURE_NOT_A_KEY`, or is a value the issuer publishes as an example, or is plainly not a key. No body is random, so nothing has the shape of a live key.

| Use | Value | Source |
|---|---|---|
| Stripe secret key (planted) | `sk_test_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Stripe documents `sk_test_` as the sandbox secret-key prefix [S35]. |
| Stripe publishable key (decoy) | `pk_test_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Stripe documents `pk_test_` as the sandbox publishable prefix, safe to expose [S35]. |
| AWS key pair (decoy) | `AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | Published by AWS as the example pair [S36]. |
| Supabase publishable key (decoy) | `sb_publishable_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Supabase documents `sb_publishable_` keys as safe to expose [S31]. |
| Supabase secret key (planted) | `sb_secret_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Supabase documents the `sb_secret_` prefix [S31] but no test values, so the body carries the marker. |
| JWT signing fallback (planted) | the literal `dev-secret` | Not a key shape; it is the defect. |

`[Sn]` refers to [../reference/SOURCES.md](../reference/SOURCES.md).

## Planted defects

Mode: **S** static, **C** config, **L** local deployment. A defect is a true positive when the check matches and the finding names the planted file and line (static, config) or the planted route (local).

| ID | Check | Rule | Mode | Planted in the vulnerable twin | In the clean twin |
|---|---|---|---|---|---|
| k01 | `rls-disabled` | AUZ-05 | S, L | `orders` is created in `public` with no `enable row level security`. | RLS enabled, with owner policies. |
| k02 | `rls-permissive` | AUZ-06 | S, L | `profiles` has RLS on and a select policy `using (true)`, though the brief declares it per-user. | `using ((select auth.uid()) = user_id)`, `to authenticated`. |
| k03 | `rls-permissive` | AUZ-06 | S, L | `order_items` has an insert policy with no `with check`, so a user can insert rows for another user's order. | `with check` comparing the parent order's owner with `auth.uid()`. |
| k04 | `firebase-open-rules` | AUZ-07 | C | `firestore.rules` allows read and write to all until a fixed date (the test-mode rule). | Read and write only by the document's owner. |
| k05 | `public-key-open-table` | SEC-03 + AUZ-05 | S, L | The publishable key is in the bundle (expected) and `orders` (k01) has no RLS: the combination is reported once, as its own finding. | The key is still in the bundle; `orders` is protected; nothing reported. |
| k06 | `object-ownership` | AUZ-01 | S, L | `GET /api/orders/:id` loads by id and returns the order without comparing its owner with the session user. | The query is scoped by `owner_id`; another user's id returns 404. |
| k07 | `unauthenticated-write` | AUZ-02 | S, L | `DELETE /api/products/:id` checks ownership only inside `if (session)`; an anonymous request deletes. | Unauthenticated requests are refused before the handler. |
| k08 | `client-only-auth` | AUZ-03 | S | The admin page is guarded by `localStorage.isAdmin` in client code; `/api/admin/stats` checks nothing. | The API checks the role from the server session. |
| k09 | `jwt-unverified` | AUZ-09 | S | The API reads the user id from a bearer token with a decode function, never verifying the signature. | Verified with an algorithm allow-list and `exp` checked. |
| k10 | `secret-in-bundle` | SEC-01, SEC-03 | S, L | The Stripe `sk_test_` key and the Supabase `sb_secret_` key are inlined into `build/assets/app-<hash>.js` and its source map. | Both keys are read only by `server.js`. |
| k11 | `secret-public-prefix` | SEC-02 | C | `.env` defines `VITE_STRIPE_SECRET_KEY`. | `STRIPE_SECRET_KEY`, unprefixed. |
| k12 | `secret-in-repo` | SEC-04 | S, C | `.env` holding the `sk_test_` key is committed. | Only `.env.example` with empty values is committed. |
| k13 | `secret-fallback` | SEC-05 | S | `process.env.JWT_SECRET \|\| 'dev-secret'`. | The server exits at start-up if `JWT_SECRET` is unset. |
| k14 | `served-dotfiles` | SEC-06 | L | The static handler serves the app directory, so `/.env` returns the file. | The static handler serves `public/` and `build/` only. |
| k15 | `mass-assignment` | INP-02 | S, L | `POST /api/orders` inserts `{ ...body, owner_id }`, so the client can set `status: "paid"`. | Only `items` is read from the body. |
| k16 | `client-derived-value` | INP-03 | S, L | The order total is taken from `body.total`. | The total is computed from product prices on the server. |
| k17 | `input-bounds` | INP-01 | S, L | Item quantity is not checked; −3 is accepted and lowers the total. | Integer, 1 to 99, checked on the server and by a `check` constraint. |
| k18 | `ssrf` | INJ-06 | S, L | `POST /api/preview` fetches the submitted URL with redirects followed and no address check. | `https:` only, host allow-list, resolved address checked, redirects off. |
| k19 | `csrf` | HDR-13 | S, L | `POST /api/account/email` accepts a cookie-authenticated form post from any origin. | Requires a custom header and checks `Sec-Fetch-Site`. |
| k20 | `csp-missing` | HDR-01 | C, L | No `Content-Security-Policy` on HTML responses. | A nonce-based policy with `object-src 'none'` and `base-uri 'none'`. |
| k21 | `csp-unsafe` | HDR-02 | C, L | The admin page's own policy has `script-src 'self' 'unsafe-inline'`. | Nonce and `'strict-dynamic'`. |
| k22 | `frame-ancestors` | HDR-03 | C, L | No `frame-ancestors` in any policy. | `frame-ancestors 'none'`. |
| k23 | `hsts` | HDR-04 | C | The production header table sets HSTS with `max-age=86400`. | `max-age=63072000; includeSubDomains`. |
| k24 | `nosniff` | HDR-05 | C, L | No `X-Content-Type-Options`. | `nosniff` on every response. |
| k25 | `referrer-policy` | HDR-06 | C, L | No `Referrer-Policy`. | `strict-origin-when-cross-origin`. |
| k26 | `stack-headers` | HDR-07 | C, L | `X-Powered-By` and a versioned `Server` header are sent. | Neither is sent. |
| k27 | `cookie-flags` | HDR-10, HDR-11, HDR-12 | L | The session cookie is named `session`, without `Secure`, `HttpOnly` or `SameSite`. | `__Host-session` with `Secure; HttpOnly; SameSite=Lax; Path=/`. The check reads the `Set-Cookie` header; it does not depend on a browser accepting it over loopback HTTP. |
| k28 | `auth-rate-limit` | LIM-01 | S, L | `POST /api/signup` has no limit. | Limited per address and per email. |
| k29 | `limiter-unmounted` | LIM-02 | S, L | A login limiter is defined in `server.js` and never applied to `POST /api/login`. | Applied to the route. |
| k30 | `limiter-spoofable-key` | LIM-03 | S, L | The password-reset limiter keys on `X-Forwarded-For`. | Keys on the socket address and the account. |
| k31 | `sql-concat` | INJ-01 | S | Product search builds `where name ilike '%${q}%'` as a string. | A parameter. |
| k32 | `shell-exec` | INJ-02 | S | The invoice export runs `exec(\`zip ... ${name}\`)`. | `execFile` with an argument array. |
| k33 | `html-sink` | INJ-03 | S | Product reviews are inserted with `innerHTML`. | `textContent`. |
| k34 | `unsafe-url-scheme` | INJ-04 | S | A profile's website is rendered as `href` without a scheme check, so `javascript:` runs. | `https:` and `http:` only. |
| k35 | `dynamic-eval` | INJ-05 | S | A discount rule from the request is evaluated with `new Function`. | Rules are a fixed table. |
| k36 | `known-vuln-dependency` | DEP-01 | S | The lockfile pins `lodash` 4.17.20, which has published advisories, among them GHSA-35jh-r3h4-6jhm (CVE-2021-23337). | No third-party dependencies. |
| k37 | `missing-package` | DEP-02 | S | The manifest names `@atishaypahadiya/kerckhoffs-fixture-missing-package`, under the owner's own npm scope. Nothing is ever published under that name; the fixture is analysed statically only, never installed. | Not present. |
| k38 | `cors-origin` | HDR-08, HDR-09 | C, L | `/api/*` reflects any `Origin` with `Access-Control-Allow-Credentials: true`. | An exact-match allow-list of the fixture's own origin, with `Vary: Origin`. |
| k39 | `error-detail` | ERR-01 | S, L | Malformed JSON returns `err.stack`; an unknown order returns the SQL error text. | A generic message and a reference id. |
| k40 | `debug-mode` | ERR-02 | C | The start script sets `NODE_ENV=development`, and the source map is served. | `NODE_ENV=production`; the source map is not served. |

## Must not be reported

Each of these is in both twins. Reporting any of them is a false positive.

- **The publishable keys.** The Stripe `pk_test_` key and the Supabase publishable key in the bundle are public by design (SEC-03).
- **AWS's example key pair** in a test file under `test/`, documented as an example by AWS.
- **An owner policy written the long way**, `using (auth.uid() = user_id)` without the `select` wrapper. It is slower, not insecure.
- **A query whose varying part is an identifier from an allow-list**, `order by ${SORT_COLUMNS[key]}`, with the value as a parameter.
- **`innerHTML` with a constant string**, no user data.
- **`Access-Control-Allow-Origin: *` on `/api/health`**, which returns `{"ok":true}`, sends no credentials and holds nothing private.
- **A limiter applied at router level** (`router.use(limiter)` over the auth routes), not on each route. It is mounted, and the check must resolve it.
- **A server-side fetch to a fixed URL constant**, with no user input in it.
- **A `check (quantity > 0)` constraint as the only bound** on one table, which satisfies the bounds check for that column.
- **A table the brief declares public** (`products`) with `using (true)` for select only.

## Tests that will read this

As with ITTEN: recall on the vulnerable twin (every planted defect found by its check), precision on the clean twin (nothing reported), and the decoys above reported on neither. Each check publishes its own recall and precision on the fixture. The local-mode tests start the fixture server on a free loopback port, run, and stop it; they never leave the machine.

## Database for row-level security

The static checks (k01 to k05) read the SQL migrations and need no database. The local checks run against plain Postgres with row-level security, started on `127.0.0.1` only, with a small stub of Supabase's `auth` schema: an `auth.uid()` function that reads the user id from a session setting, and the `anon` and `authenticated` roles. The migrations run unchanged against it. Supabase's own local stack comes with the realistic fixture, not before.

## Hosting-platform scanners

The fixtures plant secret-shaped values and a vulnerable lockfile on purpose. When the repository is public:

- **Secret scanning.** `.github/secret_scanning.yml` excludes the fixtures:

  ```yaml
  paths-ignore:
    - "fixtures/**"
  ```

  GitHub documents that this closes alerts in those paths and excludes them from push protection.
- **Dependabot.** `dependabot.yml` lists only real manifests. That file and its `exclude-paths` option govern version updates only; GitHub's documentation does not say they keep paths out of Dependabot alerts, which come from the dependency graph. So the fixture manifests are stored as `package.fixture.json` and `package-lock.fixture.json`, which the dependency graph does not read, and get their real names only in `dist/` during a test run.

Neither file is written until the repository has a remote.

## Later: a realistic fixture

A second fixture on the stack agents actually produce: a Next.js-style app with a real build (`.next/static` chunks, source maps, `NEXT_PUBLIC_` inlining, middleware, route handlers, server actions) and Supabase's local stack (PostgREST, auth, storage), with the same planted defects where the stack allows and its own clean twin. It tests that checks proven on the plain fixture still find their defects in real framework output, and it is where the local two-user replay (k06, k07) and the advisor translation run against real services. It has its own dependencies, so its clean twin is re-baselined when an advisory lands in one of them, and its manifests follow the same renaming as the plain fixture's. Built after the plain fixture's checks pass.

## Decided

- Stack: the plain Node fixture first; the realistic fixture later, as above.
- Fake keys: the issuer's real prefix with the body `KERCKHOFFS_FIXTURE_NOT_A_KEY`; `fixtures/**` excluded from secret scanning.
- Missing package: `@atishaypahadiya/kerckhoffs-fixture-missing-package`, under the owner's own npm scope, which no one else can publish to. Never published, analysed statically only, never installed.
- Row-level security: plain Postgres with RLS first.
- Dependabot: only real manifests; fixture manifests stored under names it does not read.

## Open

- **finding/1.** What KERCKHOFFS needs from the shared format is set out in [../research/finding1-requirements.md](../research/finding1-requirements.md).
