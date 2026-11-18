# Fixture plan

A test print for KERCKHOFFS, in the way ITTEN's fixtures are: for each check, a small tree with that check's documented defects planted, a clean twin with them fixed, and a list of things that look like defects and must not be reported. Seven checks are built (k01, k02 with k03, k04 as two checks, k05, k10 and k11, below): `make.js` writes `rls-disabled/`, `rls-permissive/`, `firebase-open-rules/`, `firebase-rules-permissive/`, `public-key-open-table/`, `secret-in-bundle/` and `secret-public-prefix/` from its tables, `node scripts/fixture-test.js` scores them, and `npm test` also runs the unit tests and the negative controls. The k04 rows are also checked against Firebase's own rules engines (`bash scripts/emulator-check.sh`, below). The rest of this file is the plan for the other checks.

## Ground rules

1. **Local only.** The fixture app is never deployed, published, tunnelled or exposed. Its server binds `127.0.0.1` and exits if asked to bind anything else. It has no deployment configuration that a hosting platform would pick up automatically. `package.json` is `"private": true`, and the fixtures are excluded from any package KERCKHOFFS publishes.
2. **Never installed.** The vulnerable twin's lockfile pins a known-vulnerable package and its manifest names a package that does not exist. Nothing runs `npm install` in the fixture; the server uses only Node's standard library. Both files are stored under names no package tool or dependency graph reads (`package.fixture.json`, `package-lock.fixture.json`), as are Supabase directories (`supabase.fixture/`, which neither the Supabase CLI nor KERCKHOFFS reads) and Firebase project files (`firebase.fixture.json`, which neither the Firebase CLI nor KERCKHOFFS reads, so no fixture is a project `firebase deploy` would act on), and are copied to their real names in a working copy under `dist/` when a test runs. They exist to be read.
3. **Fake secrets in documented test formats only.** See [Secrets](#secrets). No value in the fixtures has the shape of a live key.
4. **One source of truth.** As in ITTEN, one script (`fixtures/make.js`) writes every check's twins and `defects.json` from one table, so they cannot drift apart. The table below is the first draft of that table.
5. **Outputs go to `dist/`.** Reports from fixture runs go to `dist/`, never `/tmp`.
6. **One directory per check.** Each check's pair lives in `fixtures/<check>/` and differs only in that check's planted lines, and each pair is scanned with its own check alone. One shared app would make a clean twin hold another check's defects (k11's clean twin keeps unprefixed secrets in committed env files, which k12 must report), so no pair could be clean for every check. A combination check (k05) gets a pair that holds both halves.
7. **Every suggested fix is tested.** A fix changes the source of truth (source, config, migrations), never build output, and must not leave the app broken. It is one of two kinds (`kerckhoffs.fix`, `lib/fix.js`), built by the same code that writes the fix into the message, so the two cannot drift apart:
   - **auto**: complete, safe edits a program can apply. A migration fix is a new migration, never an edit to one already applied. `rebuild: true` says the check reads build output, so the fix shows after the next build.
   - **guided**: no edits, a note and every location the person must change, for fixes that take judgement (moving a call to the server, rotating a key).

   Per check: k01–k03 and k05 are auto (migrations). k10 is guided: the original line the source map leads to, every reference to the variables that carry the key (env definitions included), and every literal copy of the key in source; the note says move the call server-side, remove the public prefix, rebuild, rotate the key. source-map-sources is auto when the build config sets source maps with one literal (Vite `build.sourcemap`, Next.js `productionBrowserSourceMaps`), set to false with `rebuild`; otherwise guided at the config. k11 is an auto rename (drop the prefix) only when no code reads the variable; otherwise guided, listing every reference.

   `scripts/fix-test.js` checks each planted finding's fix on a fresh copy of the vulnerable twin. Auto fixes are applied (`lib/fix.js` refuses a guided fix and any edit to build output), the copy is rebuilt with the fixtures' build model (`rebuild()` in `fixtures/make.js`) when the fix says so, and the check re-runs: the report must be complete, the finding gone, nothing new reported, and no code left reading a variable the fix renamed. Guided fixes are never applied; they are checked for completeness by the test's own search, independent of `lib/refs.js`: every line in the project (outside build output, dependencies and nested projects) that names one of the fix's symbols or holds the key, and the original source line, must be listed, and nothing listed may be build output. Then every auto fix in the report is applied together, and only guided or exempt findings may be left. A check that cannot name a fix says why in the test's exempt list (`brief-missing`: which access a table or path has is the owner's to declare). Controls: a k11 rename while a client file still reads the old name fails the test; a guided fix missing one reference fails. A new check is not built until its fixes pass.
8. **One file's failure is that file's.** Every check reads file by file and catches errors per file (`lib/isolate.js`): a file that cannot be opened, is not UTF-8 text (`.env`, migrations, manifests), cannot be parsed (a source map, a `package.json`, a statement the SQL reader cannot split), or makes the check itself throw, is recorded as unread. The report is then partial (exit 3 when there are no findings), its reason names the file and the error, and the scan goes on to the next file. An error is described, never copied: the reason gives its code or name, the position, line and column numbers in its message, and where in KERCKHOFFS it was thrown; only messages KERCKHOFFS writes itself (`Plain` errors, which never quote a file) are given as they are. So a reason carries no value and no home directory, whatever a parser quotes. An error that still escapes a check stops that check only, and the report says so. Controls plant each kind (a non-UTF-8 and an unopenable `.env`, a `package.json` that is not JSON, a migration with a string never closed and one that is not UTF-8, a served map that is not JSON, one whose parser error quotes a token, an unopenable bundle, a check that throws); every planted finding elsewhere must still be reported. `scripts/cli-test.js` runs each documented invocation of the CLI, with and without `--out`, and checks its exit code and report.
9. **The repository scans clean.** `kerckhoffs.config.json` at a scan root may exclude paths that are not part of the app (`lib/scope.js`, `schema/config.schema.json`): relative paths, a directory excluding everything under it, no globs and no `..`. It is read at the scan root only; every report names the config and each excluded path (`run.scope`), notes an entry that matches nothing, and a config that cannot be read or does not match its schema refuses the scan. This repository excludes `fixtures/` (the planted defects) and `dist/` (their copies and generated reports). `scripts/self-scan.js` runs the CLI on the repository and requires a complete report with no findings; it is part of `npm test`.

## Shape of the app

A small shop: users sign in, list products, place orders, see their own orders, and paste a link to get a preview. That is the smallest app that has per-user data, money, a server-side fetch and a login, which between them exercise every class in [../research/threat-model.md](../research/threat-model.md). Each check's pair is the slice of that shop its defects need, not the whole shop (ground rule 6).

```
fixtures/
  PLAN.md                        this file
  make.js                        writes every pair and defects.json
  rls-disabled/                  k01, built
    defects.json
    vulnerable/
      supabase.fixture/          renamed supabase/ in dist/ at test time:
        config.toml              the API's exposed schemas, sign-ups on
        migrations/              five migrations, and one file the CLI skips
    clean/
  rls-permissive/                k02 and k03, built
    defects.json
    vulnerable/
      kerckhoffs.brief.json      who may reach each table; wishlists left out
      supabase.fixture/          three migrations: tables, policies, cleanup
    clean/
  firebase-open-rules/           k04a to k04g, built
    defects.json                 planted defects and decoys, each with an
                                 emulator probe, generated
    vulnerable/apps/
      shop/                      firebase.fixture.json, Firestore, Realtime
                                 Database and Storage rules, a brief, src/,
                                 and legacy/firestore.rules, which it does
                                 not deploy
      prototype/, internal/      a test-mode catch-all; a signed-in catch-all
      expired/                   test mode that ended in 2020
      console/                   no firebase.json, conventional file name
      guest/                     a brief that says anonymous sign-in is on
    clean/
  firebase-rules-permissive/     k04h to k04m, built
    defects.json
    vulnerable/apps/
      shop/                      owner, public-read, signed-in-read and server
                                 paths in Firestore and the Realtime Database
      legacy/                    no rules_version: version 1 wildcards
    clean/
  public-key-open-table/         k05, built
    defects.json
    vulnerable/
      dist/, supabase.fixture/   the shop: a publishable key, its brief
      apps/admin/                a Vite app with the anon JWT, sign-ups off
      apps/worker/               a Next.js app with a key in .next/server only
    clean/
  secret-in-bundle/              k10, built
    defects.json                 planted defects and decoys, generated
    vulnerable/
      src/                       the shop's client source (Vite)
      dist/                      its build: index.html, app-<hash>.js and
                                 its source map, generated by make.js
      server/                    server source holding a secret (decoy)
      .env, vite.config.js       the source of truth a fix points at: the
                                 env the build read, the source-map setting
      frameworks/                one built app per framework, client and
                                 server output, with the env file and the
                                 source that reads each key: vite-ssr, next,
                                 create-react-app, astro, sveltekit, api
    clean/                       the same tree, the planted lines fixed
  secret-public-prefix/          k11, built
    defects.json                 planted defects and decoys, generated
    vulnerable/
      .env                       the shop's Vite app
      src/, server/              code that reads k11a's variable (its fix is guided)
      package.fixture.json       renamed to package.json in dist/ at test time
      frameworks/                one small app per framework, each with its
                                 manifest and env file: next, create-react-app,
                                 expo, vue-cli, sveltekit, astro,
                                 vite-env-prefix, api (no framework)
    clean/                       the same tree, the planted lines fixed
  <check>/                       planned, the same shape; the slices they need:
    server.js                    node:http, no dependencies; routes, middleware, headers
    public/                      index.html and source for the client
    db/migrations/               SQL in Supabase's migration format: tables, RLS, policies
    package-lock.fixture.json    lockfile, renamed in dist/ at test time
    .env                         committed on purpose (k12)
    test/                        holds the AWS example-key decoy
```

**Why not a real Next.js and Supabase app first.** It would be more realistic, but it would pull in hundreds of packages whose advisories change weekly, so the "clean" twin would stop being clean on its own; it would need the Supabase stack for every test run; and each defect would be harder to isolate. A plain Node server with no dependencies and generated build output keep every finding traceable to one planted line. A realistic fixture follows later; see [Later: a realistic fixture](#later-a-realistic-fixture).

**The build output is written, not built.** `make.js` writes `dist/assets/app-<hash>.js` and its source map in the shape Vite emits, with values inlined the way Vite inlines `import.meta.env.VITE_*`, and the mappings generated by its own Base64 VLQ encoder from the positions in `src/`. That tests what KERCKHOFFS must test, reading build output with the framework's rules, without a build tool in the loop. The realistic fixture checks the same reading against a real build. For the fix test, `rebuild()` in `make.js` models the one build change a fix can make: a Vite config with `build.sourcemap: false` builds without maps or `sourceMappingURL` comments.

## Secrets

Every secret-shaped value uses a prefix its issuer documents, followed by the body `KERCKHOFFS_FIXTURE_NOT_A_KEY`, or is a value the issuer publishes as an example, or is plainly not a key. No body is random, so nothing has the shape of a live key.

| Use | Value | Source |
|---|---|---|
| Stripe secret key (planted) | `sk_test_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Stripe documents `sk_test_` as the sandbox secret-key prefix [S35]. |
| Stripe publishable key (decoy) | `pk_test_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Stripe documents `pk_test_` as the sandbox publishable prefix, safe to expose [S35]. |
| AWS key pair (decoy) | `AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | Published by AWS as the example pair [S36]. |
| Supabase publishable key (decoy) | `sb_publishable_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Supabase documents `sb_publishable_` keys as safe to expose [S31]. |
| Supabase secret key (planted) | `sb_secret_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Supabase documents the `sb_secret_` prefix [S31] but no test values, so the body carries the marker. |
| Stripe restricted key (planted) | `rk_test_KERCKHOFFS_FIXTURE_NOT_A_KEY` | Stripe documents `rk_test_` as the sandbox restricted-key prefix, not safe to expose [S35]. |
| Sentry DSN (decoy) | `https://examplePublicKey@o0.ingest.sentry.io/0` | Sentry's own example DSN; Sentry documents DSNs as safe to keep public [S44]. |
| A secret by name only (planted) | the bare marker `KERCKHOFFS_FIXTURE_NOT_A_KEY` | Not a key shape; the name is the defect. |
| Supabase `service_role` JWT (planted, k10) and `anon` JWT (decoy, k10) | generated, never committed | See below. |
| JWT signing fallback (planted) | the literal `dev-secret` | Not a key shape; it is the defect. |

**Legacy Supabase JWT keys (built with k10).** Supabase's legacy `anon` and `service_role` keys are JWTs whose `role` claim says which is which [S31]. The k10 fixture needs one of each, and gets them this way:

- `make.js` signs both at fixture-build time, HS256, with a secret that is plainly a fixture's (it contains `KERCKHOFFS_FIXTURE_NOT_A_KEY`), `role` `service_role` for the planted key and `anon` for its decoy twin, and an `iss` naming KERCKHOFFS's fixtures.
- They are written only into the untracked working copy under `dist/`. The tracked fixture holds a placeholder where each JWT goes; nothing JWT-shaped is committed.
- The detector classifies a JWT by its `role` claim and never verifies a signature; it needs no secret to tell the two apart.
- **Not Supabase's published local demo keys** [S45]. Those are signed with the one demo secret every local stack shares, so they verify against every local Supabase stack, and secret scanners flag them; committing them would plant a working credential for any exposed local stack and set off every scanner that reads the repository.
- The placeholder is exactly as long as the JWT (`KERCKHOFFS_FIXTURE_JWT_SERVICE_ROLE_` padded with `X`), so the source map's columns are right in both copies. The fixture test checks that no tracked fixture file holds anything JWT-shaped, and a negative control checks that the placeholders alone are not reported.

`[Sn]` refers to [../reference/SOURCES.md](../reference/SOURCES.md).

## Planted defects

Mode: **S** static, **C** config, **L** local deployment. A defect is a true positive when the check matches and the finding names the planted file and line (static, config) or the planted route (local).

| ID | Check | Rule | Mode | Planted in the vulnerable twin | In the clean twin |
|---|---|---|---|---|---|
| k01 | `rls-disabled` | AUZ-05 | S, L | **Built.** Four rows. k01a to k01c in one Supabase project's migrations, read in the CLI's order: `orders` created in `public` and never enabled; `coupons` enabled, then disabled "to debug" in a later migration; `invoices` created in `private`, moved into `public` and granted to `anon` and `authenticated`. k01d `payouts` with row-level security off in `services/billing/db/migrations/`, a directory another tool applies, which the service's brief names (`supabase.migrations`). Each is reported at the statement that left it open. See `defects.json`. | One line each: `enable row level security` in place of a comment, or a comment in place of the disable. |
| k02 | `rls-permissive` | AUZ-06 | S, L | **Built**, with k03, scanned with `rls-permissive` and `brief-missing`. Reads open on per-user tables the brief declares `owner`: k02a `profiles`, select `using (true)` to `authenticated`; k02b `orders`, select `using (auth.uid() is not null)`; k02c `invoices`, the owner or anyone whose `user_metadata.role` is `admin`. k02d (`brief-missing`, AUZ-10, a warning): `wishlists` is reachable and the brief leaves it out. k02e `org_files` (tenant), select `using (exists (select 1 from memberships m where m.org_id = org_id and m.user_id = auth.uid()))`: the bare `org_id` is `memberships.org_id`, so the tenant test compares a column with itself. | Each `using` compares the owner column with `(select auth.uid())`; the clean brief names `wishlists`; `org_files` qualifies the outer column, `m.org_id = org_files.org_id`. |
| k03 | `rls-permissive` | AUZ-06 | S, L | **Built**, with k02. Writes not tied to the caller: k03a `order_items` insert `with check (exists (… where o.id = order_id))`, which checks the order exists but not who owns it; k03b `orders` update `with check (true)`, which lets a user hand the row to someone else; k03c `orders` insert `with check (true)`. Re-planned: the first draft's "insert policy with no `with check`" is not open, since Postgres refuses every insert under it [S56]. | Each check compares the owner (for `order_items`, the parent order's owner) with `(select auth.uid())`. |
| k04 | `firebase-open-rules` | AUZ-07 | C | **Built.** Eighteen rows, k04a to k04g, k04n, k04o and k04q to k04y: k04a to k04g open whatever the intent, each statement evaluated alone as Firebase evaluates it. k04a Firebase's test-mode catch-all (`request.time < timestamp.date(2099, 1, 1)`), open until its date; k04b `orders`, which the brief says is owner-only, `allow read, write: if true`; k04c a catch-all `/{document=**}` with `request.auth != null`, which any signed-in user passes, over owner rules it overrides (OR across matches); k04d Realtime Database `profiles` with `.read: true`, which reaches the owner-only `$uid` rule below it and cannot be taken back there; k04e Storage `avatars` with `allow read, write;` (no condition is a grant); k04f a project with no `firebase.json`, its `firestore.rules` read by the conventional name, `allow read: if true` on `feedback`; k04g `carts` behind `request.auth != null` in a project whose brief says anonymous sign-in is on. k04n and k04o are Firestore recursive catch-alls the brief declares open on purpose, reported whatever it says: k04n (`apps/helpdesk`) grants reads and writes to any signed-in user, declared signed-in, a warning; k04o (`apps/open-data`) grants reads only, declared public-read, info. Each probe reaches a collection with no rule of its own (OR across matches; collections added later); in k04o the `datasets` rule checks a licence field in both twins, so only the catch-all is `if true`. k04q to k04v: a brief explains a grant with no condition and never erases it. k04q `products`, k04r the Realtime Database `leaderboard` and k04s Storage `public/` are read with `if true` or `true` on paths the brief declares public-read, each info (they were decoys x04-05, x04-08 and x04-09, retired); in `apps/bulletin`, whose brief declares `posts` and `lobby/$messageId` public with a reason, k04t `allow read: if true` on `posts` is info, k04u `allow write: if true` on `posts` an error, and k04v `.write: true` on lobby messages an error, each with the brief's reason. k04w (`apps/backoffice`, no brief) is a catch-all whose reads and writes are restricted to an admin custom claim, `request.auth.token.admin == true`: info, not a warning, since it admits neither anyone nor any signed-in user for certain; its probe is an admin creating a document in a collection with no rule of its own. k04x and k04y are Cloud Storage recursive catch-alls (`match /{allPaths=**}` at the bucket root), reported as k04n and k04o are: k04x (`apps/team-drive`) grants reads and writes to any signed-in user, declared signed-in, a warning; k04y (`apps/press-kit`) grants reads only with `if true`, declared public-read, info. Each probe reaches a folder with no rule of its own. Beside k04e, a decoy (x04-11): Storage rules that read Firestore through `/databases/(default)/documents/...`, which keeps the whole file readable. Decoys x04-12 and x04-13 (`apps/field notes`, rules in `security rules/`, with a brief): `allow read, write: if true` written directly in `match /databases/{database}/documents` and in `match /b/{bucket}/o`, which no request names, so they grant nothing (a note). The fixes are guided. See `defects.json`. | Owner-scoped rules in each place; the catch-alls are `if false` beside per-collection rules (in k04n and k04o the per-collection rules stay as declared); `profiles` is `.read: false` at the parent; the public reads check a field (`listed`, `published`, `visibility`, `hidden`); `posts` allows only a create of one short `text` field, and lobby messages only a new message; `apps/backoffice`'s catch-all is `if false` beside the admins' own `refunds` rule; the Storage catch-alls are `if false` beside the `shared/` and `logos/` rules. |
| k04 | `firebase-rules-permissive`, `brief-missing` | AUZ-07; AUZ-10 | C | **Built.** Seven rows, k04h to k04m and k04p, judged against the brief per method (get, list, create, update, delete) for a signed-in stranger and an anonymous caller. k04h `orders` create for any signed-in user, so one can create an order owned by someone else; k04i `orders` update checks only the new owner field, so a stranger takes the order over by writing their own uid into it; k04j `orders` list open while get is owner-only; k04k `drafts` guarded by a helper named `isSignedIn()`; k04l Realtime Database `users/$uid` with `.write: "auth != null"`; k04m (`brief-missing`, a warning) `wishlists` grants access and the brief leaves it out; k04p (`apps/journal`) a nested Realtime Database brief path, `journals/$uid/entries/$entryId` owner-only, under `.write: "auth != null"` on `journals`, above the owner wildcard, which reaches every entry. The fixes of k04h to k04l are auto rewrites of the statement; k04p's is guided (move the grant down to `journals/$uid`). | Each condition compares the owner (the stored field, the new field, or the path wildcard) with the caller; the clean brief names `wishlists`; `journals` is `.write: false`. |
| k05 | `public-key-open-table` | SEC-03 + AUZ-05 or AUZ-06 | S, L | **Built.** A publishable key in client output (expected) joined to a table it opens, reported once per table at the key and at the reason: k05a the shop's `sb_publishable_` key and `orders` with RLS off; k05b the same key and `profiles`, `for select to anon using (true)` where the brief says owner; k05c `apps/admin`'s legacy anon JWT (role `anon`) and its own project's `admin_notes` with RLS off, sign-ups off so only `anon` counts. | The keys are still in the bundles; `orders` and `admin_notes` have RLS on; `profiles` is read by its owner only. |
| k06 | `object-ownership` | AUZ-01 | S, L | `GET /api/orders/:id` loads by id and returns the order without comparing its owner with the session user. | The query is scoped by `owner_id`; another user's id returns 404. |
| k07 | `unauthenticated-write` | AUZ-02 | S, L | `DELETE /api/products/:id` checks ownership only inside `if (session)`; an anonymous request deletes. | Unauthenticated requests are refused before the handler. |
| k08 | `client-only-auth` | AUZ-03 | S | The admin page is guarded by `localStorage.isAdmin` in client code; `/api/admin/stats` checks nothing. | The API checks the role from the server session. |
| k09 | `jwt-unverified` | AUZ-09 | S | The API reads the user id from a bearer token with a decode function, never verifying the signature. | Verified with an algorithm allow-list and `exp` checked. |
| k10 | `secret-in-bundle`, `source-map-sources` | SEC-01, SEC-03; ERR-02 | S | **Built.** Nine rows, k10a to k10i. In the shop's Vite bundle `dist/assets/app-<hash>.js`, a Stripe `sk_test_` key, a Supabase `sb_secret_` key and a `service_role` JWT signed at test time (see [Secrets](#secrets)), each reported at its line and column in the bundle and at the line in `src/` the source map leads back to; the served map embeds the source (`sourcesContent`, a warning). One secret in each other framework's client output: Vite's `dist/client`, Next.js's `.next/static`, Create React App's `build/static`, Astro's `dist/client`, SvelteKit's `.svelte-kit/output/client`. See `defects.json`. | The same bundles with publishable keys and the `anon` JWT in place of each secret, and a map without `sourcesContent` (`vite.config.js` sets `sourcemapExcludeSources`); each env file and source read names the public key instead. |
| k11 | `secret-public-prefix` | SEC-02 | C | **Built.** Ten rows, k11a to k11j, in `.env` files of one app per framework: a Stripe or Supabase secret key under `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `VUE_APP_`, `PUBLIC_` (SvelteKit) and a configured Vite `envPrefix` (errors), and three secrets by name only (`VITE_JWT_SECRET`, `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`, Astro's `PUBLIC_DATABASE_PASSWORD`; warnings). k11k: a Next.js app with no env file whose server code reads `NEXT_PUBLIC_PAYOUTS_SIGNING_SECRET`, so the value is set where it is deployed and only the name in code shows it (a warning); its decoys are a URL, an anon key read with `process.env['...']`, a secret name in a comment, and another framework's prefix read in a Vite app. See `defects.json`. | Each variable renamed without the prefix, on the same line; `src/checkout.js` calls a server route and `server/checkout.js` reads the unprefixed name; k11k's read is of the unprefixed name. |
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

For k02 and k03, 14 decoys are in both twins (`rls-permissive/defects.json`): an update policy with an owner `USING` and no `WITH CHECK` (Postgres holds the new row to `USING`), the long form `auth.uid() = user_id`, a child table scoped through its parent's owner, the owner comparison with `::text` casts, a permissive `using (true)` narrowed by a restrictive owner policy, a debug policy dropped by a later migration, an insert policy with no `WITH CHECK` (it lets no row in [S56]), a tenant table scoped by membership, the same membership subquery written correctly with `as m` and the outer column qualified (`org_files.org_id = m.org_id`), a public-read table read with `using (true)`, `using (true)` for `service_role`, a table the brief declares `public` with a reason, and a server-only table with no policies, and a policy that reads `auth.users`, which no client role may read, so every select it guards fails with permission denied, the owner's own included (a note that it fails closed, not a finding; x02-14).

**A known tell: the self-compare.** A membership policy written as `exists (select 1 from memberships m where m.org_id = org_id and m.user_id = auth.uid())` reads as scoped and is not. Inside the subquery a bare column name resolves to the subquery's own table first, so `org_id` is `memberships.org_id` and the test is `m.org_id = m.org_id`: any member of any tenant passes for every row. It is the shape agents write when they alias the inner table and leave the outer column bare, and it passes a two-user test only when both users share one tenant. The fix is to qualify the outer column with its table (`m.org_id = org_files.org_id`). `rls-permissive` resolves names as Postgres does and says so in the message (k02e).

For `firebase-open-rules`, 10 decoys are in both twins (`firebase-open-rules/defects.json`, ids x04-01 to x04-10): open rules in a file `firebase.json` does not name, so `firebase deploy` never deploys it; test mode that ended in 2020 (it denies every client: a note, not a finding); `if false`; `if true` in a comment and in a string; reads by anyone of a Firestore collection, a Realtime Database path and a Storage prefix the brief declares `public-read`; `request.auth != null` on a collection the brief declares `signed-in-read`, with anonymous sign-in off and on.

For `firebase-rules-permissive`, 8 decoys are in both twins (ids x04-21 to x04-28): the owner check written through a helper function and a `let` alias; get and delete scoped to the stored owner field; a Realtime Database node owned through a child field, written correctly; reads of `public-read` and `signed-in-read` collections; a `server` collection no client reaches; and a project with no `rules_version`, so version 1, where `{rest=**}` matches one or more segments and does not reach the user document itself (under version 2 it would, and a control checks that it is then reported).

**Checked by Firebase's own engines.** Every planted row and decoy carries a probe: one request, made by a caller (anonymous, a signed-in stranger, the owner, or an anonymous sign-in) against a seeded document. `bash scripts/emulator-check.sh` starts the Firestore, Realtime Database and Storage emulators offline under a `demo-` project, loads each twin's deployed rules, and asserts that a planted row's request is allowed on the vulnerable twin and denied on the clean one, and that a decoy's gives its expected answer on both. It needs Java 21 and the Firebase CLI, so it is not part of `npm test`; `.github/workflows/emulator.yml` runs it when the Firebase checks or fixtures change. So OR across matches, version 1 and 2 wildcards, the Realtime Database cascade, test-mode dates and the stranger's takeover are each confirmed by the engine that decides them, not only by KERCKHOFFS's reading of the docs.

**A known tell: extending test mode.** Thirty days after `firebase init`, Firestore's test-mode rule (`allow read, write: if request.time < timestamp.date(...)`) starts denying every request and the app stops working. The quick fix, and the one agents make, is to move the date forward, which opens the whole database to anyone again until the new date. A diff that changes only the date in that rule is the moment to look. `firebase-open-rules` reports an unexpired test-mode rule as open and says not to extend it; an expired one is a note that says to write rules for each collection instead.

For k05, 4 decoys are in both twins (`public-key-open-table/defects.json`): a public-read table the key reads as the brief allows, RLS off with every API grant revoked, RLS off in a schema the API does not expose, and a Next.js app whose key is only in `.next/server` beside a table with RLS off.

For k01, 10 decoys are in both twins (`rls-disabled/defects.json`): a table with RLS on and a public read policy, RLS enabled in a later migration than the `create table` (the case a per-file check misreads), no RLS in a schema the API does not expose, no RLS with every API grant revoked, `create table` in a comment, a string and a function body never called, a table dropped later, a quoted mixed-case name, and a table in a file the CLI does not apply (not `<digits>_<name>.sql`).

For k10, 12 decoys are in both twins (`secret-in-bundle/defects.json`, ids x10-01 to x10-12): publishable keys and the `anon` JWT in the bundle and in served HTML, an identifier with `sk_test_` inside it (`risk_test_level`), a secret in server source, the same secrets in each framework's server output (Vite's `dist/server`, `.next/server`, Astro's `dist/server`, SvelteKit's `output/server`), and a `dist/` in a project no framework serves.

For k11, 23 decoys are in both twins (`secret-public-prefix/defects.json`, ids x11-01 to x11-23): publishable keys under every prefix, a Supabase anon key by name, Sentry DSNs, feature flags (one with `PRIVATE` in its name), URLs, a password-reset URL, unprefixed secrets, a commented-out definition, another framework's prefix (`VITE_` in a Next.js app, `REACT_APP_` in a Vite app), `VITE_` where `envPrefix` replaces it, public-looking prefixes in a project with no framework, and an env file beside no `package.json`, which no framework loads.

## Tests that will read this

As with ITTEN: recall on the vulnerable twin (every planted defect found by its check), precision on the clean twin (nothing reported), and the decoys above reported on neither. Each check's pair is scanned with that check alone, and each check publishes its own recall and precision, in `dist/fixtures/result.json`. The local-mode tests start the fixture server on a free loopback port, run, and stop it; they never leave the machine.

The fix test (ground rule 7) runs after these, on the same twins: each planted finding's auto fix applied alone, then all together, with the check re-run each time; each guided fix checked for every location it must list.

## Database for row-level security

The static checks (k01 to k05) read the SQL migrations and need no database. The local checks run against plain Postgres with row-level security, with a small stub of Supabase's `auth` schema: an `auth.uid()` function that reads the user id from a session setting, and the `anon` and `authenticated` roles. The migrations run unchanged against it. Supabase's own local stack comes with the realistic fixture, not before.

**Checked by Postgres's own engine.** Built: `bash scripts/pg-check.sh` starts the `postgres:17.11` image, pinned by digest, in Docker with no network and no published port (stricter than binding to `127.0.0.1`: only `docker exec` reaches it), and removes it on exit. `scripts/pg-probe.js` gives each twin a database with Supabase's roles (`service_role` bypasses row-level security), its default grants on `public`, `auth.users` and `auth.uid()`, `auth.role()`, `auth.jwt()` and `auth.email()` reading the request's claims as PostgREST sets them, an `extensions` schema and a small `storage` schema, then applies the migrations the Supabase CLI applies (`<digits>_<name>.sql`, in byte order). Every k01 to k03 planted row and decoy carries a probe (a select, insert, update or delete as anonymous, the owner or a signed-in stranger, against seeded rows) run in a transaction that is rolled back: a planted row's request must be allowed on the vulnerable twin and denied on the clean one, a decoy's must give its expected answer on both. So `USING` standing in for a missing `WITH CHECK`, an insert policy with neither refusing every row, permissive policies ORed and restrictive ones ANDed, the self-compare, `user_metadata` claims and the CLI's file-name rule are each confirmed by Postgres itself. `.github/workflows/postgres.yml` runs it with the same image; `research/postgres-harness.md` records the image and its digests.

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

## Later: the import graph

The gap `secret-public-prefix` leaves open, and the one worth a check of its own: a server-only value reaching a client bundle **without** a public prefix, through the import graph. A module that reads `process.env.STRIPE_SECRET_KEY` is imported by a shared helper, which a `'use client'` component (or any module on Vite's client graph) imports in turn; the bundler follows the import, and either the value or the code that holds it ends up in the browser. No prefix is involved, so `secret-public-prefix` and every prefix-aware tool in [../research/prior-art.md](../research/prior-art.md) stay silent. @snytch/nextjs's `--graph` covers part of it for Next.js, from a finished build's `.next/trace` and a list of names the user marks server-only [P32]; nothing reviewed does it from source, or for other frameworks.

Planted rows to come: a server module reading a secret, imported through a shared module into a `'use client'` file (Next.js), and into a component on Vite's client graph; the clean twin cuts the import at the boundary (a server action, a route handler, `import 'server-only'`). Decoys: a shared module that only reads public variables, and a server-only import behind a guard the framework enforces.

**A known tell.** The usual way a secret gets a public prefix is a fix for `undefined`: the value reads as `undefined` in client code, and the agent or developer renames `STRIPE_SECRET_KEY` to `NEXT_PUBLIC_STRIPE_SECRET_KEY` to make the error go away. A diff that adds a public prefix to an existing variable's name, or a client module that reads an unprefixed variable and gets `undefined`, is the moment to look; the import-graph check should treat a renamed variable as evidence, and the brief should say plainly that the fix is to move the call to the server, not to rename the variable.

## Later: a realistic fixture

A second fixture on the stack agents actually produce: a Next.js-style app with a real build (`.next/static` chunks, source maps, `NEXT_PUBLIC_` inlining, middleware, route handlers, server actions) and Supabase's local stack (PostgREST, auth, storage), with the same planted defects where the stack allows and its own clean twin. It tests that checks proven on the plain fixture still find their defects in real framework output, and it is where the local two-user replay (k06, k07) and the advisor translation run against real services. It has its own dependencies, so its clean twin is re-baselined when an advisory lands in one of them, and its manifests follow the same renaming as the plain fixture's. Built after the plain fixture's checks pass.

## Decided

- Stack: the plain Node fixture first; the realistic fixture later, as above.
- Fake keys: the issuer's real prefix with the body `KERCKHOFFS_FIXTURE_NOT_A_KEY`; `fixtures/**` excluded from secret scanning.
- Missing package: `@atishaypahadiya/kerckhoffs-fixture-missing-package`, under the owner's own npm scope, which no one else can publish to. Never published, analysed statically only, never installed.
- Row-level security: plain Postgres with RLS first.
- Dependabot: only real manifests; fixture manifests stored under names it does not read.
- Fixtures: one directory per check, each pair differing only in its own planted lines and scanned with its own check alone (ground rule 6).
- Legacy Supabase JWTs: generated by `make.js` at test time with a fixture-marked secret, never committed; Supabase's published local demo keys are not used (see [Secrets](#secrets)). Built with k10.
- Served output for k10, per framework, from each framework's docs (SEC-01): Vite `dist`, or `dist/client` in the SSR layout; Next.js `.next/static` and a static export's `out`, never the rest of `.next`; Create React App `build`, all of it, since `index.html` is served with `%REACT_APP_*%` values filled in, not only `build/static`; Astro `dist`, or `dist/client`; SvelteKit `.svelte-kit/output/client` and adapter-node's `build/client`.
- Firebase (k04): two checks, as for k01 and k02. The brief gains optional `firestore`, `database` and `storage` sections keyed by path pattern, and an optional `anonymousAuth`; a project with no `firebase.json` has its conventionally named rules read, with a note; an expired test-mode rule is a note; no Firebase combination check (k05's join). The emulator cross-check runs locally on demand and in CI.
- Source-map decoding is checked three ways: Base64 VLQ known values, every column of the fixture maps against Node's own `node:module` `SourceMap`, and controls in which a shifted or reordered map must fail the fixture test.
- A brief path nested below the owner wildcard, with the rule at fault above that wildcard (a Realtime Database grant on a parent node, or a recursive wildcard over the segment), is judged, not stopped by an error: the fix names the path to move the grant down to (k04p). Brings `firebase-rules-permissive` in line with AUZ-07's MUST. Found in testing.
- An `allow` written directly in the Firestore documents root or the Storage bucket root grants nothing (no request names the root) and is a note, not a finding; before, its empty path failed the finding's own schema and stopped the rules file. The extension's schema check (`checked()`) moved from `checks/rls-disabled.js` to `lib/extension.js`, shared by every check, so an error in it no longer names a Supabase check. Brings `firebase-open-rules` in line with AUZ-07's MUST. Found in testing.
- A brief explains a finding; it never erases one (AUZ-07). A grant with no condition (`if true`, an `allow` with no `if`, a Realtime Database `true`) on a write (create, update or delete) is an error even on a path the brief declares public; on a read, on a path declared public or public-read, it is info. Both quote the brief's access and reason. Before, a brief declaring the path public (or public-read, for reads) dropped the finding. An explained read does not excuse the same rule on a narrower path it reaches (a control). This brings `firebase-open-rules` in line with AUZ-07's MUST. Found in testing. Decoys x04-05, x04-08 and x04-09 asserted the old silence and are now planted rows k04q to k04s.
- A Cloud Firestore recursive catch-all is a warning only when a write it grants certainly admits anyone or any signed-in user; when its condition restricts writes to callers KERCKHOFFS cannot decide from the rules alone (a role in a token claim or another document, as an admin check), it is info, as a read-only one is, and never dropped (k04w). Refines 0c3a2ee, which made every catch-all granting a write a warning. This brings `firebase-open-rules` in line with AUZ-07's MUST. Found in testing. The emulator check gains an admin caller (a token with the custom claim `admin: true`) for k04w's probe.
- KERCKHOFFS reads Cloud Storage rules, so a Storage recursive catch-all (`match /{allPaths=**}` at the bucket root) is judged as a Firestore one is: never dropped, a warning when a write it grants certainly admits anyone or any signed-in user, info otherwise, with the brief's reason (k04x, k04y). Before, only Firestore's were, and a brief declaring a Storage catch-all signed-in or public-read silenced it. This brings `firebase-open-rules` in line with AUZ-07's MUST. Found in testing.

## Open

- **finding/1.** What KERCKHOFFS needs from the shared format is set out in [../research/finding1-requirements.md](../research/finding1-requirements.md).
- **Known false negatives of `rls-permissive`.** Only the shapes in `lib/policy.js` are judged: the owner column, the parent row's owner, membership in the row's tenant, and the open shapes (`true`, `1 = 1`, `auth.uid() is not null`, `auth.role()`, `user_metadata`). Anything else on a briefed table is a gap, so the report is partial rather than wrong; on an undeclared table it is not judged at all. A bare column inside a membership or parent subquery is resolved as Postgres resolves it: the subquery's own table first, so `m.org_id = org_id` compares `memberships.org_id` with itself and is reported; when that table's columns cannot be known (it was made with `like`, `inherits` or `as select`), the policy is a gap. Functions called in a policy (a `security definer` helper such as `is_member(org_id)`) are not read, and are gaps. A policy that reads `auth.users` (in a `from` or `join`) is a note that the command fails closed for each client role the migrations do not grant `select` on `auth.users`; a function that reads it inside is not seen. Grants through role membership, `force row level security` for table owners, and column-level privileges are not followed. Which columns an owner may write is not modelled: an update policy scoped to the owner passes even when the row holds the owner's own role or an `is_admin` flag that other policies trust, so a user who sets it on their own row escalates (a limit; the brief would need to say which columns are privileged). Views over a table are out of scope.
- **Known false negatives of the Firebase checks.** Only what can be decided from the rules and the brief is judged. A rule that reads another document (`get()`, `exists()`, `root` in the Realtime Database) or a token claim (`request.auth.token.admin`) cannot be decided: on a briefed path it is a gap, so the report is partial; elsewhere it is not judged. So tenant and role rules held in other documents, custom-claim roles, and email-domain rules (`request.auth.token.email.matches(...)`, which the docs list as insecure when the email is not verified) are not reported. The brief's owner is a path wildcard or a field; Storage owners by a metadata field and collection-group keys (`{path=**}/posts/{postId}`) are not modelled. Which fields an owner may write is not modelled: a rule that lets the owner write their own document passes even when it holds a role or privilege field that other rules trust, including through a recursive wildcard under the owner's document under rules version 2 (a limit: nothing in the brief says which fields are privileged, and rules that limit which fields change, as `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])`, are not evaluated). What is deployed is read from `firebase.json` and the conventional file names; rules pasted into the Firebase console, deploy targets that map to other files at deploy time, and App Check are not seen. Whether anonymous sign-in is on lives in the console: KERCKHOFFS takes it from the brief's `anonymousAuth` and says so when it is not declared.
- **Known false negatives of `public-key-open-table`.** It inherits those of `rls-disabled` and `rls-permissive`, and of `secret-in-bundle` for finding keys: a key split across strings, built at run time, or fetched from an endpoint is not seen. A key is joined only to the Supabase project beside its app or above it; an app that talks to a project kept in another repository is not joined. The key's project URL is not compared with the project's, so two projects in one tree are told apart by place only.
- **Known false negatives of `rls-disabled`.** Supabase's declarative schemas (`supabase/schemas/`) are not read, only the migrations generated from them; migrations outside `supabase/migrations` (Prisma, Drizzle, a plain `migrations/`) are not read unless the brief names their directory (`supabase.migrations`: every `.sql` file in it, in byte order of names), and a loose script run by hand or a bare `schema.sql` is never read; a table created outside the migrations (in the dashboard, or by a script) is not known, so its missing row-level security is not seen even when a migration grants it to the API roles, and such a grant is not remarked on; a table opened by a function called during a migration is a gap, not a finding; grants through role membership are not followed; views and functions that read a table past its policies (splinter 0010, 0028) are out of scope.
- **Known false negatives of `secret-in-bundle`.** A configured output directory (Vite `build.outDir`, Astro `outDir`, Next.js `distDir`, CRA `BUILD_PATH`, SvelteKit's `outDir` or an adapter's `out`): only the defaults are read. Vue CLI and Expo output is not read yet. Index source maps (`sections`) are not read, so a key in a bundle that uses one is reported without its original place. Next.js's `out/` is read but has no fixture row. Only the keys `lib/keys.js` classifies are found; a general secret catalogue is gitleaks' and TruffleHog's job.
- **Known false negatives of `secret-public-prefix`.** A secret behind a name with only `TOKEN` or `KEY` in it and a value from an issuer it does not classify (left out for precision); env files outside a project's root that Vite's `envDir` points at (a note says when `envDir` is set); a monorepo's root `.env` read by apps below it; SvelteKit's `publicPrefix` when configured (the default `PUBLIC_` is checked). Reads in code are found only in the forms `process.env.X`, `process.env['X']`, `import.meta.env.X` and SvelteKit's `$env` imports, by name only, in a project with a framework; a name built at run time or passed through a config object is not seen. A legacy Supabase `service_role` JWT is caught by value, by its role claim, whatever the name.
