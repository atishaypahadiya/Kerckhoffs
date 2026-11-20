# Sources

All sources were accessed on 17 November 2026. ASVS requirement text was read from the `v5.0.0_release` tag; the rows quoted here are unchanged on the repository's main branch as of 16 November 2026. CWE titles are from CWE List 5.0 (28 October 2026). The CWE REST API still reported content version 4.21 on the access date, so the version is taken from the published list, not the API.

## Standards and taxonomies

| ID | Source | Notes |
|---|---|---|
| S1 | OWASP. *OWASP Top 10:2025.* https://top10.owasp.org/2025/ ; source: https://github.com/OWASP/Top10/tree/master/2025/docs/en | The current edition; the repository marks it Final and the 2021 edition superseded. The exact date of the final release is not stated on an official page, so none is given here. Category pages follow `https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/`. CWE mappings are from each page's "Mapped CWEs" section. |
| S2 | OWASP. *Application Security Verification Standard 5.0.0.* https://asvs.owasp.org/ ; https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0/en | Stable release, 30 May 2025. 17 chapters (V1–V17). IDs `<chapter>.<section>.<requirement>`, cited in full as `v5.0.0-<id>`. |
| S3 | MITRE. *CWE List Version 5.0.* https://cwe.mitre.org/data/index.html ; entries at `https://cwe.mitre.org/data/definitions/<id>.html` | Released 28 October 2026. Mapping-use guidance (Allowed, Discouraged, Prohibited) per entry. |
| S4 | WHATWG. *Fetch Standard*, §3.3.5 CORS protocol and credentials, and the CORS check. https://fetch.spec.whatwg.org/#cors-protocol-and-credentials | Living Standard, updated 14 November 2026. With credentials, `Access-Control-Allow-Origin` cannot be `*`. |
| S5 | W3C. *Content Security Policy Level 3.* https://www.w3.org/TR/CSP3/ | Working Draft, 27 October 2026. Nonce and hash sources, `'strict-dynamic'`. |
| S6 | MDN. *Content-Security-Policy.* https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy | Browser support: Baseline, widely available. |

## OWASP Cheat Sheet Series

All at `https://cheatsheetseries.owasp.org/cheatsheets/<file>`.

| ID | Cheat sheet | File |
|---|---|---|
| S7 | Secrets Management | `Secrets_Management_Cheat_Sheet.html` |
| S8 | Authorization | `Authorization_Cheat_Sheet.html` |
| S9 | Insecure Direct Object Reference Prevention | `Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html` |
| S10 | SQL Injection Prevention | `SQL_Injection_Prevention_Cheat_Sheet.html` |
| S11 | Query Parameterization | `Query_Parameterization_Cheat_Sheet.html` |
| S12 | Cross Site Scripting Prevention | `Cross_Site_Scripting_Prevention_Cheat_Sheet.html` |
| S13 | DOM based XSS Prevention | `DOM_based_XSS_Prevention_Cheat_Sheet.html` |
| S14 | Content Security Policy | `Content_Security_Policy_Cheat_Sheet.html` |
| S15 | HTTP Headers | `HTTP_Headers_Cheat_Sheet.html` |
| S16 | HTTP Strict Transport Security | `HTTP_Strict_Transport_Security_Cheat_Sheet.html` |
| S17 | Error Handling | `Error_Handling_Cheat_Sheet.html` |
| S18 | Logging | `Logging_Cheat_Sheet.html` |
| S19 | Mass Assignment | `Mass_Assignment_Cheat_Sheet.html` |
| S20 | Input Validation | `Input_Validation_Cheat_Sheet.html` |
| S21 | Server Side Request Forgery Prevention | `Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html` |
| S22 | Vulnerable Dependency Management | `Vulnerable_Dependency_Management_Cheat_Sheet.html` |
| S23 | Session Management | `Session_Management_Cheat_Sheet.html` |
| S24 | JSON Web Token | `JSON_Web_Token_Cheat_Sheet.html` (the older `..._for_Java_...` address returns 404) |
| S25 | Denial of Service | `Denial_of_Service_Cheat_Sheet.html` |
| S26 | Cross-Site Request Forgery Prevention | `Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html` |
| S27 | Clickjacking Defense | `Clickjacking_Defense_Cheat_Sheet.html` |
| S28 | Authentication | `Authentication_Cheat_Sheet.html` |

## Platforms

| ID | Source | Notes |
|---|---|---|
| S29 | Vercel. *Next.js: Environment variables.* https://nextjs.org/docs/app/guides/environment-variables | `NEXT_PUBLIC_` values are inlined into JavaScript sent to the browser at build time. Page updated 25 August 2026. |
| S30 | Vite. *Env variables and modes.* https://vite.dev/guide/env-and-mode | `VITE_` values are exposed in client source; the prefix is configurable with `envPrefix`. |
| S31 | Supabase. *API keys.* https://supabase.com/docs/guides/api/api-keys | Publishable keys are safe to expose; secret and `service_role` keys bypass RLS and must never reach a browser. Legacy `anon` and `service_role` keys deprecated by the end of 2026. |
| S32 | Supabase. *Row Level Security.* https://supabase.com/docs/guides/database/postgres/row-level-security | "Enable RLS on every table in an exposed schema." Default grants on new `public` tables; owner policy with `auth.uid()`. |
| S33 | Supabase. *Database advisors.* https://supabase.com/docs/guides/database/database-advisors | Lints 0013 `rls_disabled_in_public`, 0024 `permissive_rls_policy`, 0015 `rls_references_user_metadata` and others. |
| S34 | Firebase. *Avoid insecure rules.* https://firebase.google.com/docs/rules/insecure-rules | Open rules: "NEVER use this ruleset in production"; content-owner-only examples. |
| S35 | Stripe. *API keys.* https://docs.stripe.com/keys | Sandbox keys start `pk_test_`, `rk_test_`, `sk_test_`; only publishable keys are safe to expose. |
| S36 | AWS. *Manage access keys for IAM users.* https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html | Documented example key pair `AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`. |
| S37 | Vite. *Shared options: envPrefix.* https://vite.dev/config/shared-options#envprefix | Type `string \| string[]`, default `VITE_`: "Env variables starting with `envPrefix` will be exposed to your client source code via import.meta.env." "Vite will throw an error when detecting `''`." |
| S38 | Create React App. *Adding custom environment variables.* https://create-react-app.dev/docs/adding-custom-environment-variables/ | "You must create custom environment variables beginning with `REACT_APP_`." "Environment variables are embedded into the build, meaning anyone can view them by inspecting your app's files." The project is marked deprecated. Last updated 29 May 2020. |
| S39 | Expo. *Environment variables in Expo.* https://docs.expo.dev/guides/environment-variables/ | `EXPO_PUBLIC_` variables "will be visible in plain-text in your compiled application"; "Do not store sensitive info, such as private keys, in `EXPO_PUBLIC_` variables." |
| S40 | Vue CLI. *Modes and environment variables.* https://cli.vuejs.org/guide/mode-and-env.html | "variables that start with `VUE_APP_` will be statically embedded into the client bundle". Vue CLI is in maintenance mode. |
| S41 | SvelteKit. *$env/static/public* (legacy). https://svelte.dev/docs/kit/$env-static-public | "This module was deprecated in SvelteKit 3 in favour of explicit environment variables." "It will be removed in SvelteKit 4." |
| S42 | SvelteKit 2 source, the module's documentation. https://github.com/sveltejs/kit/blob/version-2/packages/kit/src/types/synthetic/$env+static+public.md | Public variables are injected into the client bundle; only those with the prefix set by `config.kit.env.publicPrefix` (default `PUBLIC_`) are exposed. The current svelte.dev pages no longer describe the prefix. |
| S43 | Astro. *Using environment variables.* https://docs.astro.build/en/guides/environment-variables/ | "only environment variables prefixed with `PUBLIC_` are available in client-side code"; with `astro:env`, "Secret client variables are not supported". |
| S44 | Sentry. *Data Source Name (DSN).* https://docs.sentry.io/concepts/key-terms/dsn-explainer/ | "DSNs are safe to keep public because they only allow submission of new events and related event data". The example DSN `https://examplePublicKey@o0.ingest.sentry.io/0` is from https://docs.sentry.io/platforms/javascript/guides/node/configuration/integrations/. |
| S45 | Supabase. *CLI reference: supabase status.* https://supabase.com/docs/reference/cli/supabase-status | Example output publishes the local demo JWT secret and the `anon` and `service_role` keys signed with it (`iss` `supabase-demo`). Not used: they verify against every local Supabase stack and scanners flag them; the k10 fixture signs its own with a fixture-marked secret (fixtures/PLAN.md, Secrets). |
| S46 | Vite. *Build options.* https://vite.dev/config/build-options | `build.outDir`, "**Default:** `dist`"; `build.assetsDir`, default `assets`, relative to `outDir`; `build.sourcemap`, default `false`, with `true`, `'inline'` (a data URI) and `'hidden'` (no comment in the bundle). |
| S47 | Vite. *Server-side rendering.* https://vite.dev/guide/ssr | The guide's scripts build the client with `--outDir dist/client` and the server with `--outDir dist/server`, and "serve files from `dist/client`". Those names are the guide's example, not defaults. |
| S48 | Next.js. *assetPrefix.* https://nextjs.org/docs/app/api-reference/config/next-config-js/assetPrefix | "The only folder you need to host on your CDN is the contents of `.next/static/`, which should be uploaded as `_next/static/` … **Do not upload the rest of your `.next/` folder**, as you should not expose your server code and other configuration to the public." No page names `.next/server` itself. Page updated 25 August 2026. |
| S49 | Next.js. *Static exports.* https://nextjs.org/docs/app/guides/static-exports | "After running `next build`, Next.js will create an `out` folder with the HTML/CSS/JS assets for your application." Page updated 9 August 2026. |
| S50 | Create React App. *Creating a production build* and *Deployment.* https://create-react-app.dev/docs/production-build, https://create-react-app.dev/docs/deployment | "Inside the `build/static` directory will be your JavaScript and CSS files." "The `build` folder with static assets is the only output produced by Create React App." Source maps are on unless `GENERATE_SOURCEMAP=false` (from `react-scripts`' webpack config; the docs give only the switch). |
| S51 | Astro. *Configuration reference.* https://docs.astro.build/en/reference/configuration-reference/ | `outDir`, default `./dist`; `build.client`, default `./client/`, "the output directory of your client-side CSS and JavaScript when building a website with server-rendered pages"; `build.server`, default `./server/`, "the output directory of server JavaScript when building to SSR"; both relative to `outDir`. |
| S52 | SvelteKit. *Builder* (`getClientDirectory`, `getServerDirectory`), *adapter-node*, *adapter-static.* https://svelte.dev/docs/kit/@sveltejs-kit, https://svelte.dev/docs/kit/adapter-node, https://svelte.dev/docs/kit/adapter-static | The docs name a client and a server directory but not their paths; SvelteKit's source does: `${outDir}/output/client` and `${outDir}/output/server` (`packages/kit/src/core/adapt/builder.js`), and adapter-node's `${out}/client` and `${out}/server`, `out` defaulting to `build` (`packages/adapter-node/index.js`). adapter-static writes pages and client assets to `build`. |
| S53 | Ecma International. *ECMA-426: Source map format specification.* https://tc39.es/ecma426/ (1st edition, December 2024) | `sources`, `sourcesContent` ("the original source … used when the source cannot be hosted") and `mappings`: lines separated by `;`, segments by `,`, each of 1, 4 or 5 Base64 VLQ fields, all zero-based, the generated column relative within a line and the others across lines. |
| S54 | Next.js. *productionBrowserSourceMaps.* https://nextjs.org/docs/app/api-reference/config/next-config-js/productionBrowserSourceMaps | Browser source maps are off in production builds "to prevent you leaking your source on the client, unless you specifically opt-in"; when on, "Next.js will automatically serve these files". |
| S55 | PostgreSQL. *CREATE POLICY* (PostgreSQL 18). https://www.postgresql.org/docs/current/sql-createpolicy.html | "For policies that can have both `USING` and `WITH CHECK` expressions (`ALL` and `UPDATE`), if no `WITH CHECK` expression is defined, then the `USING` expression will be used both to determine which rows are visible … and which new rows will be allowed to be added." "An `INSERT` policy cannot have a `USING` expression." Permissive policies combine with OR, restrictive with AND; "If there are no `PERMISSIVE` policies, then access is denied." With RLS on and no applicable policy, "a "default deny" policy is assumed". |
| S56 | PostgreSQL source, `src/backend/rewrite/rowsecurity.c`, `add_with_check_options` (branch `REL_18_STABLE`). https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/rewrite/rowsecurity.c | A permissive policy's check is its `WITH CHECK`, else its `USING`; one with neither contributes nothing. "If there are no permissive_quals then we fall through and return a single 'false' WCO, preventing all new rows." So an `INSERT` policy with no `WITH CHECK` refuses every insert. |
| S57 | Supabase CLI. *supabase migration new* and *supabase db reset.* https://supabase.com/docs/reference/cli/supabase-migration-new | Migration files go in `supabase/migrations` "following the pattern `<timestamp>_<name>.sql`"; `db reset` "applies all local migrations found in `supabase/migrations`", and `supabase/seed.sql` "will be seeded after the migrations are run". The docs do not state the order. |
| S58 | Supabase CLI source, `apps/cli/src/command-internal/migration-list.ts` (branch `develop`, 17 November 2026). https://github.com/supabase/cli/blob/develop/apps/cli/src/command-internal/migration-list.ts | Local migrations are "sorted byte-wise over each name's UTF-8 encoding"; names must match `^([0-9]+)_(.*)\.sql$`, and others are skipped with a warning. |
| S59 | Supabase. *Supabase CLI config* (`config.toml`). https://supabase.com/docs/guides/local-development/cli/config | `api.schemas`: "Schemas to expose in your API"; "`public` and `storage` are always included"; default `["public", "storage", "graphql_public"]`. `auth.enable_signup`: "Allow/disallow new user signups to your project", default `true`. |
| S60 | Firebase. *Structuring Cloud Firestore Security Rules.* https://firebase.google.com/docs/firestore/security/rules-structure | When several `allow` expressions match a request, "the access is allowed if **any** of the conditions is `true`". "In version 2 of the security rules, recursive wildcards match zero or more path items"; "In version 1, recursive wildcards match one or more path items." "A `read` rule can be broken into `get` and `list`, while a `write` rule can be broken into `create`, `update`, and `delete`". |
| S61 | Firebase. *Security Rules language.* https://firebase.google.com/docs/rules/rules-language | "The total call stack depth is limited to 20." |
| S62 | Firebase. *Core syntax of the Realtime Database Security Rules language.* https://firebase.google.com/docs/database/security/core-syntax | "`.read` and `.write` rules work from top-down, with shallower rules overriding deeper rules"; deeper rules "cannot revoke a read or write privilege". |
| S63 | Firebase. *Manage and deploy Firebase Security Rules.* https://firebase.google.com/docs/rules/manage-deploy | `firebase deploy --only firestore:rules` deploys "rules for all databases configured in your firebase.json"; rules files are associated with databases in `firebase.json`. |
| S64 | Next.js. *Data Security* (guide). https://nextjs.org/docs/app/guides/data-security | "Behind the scenes, Server Actions use the `POST` method, and only this HTTP method is allowed to invoke them." "As an additional protection, Server Actions in Next.js also compare the Origin header to the Host header (or `X-Forwarded-Host`)." "If these don't match, the request will be aborted." "By default, when a Server Action is created and exported, it is reachable via a direct POST request, not just through your application's UI." "you should still treat Server Actions as reachable via direct POST requests and verify authentication and authorization inside each one." "A page-level authentication check does not extend to the Server Actions defined within it." |
| S65 | Next.js. *proxy.js* (file convention, formerly `middleware`). https://nextjs.org/docs/app/api-reference/file-conventions/proxy | "The `middleware` file convention is deprecated and has been renamed to `proxy`." Matcher objects: "`has` (optional): Specifies conditions based on the presence of specific request elements such as headers, query parameters, or cookies." "`missing` (optional): Focuses on conditions where certain request elements are absent, like missing headers or cookies." "The `matcher` values need to be constants so they can be statically analyzed at build-time. Dynamic values such as variables will be ignored." "Server Functions are not separate routes in this chain. They are handled as POST requests to the route where they are used" |
| S66 | Next.js. *route.js* (file convention). https://nextjs.org/docs/app/api-reference/file-conventions/route | "The following HTTP methods are supported: GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS." `params`: "a promise that resolves to an object containing the dynamic route parameters for the current route." |

## Research

Measured findings that set a rule's strength are cited from the evidence list in [../research/threat-model.md](../research/threat-model.md#sources) as `[E<n>]`.
