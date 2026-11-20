# Changelog

## Unreleased

Changes that affect a baseline (a stored set of fingerprints, or a consumer of fixes) come first.

### Baseline-affecting

- **Security-header fingerprints changed.** `csp-missing`, `csp-unsafe`, `frame-ancestors`, `hsts`, `nosniff`, `referrer-policy` and `stack-headers` built their fingerprints from a file and line; they now use the file, the header rule's scope and an ordinal, so they stay put when a file is edited. A baseline recorded with the earlier fingerprints sees those findings as new once, and the old ones as gone.
- **Fix edits follow ITTEN's shared edit unit.** A new file's text is `content`, not `text`; a create over an existing file is refused; `line` and `column` are 1-based, `column` and `length` count UTF-16 code units, and paths are relative to the project root (docs/CONTRACT.md, Suggested fixes).
- **More files are read, so more may be found.** The route checks now read TypeScript and JSX (`.ts`, `.mts`, `.cts`, `.tsx`, `.jsx`) and Next.js App Router route handlers and server actions; a project using a framework whose routes are not read gets an info finding per route check (`Routes in <framework> are not read`). A baseline taken before sees these as new.

### Added

- `known-vuln-dependency` (k36): lockfiles checked against advisory files the owner's own tooling wrote (`npm audit --json`, `osv-scanner --format json`), named under `advisories` in `kerckhoffs.config.json`. Without one, an info finding says dependencies were not checked against advisories. KERCKHOFFS never fetches advisories. A project with a lockfile and no advisory file gains that info finding (it never fails a run).
- `kerckhoffs.config.json` accepts `advisories`.
- Live mode: `--live <url>` sends non-destructive requests to the owner's app on loopback (127.0.0.1, ::1 or localhost only; anything else refused with exit 2) and reports what it observes with `detection: ["live"]`, merged into the static finding on the same check and endpoint. The brief gains an optional `live` section (sign-in request, two test accounts named by environment variables, example bodies), and findings an optional `kerckhoffs.live` (the requests that show it). New check `served-dotfiles` (live only). docs/CONTRACT.md, Live mode.
- An unknown option is now bad usage (64).
- Next.js App Router: route handlers (`app/**/route.{js,ts}`), `middleware.{js,ts}` with its matcher, and server actions (`'use server'`) are read by the route checks; CONTRACT.md lists the frameworks read and not read.
- `unauthenticated-write` names the branch a request with no session skips, and, for a Next.js route handler, the middleware matcher that leaves it out.
- `csrf` reads Next.js cookie sessions (`cookies()`, next-auth, Clerk, Supabase SSR), counts `middleware.ts` that refuses cross-site requests as the forgery check, and leaves server actions to Next.js's own Origin check.
- `input-bounds` points at the check that tests a value without bounding it; `client-derived-value` locates the field it read; a body field bound through `Number()` or `String()` is followed (`lib/body.js`).
- `.jsx` and `.tsx` are read with JSX by `cookie-flags`, `injection`, `secret-in-url` and `mass-assignment`.
- `auth-rate-limit` treats a Next.js server action named for sign-in, sign-up, reset or a one-time code as an authentication route; limiter definitions may carry a TypeScript annotation.
- `error-detail` counts a server action's return in a catch block as a response (Next.js sends it to the browser) and reads through `(e as Error)` casts.
- `object-ownership` follows an id through `String()`, `Number()` and the like, and locates a destructured id at its declaration.
- Checks for every unblocked row in fixtures/PLAN.md: authorisation (k06–k09, k41, k42), secrets (k12, k13, k43, k44), input (k15–k17, k45), SSRF (k18), CSRF (k19), security headers (k20–k26), cookies (k27), rate limits (k28–k30, k46), injection (k31–k35), dependencies (k36, k37, k48, k49), CORS (k38), errors and logs (k39, k40, k47). The full list of check names is in docs/CONTRACT.md.

## 0.2.0 (2026-11-19)

## 0.1.0 (2026-11-18)
