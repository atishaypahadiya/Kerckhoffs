# KERCKHOFFS contract

What a caller can rely on when running KERCKHOFFS, version 0.2.0. Everything here is exercised by `npm test` (`scripts/cli-test.js` for the invocation and exit codes).

## Invocation

```
node bin/kerckhoffs.js <dir> [--out <file>]
node bin/kerckhoffs.js --version
```

- Node.js 22 or later. No dependencies: nothing to install.
- `<dir>`: the directory to scan, the owner's own code. `--out` may come before or after it.
- `--out <file>`: where to write the report. Without it the report goes to `dist/reports/<basename of dir>/report.json` inside the KERCKHOFFS checkout, not the working directory.
- `--version`: prints `kerckhoffs <version> <commit SHA>` and exits 0. The SHA is the full 40 characters of the checkout's HEAD, followed by ` (uncommitted changes)` when tracked files differ from it, or `commit unknown` outside a git checkout. `--version` with anything else is bad usage.
- Any other form (no directory, `--out` without a file) prints the usage line to stderr and exits 64, writing nothing.

## Inputs

- **A directory, and nothing else.** KERCKHOFFS reads code and build output only. It needs no URL, no test logins, no seed data or seed size, no credentials and no environment variables.
- **Optional, inside the directory:**
  - `kerckhoffs.config.json`: paths to leave out of the scan (`{ "exclude": ["fixtures/", "dist/"] }`, relative to `<dir>`), and advisory files to check the lockfiles against (`"advisories": ["audit.json"]`: the JSON of `npm audit --json` or `osv-scanner --format json`, written by the owner's own tooling; an npm audit file speaks for the lockfiles beside it, an osv-scanner file for the lockfile it names). `schema/config.schema.json`. If the config can't be read, the scan is refused; if an advisory file it names can't be read, the scan is partial. Without advisory files, an info finding says dependencies were not checked against advisories.
  - `kerckhoffs.brief.json`: who may reach each Supabase table, Supabase Storage bucket and Firebase path, whether Firebase anonymous sign-in is on, and where Supabase migrations are when they are not in `supabase/migrations` (`schema/brief.schema.json`). An entry declares one access, or reads and writes separately (`{ "read": { "access": "public", ... }, "write": { "access": "owner", ... } }`), each judged for its own commands; `public-read` is read public, write server. `server` means no client can ever access this: not anonymous callers, not signed-in users, not an admin or staff role, which are clients too; only the server, with the secret key or the Admin SDK. If unsure, leave a table undeclared (a `brief-missing` warning) rather than guess `server`: a policy that admits clients on a server table or write half, under a condition KERCKHOFFS cannot evaluate, is a warning that the brief or the policy is wrong. An owner or tenant entry, or read half, may add `publicWhen` (`{ "column": "is_public", "equals": true }`, or `field` for a Cloud Firestore document): those rows or documents are public to read, never to write. Supabase Storage buckets go under `supabase.buckets`, keyed by bucket id: owner by a folder of the path (`"folder": 1`) or by `owner_id`, `public-read`, `public`, `server`, or halves; findings about one name it in `kerckhoffs.bucket`, with `table` `storage.objects`. Table and column names are written as Postgres stores them: an unquoted name in lower case, a quoted one with its case (`public.Post`, `authorId` for Prisma's `"Post"` and `"authorId"`), and compared exactly. Beside a project or in a directory above it. Without a brief, only what is open whatever the intent is judged, and each table or path the client can reach gets a `brief-missing` warning.
- **What it reads:**
  - Supabase migrations and `config.toml`;
  - `firebase.json` and the rules files it deploys;
  - `.env` files at a project's root beside its `package.json`;
  - `package.json` and Vite config, to tell which environment-variable prefixes a framework exposes;
  - source code, for reads of those variables;
  - built output (`dist/`, `build/`, `.next/` and the like) and its source maps.
  - Symlinks below `<dir>` are never followed.
- **Not run.** No code in `<dir>` is executed, imported or built.

## Output

**The report file:** one JSON document, `report/1`, with every finding a `finding/1`. Both are pinned to ITTEN's schemas at release `v0.3.5` (`core/schema/`, with SHA-256 sums in `core/schema/README.md`). Each report is validated before it is written.

- `schema` `"report/1"`, `specialist` `"kerckhoffs"`, `version`, `status`, `reason` (when not complete), `subject` (the directory, relative to the working directory, never an absolute path), `started` (UTC, to the second), `findings`.
- `status`:
  - `complete`: every check read everything in scope.
  - `partial`: something could not be read. `reason` names each file and why. Findings may still be present.
  - `refused`: nothing was judged (`<dir>` is not a readable directory, or the config is unreadable). `findings` is empty.
- `kerckhoffs`: the run's own data, not part of the shared contract. It holds the scope (config, excluded paths) and, per check, what was read and its notes. Notes are things that are not findings, such as a test-mode rule whose date has passed, or a policy that reads `auth.users` and so fails closed.

**Each finding:** `finding/1` fields, plus KERCKHOFFS's own fields under `kerckhoffs` (`schema/finding-kerckhoffs.schema.json`).

- `check`: one of `rls-disabled`, `rls-permissive`, `brief-missing`, `public-key-open-table`, `firebase-open-rules`, `firebase-rules-permissive`, `secret-in-bundle`, `source-map-sources`, `secret-public-prefix`, `service-key-in-request`, `object-ownership`, `unauthenticated-write`, `client-only-auth`, `jwt-unverified`, `deny-by-default`, `secret-in-repo`, `secret-fallback`, `secret-in-url`, `mass-assignment`, `client-derived-value`, `input-bounds`, `flow-order`, `ssrf`, `csrf`, `csp-missing`, `csp-unsafe`, `frame-ancestors`, `hsts`, `nosniff`, `referrer-policy`, `stack-headers`, `cookie-flags`, `auth-rate-limit`, `limiter-unmounted`, `limiter-spoofable-key`, `costly-unlimited`, `sql-concat`, `shell-exec`, `html-sink`, `unsafe-url-scheme`, `dynamic-eval`, `missing-package`, `lockfile-missing`, `sri-missing`, `cors-origin`, `error-detail`, `debug-mode`, `secret-in-log`, `live-key-in-tests`, `known-vuln-dependency`.
- `severity`: `error`, `warning` or `info`. Info is a Firestore or Storage recursive catch-all that grants only reads, or whose writes are restricted to a role (a token claim compared with a fixed value, or another document; an email-domain match is not a role and stays a warning); or a read with no condition (`if true`, `true`) on a Firebase path the brief declares public or public-read; both are reported whatever the brief declares, with its reason (AUZ-07). Info is also a Supabase policy condition KERCKHOFFS cannot evaluate (a function call, a subquery it does not know) on an owner or tenant table or bucket, which may scope it right: "can't verify", with the reason in `kerckhoffs.unverified` and a guided fix; the same on a server table or write half (including a `public-read` table's writes) is a warning instead, since any client admitted contradicts the brief. Either has the fingerprint an error on that table and command would have, and neither makes the run partial: the policy was read, only its meaning could not be decided. Info never fails a run (see Exit codes).
- `floor`: `security`.
- `detection`: `static` or `config`.
- `rules`: ids from `reference/`.
- `where`: file locations, and the table or path a finding is about.
- `fingerprint`: stable across runs of the same subject. Built only from what the subject declares (file paths, routes, table, path, variable and cookie names, rule scopes, ordinals of repeats), never from a value measured at run time, nor from a line number, which moves when the file is edited.
- `measured`: always `[]`.
- **No secret values.** A finding never contains a secret's value: a key is described by issuer, kind, prefix and length only, and a finding holding any value the check read is refused when it is built.

**Standard output:** one line per finding (severity, check, `file:line`, message), then a summary line with the status, the count and the report's path. Standard error carries only the usage line.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | complete, no errors or warnings (info findings may be present) |
| 1 | errors or warnings (whether or not the report is also partial) |
| 2 | refused |
| 3 | partial, no errors or warnings: something could not be read, so the silence vouches for nothing (info findings may be present) |

Info findings never fail a run: they are reported, in the report and on standard output, and never move the exit code. A run whose only findings are info exits 0 when complete and 3 when partial.
| 64 | bad usage (`EX_USAGE`) |

A set of exit codes shared by every specialist is proposed for ITTEN 0.5 (`research/finding1-requirements.md`). Until it is released, these are KERCKHOFFS's own.

## Network

None. A scan never contacts a third party: not an advisory database, not a package registry, not a deployment, a database, a bucket or an API. It opens no sockets, makes no DNS lookups and starts no processes. Advisories come only from files the owner's own tooling wrote (`advisories` in `kerckhoffs.config.json`); whether a dependency name exists on the registry is judged offline, from the lockfile, and nothing else. What git tracks is read from `<dir>/.git/index` and `.gitignore` files under `<dir>`, as files; git is not run. `--version` runs the local `git` binary on the KERCKHOFFS checkout and nothing else.

## Writes

Only the report file. Its parent directories are created if needed: at `--out`, which may be outside the working directory, or by default under the KERCKHOFFS checkout's `dist/reports/`. Nothing is written into `<dir>`, no fix is applied, and there are no caches or temporary files.

## Determinism

Given the same files and the same start time, two runs give the same report. Findings, their order, fingerprints, messages, notes and fixes are all the same, and `measured` is `[]`. Files are walked in sorted order and the checks run in a fixed order.

What changes between runs:

- `started`, which records the time of the run.
- Results that depend on that time. Firebase test-mode rules (`request.time < timestamp.date(...)`) are judged against it, so the same rules are open before their date and a note after it.

The subject is recorded relative to the working directory, so running from another directory changes `subject`.

## Suggested fixes

Every finding carries one, under `kerckhoffs.fix`, except `brief-missing` warnings: those ask for the brief to be completed. KERCKHOFFS never applies a fix itself.

- **`auto`:** complete, safe edits to the source of truth (source, config, migrations), never to build output. Each edit is one of:
  - a replacement (`file`, `line`, `column`, `length`, `replace`);
  - a new file (`create`, `content`), such as a new migration that sorts after the existing ones; the file must not exist;
  - a removal (`remove`), which deletes the file.

  This is the shared edit unit of ITTEN's contract, adopted exactly: `line` and `column` are 1-based; `column` and `length` count UTF-16 code units; `file`, `create` and `remove` are relative to the project root (the scanned directory), with `/` separators. Two readings KERCKHOFFS adds where that definition is silent: lines end at `\n` (a `\r` before it belongs to the line), and a byte order mark is not counted, as editors do not show it. A replacement may run on over later lines. `lib/fix.js` applies edits this way, refusing a path that is absolute or climbs out of the root, a position outside the file, and a create over an existing file; `scripts/unit-test.js` tests each case. (Releases up to 0.2.0 put a new file's text under `text`; it is `content` from the next.)

  `rebuild: true` means the finding was read in build output, so it clears after the next build. A `note` may explain.
- **`guided`:** no edits. A `note` and every location a person must change, for fixes that need judgement, such as moving code to the server or rotating a key that has shipped.

Every fix is tested by `scripts/fix-test.js` on the planted fixtures. Each auto fix is applied to a fresh copy: the finding must be gone, nothing new reported, and nothing left broken. Each guided fix must list every place that names its symbols.
