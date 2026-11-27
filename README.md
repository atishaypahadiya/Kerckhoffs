# Kerckhoffs

[![live workflow on v0.3.1](https://github.com/atishaypahadiya/Kerckhoffs/actions/workflows/live.yml/badge.svg?branch=v0.3.1)](https://github.com/atishaypahadiya/Kerckhoffs/actions/workflows/live.yml?query=branch%3Av0.3.1)

Kerckhoffs reads your own web app's code, build output and Supabase or Firebase rules, and reports the security defects it finds as JSON, each with a location, the rule it breaks and a suggested fix.

## A real result

<!-- run: output-of="node bin/kerckhoffs.js fixtures/jwt-unverified/vulnerable" -->
```text
$ node bin/kerckhoffs.js fixtures/jwt-unverified/vulnerable
error   jwt-unverified  server/session.js:23  server/session.js:23 verifies a token with ignoreExpiration: true, so a token that has expired, or was stolen long ago, is still accepted. Remove the option: the verify call checks exp (and nbf) by default.
error   jwt-unverified  server/session.js:9  server/session.js:9 reads a token's claims with jwt.decode, which never checks the signature: the claims (the user id, the role) are whatever the client wrote, and anyone can sign in as anyone. Verify the token first, against your key and with an allow-list of algorithms (jwt.verify(token, key, { algorithms: ['HS256'] }), or jose's jwtVerify), and read the claims from what it returns.
error   jwt-unverified  server/session.js:18  server/session.js:18 reads a token's claims with a hand-rolled base64 decode of the payload, which never checks the signature: the claims (the user id, the role) are whatever the client wrote, and anyone can sign in as anyone. Verify the token first, against your key and with an allow-list of algorithms (jwt.verify(token, key, { algorithms: ['HS256'] }), or jose's jwtVerify), and read the claims from what it returns.
complete: 3 finding(s). Report: dist/reports/vulnerable/report.json
```

That is version 0.3.1 scanning a small Express app in this repository, `fixtures/jwt-unverified/vulnerable`, which was written with three planted token-handling defects. It finds the three and nothing else, and exits 1. Continuous integration runs the command above and fails if its output ever differs from what is shown here.

## Who it's for

### Today

- You build a small web app on Supabase or Firebase, in JavaScript or TypeScript, with Express or the Next.js App Router, and you want to know before you ship whether a table, a rule, a route or a key is open to anyone.
- You want a gate in continuous integration that fails on a security error or warning, exits 3 when it could not read everything, and never sends your code anywhere: a scan without `--live` opens no sockets.
- You want to test your own app on your own machine: `--live` sends non-destructive requests to an app on `127.0.0.1`, `::1` or `localhost`, and refuses any other host before a request is sent.

### Next

These are not in version 0.3.1, and nothing here promises when they ship.

- Files that are not UTF-8, such as a UTF-16 file of generated database types, make a 0.3.1 run partial. A change that decodes them is written on an unmerged branch.
- Routes in other frameworks, and server code in Python, Go, Ruby and PHP, get an info finding saying they were not read. Reading them is not built.
- An Agent Skill packaging of the same command is on the main branch and in no release.

## Get a first finding on your own project

You need Node.js 22 or later and Git, and nothing else: Kerckhoffs has no dependencies to install.

Check your Node.js version. It must print v22 or later.

<!-- run: stdout="^v(2[2-9]|[3-9][0-9])\." -->
```bash
node --version
```

Get version 0.3.1 into your home directory.

<!-- run: needs=network -->
```bash
git clone --depth 1 --branch v0.3.1 https://github.com/atishaypahadiya/Kerckhoffs.git ~/kerckhoffs
```

Check that it runs. It prints its version and the commit it was cloned at.

<!-- run: stdout="^kerckhoffs 0\.3\.1 " -->
```bash
node ~/kerckhoffs/bin/kerckhoffs.js --version
```

Scan your project. Replace `~/code/your-app` with the directory that holds your app's `package.json`. Kerckhoffs only reads it: nothing in it is run, built or changed, and the report is written to the file you name with `--out`.

<!-- run: expect=1 stdout="^complete: [0-9]+ finding" -->
```bash
node ~/kerckhoffs/bin/kerckhoffs.js ~/code/your-app --out ~/your-app-report.json
```

The command prints one line per finding: its severity, the check that found it, the file and line, and what is wrong with how to fix it. The last line says whether the run was complete and where the report is. The exit code says what to do next:

```mermaid
flowchart LR
  scan["Scan your directory"] --> c0["0: complete, no errors or warnings"]
  scan --> c1["1: errors or warnings, so fix them"]
  scan --> c3["3: partial, so read the reason"]
  scan --> c2["2: refused, nothing was judged"]
```

Each finding in the report carries its suggested fix under `kerckhoffs.fix`. This prints the first finding in full, fix included.

<!-- run: stdout="^complete [0-9]+ finding" -->
```bash
node -e 'const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); console.log(r.status, r.findings.length, "finding(s)"); console.log(JSON.stringify(r.findings[0], null, 2))' ~/your-app-report.json
```

A run with no errors or warnings is not a statement that your app is safe. Read the info findings: they say what was not read, such as a framework whose routes Kerckhoffs does not know. A partial run names every file it could not read, and why, in the report's `reason`. To see what a finding looks like on code that has one, scan the planted app shown at the top of this page.

<!-- run: expect=1 -->
```bash
node ~/kerckhoffs/bin/kerckhoffs.js ~/kerckhoffs/fixtures/jwt-unverified/vulnerable
```

Without a brief, Kerckhoffs judges only what is open whatever you intended, such as a table with row-level security off. A `kerckhoffs.brief.json` in your project says who may reach each table and path, and then each policy and rule is judged against that. Its keys are in [the configuration reference](docs/reference/configuration.md).

## How it compares

Two tools a person in this position may already use are [Semgrep Community Edition](https://github.com/semgrep/semgrep) and Supabase's database linter, [Splinter](https://github.com/supabase/splinter). This comparison is from their READMEs as of 26 November 2026 and from this repository's survey of prior art, [research/prior-art.md](research/prior-art.md).

| | Kerckhoffs 0.3.1 | Semgrep Community Edition | Splinter |
|---|---|---|---|
| What it reads | JavaScript and TypeScript source, built bundles and source maps, Supabase migrations, Firebase rules, `.env` files and lockfiles. | Source code in more than 30 languages. | A running Postgres database, through SQL views over its catalog. |
| Your own rules | No. The checks are fixed. | Yes. Rules are written to look like the code they match, and a registry holds more than 2,000 community rules. | New lints are added to the project as SQL views. |
| Whether a policy matches your intent | Yes, when a brief says who may reach each table or path. | The survey found no rule for row-level security policies or Firebase rules. | No. It finds a table with row-level security off or a policy that admits everyone, without knowing who should reach it. |
| What the deployed database really holds | No. It reads the migrations in your repository, so a change made in the Supabase dashboard is unseen. | No. | Yes. It reads the live catalog, dashboard changes included. |
| Built output | Read, so a secret inlined into a client bundle is found. | Skipped by default, with `build/`, `dist/` and minified files. | Not applicable. |
| Where it runs | The command line, with an exit code for continuous integration. | The command line, editors, pre-commit hooks and pull-request scans that report only new findings. | SQL you run against the database, and the Supabase dashboard. |
| Scope of analysis | Mostly one file at a time. A few checks join what several files declare, such as a public key in a bundle and a table that key can reach. | Within one function or file, as its README states for the Community Edition. | The whole database. |

Semgrep and Splinter do things Kerckhoffs does not: other languages, rules you write yourself, an exclusion list keyed by finding (Splinter's `cache_key`), performance lints (Splinter), editor and pull-request integration (Semgrep), and the deployed database's real state (Splinter). Kerckhoffs's own ground is the combination they each leave out: policies and rules judged against a stated intent, built bundles, and the Supabase and Firebase configuration read together with the app's routes.

## Evidence

Numbers written with a hidden mark in this file's source are recomputed from the repository by `scripts/readme-numbers.js`, which `npm test` runs. The other numbers are measurements, each with its date and source, and continuous integration does not check them.

### What it checks

Version 0.3.1 reports <!--n:checks-->51<!--/n--> check ids: <!--n:checks-static-->50<!--/n--> from reading files, in <!--n:check-modules-->31<!--/n--> modules, and <!--n:checks-live-only-->1<!--/n--> that exists only with `--live`. Each one, with its rules and limits, is in [the checks reference](docs/reference/checks.md).

- Secrets: `secret-in-repo`, `secret-in-bundle`, `source-map-sources`, `secret-public-prefix`, `service-key-in-request`, `secret-fallback`, `secret-in-url`, `live-key-in-tests`, and `served-dotfiles` with `--live` only.
- Database rules: `rls-disabled`, `rls-permissive`, `public-key-open-table`, `firebase-open-rules`, `firebase-rules-permissive`, and `brief-missing`.
- Authorisation on routes: `object-ownership`, `unauthenticated-write`, `client-only-auth`, `jwt-unverified`, `deny-by-default`.
- Trusting values from the client: `mass-assignment`, `client-derived-value`, `input-bounds`, `flow-order`.
- Injection and server-side requests: `sql-concat`, `shell-exec`, `html-sink`, `unsafe-url-scheme`, `dynamic-eval`, `ssrf`.
- The browser: `csrf`, `cors-origin`, `cookie-flags`, `csp-missing`, `csp-unsafe`, `frame-ancestors`, `hsts`, `nosniff`, `referrer-policy`, `stack-headers`.
- Limits and errors: `auth-rate-limit`, `limiter-unmounted`, `limiter-spoofable-key`, `costly-unlimited`, `error-detail`, `debug-mode`, `secret-in-log`.
- Dependencies: `missing-package`, `lockfile-missing`, `sri-missing`, `known-vuln-dependency`.

Each finding cites rules from `reference/`, a set of <!--n:rules-->52<!--/n--> rules with <!--n:sources-->68<!--/n--> sources behind them, written so a person can use it without the tool.

### On the fixtures

Each fixture is a planted twin and a clean twin of the same small app, written for this repository. Source: `fixtures/*/defects.json`.

| | Pairs | Planted defects | Decoys that must stay silent |
|---|---|---|---|
| Read as files | <!--n:fixture-pairs-static-->31<!--/n--> | <!--n:planted-static-->177<!--/n--> | <!--n:decoys-static-->235<!--/n--> |
| Run on loopback | 1 | <!--n:planted-live-->20<!--/n--> | <!--n:decoys-live-->4<!--/n--> |
| All | <!--n:fixture-pairs-->32<!--/n--> | <!--n:planted-->197<!--/n--> | <!--n:decoys-->239<!--/n--> |

At 0.3.1 every planted defect is caught, no decoy is reported and the clean twins give no findings: `npm test` fails otherwise. The fixtures were written alongside the checks, so this says the checks do what they were built to do, and nothing about code they have not seen.

### On unseen cases

Source: measured on 26 November 2026 by a separate scoring harness, on a held-out set of Supabase and Firebase rule cases, without access to the checks. Not checked by continuous integration.

| Measure | Mode | Result | 95% interval | Method |
|---|---|---|---|---|
| Recall, strict | Brief | 48 of 64 (0.75) | 0.63 to 0.84 | Wilson |
| Recall, strict | No brief | 40 of 64 (0.63) | 0.50 to 0.73 | Wilson |
| Precision, first count | Either | 0.41 | 0.20 to 0.57 | Case-level bootstrap |
| Precision, second count | Either | 0.83 | 0.75 to 0.96 | Case-level bootstrap |

The first counts only findings still present after the owner fixed the case, so most true alarms are already gone from it; the second counts the findings the fix removed as caught defects. The real figure lies between.

### What fails the build

- `npm test`, in the `self-test` workflow on every push: a failing unit test, a planted defect missed, a decoy or a clean twin reported, a suggested fix that leaves its finding, a documented invocation with the wrong exit code, a finding in a scan of this repository, a README number or command that no longer matches, or a reference page that differs from the code.
- The `postgres`, `emulator` and `live` workflows: a fixture row that Postgres's policy engine, Firebase's emulators or the running app judges differently from the fixture table. All three ran and passed on tag `v0.3.1`.
- Every scan: a report or finding that does not match the pinned `report/1` and `finding/1` schemas, or a finding that holds a value a check read, such as a key.

## Known limits

- Routes are read for Express and the Next.js App Router only. Within them, routes registered in a loop, routers mounted from another file, handlers passed through a wrapper and checks done in a helper are not followed.
- A file that is not valid UTF-8 is unread in 0.3.1 and makes the run partial, although every other file is still read.
- Nothing is run and there is no type information, so a value is followed only as far as the file's own text shows it.
- Without a brief, only what is open whatever the intent is judged. A brief that declares the wrong access produces wrong findings.
- Migrations are read by Kerckhoffs's own SQL reader, not by Postgres. A statement it cannot follow makes the run partial instead of being guessed at.
- No advisory database is ever fetched, so `known-vuln-dependency` knows only what an `npm audit` or `osv-scanner` file you supply says.
- Live mode tests one app on loopback. Its rate-limit measurement is reported as info, not as a failure, when the machine is too busy to time it, as [the live-mode explanation](docs/explanation/live-mode.md) describes.
- The only output is the JSON report and the lines on standard output. There is no SARIF or other format, and no built-in baseline of accepted findings.

## Documentation

- [Reference](docs/reference/README.md): the command and its flags, every check with its rules and limits, the exit codes, the output format and the configuration keys, generated from the code.
- [How Kerckhoffs judges](docs/explanation/design.md): why it reads and never runs, what complete and partial mean, and why reports hold no secret values.
- [Live mode](docs/explanation/live-mode.md): the loopback rule, the test accounts and the timing rules.
- [The contract](docs/CONTRACT.md): the inputs, outputs and guarantees in one page.

## Responsible use

Kerckhoffs is for code and deployments that are yours, or that you have the owner's written permission to test.

- Scan only directories you have the right to read. A report holds paths, line numbers and descriptions of defects, never a secret's value, but it is still a map of what is wrong, so keep it as private as the code.
- Point `--live` only at your own app running on your own machine. Kerckhoffs refuses any host other than `127.0.0.1`, `::1` and `localhost`, follows no redirect, and never changes a record it did not create.
- The planted fixtures in `fixtures/` hold deliberate defects and test-format keys. Run them locally and never deploy or expose them.
- Kerckhoffs never applies a fix. Read each suggested fix before you make it.

## Part of a set

| Name | Role | State |
|---|---|---|
| Kerckhoffs | Security: checks the owner's own code and deployments, never third-party sites. | 0.3.1 |
| [ITTEN](https://github.com/atishaypahadiya/Itten) | Design detail: checks the rendered page up close against a system measured from the owner's inspiration. | 0.5.0 |
| [Erlang](https://github.com/atishaypahadiya/Erlang) | Load and resilience: tests the owner's own services, never third-party or production systems without the owner's say-so. | 0.1.0 |

Each one stands alone, and all of them write the same formats: findings in `finding/1` inside reports in `report/1`, as ITTEN defines them. Kerckhoffs 0.3.1 pins the schemas of ITTEN 0.3.5. Where two of them conflict, security floors come first, then accessibility floors, then craft.

## Licence

This repository has no licence file at 0.3.1, so no licence is granted yet. The Public Suffix List bundled in `vendor/publicsuffix/` is under the Mozilla Public License 2.0.
