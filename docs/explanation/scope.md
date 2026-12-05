# Who it's for, and its limits

## Today

- You build a small web app on Supabase or Firebase, in JavaScript or TypeScript, with Express or the Next.js App Router, and you want to know before you ship whether a table, a rule, a route or a key is open to anyone.
- You want a gate in continuous integration that fails on a security error or warning, exits 3 when it could not read everything, and never sends your code anywhere: a scan without `--live` opens no sockets.
- You want to test your own app on your own machine: `--live` sends non-destructive requests to an app on `127.0.0.1`, `::1` or `localhost`, and refuses any other host before a request is sent.

## Next

These are not in version 0.3.1, and nothing here promises when they ship.

- Files that are not UTF-8, such as a UTF-16 file of generated database types, make a 0.3.1 run partial. A change that decodes them is written on an unmerged branch.
- Routes in other frameworks, and server code in Python, Go, Ruby and PHP, get an info finding saying they were not read. Reading them is not built.
- An Agent Skill packaging of the same command is on the main branch and in no release.

## Known limits

- Routes are read for Express and the Next.js App Router only. Within them, routes registered in a loop, routers mounted from another file, handlers passed through a wrapper and checks done in a helper are not followed.
- A file that is not valid UTF-8 is unread in 0.3.1 and makes the run partial, although every other file is still read.
- Nothing is run and there is no type information, so a value is followed only as far as the file's own text shows it.
- Without a brief, only what is open whatever the intent is judged. A brief that declares the wrong access produces wrong findings.
- Migrations are read by Kerckhoffs's own SQL reader, not by Postgres. A statement it cannot follow makes the run partial instead of being guessed at.
- No advisory database is ever fetched, so `known-vuln-dependency` knows only what an `npm audit` or `osv-scanner` file you supply says.
- Live mode tests one app on loopback. Its rate-limit measurement is reported as info, not as a failure, when the machine is too busy to time it, as [the live-mode explanation](live-mode.md) describes.
- The only output is the JSON report and the lines on standard output. There is no SARIF or other format, and no built-in baseline of accepted findings.
- `brief-missing` warnings carry no `kerckhoffs.fix`: they ask for the brief to be completed. Every other finding carries one.
