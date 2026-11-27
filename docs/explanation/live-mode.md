# Live mode

With `--live <url>`, Kerckhoffs 0.3.1 also sends requests to your app running on your own machine, then merges what it observes with the static findings. This page explains the rules that mode follows and why. The exact rules are in [Live mode in the contract](../CONTRACT.md#live-mode), and the code is `checks/live.js` and `lib/live.js`.

## Loopback only

The target must be `127.0.0.1`, `::1` or `localhost`, and `localhost` must resolve to those addresses only. The host is resolved again before every request, and no redirect is ever followed: a 3xx response is read as an answer and not obeyed. Any other target is refused, with exit code 2, before a request is sent.

The reason is that a tool that sends attack-shaped requests is only safe when it cannot be pointed at someone else's server, by mistake or by a redirect. Testing an app on loopback still finds what matters, because the code under test is the code that ships. A request is never sent to a deployment, a database or any third party.

## Test accounts, by name only

Some probes act as a signed-in user, for example to see whether account `a` can read account `b`'s records. The brief's `live` section says how to sign in and names two ordinary test accounts by the environment variables that hold their credentials. The brief never holds a credential, and the variable names must start with `KERCKHOFFS_LIVE_`. A brief comes with the code it describes, so without that prefix a planted brief could choose any variable in your shell, such as a cloud key, and have it sent to the target. A URL with credentials in it is refused for the same reason.

## Nothing is changed that the probe did not create

The probes read, write only to ids that do not exist (`kerckhoffs-probe-0`), or create records as account `a` from the brief's examples. A write route with no id in its path is not sent to, and a note says so. This keeps a run safe against a development database that holds data you care about.

## Evidence without contents

A live finding lists each request that showed it: the method, the concrete path, who sent it, the status, and any header the probe set. It never holds a body, a cookie, a token or a credential, for the same reason a static finding never holds a secret.

## The timing rules

One live check depends on time. `auth-rate-limit` sends bursts of wrong sign-in attempts and judges whether the app limits them. A measurement like that is easily wrong on a busy machine, so it stands only when the machine and the numbers both say it can be trusted (`timingLock` in `lib/live.js`):

- Each measurement is the median time of a burst of 20 attempts, and up to ten are taken.
- The last three must agree within 10%, measured as their spread, (max − min) / median.
- The one-minute load average must be below half the number of CPUs both before and after.

When any of these fails, the result is reported as info, "Timing unreliable", with the reason: fewer than three measurements, a spread above 10%, or the load seen. It never fails a run. A wrong timing result in either direction would be worse than none: a false failure blocks a release for nothing, and a false pass says a limit exists when it does not. The `live` workflow waits up to four minutes for the runner to go quiet before it measures, for the same reason.

## One app per run

The target serves one app. When the scanned directory holds routes from more than one project, Kerckhoffs cannot know which one the target serves, so the route probes are not sent and the run is marked incomplete with a message saying to scan the served project's own directory. Probes that need no route, such as response headers, cookies and served dotfiles, still run.
