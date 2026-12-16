# Decisions

These are the owner's decisions behind parts of Kerckhoffs that a check alone could not settle. Each one names what it decided and when. Code comments and fixtures/CATALOGUE.md cite them as D1 to D7.

## D1. Live mode

Decided on 19 November 2026, and revised the same day. Kerckhoffs may send requests to the owner's app with `--live <url>`. The target must be `http://` or `https://` on `127.0.0.1`, `::1` or `localhost`, is checked again before every request, and any other host is refused with exit 2 before a request is sent. No redirect is followed off loopback. Requests are non-destructive: reads, and writes only to records the probe itself created. The brief's optional `live` section names environment variables that hold the two test accounts' credentials, never the credentials themselves. Live findings carry `detection: ["live"]` and the exact request as evidence. The rules are in [Live mode in the contract](CONTRACT.md#live-mode).

## D2. Advisory data for known vulnerabilities

Decided on 19 November 2026, and revised the same day. `known-vuln-dependency` reads advisories that the owner's own tooling has already fetched: the JSON of `npm audit --json` or `osv-scanner --format json`, named under `advisories` in `kerckhoffs.config.json`. Kerckhoffs fetches no advisory database itself. Without an advisory file, an info finding says dependencies were not checked against advisories.

## D3. Whether a package exists

Decided on 19 November 2026, and revised the same day. A scan makes no registry lookup. `missing-package` uses the offline sign alone: a dependency in `package.json` with no entry in the committed lockfile was never resolved, which is a warning.

## D4. OAuth sign-in without `state`

Decided on 19 November 2026. Left as a proposal and not built. The proposed check would find a social sign-in whose authorize URL carries no per-request `state`, or whose callback does not compare it, and account linking that matches by email alone.

## D5. WebSocket upgrades without authentication

Decided on 19 November 2026. Left as a proposal and not built. The proposed check would find a WebSocket server whose upgrade path never reads the session, in an app whose HTTP routes do authenticate.

## D6. Internal tools deployed without authentication

Decided on 19 November 2026. Left as a proposal and not built. The proposed check would find an admin panel, database browser or queue dashboard mounted with no authentication in front of it.

## D7. The live-shaped key for `live-key-in-tests`

Decided on 19 November 2026, and revised the same day. The planted row for `live-key-in-tests` is a narrow exception to the rule that fixtures use documented test formats only. The tracked fixture holds a placeholder, and the test writes the live prefix with the fixture marker only into its copy under `dist/`, which it removes afterwards. No tracked file, commit message or committed report sample holds a live-shaped key. The exception is recorded under Secrets in fixtures/CATALOGUE.md.
