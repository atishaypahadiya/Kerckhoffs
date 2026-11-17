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

## Research

Measured findings that set a rule's strength are cited from the evidence list in [../research/threat-model.md](../research/threat-model.md#sources) as `[E<n>]`.
