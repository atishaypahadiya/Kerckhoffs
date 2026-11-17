// Which key a value is, for the issuers that publish both a public and a
// secret key and say which is which (SEC-03). Deliberately short: KERCKHOFFS
// does not keep a general catalogue of secret formats; tools such as gitleaks
// and TruffleHog do that. This list exists to tell a publishable key, which
// is meant for the browser, from a secret key of the same issuer, which never
// is. Every entry cites the issuer's own documentation (reference/SOURCES.md).
//
// classify() never returns the value: only issuer, kind, class, whether it is
// a test key, the documented prefix, and the length.

const KEYS = [
  // Stripe [S35]: "Only publishable keys are safe to expose outside your
  // application's back end." Organisation keys start sk_org_.
  { re: /^pk_(test|live)_/, issuer: 'stripe', kind: 'publishable key', public: true },
  { re: /^sk_org_/, issuer: 'stripe', kind: 'organization key', public: false },
  { re: /^sk_(test|live)_/, issuer: 'stripe', kind: 'secret key', public: false },
  { re: /^rk_(test|live)_/, issuer: 'stripe', kind: 'restricted key', public: false },
  // Supabase [S31]: publishable keys are safe to expose; secret keys bypass
  // row-level security.
  { re: /^sb_publishable_/, issuer: 'supabase', kind: 'publishable key', public: true },
  { re: /^sb_secret_/, issuer: 'supabase', kind: 'secret key', public: false },
];

export function classify(value) {
  if (typeof value !== 'string') return null;
  for (const k of KEYS) {
    const m = value.match(k.re);
    if (m) {
      return {
        issuer: k.issuer,
        kind: k.kind,
        public: k.public,
        test: /_test_/.test(m[0]),
        prefix: m[0],
        length: value.length,
      };
    }
  }
  return null;
}
