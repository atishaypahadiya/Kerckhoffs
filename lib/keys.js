// Which key a value is, for the issuers that publish both a public and a
// secret key and say which is which (SEC-03). Deliberately short: Kerckhoffs
// does not keep a general catalogue of secret formats; tools such as gitleaks
// and TruffleHog do that. This list exists to tell a publishable key, which
// is meant for the browser, from a secret key of the same issuer, which never
// is. Every entry cites the issuer's own documentation (reference/SOURCES.md).
//
// classify() never returns the value: only issuer, kind, class, whether it is
// a test key, the documented prefix (or, for a JWT, its role claim), and the
// length.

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

// Supabase's legacy keys are JWTs, told apart by their role claim [S31]:
// anon is public by design, service_role bypasses row-level security. The
// payload is decoded (base64url JSON); the signature is never verified, so
// no secret is needed to tell them apart. Any other JWT is not classified.
const JWT = /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const JWT_ROLES = {
  service_role: { issuer: 'supabase', kind: 'service_role JWT', public: false },
  anon: { issuer: 'supabase', kind: 'anon JWT', public: true },
};

function classifyJwt(value) {
  let claims;
  try { claims = JSON.parse(Buffer.from(value.split('.')[1], 'base64url').toString('utf8')); } catch { return null; }
  const k = typeof claims?.role === 'string' ? JWT_ROLES[claims.role] : undefined;
  return k ? { issuer: k.issuer, kind: k.kind, public: k.public, role: claims.role, length: value.length } : null;
}

export function classify(value) {
  if (typeof value !== 'string') return null;
  if (JWT.test(value)) return classifyJwt(value);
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

// Every key classify() recognises in a text, in order:
// [{ index, length, value, key }]. value is for the caller's leak guard only
// and must never be written anywhere.
// A candidate starts where no identifier character comes before it, so
// risk_test_... is not read as sk_test_....
const CANDIDATES = /(?<![A-Za-z0-9_])(?:sk_org_|(?:sk|rk|pk)_(?:test|live)_|sb_(?:secret|publishable)_)[A-Za-z0-9_-]+|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;

export function findKeys(text) {
  const out = [];
  for (const m of text.matchAll(CANDIDATES)) {
    const key = classify(m[0]);
    if (key) out.push({ index: m.index, length: m[0].length, value: m[0], key });
  }
  return out;
}
