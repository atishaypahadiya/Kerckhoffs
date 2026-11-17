// firebase-open-rules (AUZ-07): Firebase Security Rules that are open
// whatever the intent.
//
// For each Firebase project (lib/firebase.js: the rules its firebase.json
// deploys, or conventionally named rules files with no firebase.json above
// them), every allow statement in the Cloud Firestore and Cloud Storage
// rules, and every .read and .write in the Realtime Database rules, is
// evaluated on its own (lib/firebase-eval.js) for a caller with no sign-in.
// It is reported when:
//   - it lets that caller through for some method: if true, an allow with no
//     condition, a test-mode rule (request.time < timestamp.date(...), or
//     now < ... in the Realtime Database) whose date has not passed, a
//     Realtime Database rule of true;
//   - the brief says anonymous sign-in is on, and it lets anyone signed in
//     anonymously through (request.auth != null);
//   - it covers the whole database ({document=**} at the root, the
//     Realtime Database's root) and lets any signed-in user through.
// unless the brief declares that path public (any method), public-read
// (reads), or signed-in or signed-in-read (for the last two kinds).
// A Realtime Database grant also overrides every narrower rule below it,
// and the finding names them. A test-mode rule whose date has passed denies
// every client: it is a note, not a finding.
//
// The fix is guided: rules take judgement about what each caller needs,
// and a rule that denies everything breaks the app. It lists the grant, the
// narrower rules it overrides, and every place in the project that names
// the collections it covers, so the new rules can be written against what
// the app reads and writes.

import { posix } from 'node:path';
import { readProjects, openGrants, relText, anonymousSentence, anonymousState, declared, keySegments } from '../lib/firebase.js';
import { briefFor } from '../lib/brief.js';
import { perFile } from '../lib/isolate.js';
import { references, projectOf, uniqueLines } from '../lib/refs.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked } from './rls-disabled.js';

export const CHECK = 'firebase-open-rules';

export const SERVICE = { firestore: 'Cloud Firestore', storage: 'Cloud Storage', database: 'the Realtime Database' };
export const NOUN = { firestore: 'documents', storage: 'files', database: 'data' };
const VERB = { get: 'read', list: 'list', create: 'create', update: 'change', delete: 'delete', read: 'read', write: 'write' };
export const WHO = { anyone: 'anyone, with no sign-in,', 'anonymous-sign-in': 'anyone who signs in anonymously', 'signed-in': 'any signed-in user' };

// a, b and c
export const and = (xs) => (xs.length < 2 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)}`);
export const verbs = (methods) => and([...new Set(methods.map((m) => VERB[m]))]);
export const locOf = (rs, st) => ({ file: rs.file, line: st.line });

// The collections (or top-level paths) a grant covers: the first literal
// segment of its path, or for a grant over everything, of every path the
// rules and the brief name.
export function collections(rs, st, brief) {
  const first = (segs) => (segs?.[0]?.kind === 'lit' ? [segs[0].value] : []);
  if (st.rel?.length && st.rel[0].kind === 'lit') return first(st.rel);
  return [...new Set([...rs.statements.flatMap((x) => first(x.rel)), ...Object.keys(brief?.[rs.service] ?? {}).flatMap((k) => first(keySegments(k)))])].sort();
}

export function run(root, { started = new Date() } = {}) {
  const now = started.getTime();
  const findings = [];
  const notes = [];
  const { projects, notes: found, gaps } = readProjects(root, briefFor);
  notes.push(...found);
  for (const p of projects) {
    for (const rs of p.rulesets) perFile(gaps, rs.file, () => {
      const { open, notes: expired } = openGrants(rs, p.brief, now);
      notes.push(...expired);
      for (const o of open) findings.push(openFinding(root, p, rs, o));
    });
  }
  const read = projects.map((p) => ({ firebase: p.dir, config: p.config, brief: p.briefFile, rules: p.rulesets.map((rs) => ({ service: rs.service, file: rs.file, statements: rs.statements.length })) }));
  return { findings, run: { read, notes }, incomplete: gaps };
}

function openFinding(root, p, rs, o) {
  const { st, methods, who, catchAll, testMode, overrides } = o;
  const path = st.rel ? relText(rs, st.rel) : relText(rs, st.pattern);
  const where = catchAll ? `every ${rs.service === 'database' ? 'path' : 'document'} in ${SERVICE[rs.service]}` : `${NOUN[rs.service]} at ${path}`;
  const parts = [`${rs.file}:${st.line}: \`${st.text}\` lets ${WHO[who]} ${verbs(methods)} ${where}.`];
  if (testMode) parts.push(`It is Firebase's test-mode rule, open until ${testMode}; after that it denies every client and the app stops working.`);
  if (who === 'signed-in') parts.push(`A rule over the whole database that admits any signed-in user admits everyone who can create an account. ${anonymousSentence(p.brief, p.briefFile)}`);
  if (who === 'anonymous-sign-in') parts.push(anonymousSentence(p.brief, p.briefFile));
  if (overrides.length) parts.push(`It overrides ${overrides.length === 1 ? 'the narrower rule' : `${overrides.length} narrower rules`} below it (${overrides.map((x) => `line ${x.line}`).join(', ')}): in the Realtime Database a grant reaches everything below it and cannot be taken back deeper down.`);
  const fixNote = testMode
    ? 'Replace it with rules for each collection that grant each caller only what the app needs, and do not extend the date.'
    : rs.service === 'database' && overrides.length
      ? 'Move the grant down to the paths that need it, scoped to the signed-in owner (auth.uid), and set it to false here.'
      : 'Scope it to the signed-in owner (request.auth.uid), or, if the data is meant to be public, declare the path in the brief.';
  parts.push(fixNote);
  const entry = st.rel ? declared(rs, p.brief)(st.rel) : null;
  const symbols = collections(rs, st, p.brief);
  const proj = projectOf(root, rs.file) ?? posix.dirname(rs.file);
  const locations = uniqueLines([
    { ...locOf(rs, st), column: st.column },
    ...overrides.map((x) => ({ ...locOf(rs, x), column: x.column })),
    ...references(root, proj === '.' ? '' : proj, symbols),
  ]);
  return finding({
    specialist: 'kerckhoffs',
    check: CHECK,
    severity: 'error',
    fingerprint: fingerprint(CHECK, rs.file, path, methods.join(',')),
    message: parts.join(' '),
    floor: 'security',
    detection: ['static'],
    rules: ['AUZ-07'],
    where: { locations: [locOf(rs, st), ...overrides.map((x) => locOf(rs, x))], resources: [{ kind: 'firebase-rules', name: `${rs.service}:${path}` }] },
    extension: checked({
      strength: 'MUST',
      cwe: ['CWE-862'],
      top10: ['A01:2025'],
      asvs: ['v5.0.0-8.2.2'],
      firebase: p.dir,
      service: rs.service,
      rulesFile: rs.file,
      path,
      access: entry?.entry.access ?? 'undeclared',
      methods,
      callers: [who],
      ...(testMode ? { testMode: { until: testMode } } : {}),
      anonymousAuth: anonymousState(p.brief),
      fix: {
        kind: 'guided',
        locations,
        ...(symbols.length ? { symbols } : {}),
        note: `${fixNote} The locations are the grant${overrides.length ? ', the rules it overrides' : ''} and every place in the project that names ${symbols.length ? and(symbols) : 'what it covers'}, so the new rules can be written against what the app reads and writes.`,
      },
    }, `${rs.file}:${st.line}`),
  });
}
