// secret-in-bundle (SEC-01, with SEC-03): a secret key in build output that
// is served to browsers. Also source-map-sources (ERR-02): a served source
// map that embeds the original source.
//
// Only client-served output is read, never server output (lib/bundle.js).
//
// For each key lib/keys.js recognises in a served file:
//   - a key its issuer documents as public (a publishable key, an anon JWT)
//     is not reported;
//   - any other is an error. Its first location is the place in the built
//     file (line and column; minified output is one line). When the file
//     names a source map that can be read, the second location is the
//     original source position the map leads back to.
// Values are never written: a key is described by issuer, kind, prefix or
// role, and length, and core/finding.js refuses a finding that contains any
// value read from the file.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { findKeys } from '../lib/keys.js';
import { served, unhashed, lineColumn, mapFor, sourcePath } from '../lib/bundle.js';
import * as sourcemap from '../lib/sourcemap.js';
import { sourcesContentSpan, place } from '../lib/fix.js';
import { finding, fingerprint } from '../core/finding.js';
import { validate } from '../core/schema.js';

export const CHECK = 'secret-in-bundle';
export const SOURCES_CHECK = 'source-map-sources';
export const CHECKS = [CHECK, SOURCES_CHECK];
const extensionSchema = JSON.parse(readFileSync(new URL('../schema/finding-kerckhoffs.schema.json', import.meta.url), 'utf8'));

const describe = (k) => `${k.issuer === 'stripe' ? 'Stripe' : k.issuer === 'supabase' ? 'Supabase' : k.issuer} ${k.kind} (${k.role ? 'by its role claim' : `${k.prefix}…`}, ${k.length} characters)`;

const SECRET_BASE = { strength: 'MUST', cwe: ['CWE-798', 'CWE-540'], top10: ['A07:2025', 'A01:2025'], asvs: ['v5.0.0-13.3.1'] };
const SOURCES_BASE = { strength: 'SHOULD', cwe: ['CWE-489'], top10: ['A02:2025'], asvs: ['v5.0.0-13.4.2'] };

function checked(extension, what) {
  const errors = validate(extensionSchema, extension);
  if (errors.length) throw new Error(`kerckhoffs extension for ${what}: ${errors.join('; ')}`);
  return extension;
}

export function run(root) {
  const findings = [];
  const notes = [];
  // What could not be read. Any entry makes the report partial: a skipped
  // output folder or file may hold exactly what this check looks for.
  const gaps = [];
  const out = served(root);
  notes.push(...out.notes);
  gaps.push(...out.gaps);
  for (const { file, framework } of out.files) findings.push(...scanFile(root, file, framework, notes, gaps));
  const scanned = out.scanned;
  return { findings: dedupe(findings), run: { scanned, notes, gaps }, incomplete: [...new Set(gaps)] };
}

// The same file can sit under two frameworks' roots (a SvelteKit project also
// lists vite); keep one finding per fingerprint, with the frameworks merged.
function dedupe(findings) {
  const by = new Map();
  for (const f of findings) {
    const seen = by.get(f.fingerprint);
    if (!seen) { by.set(f.fingerprint, f); continue; }
    seen.kerckhoffs.frameworks = [...new Set([...seen.kerckhoffs.frameworks, ...f.kerckhoffs.frameworks])];
  }
  return [...by.values()];
}

function scanFile(root, file, framework, notes, gaps) {
  const out = [];
  let text;
  try { text = readFileSync(join(root, file), 'utf8'); } catch { gaps.push(`${file}: served file could not be read`); return out; }
  const hits = findKeys(text);
  const forbidden = hits.map((h) => h.value);
  const isMap = file.endsWith('.map');
  const mapped = isMap ? null : mapFor(root, file, text);
  // A map's fix: an empty sourcesContent. A key inside it gets the same
  // edit, so the two fixes never overlap.
  const span = isMap ? sourcesContentSpan(text) : null;
  const stripSources = span && { edits: [{ file, ...place(text, span.index), length: span.length, replace: '[]' }], note: 'Build without sourcesContent (Vite: build.sourcemap \'hidden\' or no map; webpack: noSources), or keep the map off the server.' };

  if (isMap) {
    let parsed = null;
    try { parsed = sourcemap.parse(text); } catch { notes.push(`${file}: not a source map that can be read`); }
    const embedded = parsed ? sourcemap.embeddedSources(parsed) : 0;
    if (embedded) {
      out.push(finding({
        specialist: 'kerckhoffs',
        check: SOURCES_CHECK,
        severity: 'warning',
        fingerprint: fingerprint(SOURCES_CHECK, unhashed(file)),
        message: `${file} is served with the original source embedded: its sourcesContent holds ${embedded} file(s), so anyone can read the app's source as written. Build without sourcesContent, keep the map off the server, or upload it to an error tracker instead.`,
        floor: null,
        detection: ['static'],
        rules: ['ERR-02'],
        where: { locations: [{ file }] },
        extension: checked({ ...SOURCES_BASE, frameworks: [framework], sourcesContent: embedded, ...(stripSources ? { fix: stripSources } : {}) }, file),
      }, { forbidden }));
    }
  }

  const ordinal = new Map();
  for (const h of hits) {
    if (h.key.public) continue;
    const pos = lineColumn(text, h.index);
    const locations = [{ file, line: pos.line, column: pos.column }];
    let original = null;
    if (mapped) {
      const o = sourcemap.originalPosition(mapped.map, pos.line - 1, pos.column - 1);
      if (o) {
        original = { file: sourcePath(mapped.mapFile, o.source), line: o.line + 1, column: o.column + 1 };
        locations.push(original);
      }
    }
    const kind = `${h.key.issuer} ${h.key.kind}`;
    let id;
    if (original) id = `${original.file}:${original.line}`;
    else {
      const n = (ordinal.get(kind) ?? 0) + 1;
      ordinal.set(kind, n);
      id = `#${n}`;
    }
    const k = h.key;
    out.push(finding({
      specialist: 'kerckhoffs',
      check: CHECK,
      severity: 'error',
      fingerprint: fingerprint(CHECK, unhashed(file), id, kind),
      message: `A ${describe(k)} is in client-served build output, ${file} at line ${pos.line}, column ${pos.column}; every visitor downloads it.${original ? ` The source map leads back to ${original.file}:${original.line}.` : ''} Read the key only in server code, rotate it, and rebuild.`,
      floor: 'security',
      detection: ['static'],
      rules: ['SEC-01', 'SEC-03'],
      where: { locations },
      extension: checked({
        ...SECRET_BASE,
        frameworks: [framework],
        basis: 'value',
        original: !!original,
        secret: { issuer: k.issuer, kind: k.kind, ...(k.test !== undefined ? { test: k.test } : {}), ...(k.prefix ? { prefix: k.prefix } : {}), ...(k.role ? { role: k.role } : {}), length: k.length },
        fix: span && h.index > span.index && h.index < span.index + span.length ? stripSources
          // Blanked in place, not cut: the same length keeps every later column,
          // and with it what the source map says about the other keys.
          : { edits: [{ file, line: pos.line, column: pos.column, length: h.length, replace: ' '.repeat(h.length) }], note: `The edit shows ${file} once the key is gone from client code: move the code that reads it to the server, rebuild, and rotate the key, since it has been served.` },
      }, file),
    }, { forbidden }));
  }
  return out;
}
