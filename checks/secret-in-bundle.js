// secret-in-bundle (SEC-01, with SEC-03): a secret key in build output that
// is served to browsers. Also source-map-sources (ERR-02): a served source
// map that embeds the original source.
//
// Only client-served output is read, never server output, per framework
// (lib/frameworks.js gives a project's frameworks; CLIENT_OUTPUT below gives
// where each serves from). Files: .js, .mjs, .css, .html and .map.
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

import { readFileSync, existsSync } from 'node:fs';
import { join, dirname, posix } from 'node:path';
import { walk, within } from '../lib/env.js';
import { findKeys } from '../lib/keys.js';
import { isProject, frameworksOf } from '../lib/frameworks.js';
import * as sourcemap from '../lib/sourcemap.js';
import { finding, fingerprint } from '../core/finding.js';
import { validate } from '../core/schema.js';

export const CHECK = 'secret-in-bundle';
export const SOURCES_CHECK = 'source-map-sources';
export const CHECKS = [CHECK, SOURCES_CHECK];
const extensionSchema = JSON.parse(readFileSync(new URL('../schema/finding-kerckhoffs.schema.json', import.meta.url), 'utf8'));

const has = (root, p) => existsSync(join(root, p));

// Where each framework's client-served output is, relative to the project:
// { roots, skip }, skip being paths under a root that are not served.
// Citations in reference/SOURCES.md.
export const CLIENT_OUTPUT = {
  // build.outDir, default dist; assets under build.assetsDir [S46]. The SSR
  // guide builds the client to dist/client and the server to dist/server and
  // serves static files from dist/client [S47]; then only dist/client is read.
  vite: (p) => (has(p, 'dist/client') ? { roots: ['dist/client'] } : { roots: ['dist'], skip: ['dist/server'] }),
  // "The only folder you need to host on your CDN is the contents of
  // .next/static/ ... Do not upload the rest of your .next/ folder" [S48]; a
  // static export writes everything it serves to out/ [S49].
  next: (p) => ({ roots: ['.next/static', ...(has(p, 'out') ? ['out'] : [])] }),
  // "The build folder with static assets is the only output produced by
  // Create React App"; %REACT_APP_*% values are filled into index.html
  // [S50][S38].
  'create-react-app': () => ({ roots: ['build'] }),
  // outDir, default dist; with server-rendered pages, client files go to
  // build.client (./client/) and server code to build.server (./server/),
  // both relative to outDir [S51].
  astro: (p) => (has(p, 'dist/client') ? { roots: ['dist/client'] } : { roots: ['dist'], skip: ['dist/server'] }),
  // SvelteKit writes client output to .svelte-kit/output/client and server
  // code to .svelte-kit/output/server; adapter-node copies them to
  // build/client and build/server; adapter-static writes pages and client
  // assets to build. The docs name the client directory without its path;
  // the paths are from SvelteKit's source [S52].
  sveltekit: (p) => ({
    roots: ['.svelte-kit/output/client', ...(has(p, 'build/client') ? ['build/client'] : has(p, 'build') ? ['build'] : [])],
    skip: ['build/server'],
  }),
};

const SERVED = /\.(m?js|css|html|map)$/;

// A built file name with its content hash replaced by *, so a fingerprint
// survives a rebuild: app-3f9a1c2e.js -> app-*.js, main.4d5e6f7a.js ->
// main.*.js. A hash is 8 or more characters with at least one digit.
export const unhashed = (path) => path.replace(/([.-])(?=[A-Za-z0-9_]*\d)[A-Za-z0-9_]{8,}(?=(\.(?:m?js|css|html))(\.map)?$)/, '$1*');

// 1-based line and column of an index in a text.
function lineColumn(text, index) {
  let line = 1;
  let start = 0;
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) { line++; start = i + 1; }
  return { line, column: index - start + 1 };
}

// The source map a built file names (sourceMappingURL, a relative path or a
// base64 data URL), or the sibling <file>.map. Returns { map, mapFile } or
// null; never throws on a bad map. The file chooses the path, so it is read
// only when it is a regular file inside the scan root with no symlink on the
// way.
function mapFor(root, file, text) {
  const m = text.match(/[#@] sourceMappingURL=([^\s*'"]+)\s*(?:\*\/)?\s*$/);
  const url = m?.[1];
  try {
    if (url?.startsWith('data:')) {
      const b64 = url.match(/^data:application\/json[^,]*;base64,(.*)$/);
      return b64 ? { map: sourcemap.parse(Buffer.from(b64[1], 'base64').toString('utf8')), mapFile: file } : null;
    }
    const rel = url && !/^[a-z]+:/i.test(url) ? posix.join(posix.dirname(file), decodeURIComponent(url)) : `${file}.map`;
    if (rel.startsWith('..') || !within(root, join(root, rel))) return null;
    return { map: sourcemap.parse(readFileSync(join(root, rel), 'utf8')), mapFile: rel };
  } catch {
    return null;
  }
}

// A map's source name as a path relative to the scan root, where it can be:
// relative names resolve against the map's own directory; webpack://ns/./x
// becomes x. Anything else is returned as the map gives it.
function sourcePath(mapFile, source) {
  const w = source.match(/^webpack:\/\/[^/]*\/(?:\.\/)?(.*)$/);
  if (w) return posix.normalize(w[1]);
  if (/^[a-z]+:/i.test(source) || source.startsWith('/')) return source;
  const p = posix.normalize(posix.join(posix.dirname(mapFile), source));
  return p.startsWith('..') ? source : p;
}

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
  const scanned = [];
  // What could not be read. Any entry makes the report partial: a skipped
  // output folder or file may hold exactly what this check looks for.
  const gaps = [];
  const projects = walk(root, (name) => name === 'package.json').map((f) => posix.dirname(f));
  for (const proj of projects) {
    const dir = join(root, proj);
    if (!isProject(dir)) continue;
    const { frameworks, notes: n } = frameworksOf(dir, proj);
    notes.push(...n);
    for (const fw of frameworks) {
      const out = CLIENT_OUTPUT[fw.id]?.(dir);
      if (!out) continue;
      for (const r of out.roots) {
        const base = join(dir, r);
        // A client root reached through a symlink below the scan root is not
        // read (it could lead outside the tree being checked), and the report
        // says it is partial.
        if (!within(root, base, 'dir')) {
          if (existsSync(base)) gaps.push(`${posix.join(proj === '.' ? '' : proj, r)}: client output not read: a symlink on the way, or not a folder`);
          continue;
        }
        const at = (f) => posix.join(proj === '.' ? '' : proj, r, f);
        const files = walk(base, (name) => SERVED.test(name)).map(at)
          .filter((f) => !(out.skip ?? []).some((s) => f.startsWith(posix.join(proj === '.' ? '' : proj, s) + '/')));
        scanned.push({ project: proj, framework: fw.id, root: posix.join(proj === '.' ? '' : proj, r), files: files.length });
        for (const file of files) findings.push(...scanFile(root, file, fw.id, notes, gaps));
      }
    }
  }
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
        extension: checked({ ...SOURCES_BASE, frameworks: [framework], sourcesContent: embedded }, file),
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
      }, file),
    }, { forbidden }));
  }
  return out;
}
