// Which web frameworks' routes the route checks read, and an info finding
// for each project that uses one they do not. A project is a directory with
// a package.json; its frameworks come from that manifest's dependencies.
//
// Read: Express (and routers registered the same way: app.get(path, fn)),
// and the Next.js App Router (route handlers, middleware, server actions;
// lib/next.js). Not read: everything in NOT_READ. Until one is read, every
// route check reports a project that uses it as info (never silence): its
// routes were not judged. CONTRACT.md keeps the same two lists.

import { readFileSync, existsSync } from 'node:fs';
import { join, posix } from 'node:path';
import { walk } from './env.js';
import { OUTPUT_DIRS } from './refs.js';
import { decode } from './isolate.js';
import { finding, fingerprint } from '../core/finding.js';
import { checked } from './extension.js';
import { currentScan } from './scope.js';

export const READ = [
  { id: 'express', name: 'Express', packages: ['express'] },
  { id: 'next', name: 'the Next.js App Router', packages: ['next'] },
];

// when(dir): for a framework whose routes are files in a known place,
// whether the project has that place (a SvelteKit project with no
// src/routes serves no routes); the others register routes in code, so
// depending on them is enough.
const has = (...dirs) => (dir) => dirs.some((d) => existsSync(join(dir, d)));
export const NOT_READ = [
  { id: 'next-pages', name: 'the Next.js Pages Router (pages/api)', packages: ['next'], when: has('pages/api', 'src/pages/api') },
  { id: 'fastify', name: 'Fastify', packages: ['fastify'] },
  { id: 'koa', name: 'Koa', packages: ['koa', '@koa/router', 'koa-router'] },
  { id: 'hono', name: 'Hono', packages: ['hono'] },
  { id: 'nestjs', name: 'NestJS', packages: ['@nestjs/core'] },
  { id: 'hapi', name: 'hapi', packages: ['@hapi/hapi'] },
  { id: 'elysia', name: 'Elysia', packages: ['elysia'] },
  { id: 'trpc', name: 'tRPC', packages: ['@trpc/server'] },
  { id: 'sveltekit', name: 'SvelteKit', packages: ['@sveltejs/kit'], when: has('src/routes') },
  { id: 'remix', name: 'Remix', packages: ['@remix-run/node', '@remix-run/server-runtime', '@remix-run/cloudflare', '@remix-run/deno'], when: has('app/routes', 'app/routes.ts', 'app/routes.js') },
  { id: 'react-router', name: 'React Router (framework mode)', packages: ['@react-router/dev'], when: has('app/routes', 'app/routes.ts', 'app/routes.js') },
  { id: 'nuxt', name: 'Nuxt', packages: ['nuxt'], when: has('server') },
  { id: 'astro', name: 'Astro', packages: ['astro'], when: has('src/pages') },
];

// Per scan: the files, and what the scan excludes, can change between two
// scans of the same root in one process.
const CACHE = new WeakMap();

// [{ project, file (its package.json), line, id, name }] for each project
// under root and each framework of NOT_READ it uses. A package.json that
// cannot be read is skipped here; the checks that read manifests report it.
export function unreadFrameworks(root) {
  const scan = currentScan();
  const cached = scan && CACHE.get(scan);
  if (cached?.has(root)) return cached.get(root);
  const out = [];
  for (const file of walk(root, (n) => n === 'package.json').filter((f) => !f.split('/').some((p) => OUTPUT_DIRS.has(p)))) {
    let pkg;
    let text;
    try { text = decode(readFileSync(join(root, file))); pkg = JSON.parse(text); } catch { continue; }
    if (!pkg || typeof pkg !== 'object') continue;
    const deps = new Set(['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].flatMap((k) => (pkg[k] && typeof pkg[k] === 'object' ? Object.keys(pkg[k]) : [])));
    const dir = posix.dirname(file) === '.' ? '' : posix.dirname(file);
    for (const f of NOT_READ) {
      const pkgName = f.packages.find((p) => deps.has(p));
      if (!pkgName || (f.when && !f.when(join(root, dir)))) continue;
      const at = text.indexOf(`"${pkgName}"`);
      out.push({ project: dir || '.', file, line: at < 0 ? 1 : text.slice(0, at).split('\n').length, id: f.id, name: f.name, package: pkgName });
    }
  }
  if (scan) {
    if (!CACHE.has(scan)) CACHE.set(scan, new Map());
    CACHE.get(scan).set(root, out);
  }
  return out;
}

// Info findings for one check: one per project and framework it does not
// read. meta: { rule, strength, cwe, top10, asvs? }; says: what the check
// would have judged ("which routes change data with no sign-in").
export function notReadFindings(root, check, meta, says) {
  return unreadFrameworks(root).map((u) => {
    const locations = [{ file: u.file, line: u.line }];
    return finding({
      specialist: 'kerckhoffs', check, severity: 'info',
      fingerprint: fingerprint(check, 'not-read', u.project, u.id),
      message: `Routes in ${u.name} are not read: ${u.file}:${u.line} depends on ${u.package}, and ${check} did not judge ${says}. Nothing here says they are safe: check them by hand until KERCKHOFFS reads ${u.name}.`,
      floor: 'security', detection: ['static'], rules: [meta.rule], where: { locations },
      extension: checked({ strength: meta.strength, cwe: meta.cwe, ...(meta.asvs ? { asvs: meta.asvs } : {}), top10: meta.top10 }, u.file),
    });
  });
}
