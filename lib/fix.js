// Suggested fixes as edits a test (or a fix agent) can apply. A finding's
// kerckhoffs.fix is { edits, note }: edits that, applied to the subject,
// make the check stop reporting it; note says what the edits leave to the
// owner (rotating a key, writing the policies a table still needs).
//
// An edit is one of:
//   { file, line, column, length, replace }  replace length characters at
//                                            line and column (1-based)
//   { create, text }                          write a new file
//   { remove }                                delete a file
// Edits never hold a secret's value: a positional edit names where a value
// is and how long it is, not what it is.
//
// Every fix is tested: scripts/fix-test.js applies each planted finding's
// fix to a copy of the vulnerable twin and re-runs the check (see
// fixtures/PLAN.md, ground rule 7).

import { readFileSync, writeFileSync, rmSync, mkdirSync } from 'node:fs';
import { join, dirname, posix } from 'node:path';

// ---- SQL: fixes are new migrations, never edits to applied ones ----

const quoteIdent = (s) => (/^[a-z_][a-z0-9_$]*$/.test(s) ? s : `"${s.replaceAll('"', '""')}"`);
export const tableName = (t) => `${quoteIdent(t.schema)}.${quoteIdent(t.name)}`;
const quoteName = (s) => `"${s.replaceAll('"', '""')}"`;

// A migration path that sorts after every existing one: the last
// migration's number plus one, same width.
export function nextMigration(project, slug) {
  const last = project.migrations.map((m) => posix.basename(m).match(/^([0-9]+)_/)?.[1]).filter(Boolean).sort().pop() ?? '0';
  const next = (BigInt(last) + 1n).toString().padStart(last.length, '0');
  return posix.join(project.dir, 'migrations', `${next}_${slug}.sql`);
}

// The expression that scopes a row to the caller, as the brief declares
// it. The outer column is always qualified with its table: bare, inside a
// subquery it would name the subquery's own column if it had one.
export function scoped(entry, brief, t) {
  if (entry.access === 'owner' && entry.via) {
    const parentOwner = brief?.tables?.[entry.via.parent]?.owner ?? '<owner column>';
    return `exists (select 1 from ${entry.via.parent} p where p.${entry.via.key ?? 'id'} = ${quoteIdent(t.name)}.${entry.via.column} and p.${parentOwner} = (select auth.uid()))`;
  }
  if (entry.access === 'owner') return `(select auth.uid()) = ${entry.owner}`;
  if (entry.access === 'tenant') return `exists (select 1 from ${entry.members.table} m where m.${entry.members.tenant} = ${quoteIdent(t.name)}.${entry.tenant} and m.${entry.members.user} = (select auth.uid()))`;
  return null;
}

// A table with row-level security off: a migration that enables it.
export function enableFix(project, t) {
  return {
    edits: [{ create: nextMigration(project, `fix_${t.schema}_${t.name}_rls`.replace(/[^A-Za-z0-9_]/g, '_')), text: `alter table ${tableName(t)} enable row level security;\n` }],
    note: 'With row-level security on and no policy, no client reaches the table; add the policies it needs.',
  };
}

// Policies that let a caller past the brief: a migration that drops each
// and, for owner and tenant tables, creates it again scoped to the caller.
// public-read: a write policy is dropped (a for all policy keeps its read
// as a select policy). server: dropped. null when there is nothing concrete
// to suggest (an undeclared table, or a brief without the owner column).
export function policyFix(project, t, entry, brief, cmd, policies) {
  if (!entry || !policies.length) return null;
  const expr = scoped(entry, brief, t);
  if ((entry.access === 'owner' || entry.access === 'tenant') && (!expr || expr.includes('<owner column>'))) return null;
  const lines = [];
  for (const p of policies) {
    lines.push(`drop policy ${quoteName(p.name)} on ${tableName(t)};`);
    const head = `create policy ${quoteName(p.name)} on ${tableName(t)}${p.permissive ? '' : ' as restrictive'}`;
    const to = `to ${p.roles.map(quoteIdent).join(', ')}`;
    if (entry.access === 'owner' || entry.access === 'tenant') {
      const using = p.cmd === 'insert' ? '' : ` using (${expr})`;
      const check = ['insert', 'update', 'all'].includes(p.cmd) ? ` with check (${expr})` : '';
      lines.push(`${head} for ${p.cmd} ${to}${using}${check};`);
    } else if (entry.access === 'public-read' && p.cmd === 'all' && p.using) {
      lines.push(`${head} for select ${to} using (true);`);
    }
  }
  return {
    edits: [{ create: nextMigration(project, `fix_${t.schema}_${t.name}_${cmd}`.replace(/[^A-Za-z0-9_]/g, '_')), text: lines.join('\n') + '\n' }],
    note: entry.access === 'owner' || entry.access === 'tenant'
      ? `Recreates ${policies.length === 1 ? 'the policy' : 'the policies'} scoped to the caller, keeping name, command and roles.`
      : `Drops ${policies.length === 1 ? 'the policy' : 'the policies'}; writes belong on the server, with the secret key.`,
  };
}

// ---- Text ----

// The span of a source map's "sourcesContent" array: { index, length } or
// null. Strings are skipped while matching brackets.
export function sourcesContentSpan(text) {
  const m = /"sourcesContent"\s*:\s*\[/.exec(text);
  if (!m) return null;
  const start = m.index + m[0].length - 1;
  let depth = 0;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (c === '"') { for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === '\\') i++; continue; }
    if (c === '[') depth++;
    if (c === ']' && --depth === 0) return { index: start, length: i - start + 1 };
  }
  return null;
}

// 1-based line and column of an index.
export function place(text, index) {
  const before = text.slice(0, index);
  return { line: before.split('\n').length, column: index - (before.lastIndexOf('\n') + 1) + 1 };
}

// ---- Applying ----

// Applies fixes to a tree. Identical edits (two findings with one fix) are
// applied once; positional edits in one file go from the end backwards, and
// edits that overlap are an error.
export function apply(root, fixes) {
  const seen = new Set();
  const edits = [];
  for (const f of fixes) for (const e of f.edits) { const k = JSON.stringify(e); if (!seen.has(k)) { seen.add(k); edits.push(e); } }
  const byFile = new Map();
  for (const e of edits.filter((x) => x.file)) {
    if (!byFile.has(e.file)) byFile.set(e.file, []);
    byFile.get(e.file).push(e);
  }
  for (const [file, list] of byFile) {
    let text = readFileSync(join(root, file), 'utf8');
    const lineStarts = [0];
    for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) lineStarts.push(i + 1);
    const spans = list.map((e) => ({ e, at: lineStarts[e.line - 1] + e.column - 1 })).sort((a, b) => b.at - a.at);
    for (let i = 1; i < spans.length; i++) if (spans[i].at + spans[i].e.length > spans[i - 1].at) throw new Error(`fix: overlapping edits in ${file}`);
    for (const { e, at } of spans) text = text.slice(0, at) + e.replace + text.slice(at + e.length);
    writeFileSync(join(root, file), text);
  }
  for (const e of edits.filter((x) => x.create)) { mkdirSync(dirname(join(root, e.create)), { recursive: true }); writeFileSync(join(root, e.create), e.text); }
  for (const e of edits.filter((x) => x.remove)) rmSync(join(root, e.remove));
}
