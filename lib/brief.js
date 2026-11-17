// kerckhoffs.brief.json: who may reach each table (schema/brief.schema.json).
// The brief for a Supabase project is the nearest one in the project's base
// directory or a directory above it, within the scan root.

import { readFileSync, existsSync } from 'node:fs';
import { join, posix } from 'node:path';
import { validate } from '../core/schema.js';
import { within } from './env.js';
import { describe } from './isolate.js';

export const BRIEF = 'kerckhoffs.brief.json';
const schema = JSON.parse(readFileSync(new URL('../schema/brief.schema.json', import.meta.url), 'utf8'));

// { brief, file } or { brief: null, file: null }; gaps for a brief that is
// there but cannot be read or does not match the schema (a reading failure:
// the checks cannot judge against a brief they could not read).
export function briefFor(root, base) {
  const gaps = [];
  for (let dir = base; ; dir = posix.dirname(dir)) {
    const d = dir === '.' ? '' : dir;
    const file = d ? `${d}/${BRIEF}` : BRIEF;
    if (existsSync(join(root, file))) {
      if (!within(root, join(root, file))) return { brief: null, file, gaps: [`${file}: not read, a symlink on the way`] };
      let brief;
      try { brief = JSON.parse(readFileSync(join(root, file), 'utf8')); } catch (e) { return { brief: null, file, gaps: [`${file}: not valid JSON (${describe(e)})`] }; }
      const errors = validate(schema, brief);
      if (errors.length) return { brief: null, file, gaps: [`${file}: does not match schema/brief.schema.json: ${errors.slice(0, 3).join('; ')}`] };
      return { brief, file, gaps };
    }
    if (d === '') return { brief: null, file: null, gaps };
  }
}
