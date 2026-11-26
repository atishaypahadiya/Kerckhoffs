// One file's failure is that file's, not the scan's (fixtures/PLAN.md,
// ground rule 8). Every check reads file by file; an error while reading or
// judging one file marks that file unread, which makes the report partial
// with the file and the error named, and the check goes on to the next file.
// A file's encoding is not such an error: text that is not UTF-8 is still
// decoded and scanned, and a binary file is skipped with a note (decode).
//
// An error's message can quote what it failed on (JSON.parse quotes the
// text around the fault, fs errors give absolute paths), and a report must
// never carry a value or the owner's home directory. So a message is never
// copied, with one exception: a Plain error, whose message KERCKHOFFS wrote
// and which never quotes the file. Any other error is described from an
// allowlist: its code or name, the position, line and column numbers in its
// message, and where in KERCKHOFFS's own code it was thrown.

import { fileURLToPath } from 'node:url';

// An error whose message is KERCKHOFFS's own text, safe to report: fixed
// words and names it knows, never content read from a file.
export class Plain extends Error {}

const HOME = fileURLToPath(new URL('..', import.meta.url));

// Where in KERCKHOFFS's code an error was thrown, as a path relative to the
// package, or null.
function thrownIn(e) {
  for (const line of String(e?.stack ?? '').split('\n').slice(1)) {
    const m = line.match(/(?:file:\/\/)?(\/[^():]+):(\d+):\d+\)?$/);
    if (m && m[1].startsWith(HOME) && !m[1].includes('/node_modules/')) return `${m[1].slice(HOME.length)}:${m[2]}`;
  }
  return null;
}

// A short, value-free description of an error.
export function describe(e) {
  if (e instanceof Plain) return e.message;
  const kind = /^[A-Z][A-Z0-9_]*$/.test(e?.code ?? '') ? e.code : /^[A-Za-z]+$/.test(e?.name ?? '') ? e.name : 'Error';
  const msg = String(e?.message ?? '');
  const at = ['position', 'line', 'column'].flatMap((k) => {
    const n = msg.match(new RegExp(`\\b${k}\\s+(\\d+)`))?.[1];
    return n ? [`${k} ${n}`] : [];
  });
  const where = thrownIn(e);
  return [kind, at.length ? `at ${at.join(', ')}` : null, where ? `thrown in ${where}` : null].filter(Boolean).join(', ');
}

// The gap for a file an error stopped.
export const unread = (file, e) => `${file}: not read, an error stopped it (${describe(e)})`;

// A file that is not text. Nothing in it is source, configuration or SQL, so
// skipping it leaves the scan complete: it is noted, not a gap.
export class Binary extends Plain {}

// Binary files skipped since the last takeSkipped, as notes. One scan runs
// at a time (lib/scope.js), and many checks meet the same file: a set, so
// each is said once.
const skipped = new Set();
export const takeSkipped = () => { const out = [...skipped].sort(); skipped.clear(); return out; };

// Records what stopped a file: a note for a binary file, a gap otherwise.
export function stopped(gaps, file, e) {
  if (e instanceof Binary) skipped.add(`${file}: skipped, ${e.message}`);
  else gaps.push(unread(file, e));
}

// Runs fn for one file; on an error, records the file as skipped or unread
// and returns fallback.
export function perFile(gaps, file, fn, fallback = undefined) {
  try { return fn(); } catch (e) { stopped(gaps, file, e); return fallback; }
}

// A file's text, whatever its encoding; throws Binary for a file that is
// not text. In order:
//   - UTF-16, by its byte order mark or, without one, by NUL bytes on one
//     side of nearly every pair (ASCII text in UTF-16 is half NULs): decoded
//     as UTF-16, exactly.
//   - valid UTF-8: decoded as it is; a byte order mark is dropped.
//   - not valid UTF-8, with a NUL byte in the first 8000 bytes (git's rule
//     for a binary file): Binary.
//   - not valid UTF-8 otherwise (Latin-1 or another 8-bit encoding, or a
//     few stray bytes): decoded as UTF-8 with U+FFFD for each byte sequence
//     that is not. The syntax every check reads is ASCII and is the same
//     bytes in those encodings, so code, keys, lines and columns are right;
//     only the non-ASCII letters are lost, and no encoding is guessed.
const strict = new TextDecoder('utf-8', { fatal: true });
const lenient = new TextDecoder('utf-8');
const utf16le = new TextDecoder('utf-16le');
const SAMPLE = 8000;

function utf16(buf, bigEndian) {
  const text = utf16le.decode(bigEndian ? Buffer.from(buf.subarray(0, buf.length - (buf.length % 2))).swap16() : buf);
  // UTF-32, or a binary file that begins like a byte order mark.
  if (text.includes('\0')) throw new Binary('a binary file (NUL characters when read as UTF-16)');
  return text;
}

// 'le' or 'be' for UTF-16 without a byte order mark, or null.
function utf16Order(buf) {
  const pairs = Math.floor(Math.min(buf.length, SAMPLE) / 2);
  if (pairs < 2) return null;
  let even = 0;
  let odd = 0;
  for (let i = 0; i < pairs; i++) { if (buf[2 * i] === 0) even++; if (buf[2 * i + 1] === 0) odd++; }
  if (odd * 2 >= pairs && even * 10 <= odd) return 'le';
  if (even * 2 >= pairs && odd * 10 <= even) return 'be';
  return null;
}

export function decode(buf) {
  if (buf[0] === 0xff && buf[1] === 0xfe) return utf16(buf.subarray(2), false);
  if (buf[0] === 0xfe && buf[1] === 0xff) return utf16(buf.subarray(2), true);
  const order = utf16Order(buf);
  if (order) return utf16(buf, order === 'be');
  try { return strict.decode(buf); } catch { /* not UTF-8 */ }
  if (buf.subarray(0, SAMPLE).includes(0)) throw new Binary(`a binary file (not UTF-8, and a NUL byte in its first ${SAMPLE} bytes)`);
  return lenient.decode(buf);
}
