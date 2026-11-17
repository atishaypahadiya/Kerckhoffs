// One file's failure is that file's, not the scan's (fixtures/PLAN.md,
// ground rule 8). Every check reads file by file; an error while reading or
// judging one file marks that file unread, which makes the report partial
// with the file and the error named, and the check goes on to the next file.
//
// An error's message can quote what it failed on (JSON.parse quotes the
// text around the fault, fs errors give absolute paths), and a report must
// never carry a value or the owner's home directory. So the message is
// described, not copied: quoted spans and long unbroken runs are cut out.

// A short, value-free description of an error.
export function describe(e) {
  const kind = e?.code ?? e?.name ?? 'Error';
  const msg = String(e?.message ?? '')
    .replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, '…')
    .replace(/(?:\/|[A-Za-z]:\\)[^\s,;)]+/g, '…')
    .replace(/[A-Za-z0-9_+/=.-]{24,}/g, '…')
    .replace(/^[A-Z]+: /, '')
    .slice(0, 160);
  return msg ? `${kind}: ${msg}` : kind;
}

// The gap for a file an error stopped.
export const unread = (file, e) => `${file}: not read, an error stopped it (${describe(e)})`;

// Runs fn for one file; on an error, records the file as unread in gaps and
// returns fallback.
export function perFile(gaps, file, fn, fallback = undefined) {
  try { return fn(); } catch (e) { gaps.push(unread(file, e)); return fallback; }
}

// A file's text, decoded strictly: bytes that are not UTF-8 throw rather
// than turn into replacement characters, so a file that is not text is
// unread, not misread. A byte order mark is dropped.
const strict = new TextDecoder('utf-8', { fatal: true });
export const decode = (buf) => strict.decode(buf);
