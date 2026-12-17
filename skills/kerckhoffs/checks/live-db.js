// --live-db (docs/decisions.md D1): what the owner's local Supabase database
// answers about the project in the scanned directory. The connection is
// opened, bounded and closed by the caller (scanLiveDb in bin/kerckhoffs.js);
// this module asks its questions over it.

// { findings, attempts, skipped, contradicted, notes, gaps }: gaps make the
// report partial, notes do not.
export async function probe(root, { db, brief = null, only = null } = {}) {
  return { findings: [], attempts: [], skipped: [], contradicted: [], notes: [], gaps: [] };
}
