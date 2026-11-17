#!/usr/bin/env bash
# Hygiene. Fails when content about to be committed, a commit message, or a
# tracked file matches a private term: claims that this repository or its
# contents were made by an automated tool (trailers, "generated with" lines,
# tool names given as author), and any names the terms file bans outright.
# What counts is set by the patterns, not by this script.
#
# The patterns live in .kerckhoffs-private-terms, a local file kept out of the
# repository, so the public script does not carry the words it looks for. One
# extended regular expression per line, matched without case; blank lines and
# lines starting with # are skipped; "private <path>" names a path that must
# never be committed. A pattern may start with "subject ": a term banned even
# as subject matter, which other repositories may allowlist. This repository
# has no allowlist, so the prefix is stripped and the pattern is enforced like
# any other. Without the file the check is skipped with a notice.
# scripts/setup.sh links the file to ~/.config/specialists/private-terms, shared
# by every specialist on the machine. The link itself is never committed,
# whatever the patterns say.
#
# Usage:
#   scripts/hygiene.sh staged        files staged for commit (pre-commit hook)
#   scripts/hygiene.sh msg <file>    a commit message (commit-msg hook)
#   scripts/hygiene.sh all           every tracked file and every commit message
#
# Setup on a fresh clone: scripts/setup.sh
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
terms_file="$root/.kerckhoffs-private-terms"
mode="${1:-}"

if [[ ! -f "$terms_file" ]]; then
  if [[ -L "$terms_file" ]]; then
    echo "hygiene: skipped, .kerckhoffs-private-terms links to $(readlink "$terms_file"), which does not exist; run scripts/setup.sh" >&2
  else
    echo "hygiene: skipped, .kerckhoffs-private-terms not found; run scripts/setup.sh" >&2
  fi
  exit 0
fi

patterns="$(mktemp)"
trap 'rm -f "$patterns"' EXIT
grep -vE '^[[:space:]]*(#|$)' "$terms_file" | grep -v '^private ' \
  | sed -E 's/^[[:space:]]*subject[[:space:]]+//' > "$patterns" || true
if [[ ! -s "$patterns" ]]; then
  echo "hygiene: .kerckhoffs-private-terms has no patterns; nothing is checked" >&2
fi
private_paths=(".kerckhoffs-private-terms")
while IFS= read -r line; do
  private_paths+=("${line#private }")
done < <(grep '^private ' "$terms_file" || true)

failed=0
report() { echo "hygiene: $1" >&2; failed=1; }

is_private() {
  local f="$1" p
  for p in "${private_paths[@]+"${private_paths[@]}"}"; do
    [[ "$f" == "$p" || "$f" == "$p"* ]] && return 0
  done
  return 1
}

# Reads text on stdin; reports each matching line under the given name.
scan() {
  local name="$1" hits
  [[ -s "$patterns" ]] || return 0
  hits="$(grep -InEi -f "$patterns" || true)"
  [[ -z "$hits" ]] && return 0
  while IFS= read -r hit; do
    report "$name:${hit%%:*} matches a private term: ${hit#*:}"
  done <<< "$hits"
}

case "$mode" in
  staged)
    while IFS= read -r -d '' f; do
      if is_private "$f"; then report "$f is private and must not be committed"; continue; fi
      scan "$f" < <(git show ":$f")
    done < <(git diff --cached --name-only --diff-filter=ACMR -z)
    ;;
  msg)
    [[ -n "${2:-}" ]] || { echo "usage: scripts/hygiene.sh msg <file>" >&2; exit 2; }
    scan "commit message" < <(grep -v '^#' "$2" || true)
    ;;
  all)
    while IFS= read -r -d '' f; do
      if is_private "$f"; then report "$f is private and must not be committed"; continue; fi
      [[ -f "$root/$f" ]] && scan "$f" < "$root/$f"
    done < <(git ls-files -z)
    if git rev-parse --verify -q HEAD > /dev/null; then
      while IFS= read -r hash; do
        scan "commit ${hash:0:7}" < <(git log -1 --format=%B "$hash")
      done < <(git rev-list HEAD)
    fi
    ;;
  *)
    echo "usage: scripts/hygiene.sh staged | msg <file> | all" >&2
    exit 2
    ;;
esac

exit "$failed"
