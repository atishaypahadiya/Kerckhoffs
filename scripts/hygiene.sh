#!/usr/bin/env bash
# Hygiene. Fails when content about to be committed, a commit message, a
# tracked file, or a file's path matches a private term: claims that this
# repository or its contents were made by an automated tool (trailers,
# "generated with" lines, tool names given as author), and any names the terms
# file bans outright.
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
# whatever the patterns say. Paths are checked against the patterns too, so a
# file named after a banned term (an agent's instruction file or settings
# folder, say) is caught without this script naming it.
#
# Usage:
#   scripts/hygiene.sh staged        files staged for commit (pre-commit hook)
#   scripts/hygiene.sh msg <file>    a commit message (commit-msg hook)
#   scripts/hygiene.sh all           every tracked file and every commit message
#   scripts/hygiene.sh history [<rev>]
#                                    every file at every commit in <rev> (default
#                                    main; a range such as origin/main..main
#                                    checks what a push adds), and their messages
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

# Reports a path that matches a pattern.
scan_path() {
  [[ -s "$patterns" ]] || return 0
  if printf '%s\n' "$1" | grep -qEi -f "$patterns"; then
    report "$1: path matches a private term"
  fi
}

# Checks one path and its content (on stdin) under the given name.
check_file() {
  local f="$1" name="$2"
  if is_private "$f"; then report "$name is private and must not be committed"; return; fi
  scan_path "$name"
  scan "$name"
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
      check_file "$f" "$f" < <(git show ":$f")
    done < <(git diff --cached --name-only --diff-filter=ACMR -z)
    ;;
  msg)
    [[ -n "${2:-}" ]] || { echo "usage: scripts/hygiene.sh msg <file>" >&2; exit 2; }
    scan "commit message" < <(grep -v '^#' "$2" || true)
    ;;
  all)
    while IFS= read -r -d '' f; do
      if [[ -f "$root/$f" ]]; then check_file "$f" "$f" < "$root/$f"; else check_file "$f" "$f" < /dev/null; fi
    done < <(git ls-files -z)
    if git rev-parse --verify -q HEAD > /dev/null; then
      while IFS= read -r hash; do
        scan "commit ${hash:0:7}" < <(git log -1 --format=%B "$hash")
      done < <(git rev-list HEAD)
    fi
    ;;
  history)
    rev="${2:-main}"
    if ! git rev-list -n 1 "$rev" -- > /dev/null 2>&1; then
      echo "hygiene: $rev is not a revision or range git knows" >&2
      exit 2
    fi
    commits=0 versions=0
    while IFS= read -r c; do
      commits=$((commits + 1))
      scan "commit ${c:0:7} message" < <(git log -1 --format=%B "$c")
      while IFS= read -r -d '' f; do
        versions=$((versions + 1))
        check_file "$f" "${c:0:7}:$f" < <(git show "$c:$f")
      done < <(git ls-tree -r -z --name-only "$c")
    done < <(git rev-list "$rev")
    echo "hygiene: history $rev: $commits commits, $versions file versions checked" >&2
    ;;
  *)
    echo "usage: scripts/hygiene.sh staged | msg <file> | all | history [<rev>]" >&2
    exit 2
    ;;
esac

exit "$failed"
