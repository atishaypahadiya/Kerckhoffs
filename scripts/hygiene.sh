#!/usr/bin/env bash
# Hygiene. Fails when content about to be committed, a commit message, a
# tracked file, or a file's path matches a private term: claims that this
# repository or its contents were made by an automated tool (trailers,
# "generated with" lines, tool names given as author), and any names the terms
# file bans outright. What counts is set by the patterns, not by this script.
#
# The patterns live in .kerckhoffs-private-terms, a local file kept out of the
# repository, so the public script does not carry the words it looks for. One
# extended regular expression per line, matched without case; blank lines and
# lines starting with # are skipped; "private <path>" names a path that must
# never be committed (the path itself, or anything under it when it is a prefix
# such as ".cache/"). A pattern may start with "subject ": a term banned even
# as subject matter, which other repositories may allowlist. This repository
# has no allowlist, so the prefix is stripped and the pattern is enforced like
# any other. scripts/setup.sh links the file to
# ~/.config/specialists/private-terms, shared by every specialist on the
# machine. Paths are checked against the patterns too.
#
# Any private terms file (this one, another specialist's, the shared list, a
# backup of one) is refused at any depth whatever the terms file says, and even
# without it; without the terms file only those are checked, with a notice.
# Other private paths, such as an agent's instructions file, are named only in
# the terms file, so no tracked file carries their names.
#
# A baseline outside the repository, ~/.config/specialists/baselines/kerckhoffs
# (or $KERCKHOFFS_HYGIENE_BASELINE), lists blob ids whose content is not
# scanned: old file versions kept in history by decision. A blob id names one
# exact content, so any other version of the same file, and any new commit that
# brings a listed line back, is scanned as usual. Paths and messages are always
# checked.
#
# Usage:
#   scripts/hygiene.sh staged          files staged for commit (pre-commit hook)
#   scripts/hygiene.sh msg <file>      a commit message (commit-msg hook)
#   scripts/hygiene.sh all             every tracked file and every commit message
#   scripts/hygiene.sh history [revs]  every path at every commit in revs (default
#                                      main), each distinct content once, and each
#                                      commit's message; run it on
#                                      origin/main..main before a push
#
# Setup on a fresh clone: scripts/setup.sh
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
terms_file="$root/.kerckhoffs-private-terms"
baseline_file="${KERCKHOFFS_HYGIENE_BASELINE:-$HOME/.config/specialists/baselines/kerckhoffs}"
baselined=" "
if [[ -f "$baseline_file" ]]; then
  while read -r id _; do
    [[ "$id" =~ ^[0-9a-f]{40}$ ]] && baselined="$baselined$id "
  done < "$baseline_file"
fi
skipped=0
in_baseline() { [[ "$baselined" == *" $1 "* ]] && skipped=$((skipped + 1)); }
mode="${1:-}"

# Refused at any depth, matched without case.
always_private='(^|/)([^/]*-)?private-terms'

patterns="$(mktemp)"
text="$(mktemp)"
trap 'rm -f "$patterns" "$text"' EXIT
# A pattern written to dodge a plain search (a letter in brackets, an escape,
# an optional group) still spells the term once regex syntax is removed, so
# each line and path is matched as written and again without it. Group openers
# and counted repeats go whole, or their ':' and digits would still split it.
# A full stop goes only inside a word: one before a space ends a sentence, and
# removing it would join two sentences into a phrase neither holds.
strip='s/\(\?(<?[=!]|:)//g; s/\{[0-9,]*\}//g; s/\.([^[:space:]])/\1/g; s/[][\\(){}?*+|^$]//g'
private_paths=()
if [[ -f "$terms_file" ]]; then
  grep -vE '^[[:space:]]*(#|$)' "$terms_file" | grep -v '^private ' \
    | sed -E 's/^[[:space:]]*subject[[:space:]]+//' > "$patterns" || true
  if [[ ! -s "$patterns" ]]; then
    echo "hygiene: .kerckhoffs-private-terms has no patterns; only private paths are checked" >&2
  fi
  while IFS= read -r line; do
    private_paths+=("${line#private }")
  done < <(grep '^private ' "$terms_file" || true)
elif [[ -L "$terms_file" ]]; then
  echo "hygiene: .kerckhoffs-private-terms links to $(readlink "$terms_file"), which does not exist; only built-in private paths are checked; run scripts/setup.sh" >&2
else
  echo "hygiene: .kerckhoffs-private-terms not found; only built-in private paths are checked; run scripts/setup.sh" >&2
fi

failed=0
report() { echo "hygiene: $1" >&2; failed=1; }

is_private() {
  local f="$1" p
  printf '%s\n' "$f" | grep -qiE "$always_private" && return 0
  for p in "${private_paths[@]+"${private_paths[@]}"}"; do
    [[ "$f" == "$p" || "$f" == "$p"* ]] && return 0
  done
  return 1
}

# Checks a path; $2 labels the report. Returns 1 for a private path, whose
# content is then not scanned.
check_path() {
  local f="$1" label="${2:-$1}"
  if is_private "$f"; then
    report "$label is private and must not be committed"
    return 1
  fi
  if [[ -s "$patterns" ]] && printf '%s\n' "$f" "$(printf '%s' "$f" | sed -E "$strip")" | grep -qEi -f "$patterns"; then
    report "$label: path matches a private term"
  fi
  return 0
}

# Reads text on stdin; reports each matching line under the given name.
# Binary content is skipped.
scan() {
  local name="$1" hits n
  [[ -s "$patterns" ]] || return 0
  cat > "$text"
  grep -Iq '' "$text" || return 0
  hits="$(grep -nEi -f "$patterns" "$text" | cut -d: -f1; sed -E "$strip" "$text" | grep -nEi -f "$patterns" | cut -d: -f1)" || true
  [[ -z "$hits" ]] && return 0
  while IFS= read -r n; do
    report "$name:$n matches a private term: $(sed -n "${n}p" "$text")"
  done < <(sort -nu <<< "$hits")
}

case "$mode" in
  staged)
    while IFS= read -r -d '' f; do
      check_path "$f" || continue
      in_baseline "$(git rev-parse ":$f")" && continue
      scan "$f" < <(git show ":$f")
    done < <(git diff --cached --name-only --diff-filter=ACMR -z)
    ;;
  msg)
    [[ -n "${2:-}" ]] || { echo "usage: scripts/hygiene.sh msg <file>" >&2; exit 2; }
    scan "commit message" < <(grep -v '^#' "$2" || true)
    ;;
  all)
    while IFS= read -r -d '' f; do
      check_path "$f" || continue
      [[ -f "$root/$f" ]] || continue
      in_baseline "$(git hash-object -- "$root/$f")" && continue
      scan "$f" < "$root/$f"
    done < <(git ls-files -z)
    if git rev-parse --verify -q HEAD > /dev/null; then
      while IFS= read -r hash; do
        scan "commit ${hash:0:7}" < <(git log -1 --format=%B "$hash")
      done < <(git rev-list HEAD)
    fi
    ;;
  history)
    revs="${2:-main}"
    if ! git rev-parse -q --verify "${revs##*..}^{commit}" > /dev/null; then
      echo "hygiene: no such revision: $revs" >&2
      exit 2
    fi
    commits=0 paths=0 contents=0 seen=" "
    while IFS= read -r c; do
      commits=$((commits + 1))
      short="${c:0:7}"
      scan "commit $short message" < <(git log -1 --format=%B "$c")
      while IFS= read -r -d '' entry; do
        paths=$((paths + 1))
        f="${entry#*$'\t'}"
        read -r _ type obj <<< "${entry%%$'\t'*}"
        check_path "$f" "$short:$f" || continue
        # Each distinct content once, under the first commit and path holding it.
        [[ "$type" == blob ]] || continue
        [[ "$seen" == *" $obj "* ]] && continue
        seen="$seen$obj "
        in_baseline "$obj" && continue
        contents=$((contents + 1))
        scan "$short:$f" < <(git cat-file blob "$obj")
      done < <(git ls-tree -r -z "$c")
    done < <(git rev-list "$revs")
    echo "hygiene: history $revs: $commits commits, $paths paths, $contents distinct contents checked, $skipped in the baseline skipped" >&2
    ;;
  *)
    echo "usage: scripts/hygiene.sh staged | msg <file> | all | history [revs]" >&2
    exit 2
    ;;
esac

exit "$failed"
