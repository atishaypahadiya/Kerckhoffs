#!/usr/bin/env bash
# Run once after cloning. Points git at the repository's hooks, so the
# authorship hygiene check runs on every commit, and links the terms file the
# check reads to the one shared by every specialist on this machine:
#
#   .kerckhoffs-private-terms -> ~/.config/specialists/private-terms
#
# The shared file lives outside every repository and is never committed; the
# link is ignored by git. Add one pattern per line to the shared file (see
# scripts/hygiene.sh).
#
# - Shared file exists: link to it. A local file with different content is
#   never overwritten; setup stops and says so.
# - Shared file missing: create it, from the local file's patterns if there
#   is a local file, otherwise empty (with a warning), then link to it.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

local_terms=".kerckhoffs-private-terms"
shared_dir="$HOME/.config/specialists"
shared="$shared_dir/private-terms"

git config core.hooksPath scripts/hooks
chmod +x scripts/hygiene.sh scripts/hooks/*
echo "setup: hooks enabled (core.hooksPath = scripts/hooks)"

if ! git check-ignore -q "$local_terms"; then
  echo "setup: $local_terms is not ignored by git; add it to .gitignore first" >&2
  exit 1
fi
case "$shared" in
  "$root"/*) echo "setup: the shared terms file must be outside the repository" >&2; exit 1 ;;
esac

if [[ -L "$local_terms" && "$(readlink "$local_terms")" == "$shared" && -f "$shared" ]]; then
  echo "setup: $local_terms already links to $shared"
  exit 0
fi

mkdir -p "$shared_dir"
chmod 700 "$shared_dir"

if [[ -f "$shared" ]]; then
  if [[ -f "$local_terms" && ! -L "$local_terms" ]] && ! cmp -s "$local_terms" "$shared"; then
    echo "setup: $local_terms differs from $shared; merge them by hand, delete $local_terms, and run setup again" >&2
    exit 1
  fi
else
  if [[ -f "$local_terms" && ! -L "$local_terms" ]]; then
    cp "$local_terms" "$shared"
    echo "setup: created $shared from the patterns in $local_terms"
  else
    : > "$shared"
    echo "setup: created an empty $shared; add patterns to it, or the check has nothing to look for" >&2
  fi
  chmod 600 "$shared"
fi

ln -sfn "$shared" "$local_terms"
echo "setup: $local_terms -> $shared"
