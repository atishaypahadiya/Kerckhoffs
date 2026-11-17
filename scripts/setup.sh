#!/usr/bin/env bash
# Run once after cloning. Points git at the repository's hooks, so the
# authorship hygiene check runs on every commit, and creates the local terms
# file the check reads if it does not exist yet. The terms file is ignored by
# git and stays on this machine; add one pattern per line (see
# scripts/hygiene.sh).
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

git config core.hooksPath scripts/hooks
chmod +x scripts/hygiene.sh scripts/hooks/*
echo "setup: hooks enabled (core.hooksPath = scripts/hooks)"

terms=".kerckhoffs-private-terms"
if [[ -f "$terms" ]]; then
  echo "setup: $terms exists; left as it is"
else
  : > "$terms"
  echo "setup: created an empty $terms; add patterns to it, or the check has nothing to look for"
fi

if ! git check-ignore -q "$terms"; then
  echo "setup: $terms is not ignored by git; add it to .gitignore before committing" >&2
  exit 1
fi
