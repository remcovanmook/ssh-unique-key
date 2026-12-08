#!/bin/bash
# The bash validators against the shared corpus (tests/validators/corpus.tsv).
# tests/python/test_validators_corpus.py runs the same rows against Python.
set -u
REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
# shellcheck disable=SC2329  # called by the sourced validators
err() { return 1; }                       # validate_* call err; not used here
# shellcheck source=../../bin/_validators.inc.sh
source "$REPO_ROOT/bin/_validators.inc.sh"
rc=0; n=0; skipped=0
while IFS=$'\t' read -r kind expect input; do
    case "$kind" in ''|\#*) continue ;; esac
    case "$input" in *'\x00'*) skipped=$((skipped + 1)); continue ;; esac
    printf -v value '%b' "$input"
    if "is_valid_$kind" "$value"; then got=accept; else got=reject; fi
    n=$((n + 1))
    if [ "$got" != "$expect" ]; then
        echo "  FAIL bash $kind: expected $expect, got $got for: $input" >&2; rc=1
    fi
done < "$REPO_ROOT/tests/validators/corpus.tsv"
[ "$n" -gt 50 ] || { echo "  FAIL only $n corpus rows read" >&2; rc=1; }
exit "$rc"
