#!/bin/bash
# Stage: lint — shellcheck on shell scripts, ruff on Python. Both optional.
#
# Full default severity, no excluded rules (REFACTOR.md Phase 5 exit gate):
# ShellCheck at its default (style) level, following sourced files (-x),
# and ruff with its default rule set, on the runtime code and the tests. A
# finding that is deliberate is disabled on its own line, with the reason.
set -u
cd "$REPO_ROOT" || exit 1

rc=0

if command -v shellcheck >/dev/null; then
    # Globs, not git ls-files: outside a git checkout that list is empty and
    # the stage would pass having checked nothing.
    n=0
    for f in bin/* install.sh scripts/* scripts/check.d/* tests/bash/*.sh; do
        [ -f "$f" ] || continue
        head -1 "$f" | grep -q '^#!.*bash' || continue
        n=$((n + 1))
        if ! shellcheck -x "$f"; then
            rc=1
        fi
    done
    if [ "$n" -eq 0 ]; then
        echo "lint: no shell scripts found" >&2
        rc=1
    fi
    # The sourced include has no shebang; lint it explicitly as bash.
    if ! shellcheck -x -s bash bin/_ssh-unique-key.inc.sh; then
        rc=1
    fi
else
    echo "[SKIP] tool 'shellcheck' not installed"
fi

if command -v ruff >/dev/null; then
    if ! ruff check lib tests/python; then
        rc=1
    fi
else
    echo "[SKIP] tool 'ruff' not installed"
fi

exit "$rc"
