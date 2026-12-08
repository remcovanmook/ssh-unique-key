#!/bin/bash
# Stage: lint — shellcheck on shell scripts, ruff on Python. Both optional.
#
# Full default severity, no excluded rules (REFACTOR.md Phase 5 exit gate):
# shellcheck at its default (style) level, ruff with its default rule set,
# on the runtime code and the tests. A finding that is deliberate is
# disabled on its line, with the reason next to it.
set -u
cd "$REPO_ROOT"

rc=0

if command -v shellcheck >/dev/null; then
    while IFS= read -r f; do
        head -1 "$f" | grep -q '^#!.*bash' || continue
        if ! shellcheck "$f"; then
            rc=1
        fi
    done < <(git ls-files 'bin/*' 'install.sh' 'scripts/*' 'scripts/check.d/*' 'tests/bash/*.sh')
    # The sourced include has no shebang; lint it explicitly as bash.
    if ! shellcheck -s bash bin/_ssh-unique-key.inc.sh; then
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
