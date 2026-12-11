#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Mechanical checks for repository rules that the compiler does not enforce:
#   1. every source file starts with the SPDX identifier;
#   2. every crate root except aurum-os carries #![forbid(unsafe_code)];
#   3. only aurum-os opts out of the workspace lint table;
#   4. the names of the project that inspired Aurum appear in exactly one
#      README line and nowhere in code, scripts or user-facing files.
#      Governance documents that state the provenance rule are exempt:
#      CLAUDE.md, CONTRIBUTING.md and docs/.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
status=0
fail() { echo "check-source-rules: $*" >&2; status=1; }

# 1. SPDX headers. Shell scripts carry it on line 2, after the shebang.
spdx='SPDX-License-Identifier: GPL-3.0-only'
while IFS= read -r file; do
    case "$file" in
        Cargo.lock|supply-chain/*) continue ;;
    esac
    if ! head -n 2 -- "$file" | grep -qF -- "$spdx"; then
        fail "missing SPDX header: $file"
    fi
done < <(git ls-files -- '*.rs' '*.sh' '*.py' '*.toml' '*.yml' '*.yaml')

# 2 and 3. Unsafe policy per crate.
for manifest in crates/*/Cargo.toml; do
    crate_dir="$(dirname "$manifest")"
    crate="$(basename "$crate_dir")"
    for root in "$crate_dir/src/lib.rs" "$crate_dir/src/main.rs"; do
        [ -f "$root" ] || continue
        if [ "$crate" = "aurum-os" ]; then
            grep -qE '^#!\[deny\(unsafe_code\)\]' "$root" \
                || fail "$root must carry #![deny(unsafe_code)]"
        else
            grep -qE '^#!\[forbid\(unsafe_code\)\]' "$root" \
                || fail "$root must carry #![forbid(unsafe_code)]"
        fi
    done
    if [ "$crate" != "aurum-os" ]; then
        grep -A1 -x -F '[lints]' "$manifest" | grep -q -x -F 'workspace = true' \
            || fail "$manifest must inherit the workspace lints"
        if grep -rnE --include='*.rs' '(allow|expect)\(unsafe_code\)' "$crate_dir"; then
            fail "$crate must not relax unsafe_code"
        fi
    fi
done

# 4. Naming rule. The pattern is split so this file does not match itself.
name_pattern='kee''pass'
count="$(grep -ciE -- "$name_pattern" README.md || true)"
[ "$count" = "1" ] || fail "README.md must mention the inspiring project on exactly one line (found $count)"
if hits="$(git ls-files | grep -vE '^(README\.md|CLAUDE\.md|CONTRIBUTING\.md|docs/)' \
        | xargs -r grep -nIiE -- "$name_pattern")"; then
    printf '%s\n' "$hits" >&2
    fail "the inspiring project's name may appear only in the README credit line"
fi

if [ "$status" -eq 0 ]; then
    echo "check-source-rules: ok"
fi
exit "$status"
