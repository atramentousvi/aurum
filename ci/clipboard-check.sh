#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Checks `--copy` on X11: the value reaches the clipboard, is emptied after
# the configured time, and is left alone if the user copied something else
# meanwhile. Needs an X server (run under xvfb-run) and xclip.
#
# Usage: xvfb-run -a bash ci/clipboard-check.sh PATH-TO-AURUM-BINARY

set -euo pipefail

bin=$1
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
chmod 700 "$home"
export AURUM_HOME=$home AURUM_VAULT=$home/v.aurum
printf 'clipboard_clear_seconds = 5\n' >"$home/settings.toml"

get() { xclip -selection clipboard -out 2>/dev/null || true; }
fail() { echo "clipboard-check: $*" >&2; exit 1; }

printf 'pw\n' | "$bin" init --kdf-memory-mib 64 --kdf-passes 3 --no-recovery >/dev/null
printf 'pw\nclip-check-secret\n' | "$bin" add --title A --group / >/dev/null

printf 'pw\n' | "$bin" get A --copy 2>/dev/null
[ "$(get)" = clip-check-secret ] || fail "the password did not reach the clipboard"
sleep 7
[ -z "$(get)" ] || fail "the clipboard still holds the value after the clear time"

printf 'pw\n' | "$bin" get A --copy 2>/dev/null
printf 'something the user copied' | xclip -selection clipboard -in
sleep 7
[ "$(get)" = 'something the user copied' ] || fail "a value the user copied was cleared"

echo "clipboard-check: ok"
