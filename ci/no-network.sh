#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Fails if any Rust source file references a networking API.
#
# Aurum is offline by construction. This script is a tripwire, not a proof:
# it catches the obvious ways of opening a socket in first-party code. The
# dependency graph is covered separately by deny.toml and ci/dep-tree-check.sh.
#
# Unix domain sockets (std::os::unix::net) and Windows named pipes are local
# IPC and are deliberately not matched.
#
# Usage:
#   ci/no-network.sh               scan crates/ and fuzz/ in the repository
#   ci/no-network.sh DIR...        scan the given directories
#   ci/no-network.sh --self-test   check that the patterns still detect things

set -euo pipefail

# Extended regular expressions, one per line.
patterns=(
    '(^|[^[:alnum:]_])(std|core)[[:space:]]*::[[:space:]]*net([^[:alnum:]_]|$)'
    '(^|[^[:alnum:]_])(std|core)[[:space:]]*::[[:space:]]*\{[^}]*(^|[^[:alnum:]_:])net([^[:alnum:]_]|$)'
    '(^|[^[:alnum:]_])(tokio|async_std|mio|smol)[[:space:]]*::[[:space:]]*net([^[:alnum:]_]|$)'
    '(^|[^[:alnum:]_])(tokio|async_std|mio|smol)[[:space:]]*::[[:space:]]*\{[^}]*(^|[^[:alnum:]_:])net([^[:alnum:]_]|$)'
    '(^|[^[:alnum:]_])(TcpStream|TcpListener|TcpSocket|UdpSocket)([^[:alnum:]_]|$)'
    '(^|[^[:alnum:]_])socket2([^[:alnum:]_]|$)'
)

scan() {
    # Prints offending lines and returns 1 if any are found.
    local found=0 dir pattern
    for dir in "$@"; do
        [ -d "$dir" ] || continue
        for pattern in "${patterns[@]}"; do
            if grep -rnE --include='*.rs' --exclude-dir=target -- "$pattern" "$dir"; then
                found=1
            fi
        done
    done
    return "$found"
}

self_test() {
    local tmp status=0
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    mkdir "$tmp/clean" "$tmp/bad"

    cat > "$tmp/clean/ok.rs" <<'RS'
use std::os::unix::net::UnixListener;
use std::{fs, io};
fn network_free(internet: u8) -> u8 { internet }
RS
    if ! scan "$tmp/clean" > /dev/null; then
        echo "self-test: clean sample was flagged" >&2
        status=1
    fi

    local i=0 sample
    local samples=(
        'use std::net::TcpStream;'
        'use std::{io, net};'
        'use std::{io, net::IpAddr};'
        'let s = std :: net :: Ipv4Addr::LOCALHOST;'
        'use tokio::net::TcpListener;'
        'use tokio::{io, net};'
        'fn f(s: UdpSocket) {}'
        'fn f(s: TcpStream) {}'
        'use socket2::Socket;'
        'use core::net::IpAddr;'
    )
    for sample in "${samples[@]}"; do
        i=$((i + 1))
        mkdir "$tmp/bad/$i"
        printf '%s\n' "$sample" > "$tmp/bad/$i/x.rs"
        if scan "$tmp/bad/$i" > /dev/null; then
            echo "self-test: not detected: $sample" >&2
            status=1
        fi
    done

    if [ "$status" -eq 0 ]; then
        echo "no-network self-test: ok ($i samples detected)"
    fi
    return "$status"
}

if [ "${1:-}" = "--self-test" ]; then
    self_test
    exit $?
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "$#" -eq 0 ]; then
    set -- "$root/crates" "$root/fuzz"
fi

if scan "$@"; then
    echo "no-network: ok"
else
    echo >&2
    echo "no-network: networking API referenced in source. Aurum is offline-only." >&2
    exit 1
fi
