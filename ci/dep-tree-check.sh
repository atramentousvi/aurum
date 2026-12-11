#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Reviews the resolved dependency graph, with features, for networking crates
# and for networking features of otherwise acceptable crates. This is the
# second layer behind deny.toml: it also catches a crate such as tokio being
# built with its "net" feature by something deep in the GUI stack.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Crates that must not appear anywhere in the graph, on any target.
banned_crates='reqwest|hyper|hyper-util|h2|h3|ureq|isahc|curl|curl-sys|surf|attohttpc|tonic|openssl|openssl-sys|native-tls|rustls|socket2|quinn|tungstenite|trust-dns-resolver|hickory-resolver|async-net'
# Crate features that enable sockets.
banned_features='(tokio|mio|async-std|smol) feature "net"'

tree="$(cargo tree --workspace --locked --target all --edges features,normal,build,dev --prefix none)"

status=0
if hits="$(printf '%s\n' "$tree" | grep -E "^(${banned_crates}) (v[0-9]|feature )" | sort -u)"; then
    echo "dep-tree-check: networking crates in the dependency graph:" >&2
    printf '%s\n' "$hits" >&2
    status=1
fi
if hits="$(printf '%s\n' "$tree" | grep -E "^${banned_features}" | sort -u)"; then
    echo "dep-tree-check: networking features enabled:" >&2
    printf '%s\n' "$hits" >&2
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "dep-tree-check: ok"
fi
exit "$status"
