#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Runs `aurum ssh-agent` under strace while OpenSSH lists its keys and has
# it sign, then checks every socket system call: each socket must be a Unix
# socket, and nothing may bind or connect to any other address family
# (ADR 0028). Needs Linux, strace and the OpenSSH client.
#
# Usage: bash ci/ssh-agent-check.sh PATH-TO-AURUM-BINARY KEY-DIR
#   KEY-DIR holds the test keys k_ed and k_ed.pub.

set -euo pipefail

bin=$(realpath "$1")
keys=$(realpath "$2")
work=$(mktemp -d)
agent_pid=
# Stopping strace would only detach it, so stop the agent it traces (on
# Unix `aurum ssh-agent` becomes the agent, so it is strace's only child).
stop_agent() {
    pkill -TERM -P "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
    agent_pid=
}
cleanup() {
    if [ -n "$agent_pid" ]; then stop_agent; fi
    rm -rf "$work"
}
trap cleanup EXIT
chmod 700 "$work"
export AURUM_HOME=$work/home AURUM_VAULT=$work/v.aurum
fail() { echo "ssh-agent-check: $*" >&2; exit 1; }

printf 'pw\n' | "$bin" init --kdf-memory-mib 64 --kdf-passes 3 --no-recovery >/dev/null
printf 'pw\n' | "$bin" add --title Ed --group / --no-password >/dev/null
printf 'pw\n' | "$bin" edit Ed --ssh-key "$keys/k_ed" >/dev/null 2>&1

mkdir -m 700 "$work/s"
sock=$work/s/a.sock
mkfifo "$work/in"
strace -f -qq -e trace=%network -o "$work/trace" \
    "$bin" ssh-agent --socket "$sock" <"$work/in" >"$work/out" 2>"$work/err" &
agent_pid=$!
exec 3>"$work/in"
printf 'pw\n' >&3

for _ in $(seq 1 100); do
    [ -S "$sock" ] && grep -q SSH_AUTH_SOCK "$work/out" && break
    sleep 0.2
done
[ -S "$sock" ] || fail "the agent did not start: $(cat "$work/err")"

export SSH_AUTH_SOCK=$sock
ssh-add -l | grep -q '(ED25519)' || fail "ssh-add does not list the key"
cd "$work"
printf 'signed\n' >msg
ssh-keygen -Y sign -f "$keys/k_ed.pub" -n check msg >sign.log 2>&1 \
    || fail "the agent did not sign: $(cat sign.log)"
printf 'checker %s\n' "$(cut -d' ' -f1,2 "$keys/k_ed.pub")" >allowed
ssh-keygen -Y verify -f allowed -I checker -n check -s msg.sig <msg >/dev/null \
    || fail "the signature does not verify"

stop_agent

[ -s trace ] || fail "strace recorded nothing"
grep -q 'bind(.*AF_UNIX' trace || fail "no Unix socket bind was traced"
# Every socket and socketpair must be AF_UNIX; every address must be AF_UNIX.
bad=$(grep -E 'socket(pair)?\(' trace | grep -v 'AF_UNIX' || true)
bad+=$(grep -E 'sa_family=' trace | grep -vE 'sa_family=AF_UNIX' || true)
bad+=$(grep -E 'AF_INET|AF_INET6|AF_NETLINK|AF_PACKET' trace || true)
[ -z "$bad" ] || fail "non-Unix socket activity: $bad"
echo "ssh-agent-check: ok ($(wc -l <trace) socket calls, all AF_UNIX)"
