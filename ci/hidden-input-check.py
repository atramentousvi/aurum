# SPDX-License-Identifier: GPL-3.0-only
"""Drives `aurum` through a pseudo-terminal and checks that hidden prompts
do not echo, and that backspace, Ctrl-U, Ctrl-C and Ctrl-D behave.

Usage: python3 -I ci/hidden-input-check.py PATH-TO-AURUM-BINARY
Unix only: Windows consoles are not reachable from here.
"""
import os, pty, sys, time, select, tempfile
binp = sys.argv[1]
home = tempfile.mkdtemp()
os.chmod(home, 0o700)
env = dict(os.environ, AURUM_HOME=home, AURUM_VAULT=os.path.join(home, "v.aurum"))
def run(args, inputs):
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(binp, [binp] + args, env)
    out = b""
    def drain(t=1.0):
        nonlocal out
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try: d = os.read(fd, 4096)
                except OSError: return
                if not d: return
                out += d
    for i in inputs:
        drain(0.5); os.write(fd, i)
    drain(6)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st), out
secret = b"Tr0ub4dor&3-pty"
code, out = run(["init", "--kdf-memory-mib", "64", "--kdf-passes", "3", "--no-recovery"], [secret + b"\r", secret + b"\r"])
print("init", code, out)
assert code == 0 and secret not in out
code, out = run(["ls"], [b"wrong\x7f\x7f\x7f\x7f\x7f" + secret + b"\r"])
print("ls backspace", code, out); assert code == 0 and secret not in out
code, out = run(["ls"], [b"abc\x15" + secret + b"\r"])
print("ls ctrl-u", code, out); assert code == 0
code, out = run(["ls"], [b"abc\x03"])
print("ctrl-c", code, out); assert code != 0 and b"cancelled" in out
code, out = run(["ls"], [b"\x04"])
print("ctrl-d", code, out); assert code != 0
print("PTY OK")
