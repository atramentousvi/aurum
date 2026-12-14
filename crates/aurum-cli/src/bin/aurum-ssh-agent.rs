// SPDX-License-Identifier: GPL-3.0-only

//! `aurum-ssh-agent`: the SSH agent, started by `aurum ssh-agent`. It is a
//! program of its own so that `aurum` links no socket functions (ADR 0028).

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    aurum_cli::main_ssh_agent()
}
