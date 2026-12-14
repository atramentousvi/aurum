// SPDX-License-Identifier: GPL-3.0-only

//! `aurum`: the Aurum command-line application.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    aurum_cli::main_aurum()
}
