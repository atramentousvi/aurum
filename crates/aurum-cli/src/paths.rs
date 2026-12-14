// SPDX-License-Identifier: GPL-3.0-only

//! Where Aurum keeps its settings and its rollback state file.
//!
//! `AURUM_HOME`, if set, holds both (useful for a portable setup and for
//! tests). Otherwise: on Linux the XDG base directories
//! (`$XDG_CONFIG_HOME/aurum`, default `~/.config/aurum`, and
//! `$XDG_STATE_HOME/aurum`, default `~/.local/state/aurum`); on Windows
//! `%APPDATA%\Aurum` and `%LOCALAPPDATA%\Aurum`. Relative values are
//! ignored, as the XDG specification requires.

use std::env;
use std::path::PathBuf;

use crate::failure::{Failure, Outcome};

/// The two folders Aurum uses outside the vault.
pub struct Dirs {
    /// Holds `settings.toml`.
    pub config: PathBuf,
    /// Holds the rollback state file and the breach index.
    pub state: PathBuf,
}

fn absolute(var: &str) -> Option<PathBuf> {
    env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

impl Dirs {
    pub fn find() -> Outcome<Self> {
        if let Some(home) = absolute("AURUM_HOME") {
            return Ok(Self {
                config: home.clone(),
                state: home,
            });
        }
        #[cfg(windows)]
        {
            let missing = || Failure::general("APPDATA and LOCALAPPDATA must be set");
            Ok(Self {
                config: absolute("APPDATA").ok_or_else(missing)?.join("Aurum"),
                state: absolute("LOCALAPPDATA").ok_or_else(missing)?.join("Aurum"),
            })
        }
        #[cfg(not(windows))]
        {
            let home = || {
                absolute("HOME").ok_or_else(|| {
                    Failure::general("HOME is not set; set AURUM_HOME to choose a folder")
                })
            };
            let config = match absolute("XDG_CONFIG_HOME") {
                Some(p) => p,
                None => home()?.join(".config"),
            };
            let state = match absolute("XDG_STATE_HOME") {
                Some(p) => p,
                None => home()?.join(".local").join("state"),
            };
            Ok(Self {
                config: config.join("aurum"),
                state: state.join("aurum"),
            })
        }
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config.join("settings.toml")
    }

    pub fn state_file(&self) -> PathBuf {
        self.state.join("seen")
    }
}
