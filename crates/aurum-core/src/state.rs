// SPDX-License-Identifier: GPL-3.0-only

//! The local rollback state file (`docs/format-v1.md` section 11).
//!
//! It records, per vault ID, the highest save counter this device has seen
//! and the save ID that went with it. It holds no secrets. The caller picks
//! its location, normally in the OS application-data directory.

use std::path::{Path, PathBuf};

use crate::cbor::{Reader, Writer};
use crate::error::{Error, Result};
use crate::fsio::{self, NoFaults, WriteLock};

const MAGIC: &[u8; 8] = b"AURUMSTA";
const VERSION: u16 = 1;
const MAX_RECORDS: usize = 4096;
const MAX_LEN: u64 = 1024 * 1024;

/// What this device last saw of one vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// Highest save counter seen.
    pub save_counter: u64,
    /// Save ID that went with it.
    pub save_id: [u8; 16],
}

/// Result of comparing an opened vault with the recorded state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackStatus {
    /// This device has no record of the vault.
    FirstSeen,
    /// The vault is the one last seen, or newer.
    Current,
    /// The vault is older than one this device has seen.
    Rollback {
        /// Counter recorded on this device.
        recorded: u64,
        /// Counter in the opened vault.
        found: u64,
    },
    /// The vault has the recorded counter but different contents.
    Diverged {
        /// The shared counter.
        counter: u64,
    },
}

impl RollbackStatus {
    /// Whether the user must accept the state explicitly before saving.
    pub fn needs_acceptance(&self) -> bool {
        matches!(
            self,
            RollbackStatus::Rollback { .. } | RollbackStatus::Diverged { .. }
        )
    }
}

/// The state file at a given path.
#[derive(Clone, Debug)]
pub struct StateFile {
    path: PathBuf,
}

impl StateFile {
    /// Uses the state file at `path`. The file need not exist yet.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> Result<Vec<([u8; 16], Seen)>> {
        let bytes = match fsio::read_limited(&self.path, MAX_LEN) {
            Ok(b) => b,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        decode(&bytes)
    }

    fn store(&self, records: &[([u8; 16], Seen)]) -> Result<()> {
        fsio::atomic_write(&self.path, &encode(records)?, false, &mut NoFaults)
    }

    /// What this device last saw of `vault_id`.
    pub fn get(&self, vault_id: &[u8; 16]) -> Result<Option<Seen>> {
        Ok(self
            .load()?
            .into_iter()
            .find(|(id, _)| id == vault_id)
            .map(|(_, s)| s))
    }

    /// Compares `seen` with the record for `vault_id`.
    pub fn check(&self, vault_id: &[u8; 16], seen: Seen) -> Result<RollbackStatus> {
        Ok(match self.get(vault_id)? {
            None => RollbackStatus::FirstSeen,
            Some(r) if seen.save_counter < r.save_counter => RollbackStatus::Rollback {
                recorded: r.save_counter,
                found: seen.save_counter,
            },
            Some(r) if seen.save_counter == r.save_counter && seen.save_id != r.save_id => {
                RollbackStatus::Diverged {
                    counter: r.save_counter,
                }
            }
            Some(_) => RollbackStatus::Current,
        })
    }

    /// Records `seen` for `vault_id` if it is newer than the record.
    pub fn raise(&self, vault_id: &[u8; 16], seen: Seen) -> Result<()> {
        self.update(vault_id, seen, false)
    }

    /// Replaces the record for `vault_id` unconditionally. Used only after
    /// the user explicitly accepts a rollback.
    pub fn reset(&self, vault_id: &[u8; 16], seen: Seen) -> Result<()> {
        self.update(vault_id, seen, true)
    }

    fn update(&self, vault_id: &[u8; 16], seen: Seen, force: bool) -> Result<()> {
        let _lock = WriteLock::acquire(&self.path)?;
        let mut records = self.load()?;
        match records.iter_mut().find(|(id, _)| id == vault_id) {
            Some((_, r)) => {
                if force || seen.save_counter > r.save_counter {
                    *r = seen;
                } else {
                    return Ok(());
                }
            }
            None => {
                if records.len() >= MAX_RECORDS {
                    return Err(Error::TooLarge("rollback state"));
                }
                records.push((*vault_id, seen));
                records.sort_by_key(|r| r.0);
            }
        }
        self.store(&records)
    }
}

fn encode(records: &[([u8; 16], Seen)]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(16 + records.len() * 45);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    let mut w = Writer::new(&mut out);
    w.map(1);
    w.uint(1);
    w.array(records.len());
    for (id, s) in records {
        w.array(3);
        w.bytes(id);
        w.uint(s.save_counter);
        w.bytes(&s.save_id);
    }
    Ok(out)
}

fn decode(bytes: &[u8]) -> Result<Vec<([u8; 16], Seen)>> {
    let (magic, rest) = bytes
        .split_at_checked(8)
        .ok_or(Error::Malformed("state file too short"))?;
    if magic != MAGIC {
        return Err(Error::Malformed("not an Aurum state file"));
    }
    let (ver, cbor) = rest
        .split_at_checked(2)
        .ok_or(Error::Malformed("state file too short"))?;
    let version = u16::from_be_bytes(crate::format::fixed(ver, 0)?);
    if version != VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let mut r = Reader::new(cbor);
    r.map_exact(1)?;
    r.key(1)?;
    let n = r.array(MAX_RECORDS)?;
    let mut out: Vec<([u8; 16], Seen)> = Vec::with_capacity(n);
    for _ in 0..n {
        if r.array(3)? != 3 {
            return Err(Error::Malformed("bad state record"));
        }
        let id = r.bytes_exact::<16>()?;
        let save_counter = r.uint()?;
        let save_id = r.bytes_exact::<16>()?;
        if out.last().is_some_and(|(prev, _)| *prev >= id) {
            return Err(Error::Malformed("state records not sorted"));
        }
        out.push((
            id,
            Seen {
                save_counter,
                save_id,
            },
        ));
    }
    r.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(c: u64, id: u8) -> Seen {
        Seen {
            save_counter: c,
            save_id: [id; 16],
        }
    }

    #[test]
    fn detects_rollback_and_divergence() {
        let dir = tempfile::tempdir().unwrap();
        let st = StateFile::new(dir.path().join("state"));
        let v = [1u8; 16];
        assert_eq!(st.check(&v, seen(3, 1)).unwrap(), RollbackStatus::FirstSeen);
        st.raise(&v, seen(3, 1)).unwrap();
        assert_eq!(st.check(&v, seen(3, 1)).unwrap(), RollbackStatus::Current);
        assert_eq!(st.check(&v, seen(4, 2)).unwrap(), RollbackStatus::Current);
        assert_eq!(
            st.check(&v, seen(2, 9)).unwrap(),
            RollbackStatus::Rollback {
                recorded: 3,
                found: 2
            }
        );
        assert_eq!(
            st.check(&v, seen(3, 9)).unwrap(),
            RollbackStatus::Diverged { counter: 3 }
        );
        // raise never lowers; reset does.
        st.raise(&v, seen(2, 9)).unwrap();
        assert_eq!(st.get(&v).unwrap(), Some(seen(3, 1)));
        st.reset(&v, seen(2, 9)).unwrap();
        assert_eq!(st.get(&v).unwrap(), Some(seen(2, 9)));
    }

    #[test]
    fn keeps_many_vaults_sorted() {
        let dir = tempfile::tempdir().unwrap();
        let st = StateFile::new(dir.path().join("state"));
        for i in [5u8, 1, 9, 3] {
            st.raise(&[i; 16], seen(u64::from(i), i)).unwrap();
        }
        for i in [5u8, 1, 9, 3] {
            assert_eq!(st.get(&[i; 16]).unwrap(), Some(seen(u64::from(i), i)));
        }
    }

    #[test]
    fn rejects_corrupt_state() {
        assert!(decode(b"").is_err());
        assert!(decode(b"AURUMSTA\x00\x02\xa1\x01\x80").is_err());
        assert!(decode(b"AURUMSTA\x00\x01\xa1\x01\x80\x00").is_err());
        let a = ([2u8; 16], seen(1, 1));
        let b = ([1u8; 16], seen(1, 1));
        let bytes = encode(&[a, b]).unwrap();
        assert!(decode(&bytes).is_err(), "unsorted records accepted");
    }
}
