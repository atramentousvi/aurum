// SPDX-License-Identifier: GPL-3.0-only

//! `breach import` and `breach check`: the offline breach index (ADR 0024).

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aurum_core::breach::{self, Bloom, HEADER_LEN, Hash, Header, Histogram, Kind};
use aurum_core::model::now;
use clap::ArgMatches;

use crate::failure::{Failure, Outcome};
use crate::out::{Json, Out};
use crate::refs::group_path;
use crate::session::{Ctx, note, warn};
use crate::time;

/// The longest line of the list read; real lines are 40 hex digits, a
/// colon and a count.
const MAX_LINE: u64 = 128;
/// Range files the downloader writes: one per five-digit prefix.
const RANGES: usize = 1 << 20;

fn index_path(ctx: &Ctx, m: &ArgMatches) -> PathBuf {
    m.get_one::<PathBuf>("index")
        .cloned()
        .unwrap_or_else(|| ctx.dirs.state.join("breach.idx"))
}

/// The list: one file of full hashes, or a folder of range files.
enum Source {
    Single(PathBuf),
    Ranges(Vec<([u8; 5], PathBuf)>),
}

impl Source {
    fn open(path: &Path) -> Outcome<Self> {
        if path.is_file() {
            return Ok(Self::Single(path.to_owned()));
        }
        if !path.is_dir() {
            return Err(Failure::general(format!("{} not found", path.display())));
        }
        let mut ranges = Vec::new();
        for item in std::fs::read_dir(path)? {
            let item = item?;
            let name = item.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(stem) = name
                .strip_suffix(".txt")
                .or_else(|| name.strip_suffix(".TXT"))
            else {
                continue;
            };
            let Ok(prefix) = <[u8; 5]>::try_from(stem.as_bytes()) else {
                continue;
            };
            if prefix.iter().all(u8::is_ascii_hexdigit) {
                ranges.push((prefix.map(|b| b.to_ascii_uppercase()), item.path()));
            }
        }
        if ranges.is_empty() {
            return Err(Failure::general(format!(
                "{} holds no range files (00000.txt to FFFFF.txt)",
                path.display()
            )));
        }
        ranges.sort();
        if ranges.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0)) {
            return Err(Failure::general("two range files have the same prefix"));
        }
        if ranges.len() < RANGES {
            warn(&format!(
                "only {} of the {RANGES} range files are there; the index will be incomplete",
                ranges.len()
            ));
        }
        Ok(Self::Ranges(ranges))
    }

    /// Calls `f` with every non-padding hash and its count, in file order.
    fn each(&self, mut f: impl FnMut(Hash, u64) -> Outcome) -> Outcome {
        match self {
            Self::Single(p) => read_lines(p, None, &mut f),
            Self::Ranges(r) => r
                .iter()
                .try_for_each(|(prefix, p)| read_lines(p, Some(prefix), &mut f)),
        }
    }
}

fn read_lines(
    path: &Path,
    prefix: Option<&[u8; 5]>,
    f: &mut impl FnMut(Hash, u64) -> Outcome,
) -> Outcome {
    let mut reader = BufReader::with_capacity(1 << 20, File::open(path)?);
    let mut line = Vec::with_capacity(MAX_LINE as usize);
    let mut number = 0u64;
    loop {
        line.clear();
        number += 1;
        let read = Read::by_ref(&mut reader)
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        let body = match line.strip_suffix(b"\n") {
            Some(b) => b,
            None if read as u64 == MAX_LINE => {
                return Err(bad_line(path, number, "the line is too long"));
            }
            None => &line,
        };
        if body.is_empty() || body == b"\r" {
            continue;
        }
        match breach::parse_line(body, prefix) {
            Ok(Some((hash, count))) => f(hash, count)?,
            Ok(None) => {}
            Err(e) => return Err(bad_line(path, number, e.0)),
        }
    }
}

fn bad_line(path: &Path, line: u64, what: &str) -> Failure {
    Failure::general(format!("{} line {line}: {what}", path.display()))
}

/// Writes the index to a temporary file beside `dest`, then moves it into
/// place, so a failed import leaves the old index untouched.
fn write_index(dest: &Path, body: impl FnOnce(&mut File) -> Outcome<Header>) -> Outcome<Header> {
    let dir = dest.parent().unwrap_or(Path::new("."));
    aurum_os::fs::create_private_dir_all(dir)?;
    let tmp = dest.with_extension("idx.tmp");
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let result = (|| {
        let mut file = aurum_os::fs::create_private_file(&tmp)?;
        file.write_all(&[0; HEADER_LEN])?;
        let header = body(&mut file)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header.encode())?;
        file.sync_all()?;
        drop(file);
        aurum_os::fs::durable_replace(&tmp, dest)?;
        Ok(header)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub fn import(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let source_path = m
        .get_one::<PathBuf>("source")
        .ok_or_else(|| Failure::usage("name the downloaded list"))?;
    let source = Source::open(source_path)?;
    let dest = index_path(ctx, m);
    let full = m.get_flag("full");
    let header = if full {
        note("Reading the list into a full index; this needs 20 bytes per hash on disk.");
        write_index(&dest, |file| {
            let mut out = std::io::BufWriter::with_capacity(1 << 20, file);
            let mut last: Option<Hash> = None;
            let mut hashes = 0u64;
            let mut lowest = u64::MAX;
            source.each(|hash, count| {
                if last.is_some_and(|l| l >= hash) {
                    return Err(Failure::general(
                        "the list is not sorted by hash; --full needs the downloader's output unchanged",
                    ));
                }
                last = Some(hash);
                out.write_all(&hash)?;
                hashes += 1;
                lowest = lowest.min(count);
                Ok(())
            })?;
            out.flush()?;
            Ok(Header {
                kind: Kind::Full,
                hashes,
                threshold: if hashes == 0 { 0 } else { lowest },
                fp_ppm: 0,
                imported: now(),
                bits: 0,
                k: 0,
            })
        })?
    } else {
        let top = m.get_one::<u64>("top").copied().unwrap_or(10_000_000);
        let rate = m.get_one::<f64>("fp-rate").copied().unwrap_or(0.001);
        if !(rate > 0.0 && rate <= 0.1) {
            return Err(Failure::usage("--fp-rate must be above 0 and at most 0.1"));
        }
        note("Reading the list (first of two passes)...");
        let mut histogram = Histogram::default();
        source.each(|_, count| {
            histogram.add(count);
            Ok(())
        })?;
        let (threshold, kept) = histogram.threshold(top);
        let mut bloom = Bloom::for_capacity(kept, rate).ok_or_else(|| {
            Failure::general("that many hashes at that rate would need a filter over 2 GiB")
        })?;
        note(&format!(
            "Keeping the {kept} hashes seen at least {threshold} times (second pass)..."
        ));
        source.each(|hash, count| {
            if count >= threshold {
                bloom.insert(&hash);
            }
            Ok(())
        })?;
        write_index(&dest, |file| {
            file.write_all(bloom.as_bytes())?;
            Ok(Header {
                kind: Kind::Filter,
                hashes: kept,
                threshold,
                // In range: rate is at most 0.1.
                fp_ppm: (rate * 1_000_000.0).round() as u64,
                imported: now(),
                bits: bloom.bits(),
                k: bloom.hash_functions(),
            })
        })?
    };
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .field("index", &dest.display().to_string())?
            .field("kind", if full { "full" } else { "filter" })?
            .key("hashes")?
            .num(header.hashes)?
            .key("threshold")?
            .num(header.threshold)?
            .end_obj()?;
        j.finish()?;
    } else {
        out.line(&format!(
            "Indexed {} hashes{} in {}.",
            header.hashes,
            if full {
                String::new()
            } else {
                format!(" (seen at least {} times)", header.threshold)
            },
            dest.display()
        ))?;
    }
    Ok(())
}

/// An index opened for lookups.
enum Index {
    Filter(Bloom),
    Full(File),
}

fn open_index(path: &Path) -> Outcome<(Header, Index)> {
    let mut file = File::open(path).map_err(|_| {
        Failure::general(format!(
            "no breach index at {}; run `aurum breach import` with the downloaded list first",
            path.display()
        ))
    })?;
    let len = file.metadata()?.len();
    let mut head = [0u8; HEADER_LEN];
    file.read_exact(&mut head)
        .map_err(|_| Failure::general("the breach index is damaged or cut short"))?;
    let header = Header::decode(&head, len).map_err(|e| Failure::general(e.0))?;
    let index = match header.kind {
        Kind::Filter => {
            let size = usize::try_from(header.bits.div_ceil(8))
                .map_err(|_| Failure::general("the breach index is too large"))?;
            let mut bits = vec![0u8; size];
            file.read_exact(&mut bits)?;
            Index::Filter(
                Bloom::from_parts(&header, bits)
                    .ok_or_else(|| Failure::general("the breach index is damaged"))?,
            )
        }
        Kind::Full => Index::Full(file),
    };
    Ok((header, index))
}

impl Index {
    fn contains(&mut self, header: &Header, hash: &Hash) -> Outcome<bool> {
        match self {
            Self::Filter(b) => Ok(b.contains(hash)),
            Self::Full(file) => {
                let (mut lo, mut hi) = (0u64, header.hashes);
                let mut probe = [0u8; 20];
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    file.seek(SeekFrom::Start(HEADER_LEN as u64 + mid * 20))?;
                    file.read_exact(&mut probe)?;
                    match probe.cmp(hash) {
                        std::cmp::Ordering::Equal => return Ok(true),
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                    }
                }
                Ok(false)
            }
        }
    }
}

pub fn check(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let path = index_path(ctx, m);
    let (header, mut index) = open_index(&path)?;
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let mut found = Vec::new();
    let mut checked = 0u64;
    for e in model.entries() {
        let d = e.data();
        if model.in_recycle_bin(e.group()) || d.password.is_empty() {
            continue;
        }
        checked += 1;
        let hash = breach::password_hash(d.password.as_str().as_bytes());
        if index.contains(&header, &hash)? {
            found.push(e);
        }
    }
    let certain = header.kind == Kind::Full;
    let imported = time::date(header.imported);
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .field("index_kind", if certain { "full" } else { "filter" })?
            .field("index_date", &imported)?
            .key("checked")?
            .num(checked)?
            .key("breached")?
            .arr()?;
        for e in &found {
            j.obj()?
                .field("id", &e.id().to_string())?
                .field("group", &group_path(model, e.group()))?
                .field("title", e.data().title.as_str())?
                .end_obj()?;
        }
        j.end_arr()?.end_obj()?;
        j.finish()?;
    } else {
        let verdict = if certain {
            "in the breach list"
        } else {
            "probably in the breach list"
        };
        for e in &found {
            out.line(&format!(
                "{verdict}: {}/{}",
                group_path(model, e.group()).trim_end_matches('/'),
                e.data().title.as_str()
            ))?;
        }
        out.line(&format!(
            "{} of {checked} passwords found, against the list imported {imported}.",
            found.len()
        ))?;
        if !certain && !found.is_empty() {
            note(&format!(
                "The index keeps the most common breached passwords; a match is wrong about {} times in a million.",
                header.fp_ppm
            ));
        }
    }
    Ok(())
}
