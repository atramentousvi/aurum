// SPDX-License-Identifier: GPL-3.0-only

//! CSV import and the guarded plaintext export.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aurum_core::model::{EntryData, Field, Id, Model, Text, now};
use aurum_core::totp::{self, Algorithm, Totp};
use clap::ArgMatches;
use zeroize::Zeroizing;

use crate::csv::{self, Cell};
use crate::failure::{Failure, Outcome};
use crate::out::{Json, Out};
use crate::refs::{find_group, group_path};
use crate::session::{Ctx, note, warn};

/// What a CSV column holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Column {
    Title,
    Username,
    Password,
    Url,
    Notes,
    Group,
    Totp,
    Tags,
    /// Anything else becomes a hidden custom field named after the column.
    Other,
}

impl Column {
    fn from_header(name: &str) -> Self {
        let n = name
            .trim()
            .to_ascii_lowercase()
            .replace(['_', '-', ' '], "");
        match n.as_str() {
            "title" | "name" => Self::Title,
            "username" | "user" | "login" | "loginusername" | "email" => Self::Username,
            "password" | "pass" | "loginpassword" => Self::Password,
            "url" | "uri" | "website" | "loginuri" | "address" => Self::Url,
            "notes" | "note" | "comments" | "extra" => Self::Notes,
            "group" | "folder" | "path" | "grouping" => Self::Group,
            "totp" | "otp" | "otpauth" | "logintotp" => Self::Totp,
            "tags" | "labels" => Self::Tags,
            _ => Self::Other,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Username => "user name",
            Self::Password => "password",
            Self::Url => "URL",
            Self::Notes => "notes",
            Self::Group => "group",
            Self::Totp => "one-time code",
            Self::Tags => "tags",
            Self::Other => "hidden custom field",
        }
    }
}

/// Reads a whole file into wiped memory of its final size.
fn read_secret_file(path: &Path, max: usize) -> Outcome<Zeroizing<Vec<u8>>> {
    let mut f = std::fs::File::open(path)
        .map_err(|e| Failure::general(format!("cannot open {}: {e}", path.display())))?;
    let len = usize::try_from(f.metadata()?.len()).unwrap_or(usize::MAX);
    if len > max {
        return Err(Failure::general(format!(
            "{} is larger than the {} MiB limit",
            path.display(),
            max / (1024 * 1024)
        )));
    }
    let mut data = Zeroizing::new(Vec::with_capacity(len + 1));
    Read::by_ref(&mut f)
        .take(max as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > max || data.len() > len {
        return Err(Failure::general(format!(
            "{} changed while being read",
            path.display()
        )));
    }
    Ok(data)
}

fn text(cell: &Cell, record: usize) -> Outcome<&str> {
    std::str::from_utf8(cell)
        .map_err(|_| Failure::general(format!("record {record} is not UTF-8 text")))
}

/// The group at `path` below `base`, made if missing.
fn group_for(model: &mut Model, base: Id, path: &str, made: &mut usize) -> Outcome<Id> {
    let mut at = base;
    for name in path.split('/').map(str::trim).filter(|n| !n.is_empty()) {
        let found = model
            .groups()
            .iter()
            .find(|g| g.parent() == Some(at) && g.name().as_str() == name)
            .map(|g| g.id());
        at = match found {
            Some(id) => id,
            None => {
                *made += 1;
                model.add_group(at, name, now())?
            }
        };
    }
    Ok(at)
}

fn parse_totp(s: &str) -> Option<Totp> {
    if s.starts_with("otpauth:") {
        Totp::from_uri(s).ok().map(|t| t.0)
    } else {
        Totp::new(totp::base32_decode(s).ok()?, Algorithm::Sha1, 6, 30).ok()
    }
}

pub fn import(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let path = m
        .get_one::<PathBuf>("file")
        .ok_or_else(|| Failure::usage("name the CSV file to import"))?;
    let data = read_secret_file(path, csv::MAX_INPUT)?;
    let records = csv::parse(&data)
        .map_err(|e| Failure::general(format!("{} is not valid CSV: {e}", path.display())))?;
    drop(data);
    let Some((header, rows)) = records.split_first() else {
        return Err(Failure::general(format!("{} is empty", path.display())));
    };
    let mut columns = Vec::with_capacity(header.len());
    let mut names = Vec::with_capacity(header.len());
    for (i, cell) in header.iter().enumerate() {
        let name = text(cell, 1)?.trim().to_owned();
        let kind = Column::from_header(&name);
        if kind != Column::Other && columns.contains(&kind) {
            return Err(Failure::general(format!(
                "two columns hold the {}; rename one of them",
                kind.label()
            )));
        }
        columns.push(kind);
        names.push(if name.is_empty() {
            format!("Column {}", i + 1)
        } else {
            name
        });
    }
    for (name, kind) in names.iter().zip(&columns) {
        note(&format!("  {name:<20} -> {}", kind.label()));
    }
    if !columns.contains(&Column::Password) {
        warn("no column is recognised as the password");
    }
    if m.get_flag("dry-run") {
        Out::stdout()?.line(&format!(
            "Would import {} entries. Nothing was changed.",
            rows.len()
        ))?;
        return Ok(());
    }

    let mut vault = ctx.open_default(true)?;
    let model = vault.model_mut();
    let base = match m.get_one::<String>("group") {
        Some(p) => find_group(model, p)?,
        None => model.root(),
    };
    let (mut added, mut groups, mut bad_totp) = (0usize, 0usize, 0usize);
    for (n, row) in rows.iter().enumerate() {
        let record = n + 2;
        let mut d = EntryData::default();
        let mut group = base;
        for ((cell, kind), name) in row.iter().zip(&columns).zip(&names) {
            let value = text(cell, record)?;
            match kind {
                Column::Title => d.title = Text::new(value),
                Column::Username => d.username = Text::new(value),
                Column::Password => d.password = Text::new(value),
                Column::Url => d.url = Text::new(value),
                Column::Notes => d.notes = Text::new(value),
                Column::Group => group = group_for(model, base, value, &mut groups)?,
                Column::Tags => {
                    d.tags = value
                        .split([',', ';'])
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(Text::new)
                        .collect();
                }
                Column::Totp if value.trim().is_empty() => {}
                Column::Totp => match parse_totp(value.trim()) {
                    Some(t) => d.totp = Some(t),
                    None => {
                        bad_totp += 1;
                        d.fields.push(Field {
                            name: Text::new(name),
                            value: Text::new(value),
                            protected: true,
                        });
                    }
                },
                Column::Other if value.is_empty() => {}
                Column::Other => d.fields.push(Field {
                    name: Text::new(name),
                    value: Text::new(value),
                    protected: true,
                }),
            }
        }
        if d.title.is_empty() {
            // The URL's host, else the user name: a title without slashes,
            // so it can be named on the command line.
            let url = d.url.as_str();
            let host = url
                .split_once("://")
                .map_or(url, |(_, rest)| rest)
                .split(['/', '?', '#'])
                .next()
                .unwrap_or_default();
            d.title = if !host.is_empty() {
                Text::new(host)
            } else if !d.username.is_empty() {
                d.username.duplicate()
            } else {
                Text::new(&format!("Imported entry {}", n + 1))
            };
        }
        model.add_entry(group, d, now())?;
        added += 1;
    }
    drop(records);
    vault.save(&ctx.state()?)?;
    if bad_totp > 0 {
        warn(&format!(
            "{bad_totp} one-time code values were not understood and were kept as hidden fields"
        ));
    }
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .key("entries")?
            .num(added as u64)?
            .key("groups")?
            .num(groups as u64)?
            .end_obj()?;
        j.finish()?;
    } else {
        out.line(&format!(
            "Imported {added} entries and made {groups} groups."
        ))?;
    }
    note(&format!(
        "{} holds your passwords in plain text. Delete it when you no longer need it.",
        path.display()
    ));
    Ok(())
}

/// The columns `export` writes, in order.
const EXPORT_HEADER: [&[u8]; 8] = [
    b"group",
    b"title",
    b"username",
    b"password",
    b"url",
    b"notes",
    b"totp",
    b"tags",
];

pub fn export(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let path = m
        .get_one::<PathBuf>("file")
        .ok_or_else(|| Failure::usage("name the file to write"))?;
    if !m.get_flag("plaintext") {
        return Err(Failure::usage(
            "export writes every password unencrypted; add --plaintext to confirm, \
             or use `aurum backup` for an encrypted copy",
        ));
    }
    if path.exists() {
        return Err(Failure::general(format!(
            "{} already exists; export never overwrites a file",
            path.display()
        )));
    }
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    struct Row<'a> {
        entry: &'a aurum_core::model::Entry,
        group: String,
        tags: Zeroizing<String>,
        totp: Option<aurum_core::SecretBytes>,
    }
    let mut rows = Vec::new();
    for e in model.entries() {
        if model.in_recycle_bin(e.group()) {
            continue;
        }
        let d = e.data();
        let mut tags = Zeroizing::new(String::new());
        let tag_len: usize = d.tags.iter().map(|t| t.len() + 1).sum();
        tags.reserve_exact(tag_len);
        for (i, t) in d.tags.iter().enumerate() {
            if i > 0 {
                tags.push(',');
            }
            tags.push_str(t.as_str());
        }
        rows.push(Row {
            group: group_path(model, e.group()),
            tags,
            totp: d.totp.as_ref().map(Totp::uri),
            entry: e,
        });
    }
    let mut skipped = 0usize;
    // Size the buffer once so it never reallocates while holding secrets.
    let mut total = csv::record_len(&EXPORT_HEADER);
    let mut cells: Vec<[&[u8]; 8]> = Vec::with_capacity(rows.len());
    for r in &rows {
        let d = r.entry.data();
        if !d.fields.is_empty() || !d.attachments.is_empty() || d.ssh_key.is_some() {
            skipped += 1;
        }
        let row: [&[u8]; 8] = [
            r.group.as_bytes(),
            d.title.as_str().as_bytes(),
            d.username.as_str().as_bytes(),
            d.password.as_str().as_bytes(),
            d.url.as_str().as_bytes(),
            d.notes.as_str().as_bytes(),
            r.totp.as_ref().map_or(&[][..], |t| t.expose()),
            r.tags.as_bytes(),
        ];
        total += csv::record_len(&row);
        cells.push(row);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(total));
    csv::write_record(&mut buf, &EXPORT_HEADER);
    for row in &cells {
        csv::write_record(&mut buf, row);
    }
    let mut file = aurum_os::fs::create_private_file(path)
        .map_err(|e| Failure::general(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(&buf)?;
    file.sync_all()?;
    warn(&format!(
        "{} holds {} passwords in plain text. Anyone who can read it can use them; \
         delete it as soon as you are done.",
        path.display(),
        cells.len()
    ));
    if skipped > 0 {
        warn(&format!(
            "custom fields, attachments and SSH keys of {skipped} entries are not in the CSV; \
             `aurum backup` keeps everything"
        ));
    }
    Out::stdout()?.line(&format!(
        "Exported {} entries to {}.",
        cells.len(),
        path.display()
    ))?;
    Ok(())
}
