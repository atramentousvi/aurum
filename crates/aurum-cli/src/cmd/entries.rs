// SPDX-License-Identifier: GPL-3.0-only

//! Commands that read and change groups and entries.

use std::io::Read;
use std::path::PathBuf;

use aurum_core::SecretBytes;
use aurum_core::generator::{self, PasswordOptions};
use aurum_core::model::{
    Attachment, Entry, EntryData, Field, Id, MAX_ATTACHMENT, MAX_SSH_KEY, Model, SshKey, Text, now,
};
use aurum_core::totp::{self, Algorithm, Totp};
use aurum_os::term;
use clap::ArgMatches;
use zeroize::Zeroizing;

use crate::failure::{Failure, Outcome};
use crate::out::{Json, Out};
use crate::refs::{find_entry, find_group, group_path};
use crate::session::{Ctx, new_secret, utf8};
use crate::time;

fn strings<'a>(m: &'a ArgMatches, id: &str) -> impl Iterator<Item = &'a String> {
    m.get_many::<String>(id).into_iter().flatten()
}

fn string<'a>(m: &'a ArgMatches, id: &str) -> Option<&'a str> {
    m.get_one::<String>(id).map(String::as_str)
}

// --- Listing ---

pub fn ls(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let start = match string(m, "group") {
        Some(p) => find_group(model, p)?,
        None => model.root(),
    };
    let all = m.get_flag("all");
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?.key("groups")?.arr()?;
        for g in model.groups() {
            if under(model, g.id(), start) && (all || !model.in_recycle_bin(g.id())) {
                j.obj()?
                    .field("id", &g.id().to_string())?
                    .field("path", &group_path(model, g.id()))?
                    .end_obj()?;
            }
        }
        j.end_arr()?.key("entries")?.arr()?;
        for e in model.entries() {
            if under(model, e.group(), start) && (all || !model.in_recycle_bin(e.group())) {
                entry_summary(&mut j, model, e)?;
            }
        }
        j.end_arr()?.end_obj()?;
        j.finish()?;
    } else {
        print_tree(&mut out, model, start, 0, all)?;
    }
    Ok(())
}

/// Whether `id` is `top` or below it.
fn under(m: &Model, id: Id, top: Id) -> bool {
    let mut cur = Some(id);
    while let Some(c) = cur {
        if c == top {
            return true;
        }
        cur = m.group(c).and_then(|g| g.parent());
    }
    false
}

fn print_tree(out: &mut Out, m: &Model, gid: Id, depth: usize, all: bool) -> Outcome {
    let pad = "  ".repeat(depth);
    let Some(g) = m.group(gid) else {
        return Ok(());
    };
    if depth == 0 {
        out.line(&group_path(m, gid))?;
    } else {
        out.line(&format!("{pad}{}/", g.name().as_str()))?;
    }
    for c in m.groups().iter().filter(|c| c.parent() == Some(gid)) {
        if all || c.id() != m.recycle_bin() {
            print_tree(out, m, c.id(), depth + 1, all)?;
        }
    }
    for e in m.entries().iter().filter(|e| e.group() == gid) {
        let d = e.data();
        let user = if d.username.is_empty() {
            String::new()
        } else {
            format!("  ({})", d.username.as_str())
        };
        out.line(&format!(
            "{pad}  {}{user}  [{}]",
            d.title.as_str(),
            short_id(e.id())
        ))?;
    }
    Ok(())
}

fn short_id(id: Id) -> String {
    id.to_string().chars().take(8).collect()
}

/// The fields of an entry that are never secret.
fn entry_summary(j: &mut Json<'_>, m: &Model, e: &Entry) -> Outcome {
    let d = e.data();
    j.obj()?
        .field("id", &e.id().to_string())?
        .field("group", &group_path(m, e.group()))?
        .field("title", d.title.as_str())?
        .field("username", d.username.as_str())?
        .field("url", d.url.as_str())?
        .key("tags")?
        .arr()?;
    for t in &d.tags {
        j.str(t.as_str())?;
    }
    j.end_arr()?.end_obj()?;
    Ok(())
}

pub fn search(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let query = string(m, "query").unwrap_or_default();
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let found = model.search(query);
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.arr()?;
        for e in &found {
            entry_summary(&mut j, model, e)?;
        }
        j.end_arr()?;
        j.finish()?;
    } else {
        for e in &found {
            out.line(&format!(
                "{}  {}/{}",
                short_id(e.id()),
                group_path(model, e.group()).trim_end_matches('/'),
                e.data().title.as_str()
            ))?;
        }
        if found.is_empty() {
            crate::session::note("No entries match.");
        }
    }
    Ok(())
}

// --- Adding and editing ---

fn read_attachment(path: &PathBuf) -> Outcome<Attachment> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| Failure::usage("an attachment must name a file"))?;
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len > MAX_ATTACHMENT as u64 {
        return Err(Failure::general(format!(
            "{name} is larger than the {} MiB attachment limit",
            MAX_ATTACHMENT / (1024 * 1024)
        )));
    }
    // Room for one byte more than the file, so reading never reallocates.
    let cap = usize::try_from(len).unwrap_or(MAX_ATTACHMENT) + 1;
    let mut data = Zeroizing::new(Vec::with_capacity(cap));
    f.by_ref()
        .take(MAX_ATTACHMENT as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_ATTACHMENT {
        return Err(Failure::general(format!("{name} grew while being read")));
    }
    Ok(Attachment {
        name: Text::new(&name),
        data: SecretBytes::new(std::mem::take(&mut *data)),
    })
}

/// Reads an `otpauth://` link or a Base32 secret, hidden.
fn read_totp() -> Outcome<Totp> {
    let input = term::secret("otpauth:// link or Base32 secret: ")?;
    let text = utf8(&input)?;
    if text.starts_with("otpauth:") {
        Ok(Totp::from_uri(text)?.0)
    } else {
        Ok(Totp::new(
            totp::base32_decode(text)?,
            Algorithm::Sha1,
            6,
            30,
        )?)
    }
}

/// Reads an OpenSSH private key file, checks that it parses and that its
/// passphrase (asked for only if it has one) opens it.
fn read_ssh_key(path: &PathBuf) -> Outcome<SshKey> {
    use aurum_core::agent::{LoadError, inspect};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len > MAX_SSH_KEY as u64 {
        return Err(Failure::general(
            "that file is too large to be an SSH private key",
        ));
    }
    let cap = usize::try_from(len).unwrap_or(MAX_SSH_KEY) + 1;
    let mut data = Zeroizing::new(Vec::with_capacity(cap));
    f.by_ref()
        .take(MAX_SSH_KEY as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_SSH_KEY {
        return Err(Failure::general("the file grew while being read"));
    }
    let mut passphrase = Zeroizing::new(Vec::new());
    let (line, comment) = match inspect(&data, b"") {
        Ok(found) => found,
        Err(LoadError::Passphrase) => {
            passphrase = term::secret("Passphrase of the SSH key: ")?;
            inspect(&data, &passphrase)
                .map_err(|_| Failure::general("that passphrase does not open the SSH key"))?
        }
        Err(LoadError::Parse) => {
            return Err(Failure::general(
                "not an OpenSSH private key (ed25519, ECDSA P-256 or P-384, or RSA)",
            ));
        }
        Err(LoadError::Unsupported) => {
            return Err(Failure::general(
                "the agent cannot sign with this key type; use ed25519, ECDSA P-256 or P-384, or RSA",
            ));
        }
    };
    Ok(SshKey {
        private_key: SecretBytes::copy_from(&data),
        public_key: Text::new(&line),
        comment: Text::new(&comment),
        passphrase: SecretBytes::copy_from(&passphrase),
        add_to_agent: true,
        confirm_on_use: false,
    })
}

fn generated_password() -> Outcome<Text> {
    let g = generator::password(&PasswordOptions::default())?;
    let s = std::str::from_utf8(g.secret.expose())
        .map_err(|_| Failure::general("generator output is not text"))?;
    Ok(Text::new(s))
}

/// Applies the options shared by `add` and `edit` to `d`.
fn apply(d: &mut EntryData, m: &ArgMatches, editing: bool) -> Outcome {
    if let Some(t) = string(m, "title") {
        d.title = Text::new(t);
    }
    if let Some(u) = string(m, "username") {
        d.username = Text::new(u);
    }
    if let Some(u) = string(m, "url") {
        d.url = Text::new(u);
    }
    if m.get_flag("generate") {
        d.password = generated_password()?;
    } else if m.get_flag("password") || (!editing && !m.get_flag("no-password")) {
        d.password = Text::new(utf8(&new_secret("entry password")?)?);
    }
    if m.get_flag("notes") {
        let notes = term::answer("Notes (one line): ")?;
        d.notes = Text::new(utf8(&notes)?);
    }
    if let Some(p) = m.get_one::<PathBuf>("notes-file") {
        let file = std::fs::File::open(p)?;
        let len = file
            .metadata()?
            .len()
            .min(aurum_core::model::MAX_TEXT as u64);
        let mut s = Zeroizing::new(String::with_capacity(
            usize::try_from(len).unwrap_or(0).saturating_add(1),
        ));
        file.take(aurum_core::model::MAX_TEXT as u64 + 1)
            .read_to_string(&mut s)
            .map_err(|_| Failure::general("the notes file is not UTF-8 text"))?;
        d.notes = Text::new(&s);
    }
    for t in strings(m, "tag") {
        if !d.tags.iter().any(|x| x.as_str() == t) {
            d.tags.push(Text::new(t));
        }
    }
    let remove_tags: Vec<&String> = strings(m, "remove-tag").collect();
    d.tags
        .retain(|t| !remove_tags.iter().any(|r| r.as_str() == t.as_str()));
    for name in strings(m, "remove-field") {
        d.fields.retain(|f| f.name.as_str() != name);
    }
    for (id, protected) in [("field", false), ("secret-field", true)] {
        for name in strings(m, id) {
            let value = if protected {
                term::secret(&format!("Value of {name} (hidden): "))?
            } else {
                term::answer(&format!("Value of {name}: "))?
            };
            let field = Field {
                name: Text::new(name),
                value: Text::new(utf8(&value)?),
                protected,
            };
            match d.fields.iter_mut().find(|f| f.name.as_str() == name) {
                Some(f) => *f = field,
                None => d.fields.push(field),
            }
        }
    }
    for name in strings(m, "detach") {
        d.attachments.retain(|a| a.name.as_str() != name);
    }
    for p in m.get_many::<PathBuf>("attach").into_iter().flatten() {
        let a = read_attachment(p)?;
        d.attachments.retain(|x| x.name.as_str() != a.name.as_str());
        d.attachments.push(a);
    }
    if m.get_flag("totp") {
        d.totp = Some(read_totp()?);
    }
    if m.get_flag("remove-totp") {
        d.totp = None;
    }
    if let Some(p) = m.get_one::<PathBuf>("ssh-key") {
        d.ssh_key = Some(read_ssh_key(p)?);
    }
    if m.get_flag("remove-ssh-key") {
        d.ssh_key = None;
    }
    let flags = ["ssh-confirm", "ssh-no-confirm", "ssh-agent", "ssh-no-agent"];
    if flags.iter().any(|f| m.get_flag(f)) {
        let k = d
            .ssh_key
            .as_mut()
            .ok_or_else(|| Failure::usage("this entry has no SSH key; add one with --ssh-key"))?;
        if m.get_flag("ssh-confirm") {
            k.confirm_on_use = true;
        }
        if m.get_flag("ssh-no-confirm") {
            k.confirm_on_use = false;
        }
        if m.get_flag("ssh-agent") {
            k.add_to_agent = true;
        }
        if m.get_flag("ssh-no-agent") {
            k.add_to_agent = false;
        }
    }
    if let Some(e) = string(m, "expires") {
        d.expires = if e == "never" {
            None
        } else {
            Some(time::parse_date(e).ok_or_else(|| {
                Failure::usage("--expires takes a date as YYYY-MM-DD, or `never`")
            })?)
        };
    }
    Ok(())
}

pub fn add(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let model = vault.model_mut();
    if let Some(path) = string(m, "new-group") {
        let (parent, name) = match path.trim_end_matches('/').rsplit_once('/') {
            Some((p, n)) => (find_group(model, p)?, n),
            None => (model.root(), path),
        };
        if name.is_empty() {
            return Err(Failure::usage("the new group needs a name"));
        }
        if model
            .groups()
            .iter()
            .any(|g| g.parent() == Some(parent) && g.name().as_str() == name)
        {
            return Err(Failure::general(format!(
                "a group named {name:?} is already there"
            )));
        }
        let id = model.add_group(parent, name, now())?;
        let shown = group_path(model, id);
        vault.save(&ctx.state()?)?;
        Out::stdout()?.line(&format!("Added group {shown}."))?;
        return Ok(());
    }
    let title =
        string(m, "title").ok_or_else(|| Failure::usage("--title is required to add an entry"))?;
    let group = match string(m, "group") {
        Some(p) => find_group(model, p)?,
        None => model.root(),
    };
    let mut data = EntryData::default();
    apply(&mut data, m, false)?;
    data.title = Text::new(title);
    let id = model.add_entry(group, data, now())?;
    vault.save(&ctx.state()?)?;
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?.field("id", &id.to_string())?.end_obj()?;
        j.finish()?;
    } else {
        out.line(&format!("Added {title} [{}].", short_id(id)))?;
    }
    Ok(())
}

pub fn edit(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let model = vault.model_mut();
    if let Some(path) = string(m, "group-path") {
        let gid = find_group(model, path)?;
        if let Some(name) = string(m, "name") {
            model.rename_group(gid, name, now())?;
        }
        if m.get_flag("notes") {
            let notes = term::answer("Group notes (one line): ")?;
            model.set_group_notes(gid, utf8(&notes)?, now())?;
        }
        vault.save(&ctx.state()?)?;
        Out::stdout()?.line("Updated the group.")?;
        return Ok(());
    }
    let r = string(m, "entry").ok_or_else(|| Failure::usage("name an entry to edit"))?;
    let id = find_entry(model, r)?;
    let mut data = model
        .entry(id)
        .ok_or_else(|| Failure::general("no such entry"))?
        .data()
        .duplicate()?;
    apply(&mut data, m, true)?;
    model.update_entry(id, data, now())?;
    vault.save(&ctx.state()?)?;
    Out::stdout()?.line("Updated the entry; the previous version is in its history.")?;
    Ok(())
}

pub fn rm(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let model = vault.model_mut();
    let msg = if m.get_flag("empty-bin") {
        model.empty_recycle_bin();
        "Emptied the recycle bin.".to_owned()
    } else if let Some(path) = string(m, "group-path") {
        let gid = find_group(model, path)?;
        let purge = model.in_recycle_bin(gid);
        model.delete_group(gid, now())?;
        if purge {
            "Deleted the group for good.".to_owned()
        } else {
            "Moved the group to the recycle bin.".to_owned()
        }
    } else {
        let r = string(m, "entry").ok_or_else(|| Failure::usage("name an entry to remove"))?;
        let id = find_entry(model, r)?;
        let purge = model
            .entry(id)
            .is_some_and(|e| model.in_recycle_bin(e.group()));
        model.delete_entry(id, now())?;
        if purge {
            "Deleted the entry for good.".to_owned()
        } else {
            "Moved the entry to the recycle bin.".to_owned()
        }
    };
    vault.save(&ctx.state()?)?;
    Out::stdout()?.line(&msg)?;
    Ok(())
}

pub fn mv(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let model = vault.model_mut();
    let dest = string(m, "dest").ok_or_else(|| Failure::usage("name the destination group"))?;
    let to = find_group(model, dest)?;
    if let Some(path) = string(m, "group-path") {
        let gid = find_group(model, path)?;
        model.move_group(gid, to, now())?;
    } else {
        let r = string(m, "entry").ok_or_else(|| Failure::usage("name an entry to move"))?;
        let id = find_entry(model, r)?;
        model.move_entry(id, to, now())?;
    }
    let shown = group_path(model, to);
    vault.save(&ctx.state()?)?;
    Out::stdout()?.line(&format!("Moved to {shown}."))?;
    Ok(())
}

// --- Reading ---

const HIDDEN: &str = "********";

pub fn get(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let r = string(m, "entry").unwrap_or_default();
    let id = find_entry(model, r)?;
    let e = model
        .entry(id)
        .ok_or_else(|| Failure::general("no such entry"))?;
    let d = e.data();
    let show = m.get_flag("show");
    let mut out = Out::stdout()?;

    if m.get_flag("copy") {
        let (value, what) = match string(m, "field") {
            Some(name) => (field_value(d, name)?.0, name),
            None => (d.password.as_str(), "password"),
        };
        if value.is_empty() {
            return Err(Failure::general(format!("the {what} is empty")));
        }
        return crate::clipboard::copy(ctx, value.as_bytes(), what);
    }

    if let Some(name) = string(m, "field") {
        let (value, secret) = field_value(d, name)?;
        if secret && !show {
            return Err(Failure::usage(format!(
                "{name} is secret; add --show to print it"
            )));
        }
        out.line(value)?;
        return Ok(());
    }

    if m.get_flag("history") {
        return history(ctx, &mut out, e);
    }

    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .field("id", &e.id().to_string())?
            .field("group", &group_path(model, e.group()))?
            .field("title", d.title.as_str())?
            .field("username", d.username.as_str())?
            .field("url", d.url.as_str())?
            .field("notes", d.notes.as_str())?
            .key("password_set")?
            .bool(!d.password.is_empty())?;
        if show {
            j.field("password", d.password.as_str())?;
        }
        j.key("tags")?.arr()?;
        for t in &d.tags {
            j.str(t.as_str())?;
        }
        j.end_arr()?.key("fields")?.arr()?;
        for f in &d.fields {
            j.obj()?
                .field("name", f.name.as_str())?
                .key("protected")?
                .bool(f.protected)?;
            if !f.protected || show {
                j.field("value", f.value.as_str())?;
            }
            j.end_obj()?;
        }
        j.end_arr()?.key("attachments")?.arr()?;
        for a in &d.attachments {
            j.obj()?
                .field("name", a.name.as_str())?
                .key("size")?
                .num(a.data.len() as u64)?
                .end_obj()?;
        }
        j.end_arr()?
            .key("totp")?
            .bool(d.totp.is_some())?
            .key("ssh_key")?
            .bool(d.ssh_key.is_some())?
            .field("created", &time::timestamp(e.created()))?
            .field("modified", &time::timestamp(e.modified()))?
            .key("expires")?;
        match d.expires {
            Some(t) => j.str(&time::date(t))?,
            None => j.null()?,
        };
        j.key("history")?.num(e.history().len() as u64)?.end_obj()?;
        j.finish()?;
        return Ok(());
    }

    let row = |out: &mut Out, k: &str, v: &str| out.line(&format!("{k:<10} {v}"));
    row(&mut out, "Title:", d.title.as_str())?;
    row(&mut out, "Group:", &group_path(model, e.group()))?;
    if !d.username.is_empty() {
        row(&mut out, "Username:", d.username.as_str())?;
    }
    if !d.password.is_empty() {
        out.put(&format!("{:<10} ", "Password:"))?;
        out.line(if show { d.password.as_str() } else { HIDDEN })?;
    }
    if !d.url.is_empty() {
        row(&mut out, "URL:", d.url.as_str())?;
    }
    if !d.tags.is_empty() {
        let tags: Vec<&str> = d.tags.iter().map(Text::as_str).collect();
        row(&mut out, "Tags:", &tags.join(", "))?;
    }
    for f in &d.fields {
        out.put(&format!("{:<10} ", format!("{}:", f.name.as_str())))?;
        out.line(if f.protected && !show {
            HIDDEN
        } else {
            f.value.as_str()
        })?;
    }
    for a in &d.attachments {
        row(
            &mut out,
            "Attached:",
            &format!("{} ({} bytes)", a.name.as_str(), a.data.len()),
        )?;
    }
    if d.totp.is_some() {
        row(&mut out, "TOTP:", "set up; see `aurum totp`")?;
    }
    if let Some(k) = &d.ssh_key {
        let fp = aurum_core::agent::fingerprint(k.public_key.as_str())
            .unwrap_or_else(|| "stored (public key not known)".to_owned());
        let mut how = Vec::new();
        if !k.add_to_agent {
            how.push("not in the agent");
        }
        if k.confirm_on_use {
            how.push("asks before each use");
        }
        let shown = if how.is_empty() {
            fp
        } else {
            format!("{fp} ({})", how.join(", "))
        };
        row(&mut out, "SSH key:", &shown)?;
    }
    if let Some(t) = d.expires {
        row(&mut out, "Expires:", &time::date(t))?;
    }
    row(&mut out, "Created:", &time::timestamp(e.created()))?;
    row(&mut out, "Modified:", &time::timestamp(e.modified()))?;
    row(&mut out, "ID:", &e.id().to_string())?;
    if !d.notes.is_empty() {
        out.line("Notes:")?;
        out.line(d.notes.as_str())?;
    }
    if !show && (!d.password.is_empty() || d.fields.iter().any(|f| f.protected)) {
        crate::session::note("Secrets are hidden; add --show to print them.");
    }
    Ok(())
}

/// The value of a named field and whether it is secret.
pub fn field_value<'a>(d: &'a EntryData, name: &str) -> Outcome<(&'a str, bool)> {
    Ok(match name {
        "title" => (d.title.as_str(), false),
        "username" => (d.username.as_str(), false),
        "password" => (d.password.as_str(), true),
        "url" => (d.url.as_str(), false),
        "notes" => (d.notes.as_str(), false),
        _ => {
            let f = d
                .fields
                .iter()
                .find(|f| f.name.as_str() == name)
                .ok_or_else(|| Failure::general(format!("the entry has no field {name:?}")))?;
            (f.value.as_str(), f.protected)
        }
    })
}

fn history(ctx: &Ctx, out: &mut Out, e: &Entry) -> Outcome {
    if ctx.json {
        let mut j = Json::new(out);
        j.arr()?;
        for (i, v) in e.history().iter().enumerate() {
            j.obj()?
                .key("index")?
                .num(i as u64)?
                .field("title", v.data().title.as_str())?
                .field("username", v.data().username.as_str())?
                .field("modified", &time::timestamp(v.modified()))?
                .end_obj()?;
        }
        j.end_arr()?;
        j.finish()?;
    } else {
        for (i, v) in e.history().iter().enumerate() {
            out.line(&format!(
                "{i}: {}  {}",
                time::timestamp(v.modified()),
                v.data().title.as_str()
            ))?;
        }
        if e.history().is_empty() {
            crate::session::note("This entry has no earlier versions.");
        }
    }
    Ok(())
}

pub fn totp_cmd(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let id = find_entry(model, string(m, "entry").unwrap_or_default())?;
    let e = model
        .entry(id)
        .ok_or_else(|| Failure::general("no such entry"))?;
    let t = e
        .data()
        .totp
        .as_ref()
        .ok_or_else(|| Failure::general("this entry has no TOTP set up"))?;
    let at = now();
    let code = t.code_at(at)?;
    let left = t.remaining_at(at);
    if m.get_flag("copy") {
        crate::clipboard::copy(ctx, code.as_str().as_bytes(), "code")?;
        crate::session::note(&format!("The code is valid for {left} more seconds."));
        return Ok(());
    }
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?;
        if m.get_flag("show") {
            j.field("code", code.as_str())?;
        }
        j.key("remaining_seconds")?
            .num(u64::from(left))?
            .end_obj()?;
        j.finish()?;
    } else {
        out.line(code.as_str())?;
        crate::session::note(&format!("Valid for {left} more seconds."));
    }
    Ok(())
}
