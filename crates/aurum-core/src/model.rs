// SPDX-License-Identifier: GPL-3.0-only

//! The vault's contents: settings, groups, entries and their history, as
//! specified in `docs/format-v1.md` section 7. See ADR 0022.
//!
//! Everything decrypted from a vault is held in memory that is wiped on
//! drop: text in [`Text`], binary data in [`SecretBytes`]. None of these
//! types is `Clone`, and their `Debug` output shows no content. Times are
//! whole seconds since 1970, passed in by the caller so tests are exact.

use std::collections::HashMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::cbor::{Reader, Sink, Writer};
use crate::crypto;
use crate::error::{Error, Result};
use crate::secret::SecretBytes;
use crate::totp::{Algorithm, Totp};

/// Most groups in a vault.
pub const MAX_GROUPS: usize = 10_000;
/// Most entries in a vault.
pub const MAX_ENTRIES: usize = 100_000;
/// Longest text value: passwords, notes, field values.
pub const MAX_TEXT: usize = 1 << 20;
/// Longest short text: titles, usernames, URLs, names.
pub const MAX_SHORT_TEXT: usize = 64 * 1024;
/// Longest vault name.
pub const MAX_VAULT_NAME: usize = 256;
/// Most tags per entry, and the longest tag.
pub const MAX_TAGS: usize = 64;
/// Longest tag.
pub const MAX_TAG: usize = 256;
/// Most custom fields per entry.
pub const MAX_FIELDS: usize = 256;
/// Most attachments per entry.
pub const MAX_ATTACHMENTS: usize = 64;
/// Largest attachment.
pub const MAX_ATTACHMENT: usize = 10 * 1024 * 1024;
/// Largest `history_max`.
pub const MAX_HISTORY: usize = 100;
/// Default number of previous versions kept per entry.
pub const DEFAULT_HISTORY: usize = 10;
/// Deepest group nesting below the root.
pub const MAX_DEPTH: usize = 64;
/// Largest stored SSH private key file.
pub const MAX_SSH_KEY: usize = 64 * 1024;
/// Longest SSH key passphrase.
pub const MAX_PASSPHRASE: usize = 1024;

/// The current time in whole seconds since 1970, or 0 if the clock is
/// before 1970.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// A group or entry identifier: a random UUID version 4 (RFC 9562).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id([u8; 16]);

impl Id {
    /// A new random identifier.
    pub fn random() -> Result<Self> {
        Ok(Self::with_v4_bits(crypto::random_array::<16>()?))
    }

    /// Sets the version and variant bits (RFC 9562 sections 4.1, 4.2, 5.4).
    pub(crate) fn with_v4_bits(mut b: [u8; 16]) -> Self {
        if let Some(x) = b.get_mut(6) {
            *x = (*x & 0x0F) | 0x40;
        }
        if let Some(x) = b.get_mut(8) {
            *x = (*x & 0x3F) | 0x80;
        }
        Self(b)
    }

    fn checked(b: [u8; 16]) -> Result<Self> {
        if Self::with_v4_bits(b).0 != b {
            return Err(Error::Malformed("an id is not a version 4 UUID"));
        }
        Ok(Self(b))
    }

    /// The 16 bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Text from a vault, in memory that is wiped on drop. Always valid UTF-8.
#[derive(Default)]
pub struct Text(Zeroizing<Vec<u8>>);

impl Text {
    /// Copies `s` into a new buffer of exactly the right size.
    pub fn new(s: &str) -> Self {
        let mut v = Vec::with_capacity(s.len());
        v.extend_from_slice(s.as_bytes());
        Self(Zeroizing::new(v))
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        // Built only from `&str`, so this never fails.
        core::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the text is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A separate copy. Deliberately not `Clone`, so copies are visible.
    pub fn duplicate(&self) -> Self {
        Self::new(self.as_str())
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn dup_bytes(b: &SecretBytes) -> SecretBytes {
    SecretBytes::copy_from(b.expose())
}

/// A custom field.
#[derive(Debug, Default)]
pub struct Field {
    /// Field name.
    pub name: Text,
    /// Field value.
    pub value: Text,
    /// Hidden by default in the apps.
    pub protected: bool,
}

/// A file attached to an entry.
#[derive(Debug)]
pub struct Attachment {
    /// File name.
    pub name: Text,
    /// File contents.
    pub data: SecretBytes,
}

/// SSH key data. The fingerprint is computed from the key when needed.
#[derive(Debug)]
pub struct SshKey {
    /// The private key file as given.
    pub private_key: SecretBytes,
    /// The public key line, if known.
    pub public_key: Text,
    /// Comment.
    pub comment: Text,
    /// Passphrase of the private key file; empty means none.
    pub passphrase: SecretBytes,
    /// Load into the agent when the vault unlocks.
    pub add_to_agent: bool,
    /// Ask before each use by the agent.
    pub confirm_on_use: bool,
}

/// The editable contents of an entry.
#[derive(Debug, Default)]
pub struct EntryData {
    /// Title.
    pub title: Text,
    /// User name.
    pub username: Text,
    /// Password.
    pub password: Text,
    /// URL.
    pub url: Text,
    /// Notes.
    pub notes: Text,
    /// Tags.
    pub tags: Vec<Text>,
    /// Custom fields.
    pub fields: Vec<Field>,
    /// Attachments.
    pub attachments: Vec<Attachment>,
    /// One-time code settings.
    pub totp: Option<Totp>,
    /// SSH key.
    pub ssh_key: Option<SshKey>,
    /// Expiry time; `None` means never.
    pub expires: Option<u64>,
}

impl EntryData {
    /// A separate copy, to edit and pass to [`Model::update_entry`].
    pub fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            title: self.title.duplicate(),
            username: self.username.duplicate(),
            password: self.password.duplicate(),
            url: self.url.duplicate(),
            notes: self.notes.duplicate(),
            tags: self.tags.iter().map(Text::duplicate).collect(),
            fields: self
                .fields
                .iter()
                .map(|f| Field {
                    name: f.name.duplicate(),
                    value: f.value.duplicate(),
                    protected: f.protected,
                })
                .collect(),
            attachments: self
                .attachments
                .iter()
                .map(|a| Attachment {
                    name: a.name.duplicate(),
                    data: dup_bytes(&a.data),
                })
                .collect(),
            totp: match &self.totp {
                Some(t) => Some(Totp::new(
                    dup_bytes(t.secret()),
                    t.algorithm(),
                    t.digits(),
                    t.period(),
                )?),
                None => None,
            },
            ssh_key: self.ssh_key.as_ref().map(|k| SshKey {
                private_key: dup_bytes(&k.private_key),
                public_key: k.public_key.duplicate(),
                comment: k.comment.duplicate(),
                passphrase: dup_bytes(&k.passphrase),
                add_to_agent: k.add_to_agent,
                confirm_on_use: k.confirm_on_use,
            }),
            expires: self.expires,
        })
    }

    /// Checks every limit of section 7.3.
    fn validate(&self) -> Result<()> {
        let short = |t: &Text| t.len() <= MAX_SHORT_TEXT;
        let long = |t: &Text| t.len() <= MAX_TEXT;
        if !(short(&self.title) && short(&self.username) && short(&self.url)) {
            return Err(Error::TooLarge("entry title, user name or URL"));
        }
        if !(long(&self.password) && long(&self.notes)) {
            return Err(Error::TooLarge("entry password or notes"));
        }
        if self.tags.len() > MAX_TAGS || self.tags.iter().any(|t| t.len() > MAX_TAG) {
            return Err(Error::TooLarge("entry tags"));
        }
        if self.fields.len() > MAX_FIELDS
            || self
                .fields
                .iter()
                .any(|f| !short(&f.name) || !long(&f.value))
        {
            return Err(Error::TooLarge("entry custom fields"));
        }
        if self.attachments.len() > MAX_ATTACHMENTS
            || self
                .attachments
                .iter()
                .any(|a| !short(&a.name) || a.data.len() > MAX_ATTACHMENT)
        {
            return Err(Error::TooLarge("entry attachments"));
        }
        if let Some(k) = &self.ssh_key
            && (k.private_key.len() > MAX_SSH_KEY
                || !short(&k.public_key)
                || !short(&k.comment)
                || k.passphrase.len() > MAX_PASSPHRASE)
        {
            return Err(Error::TooLarge("entry SSH key"));
        }
        if self.expires == Some(0) {
            return Err(Error::InvalidInput(
                "an expiry time of 0 means never; use None",
            ));
        }
        Ok(())
    }
}

/// A previous version of an entry.
#[derive(Debug)]
pub struct Version {
    group: Id,
    data: EntryData,
    created: u64,
    modified: u64,
}

impl Version {
    /// The group the entry was in.
    pub fn group(&self) -> Id {
        self.group
    }
    /// The contents at that time.
    pub fn data(&self) -> &EntryData {
        &self.data
    }
    /// Creation time.
    pub fn created(&self) -> u64 {
        self.created
    }
    /// Time of that version.
    pub fn modified(&self) -> u64 {
        self.modified
    }
}

/// An entry.
#[derive(Debug)]
pub struct Entry {
    id: Id,
    group: Id,
    data: EntryData,
    created: u64,
    modified: u64,
    history: Vec<Version>,
}

impl Entry {
    /// Identifier.
    pub fn id(&self) -> Id {
        self.id
    }
    /// The group it is in.
    pub fn group(&self) -> Id {
        self.group
    }
    /// Contents.
    pub fn data(&self) -> &EntryData {
        &self.data
    }
    /// Creation time.
    pub fn created(&self) -> u64 {
        self.created
    }
    /// Last change.
    pub fn modified(&self) -> u64 {
        self.modified
    }
    /// Previous versions, oldest first.
    pub fn history(&self) -> &[Version] {
        &self.history
    }
}

/// A group.
#[derive(Debug)]
pub struct Group {
    id: Id,
    parent: Option<Id>,
    name: Text,
    notes: Text,
    created: u64,
    modified: u64,
}

impl Group {
    /// Identifier.
    pub fn id(&self) -> Id {
        self.id
    }
    /// The parent group; `None` for the root.
    pub fn parent(&self) -> Option<Id> {
        self.parent
    }
    /// Name.
    pub fn name(&self) -> &Text {
        &self.name
    }
    /// Notes.
    pub fn notes(&self) -> &Text {
        &self.notes
    }
    /// Creation time.
    pub fn created(&self) -> u64 {
        self.created
    }
    /// Last change.
    pub fn modified(&self) -> u64 {
        self.modified
    }
}

/// The contents of a vault.
#[derive(Debug)]
pub struct Model {
    name: Text,
    history_max: usize,
    root: Id,
    recycle_bin: Id,
    groups: Vec<Group>,
    entries: Vec<Entry>,
}

/// The name given to a new vault's top group.
pub const ROOT_NAME: &str = "Vault";
/// The name given to a new vault's recycle bin.
pub const RECYCLE_BIN_NAME: &str = "Recycle bin";

impl Model {
    /// An empty vault: a root group and a recycle bin.
    pub fn new(now: u64) -> Result<Self> {
        Ok(Self::with_ids(Id::random()?, Id::random()?, now))
    }

    pub(crate) fn with_ids(root: Id, recycle_bin: Id, now: u64) -> Self {
        let group = |id, parent, name| Group {
            id,
            parent,
            name: Text::new(name),
            notes: Text::default(),
            created: now,
            modified: now,
        };
        Self {
            name: Text::default(),
            history_max: DEFAULT_HISTORY,
            root,
            recycle_bin,
            groups: vec![
                group(root, None, ROOT_NAME),
                group(recycle_bin, Some(root), RECYCLE_BIN_NAME),
            ],
            entries: Vec::new(),
        }
    }

    /// The vault's display name.
    pub fn name(&self) -> &Text {
        &self.name
    }

    /// Renames the vault.
    pub fn set_name(&mut self, name: &str) -> Result<()> {
        if name.len() > MAX_VAULT_NAME {
            return Err(Error::TooLarge("vault name"));
        }
        self.name = Text::new(name);
        Ok(())
    }

    /// How many previous versions each entry keeps.
    pub fn history_max(&self) -> usize {
        self.history_max
    }

    /// Changes how many versions are kept, dropping the oldest ones beyond
    /// the new limit.
    pub fn set_history_max(&mut self, n: usize) -> Result<()> {
        if n > MAX_HISTORY {
            return Err(Error::InvalidInput("history limit out of range"));
        }
        self.history_max = n;
        for e in &mut self.entries {
            let excess = e.history.len().saturating_sub(n);
            e.history.drain(..excess);
        }
        Ok(())
    }

    /// The root group.
    pub fn root(&self) -> Id {
        self.root
    }

    /// The recycle bin group.
    pub fn recycle_bin(&self) -> Id {
        self.recycle_bin
    }

    /// Every group.
    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    /// Every entry.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The group with this id.
    pub fn group(&self, id: Id) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    /// The entry with this id.
    pub fn entry(&self, id: Id) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    fn group_mut(&mut self, id: Id) -> Result<&mut Group> {
        self.groups
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(Error::InvalidInput("no such group"))
    }

    fn entry_index(&self, id: Id) -> Result<usize> {
        self.entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(Error::InvalidInput("no such entry"))
    }

    /// Steps from `id` to the root, or `None` if the chain is broken or
    /// longer than [`MAX_DEPTH`].
    fn depth(&self, id: Id) -> Option<usize> {
        let mut cur = id;
        for steps in 0..=MAX_DEPTH {
            let g = self.group(cur)?;
            match g.parent {
                None => return (cur == self.root).then_some(steps),
                Some(p) => cur = p,
            }
        }
        None
    }

    /// Whether `id` is `ancestor` or below it.
    fn is_within(&self, id: Id, ancestor: Id) -> bool {
        let mut cur = Some(id);
        for _ in 0..=MAX_DEPTH {
            match cur {
                Some(c) if c == ancestor => return true,
                Some(c) => cur = self.group(c).and_then(|g| g.parent),
                None => return false,
            }
        }
        false
    }

    /// Whether a group is the recycle bin or inside it.
    pub fn in_recycle_bin(&self, group: Id) -> bool {
        self.is_within(group, self.recycle_bin)
    }

    /// Adds a group below `parent`.
    pub fn add_group(&mut self, parent: Id, name: &str, now: u64) -> Result<Id> {
        if self.groups.len() >= MAX_GROUPS {
            return Err(Error::TooLarge("number of groups"));
        }
        if name.len() > MAX_SHORT_TEXT {
            return Err(Error::TooLarge("group name"));
        }
        let depth = self
            .depth(parent)
            .ok_or(Error::InvalidInput("no such group"))?;
        if depth >= MAX_DEPTH {
            return Err(Error::TooLarge("group depth"));
        }
        let id = Id::random()?;
        self.groups.push(Group {
            id,
            parent: Some(parent),
            name: Text::new(name),
            notes: Text::default(),
            created: now,
            modified: now,
        });
        Ok(id)
    }

    /// Renames a group.
    pub fn rename_group(&mut self, id: Id, name: &str, now: u64) -> Result<()> {
        if name.len() > MAX_SHORT_TEXT {
            return Err(Error::TooLarge("group name"));
        }
        let g = self.group_mut(id)?;
        g.name = Text::new(name);
        g.modified = now;
        Ok(())
    }

    /// Replaces a group's notes.
    pub fn set_group_notes(&mut self, id: Id, notes: &str, now: u64) -> Result<()> {
        if notes.len() > MAX_TEXT {
            return Err(Error::TooLarge("group notes"));
        }
        let g = self.group_mut(id)?;
        g.notes = Text::new(notes);
        g.modified = now;
        Ok(())
    }

    /// Moves a group below another. The root and the recycle bin stay put,
    /// and a group cannot move below itself.
    pub fn move_group(&mut self, id: Id, parent: Id, now: u64) -> Result<()> {
        if id == self.root || id == self.recycle_bin {
            return Err(Error::InvalidInput(
                "the root and the recycle bin cannot move",
            ));
        }
        if self.group(id).is_none() || self.depth(parent).is_none() {
            return Err(Error::InvalidInput("no such group"));
        }
        if self.is_within(parent, id) {
            return Err(Error::InvalidInput("a group cannot move below itself"));
        }
        let old = self.group(id).and_then(|g| g.parent);
        self.group_mut(id)?.parent = Some(parent);
        if self.subtree_too_deep(id) {
            self.group_mut(id)?.parent = old;
            return Err(Error::TooLarge("group depth"));
        }
        self.group_mut(id)?.modified = now;
        Ok(())
    }

    fn subtree_too_deep(&self, id: Id) -> bool {
        self.groups
            .iter()
            .any(|g| self.is_within(g.id, id) && self.depth(g.id).is_none())
            || self.depth(id).is_none()
    }

    /// Deletes a group: outside the recycle bin it moves into the bin with
    /// everything in it; inside the bin it is removed for good.
    pub fn delete_group(&mut self, id: Id, now: u64) -> Result<()> {
        if id == self.root || id == self.recycle_bin {
            return Err(Error::InvalidInput(
                "the root and the recycle bin cannot be deleted",
            ));
        }
        if self.group(id).is_none() {
            return Err(Error::InvalidInput("no such group"));
        }
        if self.in_recycle_bin(id) {
            self.purge_group(id);
            Ok(())
        } else {
            self.move_group(id, self.recycle_bin, now)
        }
    }

    fn purge_group(&mut self, id: Id) {
        let doomed: Vec<Id> = self
            .groups
            .iter()
            .map(|g| g.id)
            .filter(|g| self.is_within(*g, id))
            .collect();
        self.entries.retain(|e| !doomed.contains(&e.group));
        self.groups.retain(|g| !doomed.contains(&g.id));
    }

    /// Removes everything in the recycle bin for good.
    pub fn empty_recycle_bin(&mut self) {
        let children: Vec<Id> = self
            .groups
            .iter()
            .filter(|g| g.parent == Some(self.recycle_bin))
            .map(|g| g.id)
            .collect();
        for c in children {
            self.purge_group(c);
        }
        let bin = self.recycle_bin;
        self.entries.retain(|e| e.group != bin);
    }

    /// Adds an entry to `group`.
    pub fn add_entry(&mut self, group: Id, data: EntryData, now: u64) -> Result<Id> {
        self.add_entry_with_id(Id::random()?, group, data, now)
    }

    /// Adds an entry with a chosen id. Used to build the documented test
    /// vector; ids are random everywhere else.
    pub(crate) fn add_entry_with_id(
        &mut self,
        id: Id,
        group: Id,
        data: EntryData,
        now: u64,
    ) -> Result<Id> {
        if self.entry(id).is_some() {
            return Err(Error::InvalidInput("duplicate entry id"));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(Error::TooLarge("number of entries"));
        }
        if self.group(group).is_none() {
            return Err(Error::InvalidInput("no such group"));
        }
        data.validate()?;
        self.entries.push(Entry {
            id,
            group,
            data,
            created: now,
            modified: now,
            history: Vec::new(),
        });
        Ok(id)
    }

    /// Replaces an entry's contents, keeping the previous version in its
    /// history (up to [`Model::history_max`] versions).
    pub fn update_entry(&mut self, id: Id, data: EntryData, now: u64) -> Result<()> {
        data.validate()?;
        let max = self.history_max;
        let i = self.entry_index(id)?;
        let e = self
            .entries
            .get_mut(i)
            .ok_or(Error::InvalidInput("no such entry"))?;
        let previous = Version {
            group: e.group,
            data: core::mem::replace(&mut e.data, data),
            created: e.created,
            modified: e.modified,
        };
        if max > 0 {
            e.history.push(previous);
            let excess = e.history.len().saturating_sub(max);
            e.history.drain(..excess);
        }
        e.modified = now;
        Ok(())
    }

    /// Moves an entry to another group.
    pub fn move_entry(&mut self, id: Id, group: Id, now: u64) -> Result<()> {
        if self.group(group).is_none() {
            return Err(Error::InvalidInput("no such group"));
        }
        let i = self.entry_index(id)?;
        let e = self
            .entries
            .get_mut(i)
            .ok_or(Error::InvalidInput("no such entry"))?;
        e.group = group;
        e.modified = now;
        Ok(())
    }

    /// Deletes an entry: outside the recycle bin it moves into the bin;
    /// inside the bin it is removed for good.
    pub fn delete_entry(&mut self, id: Id, now: u64) -> Result<()> {
        let i = self.entry_index(id)?;
        let group = self
            .entries
            .get(i)
            .map(|e| e.group)
            .ok_or(Error::InvalidInput("no such entry"))?;
        if self.in_recycle_bin(group) {
            self.entries.remove(i);
            Ok(())
        } else {
            self.move_entry(id, self.recycle_bin, now)
        }
    }

    /// Entries whose title, user name, URL, tags or notes contain `query`,
    /// ignoring case. Passwords, custom fields, attachments and keys are
    /// never searched. An empty query matches nothing.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        if query.is_empty() {
            return Vec::new();
        }
        let q = Zeroizing::new(query.to_lowercase());
        let hit = |t: &Text| Zeroizing::new(t.as_str().to_lowercase()).contains(q.as_str());
        self.entries
            .iter()
            .filter(|e| {
                let d = &e.data;
                hit(&d.title)
                    || hit(&d.username)
                    || hit(&d.url)
                    || hit(&d.notes)
                    || d.tags.iter().any(hit)
            })
            .collect()
    }

    // --- Encoding (format-v1 section 7) ---

    pub(crate) fn encode<S: Sink>(&self, w: &mut Writer<'_, S>) {
        // Key 4: settings.
        w.uint(4);
        w.map(4);
        w.uint(1);
        w.text(self.name.as_str());
        w.uint(2);
        w.uint(self.history_max as u64);
        w.uint(3);
        w.bytes(self.root.as_bytes());
        w.uint(4);
        w.bytes(self.recycle_bin.as_bytes());
        // Key 5: groups.
        w.uint(5);
        w.array(self.groups.len());
        for g in &self.groups {
            w.map(6);
            w.uint(1);
            w.bytes(g.id.as_bytes());
            w.uint(2);
            w.bytes(g.parent.as_ref().map_or(&[][..], |p| p.as_bytes()));
            w.uint(3);
            w.text(g.name.as_str());
            w.uint(4);
            w.text(g.notes.as_str());
            w.uint(5);
            w.uint(g.created);
            w.uint(6);
            w.uint(g.modified);
        }
        // Key 6: entries.
        w.uint(6);
        w.array(self.entries.len());
        for e in &self.entries {
            encode_entry(w, e.id, e.group, &e.data, e.created, e.modified, &e.history);
        }
    }

    /// Reads keys 4, 5 and 6 of the body and checks section 7's rules.
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.key(4)?;
        r.map_exact(4)?;
        r.key(1)?;
        let name = text(r, MAX_VAULT_NAME)?;
        r.key(2)?;
        let history_max = usize::try_from(r.uint()?).unwrap_or(usize::MAX);
        if history_max > MAX_HISTORY {
            return Err(Error::Malformed("history_max out of range"));
        }
        r.key(3)?;
        let root = id(r)?;
        r.key(4)?;
        let recycle_bin = id(r)?;

        r.key(5)?;
        let n = r.array(MAX_GROUPS)?;
        let mut groups = Vec::with_capacity(n);
        for _ in 0..n {
            r.map_exact(6)?;
            r.key(1)?;
            let gid = id(r)?;
            r.key(2)?;
            let parent = match r.bytes()? {
                [] => None,
                b => Some(Id::checked(
                    b.try_into()
                        .map_err(|_| Error::Malformed("bad parent id"))?,
                )?),
            };
            r.key(3)?;
            let gname = text(r, MAX_SHORT_TEXT)?;
            r.key(4)?;
            let notes = text(r, MAX_TEXT)?;
            r.key(5)?;
            let created = r.uint()?;
            r.key(6)?;
            let modified = r.uint()?;
            groups.push(Group {
                id: gid,
                parent,
                name: gname,
                notes,
                created,
                modified,
            });
        }

        let mut model = Self {
            name,
            history_max,
            root,
            recycle_bin,
            groups,
            entries: Vec::new(),
        };
        model.check_groups()?;

        r.key(6)?;
        let n = r.array(MAX_ENTRIES)?;
        let mut seen: HashMap<Id, ()> = HashMap::with_capacity(n);
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let (eid, group, data, created, modified, history) =
                decode_entry(r, Some(history_max))?;
            if seen.insert(eid, ()).is_some() {
                return Err(Error::Malformed("duplicate entry id"));
            }
            for v in &history {
                if v.0 != eid {
                    return Err(Error::Malformed("history id differs from its entry"));
                }
            }
            let history: Vec<Version> = history
                .into_iter()
                .map(|(_, group, data, created, modified, _)| Version {
                    group,
                    data,
                    created,
                    modified,
                })
                .collect();
            if model.group(group).is_none()
                || history.iter().any(|v| model.group(v.group).is_none())
            {
                return Err(Error::Malformed("entry names a missing group"));
            }
            entries.push(Entry {
                id: eid,
                group,
                data,
                created,
                modified,
                history,
            });
        }
        model.entries = entries;
        Ok(model)
    }

    fn check_groups(&self) -> Result<()> {
        let mut ids: HashMap<Id, ()> = HashMap::with_capacity(self.groups.len());
        for g in &self.groups {
            if ids.insert(g.id, ()).is_some() {
                return Err(Error::Malformed("duplicate group id"));
            }
        }
        if self.groups.len() < 2 {
            return Err(Error::Malformed("a vault needs a root and a recycle bin"));
        }
        let roots: Vec<&Group> = self.groups.iter().filter(|g| g.parent.is_none()).collect();
        if roots.len() != 1 || roots.first().map(|g| g.id) != Some(self.root) {
            return Err(Error::Malformed("the root group is missing or not unique"));
        }
        if self.recycle_bin == self.root
            || self.group(self.recycle_bin).and_then(|g| g.parent) != Some(self.root)
        {
            return Err(Error::Malformed(
                "the recycle bin must be directly below the root",
            ));
        }
        // Every group reaches the root within MAX_DEPTH steps, so the
        // parents form a tree.
        if self.groups.iter().any(|g| self.depth(g.id).is_none()) {
            return Err(Error::Malformed("group parents do not form a tree"));
        }
        Ok(())
    }
}

type DecodedEntry = (
    Id,
    Id,
    EntryData,
    u64,
    u64,
    Vec<(Id, Id, EntryData, u64, u64, ())>,
);

fn encode_entry<S: Sink>(
    w: &mut Writer<'_, S>,
    id: Id,
    group: Id,
    d: &EntryData,
    created: u64,
    modified: u64,
    history: &[Version],
) {
    w.map(16);
    w.uint(1);
    w.bytes(id.as_bytes());
    w.uint(2);
    w.bytes(group.as_bytes());
    for (k, t) in [
        (3, &d.title),
        (4, &d.username),
        (5, &d.password),
        (6, &d.url),
        (7, &d.notes),
    ] {
        w.uint(k);
        w.text(t.as_str());
    }
    w.uint(8);
    w.array(d.tags.len());
    for t in &d.tags {
        w.text(t.as_str());
    }
    w.uint(9);
    w.array(d.fields.len());
    for f in &d.fields {
        w.map(3);
        w.uint(1);
        w.text(f.name.as_str());
        w.uint(2);
        w.text(f.value.as_str());
        w.uint(3);
        w.bool(f.protected);
    }
    w.uint(10);
    w.array(d.attachments.len());
    for a in &d.attachments {
        w.map(2);
        w.uint(1);
        w.text(a.name.as_str());
        w.uint(2);
        w.bytes(a.data.expose());
    }
    w.uint(11);
    w.array(usize::from(d.totp.is_some()));
    if let Some(t) = &d.totp {
        w.map(4);
        w.uint(1);
        w.bytes(t.secret().expose());
        w.uint(2);
        w.uint(match t.algorithm() {
            Algorithm::Sha1 => 1,
            Algorithm::Sha256 => 2,
            Algorithm::Sha512 => 3,
        });
        w.uint(3);
        w.uint(u64::from(t.digits()));
        w.uint(4);
        w.uint(u64::from(t.period()));
    }
    w.uint(12);
    w.array(usize::from(d.ssh_key.is_some()));
    if let Some(k) = &d.ssh_key {
        w.map(6);
        w.uint(1);
        w.bytes(k.private_key.expose());
        w.uint(2);
        w.text(k.public_key.as_str());
        w.uint(3);
        w.text(k.comment.as_str());
        w.uint(4);
        w.bytes(k.passphrase.expose());
        w.uint(5);
        w.bool(k.add_to_agent);
        w.uint(6);
        w.bool(k.confirm_on_use);
    }
    w.uint(13);
    w.uint(d.expires.unwrap_or(0));
    w.uint(14);
    w.uint(created);
    w.uint(15);
    w.uint(modified);
    w.uint(16);
    w.array(history.len());
    for v in history {
        encode_entry(w, id, v.group, &v.data, v.created, v.modified, &[]);
    }
}

/// Reads an entry map. `history_max` is `None` for a history item, whose
/// own history must be empty.
fn decode_entry(r: &mut Reader<'_>, history_max: Option<usize>) -> Result<DecodedEntry> {
    r.map_exact(16)?;
    r.key(1)?;
    let eid = id(r)?;
    r.key(2)?;
    let group = id(r)?;
    r.key(3)?;
    let title = text(r, MAX_SHORT_TEXT)?;
    r.key(4)?;
    let username = text(r, MAX_SHORT_TEXT)?;
    r.key(5)?;
    let password = text(r, MAX_TEXT)?;
    r.key(6)?;
    let url = text(r, MAX_SHORT_TEXT)?;
    r.key(7)?;
    let notes = text(r, MAX_TEXT)?;
    r.key(8)?;
    let n = r.array(MAX_TAGS)?;
    let tags = (0..n)
        .map(|_| text(r, MAX_TAG))
        .collect::<Result<Vec<_>>>()?;
    r.key(9)?;
    let n = r.array(MAX_FIELDS)?;
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        r.map_exact(3)?;
        r.key(1)?;
        let name = text(r, MAX_SHORT_TEXT)?;
        r.key(2)?;
        let value = text(r, MAX_TEXT)?;
        r.key(3)?;
        let protected = r.bool()?;
        fields.push(Field {
            name,
            value,
            protected,
        });
    }
    r.key(10)?;
    let n = r.array(MAX_ATTACHMENTS)?;
    let mut attachments = Vec::with_capacity(n);
    for _ in 0..n {
        r.map_exact(2)?;
        r.key(1)?;
        let name = text(r, MAX_SHORT_TEXT)?;
        r.key(2)?;
        let data = secret_bytes(r, MAX_ATTACHMENT)?;
        attachments.push(Attachment { name, data });
    }
    r.key(11)?;
    let totp = match r.array(1)? {
        0 => None,
        _ => {
            r.map_exact(4)?;
            r.key(1)?;
            let secret = secret_bytes(r, crate::totp::MAX_SECRET_LEN)?;
            r.key(2)?;
            let algorithm = match r.uint()? {
                1 => Algorithm::Sha1,
                2 => Algorithm::Sha256,
                3 => Algorithm::Sha512,
                _ => return Err(Error::Malformed("unknown TOTP algorithm")),
            };
            r.key(3)?;
            let digits =
                u8::try_from(r.uint()?).map_err(|_| Error::Malformed("bad TOTP digits"))?;
            r.key(4)?;
            let period =
                u32::try_from(r.uint()?).map_err(|_| Error::Malformed("bad TOTP period"))?;
            Some(
                Totp::new(secret, algorithm, digits, period)
                    .map_err(|_| Error::Malformed("bad TOTP settings"))?,
            )
        }
    };
    r.key(12)?;
    let ssh_key = match r.array(1)? {
        0 => None,
        _ => {
            r.map_exact(6)?;
            r.key(1)?;
            let private_key = secret_bytes(r, MAX_SSH_KEY)?;
            r.key(2)?;
            let public_key = text(r, MAX_SHORT_TEXT)?;
            r.key(3)?;
            let comment = text(r, MAX_SHORT_TEXT)?;
            r.key(4)?;
            let passphrase = secret_bytes(r, MAX_PASSPHRASE)?;
            r.key(5)?;
            let add_to_agent = r.bool()?;
            r.key(6)?;
            let confirm_on_use = r.bool()?;
            Some(SshKey {
                private_key,
                public_key,
                comment,
                passphrase,
                add_to_agent,
                confirm_on_use,
            })
        }
    };
    r.key(13)?;
    let expires = match r.uint()? {
        0 => None,
        t => Some(t),
    };
    r.key(14)?;
    let created = r.uint()?;
    r.key(15)?;
    let modified = r.uint()?;
    r.key(16)?;
    let n = r.array(history_max.unwrap_or(0))?;
    let mut history = Vec::with_capacity(n);
    for _ in 0..n {
        let (hid, hgroup, hdata, hc, hm, _) = decode_entry(r, None)?;
        history.push((hid, hgroup, hdata, hc, hm, ()));
    }
    let data = EntryData {
        title,
        username,
        password,
        url,
        notes,
        tags,
        fields,
        attachments,
        totp,
        ssh_key,
        expires,
    };
    Ok((eid, group, data, created, modified, history))
}

fn id(r: &mut Reader<'_>) -> Result<Id> {
    Id::checked(r.bytes_exact::<16>()?)
}

fn text(r: &mut Reader<'_>, max: usize) -> Result<Text> {
    let s = r.text()?;
    if s.len() > max {
        return Err(Error::TooLarge("text in the vault body"));
    }
    Ok(Text::new(s))
}

fn secret_bytes(r: &mut Reader<'_>, max: usize) -> Result<SecretBytes> {
    let b = r.bytes()?;
    if b.len() > max {
        return Err(Error::TooLarge("data in the vault body"));
    }
    Ok(SecretBytes::copy_from(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretBuf;

    const T: u64 = 1_700_000_000;

    fn entry(title: &str, password: &str) -> EntryData {
        EntryData {
            title: Text::new(title),
            password: Text::new(password),
            ..EntryData::default()
        }
    }

    fn round_trip(m: &Model) -> Model {
        let mut buf = SecretBuf::with_capacity(256);
        let mut w = Writer::new(&mut buf);
        w.map(3);
        m.encode(&mut w);
        let mut r = Reader::new(buf.as_slice());
        r.map_exact(3).unwrap();
        let back = Model::decode(&mut r).unwrap();
        r.finish().unwrap();
        back
    }

    fn encoded(m: &Model) -> Vec<u8> {
        let mut buf = SecretBuf::with_capacity(256);
        let mut w = Writer::new(&mut buf);
        w.map(3);
        m.encode(&mut w);
        buf.as_slice().to_vec()
    }

    fn decode(bytes: &[u8]) -> Result<Model> {
        let mut r = Reader::new(bytes);
        r.map_exact(3)?;
        let m = Model::decode(&mut r)?;
        r.finish()?;
        Ok(m)
    }

    fn full_entry() -> EntryData {
        EntryData {
            title: Text::new("Bank"),
            username: Text::new("alice"),
            password: Text::new("correct horse"),
            url: Text::new("https://bank.example"),
            notes: Text::new("Account 42; ünïcödé"),
            tags: vec![Text::new("money"), Text::new("work")],
            fields: vec![Field {
                name: Text::new("PIN"),
                value: Text::new("7531"),
                protected: true,
            }],
            attachments: vec![Attachment {
                name: Text::new("card.png"),
                data: SecretBytes::copy_from(&[0, 1, 2, 255]),
            }],
            totp: Some(
                Totp::new(
                    SecretBytes::copy_from(b"12345678901234567890"),
                    Algorithm::Sha256,
                    8,
                    60,
                )
                .unwrap(),
            ),
            ssh_key: Some(SshKey {
                private_key: SecretBytes::copy_from(b"-----BEGIN OPENSSH PRIVATE KEY-----\n..."),
                public_key: Text::new("ssh-ed25519 AAAA test"),
                comment: Text::new("test"),
                passphrase: SecretBytes::copy_from(b"pp"),
                add_to_agent: true,
                confirm_on_use: false,
            }),
            expires: Some(T + 86_400),
        }
    }

    #[test]
    fn ids_are_version_4() {
        for _ in 0..100 {
            let id = Id::random().unwrap();
            let b = id.as_bytes();
            assert_eq!(b[6] >> 4, 4);
            assert_eq!(b[8] >> 6, 0b10);
            assert!(Id::checked(*b).is_ok());
        }
        assert!(Id::checked([0; 16]).is_err());
        let s = Id::with_v4_bits([0xAB; 16]).to_string();
        assert_eq!(s, "abababab-abab-4bab-abab-abababababab");
    }

    #[test]
    fn new_vault_has_root_and_bin() {
        let m = Model::new(T).unwrap();
        assert_eq!(m.groups().len(), 2);
        assert_eq!(m.group(m.root()).unwrap().parent(), None);
        assert_eq!(m.group(m.recycle_bin()).unwrap().parent(), Some(m.root()));
        assert!(m.in_recycle_bin(m.recycle_bin()));
        assert!(!m.in_recycle_bin(m.root()));
        assert_eq!(m.history_max(), DEFAULT_HISTORY);
    }

    #[test]
    fn everything_round_trips() {
        let mut m = Model::new(T).unwrap();
        m.set_name("Personal").unwrap();
        let g = m.add_group(m.root(), "Finance", T).unwrap();
        m.set_group_notes(g, "notes", T + 1).unwrap();
        let e = m.add_entry(g, full_entry(), T).unwrap();
        m.update_entry(e, entry("Bank 2", "new"), T + 5).unwrap();
        let back = round_trip(&m);
        assert_eq!(encoded(&back), encoded(&m), "re-encoding is identical");
        assert_eq!(back.name().as_str(), "Personal");
        let be = back.entry(e).unwrap();
        assert_eq!(be.data().title.as_str(), "Bank 2");
        assert_eq!(be.modified(), T + 5);
        let old = &be.history()[0];
        assert_eq!(old.data().password.as_str(), "correct horse");
        assert_eq!(old.data().notes.as_str(), "Account 42; ünïcödé");
        assert_eq!(old.data().attachments[0].data.expose(), &[0, 1, 2, 255]);
        let t = old.data().totp.as_ref().unwrap();
        assert_eq!(
            (t.algorithm(), t.digits(), t.period()),
            (Algorithm::Sha256, 8, 60)
        );
        assert!(old.data().ssh_key.as_ref().unwrap().add_to_agent);
        assert_eq!(old.data().expires, Some(T + 86_400));
        assert_eq!(back.group(g).unwrap().notes().as_str(), "notes");
    }

    #[test]
    fn history_is_capped() {
        let mut m = Model::new(T).unwrap();
        let e = m.add_entry(m.root(), entry("v0", "p0"), T).unwrap();
        for i in 1..=15u64 {
            m.update_entry(e, entry(&format!("v{i}"), "p"), T + i)
                .unwrap();
        }
        let h = m.entry(e).unwrap().history();
        assert_eq!(h.len(), DEFAULT_HISTORY);
        assert_eq!(h[0].data().title.as_str(), "v5", "oldest kept first");
        assert_eq!(h[9].data().title.as_str(), "v14");
        m.set_history_max(3).unwrap();
        assert_eq!(
            m.entry(e).unwrap().history()[0].data().title.as_str(),
            "v12"
        );
        m.set_history_max(0).unwrap();
        m.update_entry(e, entry("v16", "p"), T + 16).unwrap();
        assert!(m.entry(e).unwrap().history().is_empty());
        assert!(m.set_history_max(MAX_HISTORY + 1).is_err());
    }

    #[test]
    fn recycle_bin_then_purge() {
        let mut m = Model::new(T).unwrap();
        let g = m.add_group(m.root(), "Old", T).unwrap();
        let sub = m.add_group(g, "Older", T).unwrap();
        let e1 = m.add_entry(sub, entry("a", "1"), T).unwrap();
        let e2 = m.add_entry(m.root(), entry("b", "2"), T).unwrap();

        m.delete_entry(e2, T + 1).unwrap();
        assert_eq!(m.entry(e2).unwrap().group(), m.recycle_bin());
        m.delete_entry(e2, T + 2).unwrap();
        assert!(m.entry(e2).is_none(), "deleting from the bin is final");

        m.delete_group(g, T + 3).unwrap();
        assert!(m.in_recycle_bin(sub));
        assert!(m.entry(e1).is_some());
        m.empty_recycle_bin();
        assert!(m.group(g).is_none() && m.group(sub).is_none() && m.entry(e1).is_none());
        assert_eq!(m.groups().len(), 2);

        assert!(m.delete_group(m.root(), T).is_err());
        assert!(m.delete_group(m.recycle_bin(), T).is_err());
    }

    #[test]
    fn groups_cannot_form_cycles() {
        let mut m = Model::new(T).unwrap();
        let a = m.add_group(m.root(), "a", T).unwrap();
        let b = m.add_group(a, "b", T).unwrap();
        assert!(m.move_group(a, b, T).is_err());
        assert!(m.move_group(a, a, T).is_err());
        assert!(m.move_group(m.root(), a, T).is_err());
        assert!(m.move_group(m.recycle_bin(), a, T).is_err());
        m.move_group(b, m.root(), T).unwrap();
        assert_eq!(m.group(b).unwrap().parent(), Some(m.root()));
    }

    #[test]
    fn depth_is_limited() {
        let mut m = Model::new(T).unwrap();
        let mut parent = m.root();
        for _ in 0..MAX_DEPTH {
            parent = m.add_group(parent, "g", T).unwrap();
        }
        assert!(m.add_group(parent, "too deep", T).is_err());
        let back = round_trip(&m);
        assert_eq!(back.groups().len(), MAX_DEPTH + 2);
    }

    #[test]
    fn search_ignores_case_and_never_passwords() {
        let mut m = Model::new(T).unwrap();
        let mut d = entry("Mail", "SecretWord");
        d.username = Text::new("Bob");
        d.tags = vec![Text::new("Personal")];
        d.fields = vec![Field {
            name: Text::new("x"),
            value: Text::new("fieldvalue"),
            protected: false,
        }];
        let e = m.add_entry(m.root(), d, T).unwrap();
        for q in ["mail", "MAIL", "bob", "personal"] {
            assert_eq!(
                m.search(q).iter().map(|e| e.id()).collect::<Vec<_>>(),
                vec![e],
                "{q}"
            );
        }
        for q in ["secretword", "SecretWord", "fieldvalue", ""] {
            assert!(m.search(q).is_empty(), "{q}");
        }
    }

    #[test]
    fn limits_are_enforced_on_edit() {
        let mut m = Model::new(T).unwrap();
        let mut d = entry("t", "p");
        d.tags = (0..=MAX_TAGS).map(|_| Text::new("x")).collect();
        assert!(m.add_entry(m.root(), d, T).is_err());
        let d = EntryData {
            title: Text::new(&"x".repeat(MAX_SHORT_TEXT + 1)),
            ..EntryData::default()
        };
        assert!(m.add_entry(m.root(), d, T).is_err());
        let d = EntryData {
            attachments: vec![Attachment {
                name: Text::new("big"),
                data: SecretBytes::new(vec![0; MAX_ATTACHMENT + 1]),
            }],
            ..EntryData::default()
        };
        assert!(m.add_entry(m.root(), d, T).is_err());
        let d = EntryData {
            expires: Some(0),
            ..EntryData::default()
        };
        assert!(m.add_entry(m.root(), d, T).is_err());
        assert!(m.set_name(&"n".repeat(MAX_VAULT_NAME + 1)).is_err());
        assert!(
            m.add_entry(Id::with_v4_bits([9; 16]), EntryData::default(), T)
                .is_err()
        );
    }

    /// Hand-made bodies that break each rule of section 7.
    #[test]
    fn decoder_enforces_section_7() {
        let base = Model::new(T).unwrap();
        let good = encoded(&base);
        assert!(decode(&good).is_ok());

        // Root with a parent: make the bin the root's parent.
        let mut m = Model::with_ids(base.root(), base.recycle_bin(), T);
        m.groups[0].parent = Some(base.recycle_bin());
        assert!(decode(&encoded(&m)).is_err(), "cycle through the root");

        // Recycle bin not directly below the root.
        let mut m = Model::with_ids(base.root(), base.recycle_bin(), T);
        let extra = Id::with_v4_bits([7; 16]);
        m.groups.push(Group {
            id: extra,
            parent: Some(m.root),
            name: Text::new("x"),
            notes: Text::default(),
            created: T,
            modified: T,
        });
        m.groups[1].parent = Some(extra);
        assert!(decode(&encoded(&m)).is_err(), "bin below another group");

        // Duplicate group id.
        let mut m = Model::with_ids(base.root(), base.recycle_bin(), T);
        m.groups.push(Group {
            id: m.recycle_bin,
            parent: Some(m.root),
            name: Text::new("dup"),
            notes: Text::default(),
            created: T,
            modified: T,
        });
        assert!(decode(&encoded(&m)).is_err(), "duplicate group");

        // Entry in a missing group, and duplicate entries.
        let mut m = Model::with_ids(base.root(), base.recycle_bin(), T);
        let e = m.add_entry(m.root, entry("a", "b"), T).unwrap();
        m.entries[0].group = Id::with_v4_bits([3; 16]);
        assert!(decode(&encoded(&m)).is_err(), "missing group");
        m.entries[0].group = m.root;
        m.entries.push(Entry {
            id: e,
            group: m.root,
            data: entry("c", "d"),
            created: T,
            modified: T,
            history: Vec::new(),
        });
        assert!(decode(&encoded(&m)).is_err(), "duplicate entry");

        // History longer than history_max.
        let mut m = Model::with_ids(base.root(), base.recycle_bin(), T);
        let e = m.add_entry(m.root, entry("a", "b"), T).unwrap();
        for i in 0..3 {
            m.update_entry(e, entry("a", "b"), T + i).unwrap();
        }
        m.history_max = 2;
        assert!(decode(&encoded(&m)).is_err(), "too much history");

        // An id without the version 4 bits.
        let mut bytes = good.clone();
        let root = *base.root().as_bytes();
        let at = bytes
            .windows(16)
            .position(|w| w == root.as_slice())
            .unwrap();
        bytes[at + 6] &= 0x0F;
        assert!(decode(&bytes).is_err(), "not a v4 id");
    }

    #[test]
    fn debug_shows_no_content() {
        let mut m = Model::new(T).unwrap();
        m.add_entry(m.root(), full_entry(), T).unwrap();
        let text = format!("{m:?}");
        for secret in ["correct horse", "alice", "Bank", "7531", "money", "OPENSSH"] {
            assert!(!text.contains(secret), "{secret} in Debug output");
        }
    }
}
