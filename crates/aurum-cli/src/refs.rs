// SPDX-License-Identifier: GPL-3.0-only

//! Naming groups and entries on the command line.
//!
//! A group is named by its path from the root, `Work/Servers`; `/` or an
//! empty path is the root. An entry is named by its id (in full or at
//! least 8 leading hex digits), by `Group/Path/Title`, or by its title
//! alone when only one entry outside the recycle bin has it.

use aurum_core::model::{Entry, Id, Model};

use crate::failure::{Failure, Outcome};

/// `/Work/Servers` for a group, `/` for the root.
pub fn group_path(m: &Model, id: Id) -> String {
    let mut names = Vec::new();
    let mut cur = m.group(id);
    while let Some(g) = cur {
        match g.parent() {
            Some(p) => {
                names.push(g.name().as_str().to_owned());
                cur = m.group(p);
            }
            None => break,
        }
    }
    names.reverse();
    format!("/{}", names.join("/"))
}

fn children(m: &Model, parent: Id) -> impl Iterator<Item = &aurum_core::model::Group> {
    m.groups()
        .iter()
        .filter(move |g| g.parent() == Some(parent))
}

/// The group at `path`.
pub fn find_group(m: &Model, path: &str) -> Outcome<Id> {
    let mut cur = m.root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        let mut found = children(m, cur).filter(|g| g.name().as_str() == part);
        cur = match (found.next(), found.next()) {
            (Some(g), None) => g.id(),
            (None, _) => return Err(Failure::general(format!("no group named {path:?}"))),
            (Some(_), Some(_)) => {
                return Err(Failure::general(format!(
                    "more than one group is called {part:?} there; rename one first"
                )));
            }
        };
    }
    Ok(cur)
}

/// Splits `Group/Path/Title` into the group path and the title.
fn split_last(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (
            path.get(..i).unwrap_or_default(),
            path.get(i + 1..).unwrap_or_default(),
        ),
        None => ("", path),
    }
}

fn is_hex_prefix(s: &str) -> bool {
    let digits = s.bytes().filter(|b| *b != b'-').count();
    digits >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// The entry named by `r`.
pub fn find_entry(m: &Model, r: &str) -> Outcome<Id> {
    let matches: Vec<&Entry> = if is_hex_prefix(r) {
        let want = r.to_ascii_lowercase().replace('-', "");
        m.entries()
            .iter()
            .filter(|e| e.id().to_string().replace('-', "").starts_with(&want))
            .collect()
    } else if r.contains('/') {
        let (group, title) = split_last(r);
        let gid = find_group(m, group)?;
        m.entries()
            .iter()
            .filter(|e| e.group() == gid && e.data().title.as_str() == title)
            .collect()
    } else {
        m.entries()
            .iter()
            .filter(|e| !m.in_recycle_bin(e.group()) && e.data().title.as_str() == r)
            .collect()
    };
    match matches.as_slice() {
        [one] => Ok(one.id()),
        [] => Err(Failure::general(format!("no entry matches {r:?}"))),
        many => {
            let list: Vec<String> = many
                .iter()
                .map(|e| {
                    format!(
                        "  {}  {}/{}",
                        e.id(),
                        group_path(m, e.group()).trim_end_matches('/'),
                        e.data().title.as_str()
                    )
                })
                .collect();
            Err(Failure::general(format!(
                "{} entries match {r:?}; name one by id or path:\n{}",
                many.len(),
                list.join("\n")
            )))
        }
    }
}
