// SPDX-License-Identifier: GPL-3.0-only

//! `aurum health`: the local password health report (ADR 0026).

use aurum_core::crypto::ct_eq;
use aurum_core::model::{Entry, now};
use aurum_core::strength;
use clap::ArgMatches;

use crate::failure::Outcome;
use crate::out::{Json, Out};
use crate::refs::group_path;
use crate::session::{Ctx, note};
use crate::time;

const DAY: u64 = 86_400;

/// When the entry's current password was set: the oldest unbroken run of
/// versions with the same password, back from now.
fn password_set_at(e: &Entry) -> u64 {
    let current = e.data().password.as_str().as_bytes();
    let mut set_at = e.modified();
    for v in e.history().iter().rev() {
        if !ct_eq(v.data().password.as_str().as_bytes(), current) {
            return set_at;
        }
        set_at = v.modified();
    }
    e.created()
}

pub fn health(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let max_age_days = m.get_one::<u64>("max-age-days").copied().unwrap_or(365);
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let entries: Vec<&Entry> = model
        .entries()
        .iter()
        .filter(|e| !model.in_recycle_bin(e.group()))
        .collect();
    let passwords: Vec<&str> = entries.iter().map(|e| e.data().password.as_str()).collect();
    let reuse = strength::reused(&passwords)?;
    let mut reused_with = vec![0usize; entries.len()];
    for group in &reuse {
        for &i in group {
            if let Some(n) = reused_with.get_mut(i) {
                *n = group.len() - 1;
            }
        }
    }
    let t = now();
    struct Row<'a> {
        entry: &'a Entry,
        weak: Option<f64>,
        reused_with: usize,
        age_days: Option<u64>,
        no_totp: bool,
        expired: bool,
    }
    let mut rows = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let d = e.data();
        if d.password.is_empty() {
            continue;
        }
        let estimate = strength::estimate(d.password.as_str());
        let age = t.saturating_sub(password_set_at(e)) / DAY;
        rows.push(Row {
            entry: e,
            weak: estimate.is_weak().then_some(estimate.bits),
            reused_with: reused_with.get(i).copied().unwrap_or(0),
            age_days: (age > max_age_days).then_some(age),
            no_totp: d.totp.is_none(),
            expired: d.expires.is_some_and(|x| x <= t),
        });
    }
    let count = |f: fn(&Row) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let weak = count(|r| r.weak.is_some());
    let reused = count(|r| r.reused_with > 0);
    let old = count(|r| r.age_days.is_some());
    let no_totp = count(|r| r.no_totp);
    let expired = count(|r| r.expired);
    let name = |e: &Entry| {
        format!(
            "{}/{}",
            group_path(model, e.group()).trim_end_matches('/'),
            e.data().title.as_str()
        )
    };

    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?.key("checked")?.num(rows.len() as u64)?;
        for (k, v) in [
            ("weak", weak),
            ("reused", reused),
            ("old", old),
            ("no_totp", no_totp),
            ("expired", expired),
        ] {
            j.key(k)?.num(v)?;
        }
        j.key("entries")?.arr()?;
        for r in rows.iter().filter(|r| {
            r.weak.is_some() || r.reused_with > 0 || r.age_days.is_some() || r.no_totp || r.expired
        }) {
            j.obj()?
                .field("id", &r.entry.id().to_string())?
                .field("group", &group_path(model, r.entry.group()))?
                .field("title", r.entry.data().title.as_str())?
                .key("weak")?
                .bool(r.weak.is_some())?
                .key("reused_with")?
                .num(r.reused_with as u64)?
                .key("age_days")?;
            match r.age_days {
                Some(a) => j.num(a)?,
                None => j.null()?,
            };
            j.key("no_totp")?
                .bool(r.no_totp)?
                .key("expired")?
                .bool(r.expired)?
                .end_obj()?;
        }
        j.end_arr()?.end_obj()?;
        j.finish()?;
        return Ok(());
    }
    out.line(&format!("Checked {} passwords.", rows.len()))?;
    let mut section = |title: &str, lines: Vec<String>| -> Outcome {
        if lines.is_empty() {
            return Ok(());
        }
        out.line("")?;
        out.line(&format!("{title} ({}):", lines.len()))?;
        for l in lines {
            out.line(&format!("  {l}"))?;
        }
        Ok(())
    };
    section(
        "Weak",
        rows.iter()
            .filter_map(|r| {
                r.weak
                    .map(|b| format!("{}  (about {b:.0} bits)", name(r.entry)))
            })
            .collect(),
    )?;
    let mut groups = Vec::new();
    for g in &reuse {
        let names: Vec<String> = g
            .iter()
            .filter_map(|&i| entries.get(i).map(|e| name(e)))
            .collect();
        groups.push(names.join(", "));
    }
    section("Reused, each line one password", groups)?;
    section(
        &format!("Not changed in {max_age_days} days"),
        rows.iter()
            .filter_map(|r| r.age_days.map(|a| format!("{}  ({a} days)", name(r.entry))))
            .collect(),
    )?;
    section(
        "Expired",
        rows.iter()
            .filter(|r| r.expired)
            .map(|r| {
                let when = r.entry.data().expires.map(time::date).unwrap_or_default();
                format!("{}  (on {when})", name(r.entry))
            })
            .collect(),
    )?;
    if weak + reused + old + expired == 0 {
        out.line("No weak, reused, old or expired passwords.")?;
    }
    if no_totp > 0 {
        note(&format!(
            "{no_totp} entries have no one-time code; add one where the site offers it (`aurum edit ENTRY --totp`)."
        ));
    }
    note("For breached passwords, run `aurum breach check`.");
    Ok(())
}
