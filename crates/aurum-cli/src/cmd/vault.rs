// SPDX-License-Identifier: GPL-3.0-only

//! Commands about the vault file and its key slots.

use std::path::PathBuf;
use std::time::Duration;

use aurum_core::crypto::Argon2Cost;
use aurum_core::format::{KDF_START, SlotKind, VERSION};
use aurum_core::{CreateOptions, Fido2Combine, Vault, calibrate};
use aurum_hw::{DeviceId, HardwareFactor, OtpSlot};
use clap::ArgMatches;

use crate::failure::{Failure, Outcome};
use crate::out::{Json, Out};
use crate::session::{
    Ctx, KeyKind, Prompts, confirm_recovery, describe_slot, existing, hardware, new_secret, note,
    slot_type, warn,
};

fn path_arg(ctx: &Ctx, m: &ArgMatches) -> Outcome<PathBuf> {
    match m.get_one::<PathBuf>("path") {
        Some(p) => Ok(p.clone()),
        None => ctx.vault_path(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn init(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let path = path_arg(ctx, m)?;
    if path.exists() {
        return Err(Failure::general(format!(
            "{} already exists; Aurum never overwrites a file with a new vault",
            path.display()
        )));
    }
    let cost = match (
        m.get_one::<u32>("kdf-memory-mib"),
        m.get_one::<u32>("kdf-passes"),
    ) {
        (None, None) => {
            let ms = ctx.settings.kdf_target_ms;
            note(&format!(
                "Calibrating Argon2 to about {ms} ms on this machine..."
            ));
            calibrate(Duration::from_millis(u64::from(ms)))?
        }
        (mem, passes) => Argon2Cost {
            memory_kib: mem.map_or(KDF_START.memory_kib, |m| m.saturating_mul(1024)),
            passes: passes.copied().unwrap_or(KDF_START.passes),
            lanes: m
                .get_one::<u32>("kdf-lanes")
                .copied()
                .unwrap_or(KDF_START.lanes),
        },
    };
    let password = new_secret("master password")?;
    let recovery = !m.get_flag("no-recovery");
    let opts = CreateOptions {
        password: &password,
        key_file: ctx.key_file.as_deref(),
        kdf: cost,
        recovery,
    };
    let (mut vault, code) = Vault::create(&path, &opts)?;
    // With --fido2 or --yubikey, the key joins the master password in a
    // second slot; the password slot alone still opens the vault.
    let enrolled = match ctx.hardware {
        None => None,
        Some(kind) => {
            let factor = hardware(kind)?;
            let device = pick_device(factor.as_ref(), None)?;
            let key_file = ctx.key_file.as_deref();
            Some(match kind {
                KeyKind::Fido2 => {
                    let combine = match key_file {
                        Some(kf) => Fido2Combine::PasswordAndKeyFile(&password, kf),
                        None => Fido2Combine::Password(&password),
                    };
                    vault.add_fido2_slot(factor.as_ref(), &Prompts, &device, combine)?;
                    "a FIDO2 slot"
                }
                KeyKind::YubiKey => {
                    vault.add_yubikey_slot(
                        factor.as_ref(),
                        &Prompts,
                        &device,
                        OtpSlot::Two,
                        &password,
                        key_file,
                    )?;
                    "a YubiKey slot"
                }
            })
        }
    };
    if let Some(code) = &code {
        confirm_recovery(&mut vault, code)?;
    }
    vault.save(&ctx.state()?)?;
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .field("path", &path.display().to_string())?
            .key("memory_kib")?
            .num(u64::from(cost.memory_kib))?
            .key("passes")?
            .num(u64::from(cost.passes))?
            .key("lanes")?
            .num(u64::from(cost.lanes))?
            .key("recovery")?
            .bool(recovery)?
            .key("security_key")?
            .bool(enrolled.is_some())?
            .end_obj()?;
        j.finish()?;
    } else {
        out.line(&format!(
            "Created {} (Argon2id: {} MiB, {} passes, {} lanes{}).",
            path.display(),
            cost.memory_kib / 1024,
            cost.passes,
            cost.lanes,
            if recovery {
                ", with a recovery code"
            } else {
                ""
            }
        ))?;
        if let Some(what) = enrolled {
            out.line(&format!(
                "Added {what}: the master password with the security key."
            ))?;
        }
    }
    Ok(())
}

pub fn info(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let path = path_arg(ctx, m)?;
    existing(&path)?;
    let header = Vault::inspect(&path)?;
    let size = std::fs::metadata(&path).map(|md| md.len()).unwrap_or(0);
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .key("format_version")?
            .num(u64::from(VERSION))?
            .field("vault_id", &hex(&header.vault_id))?
            .key("size")?
            .num(size)?
            .key("kdf")?
            .obj()?
            .field("algorithm", "argon2id")?
            .key("memory_kib")?
            .num(u64::from(header.kdf.cost.memory_kib))?
            .key("passes")?
            .num(u64::from(header.kdf.cost.passes))?
            .key("lanes")?
            .num(u64::from(header.kdf.cost.lanes))?
            .key("below_floor")?
            .bool(header.kdf.below_floor())?
            .end_obj()?
            .key("slots")?
            .arr()?;
        for (i, s) in header.slots.iter().enumerate() {
            j.obj()?
                .key("index")?
                .num(i as u64)?
                .field("type", slot_type(&s.kind))?
                .field("description", &describe_slot(&s.kind))?
                .end_obj()?;
        }
        j.end_arr()?.end_obj()?;
        j.finish()?;
    } else {
        out.line(&format!("Format:   Aurum vault, version {VERSION}"))?;
        out.line(&format!("Vault ID: {}", hex(&header.vault_id)))?;
        out.line(&format!("Size:     {size} bytes"))?;
        out.line(&format!(
            "KDF:      Argon2id, {} MiB, {} passes, {} lanes{}",
            header.kdf.cost.memory_kib / 1024,
            header.kdf.cost.passes,
            header.kdf.cost.lanes,
            if header.kdf.below_floor() {
                " (below Aurum's floor)"
            } else {
                ""
            }
        ))?;
        out.line("Key slots:")?;
        for (i, s) in header.slots.iter().enumerate() {
            out.line(&format!("  {i}: {}", describe_slot(&s.kind)))?;
        }
    }
    Ok(())
}

pub fn verify(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let vault = match m.get_one::<PathBuf>("path") {
        Some(p) => crate::session::Held::Owned(Box::new(ctx.open(p, false)?)),
        None => ctx.open_default(false)?,
    };
    let model = vault.model();
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?
            .key("ok")?
            .bool(true)?
            .key("save_counter")?
            .num(vault.save_counter())?
            .key("groups")?
            .num(model.groups().len() as u64)?
            .key("entries")?
            .num(model.entries().len() as u64)?
            .end_obj()?;
        j.finish()?;
    } else {
        out.line(&format!(
            "OK: the header, every key slot used and the contents authenticate ({} groups, {} entries, save {}).",
            model.groups().len(),
            model.entries().len(),
            vault.save_counter()
        ))?;
    }
    Ok(())
}

pub fn backup(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let dest = m
        .get_one::<PathBuf>("dest")
        .ok_or_else(|| Failure::usage("a destination is required"))?;
    let vault = ctx.open_default(false)?;
    vault.backup_to(dest)?;
    Out::stdout()?.line(&format!(
        "Wrote an encrypted backup to {}. It opens with the same password and keys.",
        dest.display()
    ))?;
    Ok(())
}

pub fn upgrade(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let path = path_arg(ctx, m)?;
    existing(&path)?;
    // Inspect refuses any version other than the current one.
    Vault::inspect(&path)?;
    Out::stdout()?.line(&format!(
        "{} already uses format version {VERSION}, the newest; nothing to do.",
        path.display()
    ))?;
    Ok(())
}

/// The index of the slot to change: `--slot`, or the only password slot.
fn password_slot(vault: &Vault, m: &ArgMatches) -> Outcome<usize> {
    if let Some(i) = m.get_one::<usize>("slot") {
        return Ok(*i);
    }
    let mut pw = vault
        .slots()
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s.kind, SlotKind::Password { .. }));
    match (pw.next(), pw.next()) {
        (Some((i, _)), None) => Ok(i),
        (None, _) => Err(Failure::general("this vault has no password slot")),
        _ => Err(Failure::usage(
            "this vault has several password slots; choose one with --slot (see `aurum key list`)",
        )),
    }
}

pub fn passwd(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let index = password_slot(&vault, m)?;
    let new_key_file = m.get_one::<PathBuf>("new-key-file").cloned();
    let key_file = if m.get_flag("drop-key-file") {
        None
    } else {
        new_key_file.or_else(|| ctx.key_file.clone())
    };
    let password = new_secret("master password")?;
    vault.change_password(index, &password, key_file.as_deref())?;
    vault.save(&ctx.state()?)?;
    Out::stdout()?.line(&format!("Changed the password of slot {index}."))?;
    Ok(())
}

pub fn rekey(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let hardware_slots = vault
        .slots()
        .iter()
        .filter(|s| matches!(s.kind, SlotKind::Fido2 { .. } | SlotKind::YubiKey { .. }))
        .count();
    if hardware_slots > 0 && !m.get_flag("yes") {
        return Err(Failure::usage(format!(
            "rekey removes this vault's {hardware_slots} security key slot(s), which must be enrolled again \
             afterwards with `aurum key add`; run again with --yes to go ahead"
        )));
    }
    let had_recovery = vault
        .slots()
        .iter()
        .any(|s| matches!(s.kind, SlotKind::Recovery { .. }));
    let recovery = !m.get_flag("no-recovery") && (had_recovery || m.get_flag("add-recovery"));
    let password = new_secret("master password")?;
    let key_file = m
        .get_one::<PathBuf>("new-key-file")
        .cloned()
        .or_else(|| ctx.key_file.clone());
    let code = vault.rekey(&password, key_file.as_deref(), recovery)?;
    if let Some(code) = &code {
        confirm_recovery(&mut vault, code)?;
    }
    let state = ctx.state()?;
    vault.save(&state)?;
    // A second save replaces the .bak, which still held the old key.
    vault.save(&state)?;
    Out::stdout()?.line(&format!(
        "Rotated the vault key. Slots now: password{}.{}",
        if recovery {
            " and a new recovery code"
        } else {
            ""
        },
        if hardware_slots > 0 {
            " Enroll your security keys again with `aurum key add`."
        } else {
            ""
        }
    ))?;
    Ok(())
}

pub fn key(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    match m.subcommand() {
        Some(("list", _)) => key_list(ctx),
        Some(("add", sub)) => key_add(ctx, sub),
        Some(("remove", sub)) => key_remove(ctx, sub),
        _ => Err(Failure::usage(
            "use `aurum key list`, `key add` or `key remove`",
        )),
    }
}

fn key_list(ctx: &Ctx) -> Outcome {
    let path = ctx.vault_path()?;
    existing(&path)?;
    let header = Vault::inspect(&path)?;
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.arr()?;
        for (i, s) in header.slots.iter().enumerate() {
            j.obj()?
                .key("index")?
                .num(i as u64)?
                .field("type", slot_type(&s.kind))?
                .field("description", &describe_slot(&s.kind))?
                .end_obj()?;
        }
        j.end_arr()?;
        j.finish()?;
    } else {
        for (i, s) in header.slots.iter().enumerate() {
            out.line(&format!("{i}: {}", describe_slot(&s.kind)))?;
        }
    }
    Ok(())
}

/// The device to enroll: `--device`, or the only one plugged in.
fn pick_device(factor: &dyn HardwareFactor, chosen: Option<usize>) -> Outcome<DeviceId> {
    let devices = factor.enumerate().map_err(aurum_core::Error::Hardware)?;
    if let Some(i) = chosen {
        return devices
            .get(i)
            .map(|d| d.id.clone())
            .ok_or_else(|| Failure::general("no security key with that number"));
    }
    match devices.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Err(Failure::general(
            "no security key found; plug one in and try again",
        )),
        many => {
            let list: Vec<String> = many
                .iter()
                .enumerate()
                .map(|(i, d)| format!("  {i}: {}", d.label))
                .collect();
            Err(Failure::usage(format!(
                "several security keys are plugged in; choose one with --device:\n{}",
                list.join("\n")
            )))
        }
    }
}

fn key_add(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let mut vault = ctx.open_default(true)?;
    let kind = m
        .get_one::<String>("type")
        .map(String::as_str)
        .unwrap_or_default();
    let new_key_file = m.get_one::<PathBuf>("new-key-file").cloned();
    let what = match kind {
        "password" => {
            let pw = new_secret("password for the new slot")?;
            vault.add_password_slot(&pw, new_key_file.as_deref())?;
            "a password slot".to_owned()
        }
        "recovery" => {
            let code = vault.add_recovery_slot()?;
            confirm_recovery(&mut vault, &code)?;
            "a recovery code".to_owned()
        }
        "fido2" => {
            let factor = hardware(KeyKind::Fido2)?;
            let device = pick_device(factor.as_ref(), m.get_one::<usize>("device").copied())?;
            let i = if m.get_flag("key-only") {
                vault.add_fido2_slot(
                    factor.as_ref(),
                    &Prompts,
                    &device,
                    Fido2Combine::HardwareOnly,
                )?
            } else {
                let pw = new_secret("password to combine with the key")?;
                let combine = match &new_key_file {
                    Some(kf) => Fido2Combine::PasswordAndKeyFile(&pw, kf),
                    None => Fido2Combine::Password(&pw),
                };
                vault.add_fido2_slot(factor.as_ref(), &Prompts, &device, combine)?
            };
            if m.get_flag("key-only") {
                warn("a key-only slot unlocks with the security key and its PIN alone");
            }
            format!("FIDO2 slot {i}")
        }
        "yubikey" => {
            let factor = hardware(KeyKind::YubiKey)?;
            let device = pick_device(factor.as_ref(), m.get_one::<usize>("device").copied())?;
            let otp = match m.get_one::<u8>("otp-slot").copied().unwrap_or(2) {
                1 => OtpSlot::One,
                _ => OtpSlot::Two,
            };
            let pw = new_secret("password to combine with the key")?;
            let i = vault.add_yubikey_slot(
                factor.as_ref(),
                &Prompts,
                &device,
                otp,
                &pw,
                new_key_file.as_deref(),
            )?;
            format!("YubiKey slot {i}")
        }
        _ => {
            return Err(Failure::usage(
                "type must be password, recovery, fido2 or yubikey",
            ));
        }
    };
    vault.save(&ctx.state()?)?;
    Out::stdout()?.line(&format!("Added {what}."))?;
    Ok(())
}

fn key_remove(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let index = *m
        .get_one::<usize>("index")
        .ok_or_else(|| Failure::usage("a slot number is required"))?;
    let mut vault = ctx.open_default(true)?;
    let desc = vault
        .slots()
        .get(index)
        .map(|s| describe_slot(&s.kind))
        .ok_or_else(|| Failure::general("no slot with that number"))?;
    vault.remove_slot(index)?;
    vault.save(&ctx.state()?)?;
    Out::stdout()?.line(&format!("Removed slot {index} ({desc})."))?;
    Ok(())
}
