// SPDX-License-Identifier: GPL-3.0-only

//! The deterministic test vector of `docs/format-v1.md` section 13.
//!
//! Built from fixed inputs so that an independent implementation of the
//! spec can reproduce the file byte for byte. The expected file is stored
//! in `tests/data/format-v1-vector.hex`.

#![cfg(test)]

use crate::crypto::{Argon2Cost, Key32};
use crate::format::{self, Body, Header, KdfParams, PasswordParts, Slot, SlotKind};
use crate::model::{EntryData, Field, Id, Model, Text};
use crate::secret::SecretBytes;
use crate::totp::{Algorithm, Totp};

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

pub(crate) const PASSWORD: &[u8] = b"correct horse battery staple";
pub(crate) const KEY_FILE: &[u8] = b"aurum key file\n";
const TIME: u64 = 1_700_000_000;

fn entry_id() -> Id {
    Id::with_v4_bits(seq::<16>(0x90))
}

/// The documented model (section 13).
pub(crate) fn model() -> Model {
    let root = Id::with_v4_bits(seq::<16>(0x50));
    let bin = Id::with_v4_bits(seq::<16>(0x70));
    let mut m = Model::with_ids(root, bin, TIME);
    m.set_name("Test vault").unwrap();
    let data = EntryData {
        title: Text::new("Example"),
        username: Text::new("alice"),
        password: Text::new("hunter2"),
        url: Text::new("https://example.com"),
        tags: vec![Text::new("demo")],
        fields: vec![Field {
            name: Text::new("PIN"),
            value: Text::new("1234"),
            protected: true,
        }],
        totp: Some(
            Totp::new(
                SecretBytes::copy_from(b"12345678901234567890"),
                Algorithm::Sha1,
                6,
                30,
            )
            .unwrap(),
        ),
        ..EntryData::default()
    };
    m.add_entry_with_id(entry_id(), root, data, TIME).unwrap();
    m
}

/// Builds the vector file from its documented inputs.
pub(crate) fn build() -> Vec<u8> {
    let vault_id = seq::<16>(0x00);
    let kdf = KdfParams {
        cost: Argon2Cost {
            memory_kib: 65_536,
            passes: 3,
            lanes: 1,
        },
        salt: seq::<32>(0x10),
    };
    let vault_key = Key32::from_bytes(seq::<32>(0x40));

    let pw = format::password_part(PASSWORD, &kdf).unwrap();
    let kf = format::key_file_part(KEY_FILE).unwrap();
    let pw_salt = seq::<32>(0x60);
    let pw_kek = format::password_kek(&pw_salt, &pw, Some(&kf)).unwrap();
    let pw_slot = Slot::wrap_with_nonce(
        SlotKind::Password {
            salt: pw_salt,
            parts: PasswordParts { key_file: true },
        },
        &vault_id,
        &pw_kek,
        &vault_key,
        seq::<24>(0x80),
    )
    .unwrap();

    let rec_secret = SecretBytes::copy_from(&seq::<20>(0xA0));
    let rec_salt = seq::<32>(0xC0);
    let rec_kek = format::recovery_kek(&rec_salt, &rec_secret).unwrap();
    let rec_slot = Slot::wrap_with_nonce(
        SlotKind::Recovery { salt: rec_salt },
        &vault_id,
        &rec_kek,
        &vault_key,
        seq::<24>(0xE0),
    )
    .unwrap();

    let header = Header {
        vault_id,
        kdf,
        slots: vec![pw_slot, rec_slot],
        payload_nonce: seq::<24>(0x30),
    };
    let body = Body {
        save_counter: 1,
        save_id: seq::<16>(0xF0),
        model: model(),
    };
    format::seal(&header, &vault_key, &body).unwrap()
}

fn expected() -> Vec<u8> {
    let hex = include_str!("../tests/data/format-v1-vector.hex");
    let s: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_documented_vector() {
    assert_eq!(build(), expected());
}

#[test]
fn documented_vector_opens_with_each_factor() {
    let file = expected();
    let parsed = format::parse(&file).unwrap();
    let h = &parsed.header;
    let pw = format::password_part(PASSWORD, &h.kdf).unwrap();
    let kf = format::key_file_part(KEY_FILE).unwrap();
    let SlotKind::Password { salt, .. } = h.slots[0].kind else {
        panic!()
    };
    let vk = h.slots[0]
        .unwrap(
            &h.vault_id,
            &format::password_kek(&salt, &pw, Some(&kf)).unwrap(),
        )
        .unwrap();
    let body = format::open_payload(&parsed, &vk).unwrap();
    assert_eq!(body.save_counter, 1);
    assert_eq!(body.model.name().as_str(), "Test vault");
    let e = body.model.entry(entry_id()).unwrap();
    assert_eq!(e.data().password.as_str(), "hunter2");
    assert_eq!(e.data().fields[0].value.as_str(), "1234");
    let totp = e.data().totp.as_ref().unwrap();
    assert_eq!(totp.code_at(59).unwrap().as_str(), "287082");

    let SlotKind::Recovery { salt } = h.slots[1].kind else {
        panic!()
    };
    let secret = SecretBytes::copy_from(&seq::<20>(0xA0));
    let vk = h.slots[1]
        .unwrap(&h.vault_id, &format::recovery_kek(&salt, &secret).unwrap())
        .unwrap();
    assert_eq!(vk.as_bytes(), &seq::<32>(0x40));
}
