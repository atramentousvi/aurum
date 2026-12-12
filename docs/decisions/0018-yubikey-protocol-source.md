# ADR 0018: YubiKey challenge-response protocol and its source

- **Status:** Accepted
- **Date:** 2026-12-12
- **Phase:** 1b

## Context

Slot type 4 (ADR 0014) needs a YubiKey's HMAC-SHA1 challenge-response.
Yubico's public documentation describes the feature: a challenge of up to
64 bytes, a 20-byte response, optional touch. It does not describe the HID
messages that carry it. Those exist only in Yubico's source code, which is
not on the brief's allowed-source list. On 2026-12-12 the owner approved
reading it: "Yes read it".

## Decision

- **Sources.** These files were read, as of their default branches on
  2026-12-12:
  - From `yubikey-personalization` (BSD-2-Clause): `ykcore/ykcore.c`,
    `ykdef.h`, `ykcore.h`, `ykcore_backend.h`, `ykcore_libusb.c`,
    `ykcore_windows.c` and `ykchalresp.c`.
  - From `yubico-c` (BSD-2-Clause): `ykcrc.c` and `yubikey.h`.

  Aurum's code is an independent implementation written from the protocol
  facts listed below. No code was copied or translated. The approval covers
  reading these files to learn the YubiKey HID protocol and nothing else.
  The allowed-source lists in `docs/BRIEF.md` and `CLAUDE.md` are the
  owner's to update.
- **Transport.** The YubiKey OTP interface is a HID keyboard interface
  with vendor ID 0x1050 and one unnumbered 8-byte feature report: 7 data
  bytes and a status byte.
  - On Linux the report goes through the hidraw ioctls `HIDIOCSFEATURE`
    and `HIDIOCGFEATURE`, with the request numbers from `libc::_IOWR`.
    A reply is accepted only as 9 bytes: the report number 0, then the
    report. This layout comes from the kernel's `hidraw.rst` and
    `usbhid_get_raw_report`.
  - On Windows the device is found with the SetupAPI HID interface
    list. It is opened for writing only, with read and write shared,
    because Windows keeps keyboards open for itself; `ykcore_windows.c`
    opens it the same way. `HidD_GetAttributes` and `HidP_GetCaps` must
    report vendor 0x1050, a keyboard usage and a 9-byte feature report.
    The report goes through `HidD_SetFeature` and `HidD_GetFeature`.
- **Frame.** A frame is the 64-byte payload, the command byte, CRC-16
  (polynomial 0x8408 reflected, initial value 0xFFFF; little-endian), and
  3 zero bytes.
  - It is sent as ten 7-byte parts, each tagged `0x80 | sequence`.
  - All-zero middle parts are skipped.
  - Before each part, the host waits up to 1.15 s for the key to clear
    `0x80`.
- **Commands.** 0x30 sends an HMAC-SHA1 challenge to slot 1, 0x38 to
  slot 2.
- **Answer.**
  - The host polls until the status byte has `0x40` (pending).
  - `0x20` means the key waits for a touch. Aurum then calls
    `Interaction::touch` once and waits until the 30-second deadline.
  - With neither flag set after 1 s, the slot does not do
    challenge-response, and Aurum reports "unsupported".
  - Parts are read until the sequence bits return to 0. The 20 HMAC bytes
    and their CRC must have residue 0xF0B8 and arrive in exactly four
    parts.
  - A report with status `0x8F` then ends the read mode, on success or
    failure.
- **Padding.** Aurum sends its 32-byte slot challenge followed by 32 zero
  bytes, as `ykchalresp` does. A slot gives the same response every time,
  whether it is programmed for fixed 64-byte or variable-length challenges.
  A user can check the response with Yubico's tool.
- **Enrollment** checks that the status report lists the slot as
  configured (firmware 2.1 and later; earlier firmware counts as "maybe").
  It then runs one trial challenge, whose output is discarded.
- **Unlock** asks the first connected YubiKey whose status lists the slot.
  A YubiKey cannot tell whether it holds the enrolled secret, so with
  several keys connected the wrong one may answer. Unlock then fails with
  the generic error, and the user unplugs the other keys.

## Sources

- The Yubico files listed above (github.com/Yubico).
- Microsoft documentation for `SetupDiGetClassDevsW`,
  `SetupDiEnumDeviceInterfaces`, `SetupDiGetDeviceInterfaceDetailW`,
  `HidD_GetHidGuid`, `HidD_GetAttributes`, `HidP_GetCaps`,
  `HidD_GetFeature` and `HidD_SetFeature`, and the `windows-sys` 0.61.2
  bindings.
- Linux `include/uapi/linux/hidraw.h`,
  `Documentation/hid/hidraw.rst` and `drivers/hid/usbhid/hid-core.c`.
- The `libc` 0.2.189 documentation for `_IOWR` and `ioctl`.
- The CRC-16/MCRF4XX entry of the CRC catalogue (check value 0x6F91 for
  "123456789"), used as the CRC unit test.
- Yubico documentation (docs.yubico.com) on challenge-response slots.

## Consequences

- YubiKey challenge-response works on Linux and Windows with no vendor
  library.
- The `yubikey` feature adds no new crate.
- `aurum-os` gains two small `unsafe` modules: the Linux ioctls, and the
  Windows SetupAPI and HID calls.
- On Linux the keyboard hidraw node is often root-only. The README gives a
  udev rule.

## Not verified

- Behaviour on real YubiKeys of each generation: firmware before 2.1, and
  the timing of touch-required slots. Manual tests are in
  `docs/hardware-testing.md`.
- That the write-only open works for feature reports on current Windows
  10 and 11 releases. It is what Yubico's tool does, but it has not been
  run here.
- Whether every YubiKey firmware gives the same status-byte sequence as
  `ykcore.c` expects. The code follows `ykcore.c` exactly where it can,
  and fails closed otherwise.

## New dependencies

None. The `yubikey` feature uses `getrandom` and `zeroize`, already in the
tree, `libc`, already a dependency of `aurum-os` on Linux, and two more
`windows-sys` features (`Win32_Devices_DeviceAndDriverInstallation`,
`Win32_Devices_HumanInterfaceDevice`).
