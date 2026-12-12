# ADR 0021: Password generator and the EFF word list

- **Status:** Accepted
- **Date:** 2026-12-12
- **Phase:** 1c

## Context

The brief asks for random-character passwords by class and passphrases
from an embedded word list, every choice uniform through rejection
sampling, entropy shown in bits, and a word list whose license is verified
and attributed. It suggests the EFF large list.

## Decision

- `aurum_core::generator`. Every index comes from the OS random number
  generator (`getrandom`, through `crypto::random_array`) as a 32-bit draw.
  A draw at or above the largest multiple of the range size is rejected and
  redrawn, so each index is exactly uniform.
- **Passwords:** 4 to 256 characters from any of lower case, upper case,
  digits and the 32 ASCII punctuation characters. An option leaves out
  `0 O o 1 l I |`. The default is 24 characters from all four classes.
  When every class is required (the default), the whole password is
  redrawn until it contains each class. That keeps it uniform over the
  valid passwords. Its entropy is computed exactly by inclusion-exclusion,
  not as length × log2(alphabet).
- **Passphrases:** 3 to 64 words from the EFF Large Wordlist (7,776 words,
  12.925 bits each), joined by one printable ASCII separator (a space by
  default), optionally capitalized, which adds no entropy. The default is
  6 words, 77.5 bits.
- **The list** is stored unmodified in `crates/aurum-core/data/`, so its
  SHA-256 can be compared with EFF's file, and a test checks that hash.
  It is attributed in `NOTICE`.
- Output is ASCII in wiped memory (`SecretBytes`).

## Sources

- The brief, sections "Password generator" and "Memory".
- EFF, "EFF's New Wordlists for Random Passphrases" (2016), and the file
  `https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt`, fetched
  2026-12-12. SHA-256
  `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`.
  It has 7,776 unique lower-case words, four with a hyphen.
- EFF's copyright policy (`https://www.eff.org/copyright`), fetched
  2026-12-12: "Any and all original material on the EFF website may be
  freely distributed at will under the Creative Commons Attribution 4.0
  International License (CC-BY), unless otherwise noted." The word list
  page and file note no other license.

## Consequences

- With a hyphen as the separator, `drop-down`, `felt-tip`, `t-shirt` and
  `yo-yo` can make two different word choices print the same text. This
  lowers entropy by a negligible amount. The default separator is a space.
- Password lengths below 4 and passphrases below 3 words are refused.

## Not verified

- The license badge on EFF's copyright page links to CC BY 3.0 US, while
  the policy text says CC BY 4.0. Aurum follows the text. Both licenses
  are attribution-only.
- That CC BY 4.0 is compatible with GPL-3.0-only. The FSF's license list
  says so, but it could not be fetched from this environment (gnu.org is
  not an allowed host). To check before release.

## New dependencies

None. The word list is data, not a crate.
