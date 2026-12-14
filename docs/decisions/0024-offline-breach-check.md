# ADR 0024: Offline breach check from the Pwned Passwords list

- **Status:** Accepted
- **Date:** 2026-12-14
- **Phase:** 2

## Context

The brief asks for an offline breach check: the user downloads the Pwned
Passwords SHA-1 list with HIBP's downloader and imports it from a local
path. Aurum never downloads or bundles it. Import builds a Bloom filter of
the top N hashes by prevalence (default N = 10 million, false-positive rate
no higher than 0.1%), with an optional full index. The brief asks for the
exact file format and the dataset terms to be verified first.

## Decision

**Input formats accepted** (both produced by the official downloader):

- A single file (`--single`): one line per hash, `HASH:COUNT`, where `HASH`
  is the 40-character upper-case hexadecimal SHA-1 and `COUNT` a decimal
  integer. Lines end in LF or CRLF; the downloader writes the platform's
  line ending.
- A directory of range files `PPPPP.txt`, one per five-character prefix,
  each line `SUFFIX:COUNT` with the 35-character suffix.

Hexadecimal is accepted in either case. Lines with a count of 0 (padding
entries) are skipped. Any other malformed line stops the import with its
line number. NTLM lists are refused.

**Index.** Import reads the list twice: once to histogram the counts and
find the prevalence threshold that keeps at most N hashes, then once to add
those hashes to a Bloom filter sized for the requested false-positive rate.
The filter, N, the rate, the threshold, the number of hashes and the import
date are written to an index file `0600` in the app-data directory. With
`--full`, every hash is kept instead, as a sorted table of 20-byte hashes
searched by binary search.

**Index file.** A 62-byte header, all integers little-endian: the magic
`AURUMBRX`, a version byte (1), a kind byte (1 filter, 2 full), then six
64-bit fields (hashes, threshold, false-positive rate in parts per
million, import time, filter bits, reserved flags that must be 0) and a
32-bit count of hash functions. The filter's bytes or the sorted 20-byte
hashes follow. Reading checks every size against the file's length and
caps a filter at 2 GiB before allocating. The index is written to a
temporary file beside it and renamed into place, so a failed import
keeps the old one. `--full` streams the list straight to disk and
requires it to be in strictly increasing hash order, which it refuses
otherwise.

**Check.** `breach check` hashes each entry's password with SHA-1 in
memory, looks it up in the index and reports matches with the import date.
No per-entry hash is stored anywhere; the SHA-1 is wiped after the lookup.
A Bloom filter hit is reported as "probably breached".

## Sources

- The brief, "Breach check (offline)".
- Have I Been Pwned, API v3 documentation (`https://haveibeenpwned.com/API/v3`),
  fetched 2026-12-14: range format `SUFFIX:COUNT`, upper-case SHA-1, 16^5
  prefixes, padding entries with count 0, and "there is no licencing or
  attribution requirements on the Pwned Passwords API". The CC BY 4.0
  license on that page applies to the breach and paste APIs only.
- `HaveIBeenPwned/PwnedPasswordsDownloader` (BSD-3-Clause), `README.md`
  and `src/HaveIBeenPwned.PwnedPasswords.Downloader/Program.cs`, fetched
  2026-12-14: single-file lines are the prefix followed by the API line,
  written with the platform line ending; directory output is one
  `PREFIX.txt` file per range.
- Bloom filter sizing: m = -n ln p / (ln 2)^2 bits and k = (m / n) ln 2
  hash functions, standard results; k index positions are derived from the
  SHA-1 itself by double hashing, since SHA-1 output is already uniform.

## Consequences

- Aurum never contacts HIBP. Users run the downloader themselves.
- With the defaults (10 million hashes, 0.1%), the filter is about 17 MiB.
  A full index stores 20 bytes per hash in the list, which for the whole
  list runs to many gigabytes; it is the user's choice.
- An attacker who can read the index learns nothing more than the public
  list. It holds no vault data.

## Not verified

- That the downloader's output is sorted by hash within each range, which
  `--full` relies on. The range API is ordered by suffix in every response
  seen, but no document promises it; an unsorted list is refused, never
  misread.
- The HIBP CLI's `hibp password download` output format. Only the
  standalone downloader's formats are accepted until it is checked.

## New dependencies

None. SHA-1 comes from `sha1` (ADR 0020).
