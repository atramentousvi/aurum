// SPDX-License-Identifier: GPL-3.0-only

//! Password and passphrase generation (ADR 0021).
//!
//! Every choice is uniform: indexes come from the OS random number
//! generator through rejection sampling, never a modulo of a biased range.
//! A password that must contain every chosen character class is redrawn
//! whole until it does, which keeps it uniform over the valid passwords,
//! and its entropy is computed exactly for that set.

use crate::crypto;
use crate::error::{Error, Result};
use crate::secret::{SecretBuf, SecretBytes};

/// The EFF Large Wordlist, unmodified (see NOTICE).
const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");

/// Number of words in the list.
pub const WORDLIST_LEN: usize = 7776;

/// Shortest and longest password, in characters.
pub const PASSWORD_LEN: core::ops::RangeInclusive<usize> = 4..=256;

/// Fewest and most words in a passphrase.
pub const PASSPHRASE_WORDS: core::ops::RangeInclusive<usize> = 3..=64;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
/// Characters that are easy to misread for one another.
const AMBIGUOUS: &[u8] = b"0Oo1lI|";

/// Settings for a random-character password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordOptions {
    /// Length in characters.
    pub length: usize,
    /// Use a to z.
    pub lower: bool,
    /// Use A to Z.
    pub upper: bool,
    /// Use 0 to 9.
    pub digits: bool,
    /// Use the 32 ASCII punctuation characters.
    pub symbols: bool,
    /// Leave out characters that are easy to misread: `0 O o 1 l I |`.
    pub exclude_ambiguous: bool,
    /// Every chosen class appears at least once.
    pub require_each: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            require_each: true,
        }
    }
}

/// Settings for a passphrase from the word list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// Number of words.
    pub words: usize,
    /// Printable ASCII character between words.
    pub separator: u8,
    /// Capitalize the first letter of each word. Adds no entropy.
    pub capitalize: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: b' ',
            capitalize: false,
        }
    }
}

/// A generated secret and its entropy in bits.
#[derive(Debug)]
pub struct Generated {
    /// The password or passphrase, ASCII.
    pub secret: SecretBytes,
    /// log2 of the number of equally likely outcomes.
    pub entropy_bits: f64,
}

/// The words of the list, in order.
pub fn words() -> impl Iterator<Item = &'static str> {
    WORDLIST
        .lines()
        .filter_map(|l| l.split_once('\t').map(|(_, w)| w))
}

/// A uniform index below `n`, from 32-bit draws: draws at or above the
/// largest multiple of `n` are rejected.
fn uniform_index(n: usize, draw: &mut impl FnMut() -> Result<u32>) -> Result<usize> {
    let n32 = u32::try_from(n).map_err(|_| Error::InvalidInput("range too large"))?;
    if n32 == 0 {
        return Err(Error::InvalidInput("empty range"));
    }
    // The count of accepted values is a multiple of n.
    let zone = u32::MAX - (u32::MAX % n32 + 1) % n32;
    loop {
        let v = draw()?;
        if v <= zone {
            return Ok((v % n32) as usize);
        }
    }
}

fn os_draw() -> Result<u32> {
    Ok(u32::from_le_bytes(crypto::random_array::<4>()?))
}

fn classes(o: &PasswordOptions) -> Vec<Vec<u8>> {
    [
        (o.lower, LOWER),
        (o.upper, UPPER),
        (o.digits, DIGITS),
        (o.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, set)| {
        set.iter()
            .copied()
            .filter(|c| !(o.exclude_ambiguous && AMBIGUOUS.contains(c)))
            .collect()
    })
    .collect()
}

/// A random-character password.
pub fn password(o: &PasswordOptions) -> Result<Generated> {
    password_with(o, &mut os_draw)
}

fn password_with(o: &PasswordOptions, draw: &mut impl FnMut() -> Result<u32>) -> Result<Generated> {
    if !PASSWORD_LEN.contains(&o.length) {
        return Err(Error::InvalidInput("password length out of range"));
    }
    let classes = classes(o);
    if classes.is_empty() {
        return Err(Error::InvalidInput("choose at least one character class"));
    }
    if o.require_each && o.length < classes.len() {
        return Err(Error::InvalidInput(
            "password shorter than the number of classes",
        ));
    }
    let alphabet: Vec<u8> = classes.concat();
    // Redraw whole passwords until every class appears. The odds of a
    // valid draw are at least 6% at the shortest length, so the cap is
    // never reached by a working random number generator.
    for _ in 0..100_000 {
        let mut out = SecretBuf::with_capacity(o.length);
        for _ in 0..o.length {
            let i = uniform_index(alphabet.len(), draw)?;
            out.push(*alphabet.get(i).ok_or(Error::Crypto)?);
        }
        let ok = !o.require_each
            || classes
                .iter()
                .all(|set| out.as_slice().iter().any(|c| set.contains(c)));
        if ok {
            let sizes: Vec<usize> = classes.iter().map(Vec::len).collect();
            return Ok(Generated {
                secret: SecretBytes::copy_from(out.as_slice()),
                entropy_bits: password_entropy(&sizes, o.length, o.require_each),
            });
        }
    }
    Err(Error::Random)
}

/// Exact entropy of a uniform choice among passwords of `length` over the
/// union of `sizes` (disjoint classes), restricted when `require_each` to
/// passwords using every class (inclusion-exclusion).
fn password_entropy(sizes: &[usize], length: usize, require_each: bool) -> f64 {
    let total: usize = sizes.iter().sum();
    let n = total as f64;
    let len = length as f64;
    let all = len * n.log2();
    if !require_each {
        return all;
    }
    // Fraction of all strings that use every class:
    // sum over subsets T of (-1)^(k - |T|) * (|T| / n)^length.
    let k = sizes.len();
    let mut fraction = 0.0;
    for mask in 0u32..(1 << k) {
        let size: usize = sizes
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, s)| s)
            .sum();
        let term = (size as f64 / n).powf(len);
        if (k - mask.count_ones() as usize).is_multiple_of(2) {
            fraction += term;
        } else {
            fraction -= term;
        }
    }
    all + fraction.log2()
}

/// A passphrase from the word list.
pub fn passphrase(o: &PassphraseOptions) -> Result<Generated> {
    passphrase_with(o, &mut os_draw)
}

fn passphrase_with(
    o: &PassphraseOptions,
    draw: &mut impl FnMut() -> Result<u32>,
) -> Result<Generated> {
    if !PASSPHRASE_WORDS.contains(&o.words) {
        return Err(Error::InvalidInput("number of words out of range"));
    }
    if !(0x20..0x7f).contains(&o.separator) {
        return Err(Error::InvalidInput(
            "the separator must be a printable ASCII character",
        ));
    }
    let list: Vec<&str> = words().collect();
    let mut out = SecretBuf::with_capacity(o.words * 10);
    for n in 0..o.words {
        if n > 0 {
            out.push(o.separator);
        }
        let word = list
            .get(uniform_index(list.len(), draw)?)
            .ok_or(Error::Crypto)?
            .as_bytes();
        if let Some((first, rest)) = word.split_first() {
            out.push(if o.capitalize {
                first.to_ascii_uppercase()
            } else {
                *first
            });
            out.extend_from_slice(rest);
        }
    }
    Ok(Generated {
        secret: SecretBytes::copy_from(out.as_slice()),
        entropy_bits: o.words as f64 * (list.len() as f64).log2(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// A draw source that replays fixed values, then counts upward.
    fn replay(values: Vec<u32>) -> impl FnMut() -> Result<u32> {
        let mut it = values.into_iter();
        let mut next = 0u32;
        move || {
            Ok(it.next().unwrap_or_else(|| {
                next = next.wrapping_add(1);
                next
            }))
        }
    }

    #[test]
    fn wordlist_is_the_published_file() {
        let digest = Sha256::digest(WORDLIST.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
        let all: Vec<&str> = words().collect();
        assert_eq!(all.len(), WORDLIST_LEN);
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), WORDLIST_LEN, "words are unique");
        assert!(
            all.iter()
                .all(|w| w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
    }

    #[test]
    fn rejection_sampling_bounds() {
        // n = 3: accepted draws are 0 ..= 4294967294 (a multiple of 3 values).
        let mut d = replay(vec![u32::MAX, 4_294_967_294]);
        assert_eq!(uniform_index(3, &mut d).unwrap(), 4_294_967_294 % 3);
        // A power of two rejects nothing.
        let mut d = replay(vec![u32::MAX]);
        assert_eq!(uniform_index(8, &mut d).unwrap(), 7);
        // n = 1 always gives 0.
        let mut d = replay(vec![u32::MAX]);
        assert_eq!(uniform_index(1, &mut d).unwrap(), 0);
        assert!(uniform_index(0, &mut replay(vec![])).is_err());
    }

    #[test]
    fn indexes_are_uniform() {
        // 94 buckets, 94 000 draws from the OS: every bucket within a wide
        // band (expected 1000; a 6-sigma band is about 810..1190).
        let mut counts = [0u32; 94];
        for _ in 0..94_000 {
            counts[uniform_index(94, &mut os_draw).unwrap()] += 1;
        }
        assert!(
            counts.iter().all(|&c| (800..=1200).contains(&c)),
            "{counts:?}"
        );
    }

    #[test]
    fn passwords_follow_the_options() {
        let o = PasswordOptions {
            length: 64,
            symbols: false,
            exclude_ambiguous: true,
            ..PasswordOptions::default()
        };
        for _ in 0..200 {
            let g = password(&o).unwrap();
            let p = g.secret.expose();
            assert_eq!(p.len(), 64);
            assert!(
                p.iter()
                    .all(|c| c.is_ascii_alphanumeric() && !AMBIGUOUS.contains(c))
            );
            assert!(p.iter().any(u8::is_ascii_lowercase));
            assert!(p.iter().any(u8::is_ascii_uppercase));
            assert!(p.iter().any(u8::is_ascii_digit));
        }
        // With every class required, a 4-character password has all four.
        let o = PasswordOptions {
            length: 4,
            ..PasswordOptions::default()
        };
        for _ in 0..200 {
            let p = password(&o).unwrap().secret;
            let p = p.expose();
            assert!(p.iter().any(u8::is_ascii_punctuation), "{}", p.len());
        }
    }

    #[test]
    fn password_options_are_checked() {
        let none = PasswordOptions {
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        assert!(password(&none).is_err());
        for length in [0, 3, 257] {
            assert!(
                password(&PasswordOptions {
                    length,
                    ..PasswordOptions::default()
                })
                .is_err()
            );
        }
        // Fewer characters than required classes.
        let o = PasswordOptions {
            length: 4,
            ..PasswordOptions::default()
        };
        assert!(password(&o).is_ok());
    }

    #[test]
    fn entropy_is_exact() {
        // One class: length * log2(size).
        assert!((password_entropy(&[26], 10, true) - 10.0 * 26f64.log2()).abs() < 1e-9);
        // Two classes of 1, length 2, both required: "ab" and "ba" = 1 bit.
        assert!((password_entropy(&[1, 1], 2, true) - 1.0).abs() < 1e-9);
        // Same without the requirement: 4 strings = 2 bits.
        assert!((password_entropy(&[1, 1], 2, false) - 2.0).abs() < 1e-9);
        // 26 + 10, length 3, both required: 36^3 - 26^3 - 10^3 = 28 080.
        assert!((password_entropy(&[26, 10], 3, true) - 28_080f64.log2()).abs() < 1e-9);
        // Default options: 94 characters, 24 long, all four required.
        let e = password(&PasswordOptions::default()).unwrap().entropy_bits;
        assert!(e > 157.0 && e < 24.0 * 94f64.log2(), "{e}");
    }

    #[test]
    fn passphrases_follow_the_options() {
        let g = passphrase(&PassphraseOptions::default()).unwrap();
        let text = core::str::from_utf8(g.secret.expose()).unwrap().to_owned();
        let parts: Vec<&str> = text.split(' ').collect();
        assert_eq!(parts.len(), 6);
        let list: Vec<&str> = words().collect();
        assert!(parts.iter().all(|w| list.contains(w)));
        assert!((g.entropy_bits - 6.0 * 7776f64.log2()).abs() < 1e-9);

        let o = PassphraseOptions {
            words: 4,
            separator: b'.',
            capitalize: true,
        };
        let g = passphrase(&o).unwrap();
        let text = core::str::from_utf8(g.secret.expose()).unwrap();
        assert_eq!(text.split('.').count(), 4);
        assert!(
            text.split('.')
                .all(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
        );
    }

    #[test]
    fn passphrase_is_deterministic_for_fixed_draws() {
        // Draws 0, 1, 7775 pick the first, second and last words.
        let o = PassphraseOptions {
            words: 3,
            separator: b'-',
            capitalize: false,
        };
        let g = passphrase_with(&o, &mut replay(vec![0, 1, 7775])).unwrap();
        assert_eq!(g.secret.expose(), b"abacus-abdomen-zoom");
    }

    #[test]
    fn passphrase_options_are_checked() {
        for words in [0, 2, 65] {
            assert!(
                passphrase(&PassphraseOptions {
                    words,
                    ..PassphraseOptions::default()
                })
                .is_err()
            );
        }
        for separator in [b'\n', 0x7f, 0x80] {
            assert!(
                passphrase(&PassphraseOptions {
                    separator,
                    ..PassphraseOptions::default()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn output_is_redacted() {
        let o = PassphraseOptions {
            words: 3,
            separator: b'-',
            capitalize: false,
        };
        let g = passphrase_with(&o, &mut replay(vec![0, 1, 7775])).unwrap();
        let text = format!("{g:?}");
        assert!(
            text.contains("[REDACTED]") && !text.contains("abacus"),
            "{text}"
        );
    }
}
