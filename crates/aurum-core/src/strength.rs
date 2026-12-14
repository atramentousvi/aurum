// SPDX-License-Identifier: GPL-3.0-only

//! A local estimate of how guessable a password is (ADR 0026).
//!
//! The password is split into pieces an attacker would try as units:
//! single characters from the alphabet it uses, runs of one character,
//! ascending or descending runs, runs along a keyboard row, years, and
//! words from the EFF list (also with common letter-for-symbol swaps). Each
//! piece has a cost in bits; the estimate is the cheapest split, found by
//! dynamic programming. It is a lower bound in spirit: it errs towards
//! calling a password weak. Every copy of the password made here is wiped.

use std::collections::HashSet;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::generator::{WORDLIST_LEN, words};

/// Below this many bits a password is reported as weak.
pub const WEAK_BELOW_BITS: f64 = 50.0;

/// The longest word in the list.
const MAX_WORD: usize = 9;
/// Characters examined; longer passwords are strong enough by length.
const MAX_CHARS: usize = 256;

/// Rows of a US keyboard, unshifted, for keyboard runs.
const ROWS: [&str; 4] = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
];

/// The estimate for one password.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Estimate {
    /// log2 of the estimated number of guesses.
    pub bits: f64,
}

impl Estimate {
    pub fn is_weak(&self) -> bool {
        self.bits < WEAK_BELOW_BITS
    }
}

fn wordset() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| words().collect())
}

/// The letter a symbol commonly stands for, if any.
fn unleet(c: char) -> Option<char> {
    Some(match c {
        '@' | '4' => 'a',
        '8' => 'b',
        '(' => 'c',
        '3' => 'e',
        '6' | '9' => 'g',
        '1' | '!' | '|' => 'i',
        '0' => 'o',
        '$' | '5' => 's',
        '7' | '+' => 't',
        '2' => 'z',
        _ => return None,
    })
}

/// The size of the alphabet the password draws from.
fn pool(chars: &[char]) -> f64 {
    let (mut lower, mut upper, mut digit, mut symbol, mut other) =
        (false, false, false, false, false);
    for &c in chars {
        match c {
            'a'..='z' => lower = true,
            'A'..='Z' => upper = true,
            '0'..='9' => digit = true,
            ' '..='~' => symbol = true,
            _ => other = true,
        }
    }
    let size = [
        (lower, 26),
        (upper, 26),
        (digit, 10),
        (symbol, 33),
        (other, 100),
    ]
    .iter()
    .filter(|(present, _)| *present)
    .map(|(_, n)| *n)
    .sum::<u32>();
    f64::from(size.max(1))
}

/// The step from `a` to `b` along a keyboard row: -1, 1, or `None`.
fn keyboard_step(a: char, b: char) -> Option<i64> {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    ROWS.iter().find_map(|row| {
        let pos = |c| row.chars().position(|r| r == c);
        let (x, y) = (pos(a)?, pos(b)?);
        let d = i64::try_from(y).ok()? - i64::try_from(x).ok()?;
        (d.abs() == 1).then_some(d)
    })
}

/// The step from `a` to `b` in code points, if it is -1, 0 or 1.
fn code_step(a: char, b: char) -> Option<i64> {
    let d = i64::from(u32::from(b)) - i64::from(u32::from(a));
    (d.abs() <= 1).then_some(d)
}

/// The cost of the word starting at `chars`, if the first `len` characters
/// spell one, counting case changes and swapped symbols.
fn word_cost(chars: &[char], len: usize) -> Option<f64> {
    let piece = chars.get(..len)?;
    let mut buf = Zeroizing::new([0u8; MAX_WORD]);
    let mut swaps = 0u32;
    let mut uppers = 0usize;
    for (slot, &c) in buf.iter_mut().zip(piece) {
        let plain = if c.is_ascii_alphabetic() || c == '-' {
            c
        } else {
            swaps += 1;
            unleet(c)?
        };
        if plain.is_ascii_uppercase() {
            uppers += 1;
        }
        *slot = u8::try_from(plain.to_ascii_lowercase()).ok()?;
    }
    let text = std::str::from_utf8(buf.get(..len)?).ok()?;
    if !wordset().contains(text) {
        return None;
    }
    let first_upper = piece.first().is_some_and(char::is_ascii_uppercase);
    let letters = len - swaps as usize;
    let case = match uppers {
        0 => 0.0,
        n if n == letters => 1.0,
        1 if first_upper => 1.0,
        // Which letters are capitals.
        n => (len as f64).log2() * n as f64,
    };
    Some((WORDLIST_LEN as f64).log2() + case + f64::from(swaps))
}

/// Estimates how many guesses `password` would take.
pub fn estimate(password: &str) -> Estimate {
    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(MAX_CHARS));
    chars.extend(password.chars().take(MAX_CHARS));
    let n = chars.len();
    let per_char = pool(&chars).log2();
    // best[i]: the cheapest cost of the first i characters.
    let mut best = vec![f64::INFINITY; n + 1];
    if let Some(b) = best.first_mut() {
        *b = 0.0;
    }
    for i in 0..n {
        let Some(&here) = best.get(i) else { break };
        if !here.is_finite() {
            continue;
        }
        let rest = chars.get(i..).unwrap_or_default();
        let mut relax = |len: usize, cost: f64| {
            if let Some(b) = best.get_mut(i + len)
                && here + cost < *b
            {
                *b = here + cost;
            }
        };
        relax(1, per_char);
        // Runs that keep one step: repeats (0), ascending or descending
        // by one, and along a keyboard row.
        for step in [code_step as fn(char, char) -> Option<i64>, keyboard_step] {
            let first = match (rest.first(), rest.get(1)) {
                (Some(&a), Some(&b)) => step(a, b),
                _ => None,
            };
            let Some(first) = first else { continue };
            let extra = if first == 0 { 0.0 } else { 1.0 };
            let mut len = 2;
            while let (Some(&a), Some(&b)) = (rest.get(len - 1), rest.get(len)) {
                if step(a, b) != Some(first) {
                    break;
                }
                len += 1;
                if len >= 3 {
                    relax(len, per_char + (len as f64).log2() + extra);
                }
            }
        }
        // Years 1900 to 2049.
        if let Some(y) = rest.get(..4) {
            let digits: Option<u32> = y
                .iter()
                .try_fold(0u32, |acc, c| c.to_digit(10).map(|d| acc * 10 + d));
            if digits.is_some_and(|y| (1900..2050).contains(&y)) {
                relax(4, 150f64.log2());
            }
        }
        for len in 3..=MAX_WORD.min(rest.len()) {
            if let Some(cost) = word_cost(rest, len) {
                relax(len, cost);
            }
        }
    }
    let bits = best.get(n).copied().unwrap_or(0.0);
    Estimate {
        bits: if n == 0 { 0.0 } else { bits },
    }
}

/// Groups of indexes into `passwords` whose passwords are the same, each
/// group of two or more, in order. Empty passwords are left out.
///
/// Each password is reduced to a tag keyed with a fresh random key, the
/// tags are sorted, and neighbours are compared in constant time; the tags
/// are wiped and the key is never kept.
pub fn reused(passwords: &[&str]) -> crate::Result<Vec<Vec<usize>>> {
    let key = Zeroizing::new(crate::crypto::random_array::<32>()?);
    let mut tags: Vec<(Zeroizing<[u8; 32]>, usize)> = Vec::with_capacity(passwords.len());
    for (i, p) in passwords.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        let mut tag = Zeroizing::new([0u8; 32]);
        crate::crypto::hkdf_sha256_into(
            key.as_slice(),
            p.as_bytes(),
            b"aurum health reuse",
            tag.as_mut_slice(),
        )?;
        tags.push((tag, i));
    }
    tags.sort_by(|a, b| a.0.cmp(&b.0));
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut previous: Option<&Zeroizing<[u8; 32]>> = None;
    for (tag, i) in &tags {
        let same = previous.is_some_and(|p| crate::crypto::ct_eq(p.as_slice(), tag.as_slice()));
        if !same && current.len() >= 2 {
            groups.push(std::mem::take(&mut current));
        }
        if !same {
            current.clear();
        }
        current.push(*i);
        previous = Some(tag);
    }
    if current.len() >= 2 {
        groups.push(current);
    }
    for g in &mut groups {
        g.sort_unstable();
    }
    groups.sort();
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_is_found_and_empties_ignored() {
        let pw = ["a1", "b2", "a1", "", "", "c3", "b2", "a1"];
        assert_eq!(reused(&pw).unwrap(), vec![vec![0, 2, 7], vec![1, 6]]);
        assert!(reused(&["x", "y"]).unwrap().is_empty());
        assert!(reused(&[]).unwrap().is_empty());
    }

    fn bits(p: &str) -> f64 {
        estimate(p).bits
    }

    #[test]
    fn empty_and_short_passwords_are_weak() {
        assert_eq!(bits(""), 0.0);
        assert!(estimate("a").is_weak());
        assert!(estimate("Xk9!").is_weak());
    }

    #[test]
    fn patterns_cost_little() {
        // Ten random lower-case letters: 10 * log2(26), about 47 bits.
        let random = bits("qzvkxjwmpt");
        assert!((46.0..48.0).contains(&random), "{random}");
        for weak in [
            "aaaaaaaaaaaaaaaa",
            "abcdefghijklmnop",
            "9876543210987654",
            "qwertyuiopasdfgh",
            "password",
            "Password1",
            "p@ssw0rd",
            "P@SSWORD2019",
            "correctbattery",
        ] {
            assert!(estimate(weak).is_weak(), "{weak}: {}", bits(weak));
            assert!(bits(weak) < random, "{weak}: {}", bits(weak));
        }
    }

    #[test]
    fn long_random_and_passphrases_are_strong() {
        for strong in [
            "Gq7#vL2$mW9!xR4^",
            "correct battery staple password",
            "k3J9xQ2mZ8vB1nL5pR7tY4wE",
        ] {
            assert!(!estimate(strong).is_weak(), "{strong}: {}", bits(strong));
        }
    }

    #[test]
    fn a_word_costs_its_share_of_the_list() {
        let w = (WORDLIST_LEN as f64).log2();
        assert!((bits("battery") - w).abs() < 1e-9);
        assert!((bits("Battery") - (w + 1.0)).abs() < 1e-9);
        assert!((bits("b@ttery") - (w + 1.0)).abs() < 1e-9);
    }

    #[test]
    fn years_are_cheap() {
        assert!(bits("1987") < 8.0);
        assert!(bits("1787") > 13.0);
    }

    #[test]
    fn long_input_is_bounded() {
        let long = "x".repeat(100_000);
        assert!(estimate(&long).bits < 20.0);
    }
}
