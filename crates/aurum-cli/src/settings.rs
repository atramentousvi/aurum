// SPDX-License-Identifier: GPL-3.0-only

//! The settings file: a strict subset of TOML 1.0 (ADR 0023).
//!
//! Accepted: blank lines; comments from `#` to the end of a line; table
//! headers `[name]`; and `key = value` lines, where keys are bare
//! (`A-Z a-z 0-9 _ -`) and values are basic strings (`"..."` with the TOML
//! escapes), decimal integers or `true`/`false`. Anything else, a repeated
//! key or a repeated table is refused with its line number. The file never
//! holds secrets.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Largest settings file read.
pub const MAX_LEN: u64 = 64 * 1024;

/// A value in the settings file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A basic string.
    Str(String),
    /// A decimal integer.
    Int(i64),
    /// `true` or `false`.
    Bool(bool),
}

/// The parsed file: `(table, key)` to value, with `""` for the top level.
pub type Document = BTreeMap<(String, String), Value>;

/// A parse error, with the 1-based line it is on.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub why: &'static str,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.why)
    }
}

/// Parses the subset described in the module documentation.
pub fn parse(text: &str) -> Result<Document, ParseError> {
    let mut doc = Document::new();
    let mut tables = vec![String::new()];
    let mut table = String::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let err = |why| ParseError { line, why };
        let rest = raw.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }
        if let Some(header) = rest.strip_prefix('[') {
            let (name, after) = header
                .split_once(']')
                .ok_or_else(|| err("unclosed table header"))?;
            let name = name.trim_matches([' ', '\t']);
            if !is_bare_key(name) {
                return Err(err("table names must be bare keys"));
            }
            if !is_end(after) {
                return Err(err("unexpected text after the table header"));
            }
            if tables.iter().any(|t| t == name) {
                return Err(err("table defined twice"));
            }
            tables.push(name.to_owned());
            table = name.to_owned();
            continue;
        }
        let (key, value) = rest
            .split_once('=')
            .ok_or_else(|| err("expected `key = value`"))?;
        let key = key.trim_matches([' ', '\t']);
        if !is_bare_key(key) {
            return Err(err("keys must be bare: letters, digits, `_` and `-`"));
        }
        let (value, after) = parse_value(value.trim_start_matches([' ', '\t'])).map_err(err)?;
        if !is_end(after) {
            return Err(err("unexpected text after the value"));
        }
        if doc.insert((table.clone(), key.to_owned()), value).is_some() {
            return Err(err("key defined twice"));
        }
    }
    Ok(doc)
}

fn is_bare_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether the rest of a line is only spaces and an optional comment.
fn is_end(rest: &str) -> bool {
    let rest = rest.trim_start_matches([' ', '\t']);
    rest.is_empty() || rest.starts_with('#')
}

fn parse_value(s: &str) -> Result<(Value, &str), &'static str> {
    if let Some(body) = s.strip_prefix('"') {
        return parse_string(body);
    }
    let end = s.find([' ', '\t', '#']).unwrap_or(s.len());
    let (word, rest) = s.split_at(end);
    match word {
        "true" => Ok((Value::Bool(true), rest)),
        "false" => Ok((Value::Bool(false), rest)),
        _ => parse_int(word).map(|n| (Value::Int(n), rest)),
    }
}

/// A TOML decimal integer: optional sign, no leading zeros, and single
/// underscores only between digits.
fn parse_int(word: &str) -> Result<i64, &'static str> {
    const BAD: &str = "values must be a quoted string, an integer, true or false";
    let digits = word.strip_prefix(['+', '-']).unwrap_or(word);
    let bytes = digits.as_bytes();
    if bytes.is_empty()
        || !bytes.iter().all(|b| b.is_ascii_digit() || *b == b'_')
        || bytes.first() == Some(&b'_')
        || bytes.last() == Some(&b'_')
        || bytes.windows(2).any(|w| w == b"__")
        || (bytes.len() > 1 && bytes.first() == Some(&b'0'))
    {
        return Err(BAD);
    }
    let clean: String = word.chars().filter(|c| *c != '_').collect();
    clean.parse().map_err(|_| "integer out of range")
}

fn parse_string(body: &str) -> Result<(Value, &str), &'static str> {
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((Value::Str(out), body.get(i + 1..).unwrap_or_default())),
            '\\' => {
                let (_, e) = chars.next().ok_or("unfinished escape")?;
                match e {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'b' => out.push('\u{8}'),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'f' => out.push('\u{c}'),
                    'r' => out.push('\r'),
                    'u' | 'U' => {
                        let n = if e == 'u' { 4 } else { 8 };
                        let mut code = 0u32;
                        for _ in 0..n {
                            let (_, h) = chars.next().ok_or("unfinished escape")?;
                            code = code * 16 + h.to_digit(16).ok_or("bad unicode escape")?;
                        }
                        out.push(char::from_u32(code).ok_or("bad unicode escape")?);
                    }
                    _ => return Err("unknown escape"),
                }
            }
            c if c.is_control() && c != '\t' => return Err("control character in a string"),
            c => out.push(c),
        }
    }
    Err("unclosed string")
}

/// Aurum's settings, with their defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Vault used when `--vault` is not given.
    pub vault: Option<PathBuf>,
    /// Seconds before a copied secret is cleared from the clipboard.
    pub clipboard_clear_seconds: u32,
    /// Argon2 calibration target for new vaults, in milliseconds.
    pub kdf_target_ms: u32,
    /// Minutes without input before `aurum shell` locks.
    pub lock_after_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            vault: None,
            clipboard_clear_seconds: 20,
            kdf_target_ms: 1000,
            lock_after_minutes: 5,
        }
    }
}

/// Range of `clipboard_clear_seconds`.
pub const CLIPBOARD_RANGE: std::ops::RangeInclusive<i64> = 5..=600;
/// Range of `lock_after_minutes`.
pub const LOCK_RANGE: std::ops::RangeInclusive<i64> = 1..=120;
/// Range of `kdf_target_ms`.
pub const KDF_TARGET_RANGE: std::ops::RangeInclusive<i64> = 250..=10_000;

impl Settings {
    /// Reads the settings file at `path`. A missing file gives the
    /// defaults.
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("cannot read the settings file: {e}")),
        };
        let mut text = String::new();
        file.take(MAX_LEN + 1)
            .read_to_string(&mut text)
            .map_err(|_| "the settings file is not valid UTF-8 text".to_owned())?;
        if text.len() as u64 > MAX_LEN {
            return Err("the settings file is larger than 64 KiB".to_owned());
        }
        Self::from_text(&text).map_err(|e| format!("settings file, {e}"))
    }

    /// Builds settings from the text of a settings file.
    pub fn from_text(text: &str) -> Result<Self, ParseError> {
        let doc = parse(text)?;
        let mut s = Self::default();
        let line_of = |key: &str| {
            text.lines()
                .position(|l| {
                    l.trim_start()
                        .strip_prefix(key)
                        .is_some_and(|rest| rest.trim_start().starts_with('='))
                })
                .map_or(0, |i| i + 1)
        };
        for ((table, key), value) in doc {
            let err = |why| ParseError {
                line: line_of(&key),
                why,
            };
            match (table.as_str(), key.as_str(), value) {
                ("", "vault", Value::Str(p)) => s.vault = Some(PathBuf::from(p)),
                ("", "clipboard_clear_seconds", Value::Int(n)) if CLIPBOARD_RANGE.contains(&n) => {
                    s.clipboard_clear_seconds =
                        u32::try_from(n).map_err(|_| err("out of range"))?;
                }
                ("", "kdf_target_ms", Value::Int(n)) if KDF_TARGET_RANGE.contains(&n) => {
                    s.kdf_target_ms = u32::try_from(n).map_err(|_| err("out of range"))?;
                }
                ("", "lock_after_minutes", Value::Int(n)) if LOCK_RANGE.contains(&n) => {
                    s.lock_after_minutes = u32::try_from(n).map_err(|_| err("out of range"))?;
                }
                (
                    "",
                    "vault" | "clipboard_clear_seconds" | "kdf_target_ms" | "lock_after_minutes",
                    _,
                ) => {
                    return Err(err("wrong type or value out of range"));
                }
                _ => return Err(err("unknown setting")),
            }
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn parses_the_subset() {
        let doc = parse(
            "# comment\n\
             name = \"a \\\"quoted\\\" \\u00e9 \\t\" # trailing\n\
             n = -1_000\n\
             yes = true\n\
             \n\
             [table]\n\
             no = false\n",
        )
        .unwrap();
        assert_eq!(
            doc[&(String::new(), "name".into())],
            Value::Str("a \"quoted\" é \t".into())
        );
        assert_eq!(doc[&(String::new(), "n".into())], Value::Int(-1000));
        assert_eq!(doc[&(String::new(), "yes".into())], Value::Bool(true));
        assert_eq!(doc[&("table".into(), "no".into())], Value::Bool(false));
    }

    #[test]
    fn refuses_everything_outside_the_subset() {
        for (text, line) in [
            ("a = 'literal'", 1),
            ("a = [1, 2]", 1),
            ("a = { b = 1 }", 1),
            ("a = 1.5", 1),
            ("a = 0x10", 1),
            ("a = 01", 1),
            ("a = 1__0", 1),
            ("a.b = 1", 1),
            ("\"a\" = 1", 1),
            ("a = 1\na = 2", 2),
            ("[t]\n[t]", 2),
            ("[t.u]", 1),
            ("[[t]]", 1),
            ("a = \"unclosed", 1),
            ("a = \"\\q\"", 1),
            ("a = 1 b", 1),
            ("just words", 1),
            ("a = \"\"\"multi\"\"\"", 1),
            ("a = 99999999999999999999", 1),
        ] {
            assert_eq!(parse(text).unwrap_err().line, line, "{text:?}");
        }
    }

    #[test]
    fn known_settings_are_checked() {
        let s = Settings::from_text(
            "vault = \"/home/me/v.aurum\"\nclipboard_clear_seconds = 30\nkdf_target_ms = 500\n",
        )
        .unwrap();
        assert_eq!(s.vault.as_deref(), Some(Path::new("/home/me/v.aurum")));
        assert_eq!(s.clipboard_clear_seconds, 30);
        assert_eq!(s.kdf_target_ms, 500);
        assert_eq!(Settings::from_text("").unwrap(), Settings::default());
        for bad in [
            "clipboard_clear_seconds = 1",
            "clipboard_clear_seconds = \"20\"",
            "kdf_target_ms = 50",
            "colour = true",
            "[x]\nvault = \"v\"",
        ] {
            assert!(Settings::from_text(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Settings::load(&dir.path().join("none.toml")).unwrap(),
            Settings::default()
        );
    }
}
