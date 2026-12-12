// SPDX-License-Identifier: GPL-3.0-only

//! The subset of CBOR (RFC 8949) that CTAP 2.1 messages use (CTAP 2.1
//! section 8).
//!
//! Encoding follows the CTAP2 canonical form: shortest integer and length
//! forms, definite lengths only, map keys sorted by the length and then the
//! bytes of their encoding.
//!
//! Decoding treats the authenticator as hostile: input size, nesting depth
//! and item count are capped, tags, floats and indefinite lengths are
//! refused, and every length is checked against the remaining input before
//! anything is allocated.

use std::cmp::Ordering;

/// A decoded or to-be-encoded CBOR item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the value is `-1 - n`.
    Neg(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in the order given (encoding sorts the keys).
    Map(Vec<(Value, Value)>),
    /// Simple values 20 and 21.
    Bool(bool),
}

/// Why a message could not be decoded. Never contains message bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodeError(pub(crate) &'static str);

/// Largest message accepted (CTAP 2.1 section 11.2.4: 7609 bytes over HID).
pub(crate) const MAX_INPUT: usize = 7609;
/// Deepest nesting accepted. CTAP limits messages to 4 levels; attestation
/// statements and COSE keys sit inside the response map, so allow a margin.
const MAX_DEPTH: usize = 8;
/// Most items accepted in one message.
const MAX_ITEMS: usize = 4096;

impl Value {
    /// A text value.
    pub(crate) fn text(s: &str) -> Self {
        Value::Text(s.to_owned())
    }

    /// An integer value, positive or negative.
    pub(crate) fn int(i: i64) -> Self {
        if i >= 0 {
            Value::Uint(i.unsigned_abs())
        } else {
            Value::Neg(i.unsigned_abs() - 1)
        }
    }

    /// The integer, if this is one that fits an `i64`.
    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Value::Uint(u) => i64::try_from(*u).ok(),
            Value::Neg(n) => i64::try_from(*n).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The value under `key` in a map. A duplicate key is a decode error,
    /// so the first match is the only one.
    pub(crate) fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value under an integer key.
    pub(crate) fn get_int(&self, key: i64) -> Option<&Value> {
        self.get(&Value::int(key))
    }

    /// The value under a text key.
    pub(crate) fn get_text(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// Canonical encoding.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Value::Uint(u) => head(out, 0, *u),
            Value::Neg(n) => head(out, 1, *n),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Value::Array(a) => {
                head(out, 4, a.len() as u64);
                for v in a {
                    v.encode_into(out);
                }
            }
            Value::Map(m) => {
                let mut entries: Vec<(Vec<u8>, &Value)> =
                    m.iter().map(|(k, v)| (k.encode(), v)).collect();
                entries.sort_by(|a, b| canonical_order(&a.0, &b.0));
                head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    out.extend_from_slice(&k);
                    v.encode_into(out);
                }
            }
            Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        }
    }
}

/// CTAP 2.1 section 8: shorter encoded keys first, then byte order.
fn canonical_order(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if let Ok(v) = u8::try_from(arg) {
        out.extend_from_slice(&[m | 24, v]);
    } else if let Ok(v) = u16::try_from(arg) {
        out.push(m | 25);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(arg) {
        out.push(m | 26);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Decodes exactly one item that fills `input`.
pub(crate) fn decode(input: &[u8]) -> Result<Value, DecodeError> {
    let (v, rest) = decode_prefix(input)?;
    if !rest.is_empty() {
        return Err(DecodeError("trailing bytes"));
    }
    Ok(v)
}

/// Decodes one item from the start of `input` and returns the rest. Used
/// where a CBOR item is followed by other data (authenticator data).
pub(crate) fn decode_prefix(input: &[u8]) -> Result<(Value, &[u8]), DecodeError> {
    if input.len() > MAX_INPUT {
        return Err(DecodeError("message too large"));
    }
    let mut d = Decoder {
        buf: input,
        pos: 0,
        items: 0,
    };
    let v = d.item(0)?;
    let rest = input.get(d.pos..).ok_or(DecodeError("position"))?;
    Ok((v, rest))
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    items: usize,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError("length"))?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(DecodeError("truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        let b = *self.buf.get(self.pos).ok_or(DecodeError("truncated"))?;
        self.pos += 1;
        Ok(b)
    }

    fn arg(&mut self, info: u8) -> Result<u64, DecodeError> {
        let n = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(DecodeError("indefinite or reserved length")),
        };
        let mut v = 0u64;
        for &b in self.take(n)? {
            v = (v << 8) | u64::from(b);
        }
        Ok(v)
    }

    /// A count of bytes or items that must fit in the remaining input,
    /// where each item takes at least one byte.
    fn count(&mut self, info: u8) -> Result<usize, DecodeError> {
        let n = usize::try_from(self.arg(info)?).map_err(|_| DecodeError("length"))?;
        if n > self.buf.len().saturating_sub(self.pos) {
            return Err(DecodeError("length exceeds input"));
        }
        Ok(n)
    }

    fn item(&mut self, depth: usize) -> Result<Value, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError("nested too deeply"));
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(DecodeError("too many items"));
        }
        let ib = self.byte()?;
        let (major, info) = (ib >> 5, ib & 0x1f);
        Ok(match major {
            0 => Value::Uint(self.arg(info)?),
            1 => Value::Neg(self.arg(info)?),
            2 => {
                let n = self.count(info)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.count(info)?;
                let s =
                    std::str::from_utf8(self.take(n)?).map_err(|_| DecodeError("invalid UTF-8"))?;
                Value::Text(s.to_owned())
            }
            4 => {
                let n = self.count(info)?;
                let mut a = Vec::with_capacity(n);
                for _ in 0..n {
                    a.push(self.item(depth + 1)?);
                }
                Value::Array(a)
            }
            5 => {
                let n = self.count(info)?;
                let mut m: Vec<(Value, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.item(depth + 1)?;
                    if m.iter().any(|(x, _)| *x == k) {
                        return Err(DecodeError("duplicate map key"));
                    }
                    let v = self.item(depth + 1)?;
                    m.push((k, v));
                }
                Value::Map(m)
            }
            6 => return Err(DecodeError("tags are not allowed")),
            _ => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                _ => return Err(DecodeError("unsupported simple or float value")),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8949 Appendix A examples for the types CTAP uses.
    #[test]
    fn rfc8949_appendix_a() {
        let cases: Vec<(Value, &str)> = vec![
            (Value::Uint(0), "00"),
            (Value::Uint(23), "17"),
            (Value::Uint(24), "1818"),
            (Value::Uint(100), "1864"),
            (Value::Uint(1000), "1903e8"),
            (Value::Uint(1_000_000), "1a000f4240"),
            (Value::Uint(1_000_000_000_000), "1b000000e8d4a51000"),
            (Value::Uint(u64::MAX), "1bffffffffffffffff"),
            (Value::int(-1), "20"),
            (Value::int(-10), "29"),
            (Value::int(-100), "3863"),
            (Value::int(-1000), "3903e7"),
            (Value::Neg(u64::MAX), "3bffffffffffffffff"),
            (Value::Bool(false), "f4"),
            (Value::Bool(true), "f5"),
            (Value::Bytes(vec![]), "40"),
            (Value::Bytes(vec![1, 2, 3, 4]), "4401020304"),
            (Value::text(""), "60"),
            (Value::text("a"), "6161"),
            (Value::text("IETF"), "6449455446"),
            (Value::text("\u{fc}"), "62c3bc"),
            (Value::Array(vec![]), "80"),
            (
                Value::Array(vec![
                    Value::Uint(1),
                    Value::Array(vec![Value::Uint(2), Value::Uint(3)]),
                    Value::Array(vec![Value::Uint(4), Value::Uint(5)]),
                ]),
                "8301820203820405",
            ),
            (Value::Map(vec![]), "a0"),
            (
                Value::Map(vec![
                    (Value::Uint(1), Value::Uint(2)),
                    (Value::Uint(3), Value::Uint(4)),
                ]),
                "a201020304",
            ),
            (
                Value::Map(vec![
                    (Value::text("a"), Value::Uint(1)),
                    (
                        Value::text("b"),
                        Value::Array(vec![Value::Uint(2), Value::Uint(3)]),
                    ),
                ]),
                "a26161016162820203",
            ),
        ];
        for (v, h) in cases {
            assert_eq!(v.encode(), hex(h), "encode {v:?}");
            assert_eq!(decode(&hex(h)).unwrap(), v, "decode {h}");
        }
        assert_eq!(Value::int(-1000).as_int(), Some(-1000));
    }

    /// CTAP 2.1 section 8: keys sort by encoded length, then bytes, so
    /// integer keys come before text, negative after positive, and "up"
    /// before "rk2".
    #[test]
    fn map_keys_sort_canonically() {
        let m = Value::Map(vec![
            (Value::text("rk2"), Value::Bool(true)),
            (Value::text("up"), Value::Bool(true)),
            (Value::int(-2), Value::Uint(0)),
            (Value::Uint(3), Value::Uint(0)),
            (Value::int(-1), Value::Uint(0)),
            (Value::Uint(1), Value::Uint(0)),
            (Value::Uint(100), Value::Uint(0)),
        ]);
        let mut expected = vec![0xa7];
        for k in [
            &[0x01][..],
            &[0x03],
            &[0x20],
            &[0x21],
            &[0x18, 0x64],
            &[0x62, b'u', b'p'],
            &[0x63, b'r', b'k', b'2'],
        ] {
            expected.extend_from_slice(k);
            expected.push(if k.len() > 2 { 0xf5 } else { 0x00 });
        }
        assert_eq!(m.encode(), expected);
    }

    #[test]
    fn rejects_hostile_input() {
        let bad = [
            "",           // nothing
            "18",         // truncated argument
            "5a00010000", // byte string longer than input
            "9a00010000", // array longer than input
            "5f",         // indefinite length
            "c0",         // tag
            "f97c00",     // half float
            "f6",         // null
            "1c",         // reserved additional info
            "62c328",     // invalid UTF-8
            "a201000100", // duplicate map key
            "0000",       // trailing bytes
        ];
        for h in bad {
            assert!(decode(&hex(h)).is_err(), "accepted {h}");
        }
        // Nesting beyond the limit.
        let mut deep = vec![0x81; MAX_DEPTH + 1];
        deep.push(0x00);
        assert!(decode(&deep).is_err());
        let mut ok = vec![0x81; MAX_DEPTH];
        ok.push(0x00);
        assert!(decode(&ok).is_ok());
        // Too large.
        let mut big = vec![0x59, 0x1d, 0xba];
        big.extend(std::iter::repeat_n(0, MAX_INPUT));
        assert!(decode(&big).is_err());
        // Too many items.
        let mut many = vec![0x99, 0x10, 0x00];
        many.extend(std::iter::repeat_n(0, 4096));
        assert!(decode(&many).is_err());
    }

    #[test]
    fn decode_prefix_returns_rest() {
        let input = hex("a10102ffee");
        let (v, rest) = decode_prefix(&input).unwrap();
        assert_eq!(v.get_int(1), Some(&Value::Uint(2)));
        assert_eq!(rest, &[0xff, 0xee]);
    }
}
