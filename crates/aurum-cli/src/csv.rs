// SPDX-License-Identifier: GPL-3.0-only

//! Comma-separated values as RFC 4180 defines them, read strictly.
//!
//! A file to import is hostile input that holds secrets. The reader caps
//! the size of every part, refuses anything RFC 4180 does not allow rather
//! than guessing, and copies each field once into a zeroizing buffer of its
//! final size, so no partial copy is left behind by a reallocation.
//!
//! Two relaxations, both common in real exports: a line may end in LF
//! instead of CRLF, and a UTF-8 byte order mark at the start is skipped.
//! Blank lines are skipped. Every record must have as many fields as the
//! first.

use std::fmt;

use zeroize::Zeroizing;

/// One field's bytes.
pub type Cell = Zeroizing<Vec<u8>>;

/// The largest input accepted.
pub const MAX_INPUT: usize = 64 * 1024 * 1024;
/// The most records, header included.
pub const MAX_RECORDS: usize = 100_001;
/// The most fields in one record.
pub const MAX_FIELDS: usize = 256;
/// The longest field.
pub const MAX_FIELD: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub struct CsvError {
    /// The line the problem is on, counted from 1.
    pub line: usize,
    pub what: &'static str,
}

impl fmt::Display for CsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.what)
    }
}

/// Reads every record of `input`.
pub fn parse(input: &[u8]) -> Result<Vec<Vec<Cell>>, CsvError> {
    let err = |line, what| Err(CsvError { line, what });
    if input.len() > MAX_INPUT {
        return err(1, "the file is larger than 64 MiB");
    }
    let mut i = if input.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    let mut line = 1;
    let mut records: Vec<Vec<Cell>> = Vec::new();
    let mut width = None;
    while i < input.len() {
        // Blank line.
        match (input.get(i).copied(), input.get(i + 1).copied()) {
            (Some(b'\n'), _) => {
                i += 1;
                line += 1;
                continue;
            }
            (Some(b'\r'), Some(b'\n')) => {
                i += 2;
                line += 1;
                continue;
            }
            _ => {}
        }
        if records.len() == MAX_RECORDS {
            return err(line, "too many records");
        }
        let start_line = line;
        let mut record = Vec::new();
        loop {
            if record.len() == MAX_FIELDS {
                return err(line, "too many fields in this record");
            }
            let (cell, next, lines) = field(input, i).map_err(|what| CsvError {
                line: line + what.1,
                what: what.0,
            })?;
            record.push(cell);
            line += lines;
            i = next;
            match input.get(i).copied() {
                Some(b',') => i += 1,
                Some(b'\n') => {
                    i += 1;
                    line += 1;
                    break;
                }
                Some(b'\r') if input.get(i + 1) == Some(&b'\n') => {
                    i += 2;
                    line += 1;
                    break;
                }
                None => break,
                Some(_) => return err(line, "a lone carriage return"),
            }
        }
        match width {
            None => width = Some(record.len()),
            Some(w) if w != record.len() => {
                return err(start_line, "this record has a different number of fields");
            }
            Some(_) => {}
        }
        records.push(record);
    }
    Ok(records)
}

/// Reads one field starting at `i`. Returns it, the index just after it,
/// and the number of line breaks inside it; or a message and the line
/// offset of the problem.
fn field(input: &[u8], i: usize) -> Result<(Cell, usize, usize), (&'static str, usize)> {
    if input.get(i) != Some(&b'"') {
        let mut end = i;
        while let Some(b) = input.get(end).copied() {
            match b {
                b',' | b'\n' | b'\r' => break,
                b'"' => return Err(("a quote inside a field that is not quoted", 0)),
                _ => end += 1,
            }
        }
        if end - i > MAX_FIELD {
            return Err(("a field is longer than 1 MiB", 0));
        }
        let raw = input.get(i..end).unwrap_or_default();
        let mut cell = Zeroizing::new(Vec::with_capacity(raw.len()));
        cell.extend_from_slice(raw);
        return Ok((cell, end, 0));
    }
    // Quoted: find the closing quote first, so the buffer is sized once.
    let open = i + 1;
    let mut end = open;
    let mut lines = 0;
    loop {
        match input.get(end).copied() {
            None => return Err(("a quoted field is never closed", lines)),
            Some(b'"') if input.get(end + 1) == Some(&b'"') => end += 2,
            Some(b'"') => break,
            Some(b'\n') => {
                lines += 1;
                end += 1;
            }
            Some(_) => end += 1,
        }
    }
    if end - open > MAX_FIELD {
        return Err(("a field is longer than 1 MiB", lines));
    }
    match input.get(end + 1).copied() {
        None | Some(b',' | b'\n' | b'\r') => {}
        Some(_) => return Err(("text after a closing quote", lines)),
    }
    let raw = input.get(open..end).unwrap_or_default();
    let mut cell = Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut quote = false;
    for &b in raw {
        if b == b'"' && quote {
            quote = false;
            continue;
        }
        quote = b == b'"';
        cell.push(b);
    }
    Ok((cell, end + 1, lines))
}

/// The length of `fields` written as one record by [`write_record`].
pub fn record_len(fields: &[&[u8]]) -> usize {
    let body: usize = fields
        .iter()
        .map(|f| f.len() + f.iter().filter(|b| **b == b'"').count() + 2)
        .sum();
    body + fields.len().saturating_sub(1) + 2
}

/// Appends `fields` to `out` as one record: every field quoted, quotes
/// doubled, CRLF at the end. `out` should already have room (see
/// [`record_len`]) so that it never reallocates while holding secrets.
pub fn write_record(out: &mut Vec<u8>, fields: &[&[u8]]) {
    for (n, f) in fields.iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        out.push(b'"');
        for &b in *f {
            if b == b'"' {
                out.push(b'"');
            }
            out.push(b);
        }
        out.push(b'"');
    }
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(input: &str) -> Vec<Vec<String>> {
        parse(input.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| {
                r.into_iter()
                    .map(|c| String::from_utf8(c.to_vec()).unwrap())
                    .collect()
            })
            .collect()
    }

    fn fails(input: &str) -> CsvError {
        parse(input.as_bytes()).unwrap_err()
    }

    // The examples of RFC 4180, section 2.
    #[test]
    fn rfc_4180_examples() {
        // 2.1 and 2.2: CRLF between records, the last one optional.
        assert_eq!(
            rows("aaa,bbb,ccc\r\nzzz,yyy,xxx\r\n"),
            [["aaa", "bbb", "ccc"], ["zzz", "yyy", "xxx"]]
        );
        assert_eq!(
            rows("aaa,bbb,ccc\r\nzzz,yyy,xxx"),
            [["aaa", "bbb", "ccc"], ["zzz", "yyy", "xxx"]]
        );
        // 2.5: quoted fields.
        assert_eq!(
            rows("\"aaa\",\"bbb\",\"ccc\"\r\nzzz,yyy,xxx"),
            [["aaa", "bbb", "ccc"], ["zzz", "yyy", "xxx"]]
        );
        // 2.6: line breaks and commas inside quotes.
        assert_eq!(
            rows("\"aaa\",\"b\r\nbb\",\"ccc\"\r\nzzz,yyy,xxx"),
            [["aaa", "b\r\nbb", "ccc"], ["zzz", "yyy", "xxx"]]
        );
        // 2.7: a doubled quote is one quote.
        assert_eq!(
            rows("\"aaa\",\"b\"\"bb\",\"ccc\""),
            [["aaa", "b\"bb", "ccc"]]
        );
    }

    #[test]
    fn empty_fields_and_relaxations() {
        assert_eq!(rows(",,\n\"\",x,"), [["", "", ""], ["", "x", ""]]);
        assert_eq!(rows("\u{feff}a,b\n\nc,d\n"), [["a", "b"], ["c", "d"]]);
        assert!(rows("").is_empty());
        assert_eq!(rows("\"a,b\""), [["a,b"]]);
        assert_eq!(rows("caf\u{e9}"), [["caf\u{e9}"]]);
    }

    #[test]
    fn what_rfc_4180_forbids_is_refused() {
        assert_eq!(
            fails("a,b\nc,d\"e\n").what,
            "a quote inside a field that is not quoted"
        );
        assert_eq!(
            fails("a\n\"open\n\nmore").what,
            "a quoted field is never closed"
        );
        assert_eq!(fails("\"a\"b,c").what, "text after a closing quote");
        assert_eq!(fails("a\rb").what, "a lone carriage return");
        let e = fails("a,b\nc\n");
        assert_eq!(
            e,
            CsvError {
                line: 2,
                what: "this record has a different number of fields"
            }
        );
    }

    #[test]
    fn errors_name_the_line() {
        // A quoted line break counts.
        assert_eq!(fails("\"x\ny\",1\n2,3\n\"q\"z,1").line, 4);
    }

    #[test]
    fn sizes_are_capped() {
        let wide = vec!["x"; MAX_FIELDS + 1].join(",");
        assert_eq!(fails(&wide).what, "too many fields in this record");
        let long = "y".repeat(MAX_FIELD + 1);
        assert_eq!(fails(&long).what, "a field is longer than 1 MiB");
        assert_eq!(
            fails(&format!("\"{long}\"")).what,
            "a field is longer than 1 MiB"
        );
        let many = "z\n".repeat(MAX_RECORDS + 1);
        assert_eq!(fails(&many).what, "too many records");
    }

    #[test]
    fn written_records_read_back_and_have_the_promised_length() {
        let fields: [&[u8]; 4] = [b"plain", b"with \"quotes\"", b"a,b\r\nc", b""];
        let mut out = Vec::with_capacity(record_len(&fields));
        let cap = out.capacity();
        write_record(&mut out, &fields);
        assert_eq!(out.len(), record_len(&fields));
        assert_eq!(out.capacity(), cap);
        let back = parse(&out).unwrap();
        let back: Vec<&[u8]> = back[0].iter().map(|c| c.as_slice()).collect();
        assert_eq!(back, fields);
    }
}
