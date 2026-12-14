// SPDX-License-Identifier: GPL-3.0-only

//! Writing to standard output.
//!
//! Output goes through an unbuffered handle, written piece by piece, so a
//! secret printed with `--show` is never copied into a library buffer or a
//! growing `String`. JSON is streamed the same way: strings are escaped as
//! they are written.

use std::fs::File;
use std::io::{self, Write};

/// Unbuffered standard output.
pub struct Out(File);

impl Out {
    pub fn stdout() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            Ok(Self(File::from(io::stdout().as_fd().try_clone_to_owned()?)))
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle;
            Ok(Self(File::from(
                io::stdout().as_handle().try_clone_to_owned()?,
            )))
        }
    }

    pub fn put(&mut self, s: &str) -> io::Result<()> {
        self.0.write_all(s.as_bytes())
    }

    pub fn line(&mut self, s: &str) -> io::Result<()> {
        self.put(s)?;
        self.put("\n")
    }

    /// Writes `s` as a JSON string, escaping as it goes.
    pub fn json_str(&mut self, s: &str) -> io::Result<()> {
        self.put("\"")?;
        let mut start = 0;
        for (i, c) in s.char_indices() {
            let esc = match c {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                c if (c as u32) < 0x20 || c == '\u{7f}' => "",
                _ => continue,
            };
            self.put(s.get(start..i).unwrap_or_default())?;
            if esc.is_empty() {
                self.put(&format!("\\u{:04x}", c as u32))?;
            } else {
                self.put(esc)?;
            }
            start = i + c.len_utf8();
        }
        self.put(s.get(start..).unwrap_or_default())?;
        self.put("\"")
    }
}

/// A streaming JSON writer over [`Out`]. Commas are inserted as needed.
pub struct Json<'a> {
    out: &'a mut Out,
    /// For each open object or array: whether it is still empty.
    empty: Vec<bool>,
    after_key: bool,
}

impl<'a> Json<'a> {
    pub fn new(out: &'a mut Out) -> Self {
        Self {
            out,
            empty: Vec::new(),
            after_key: false,
        }
    }

    fn sep(&mut self) -> io::Result<()> {
        if self.after_key {
            self.after_key = false;
            return Ok(());
        }
        if let Some(e) = self.empty.last_mut() {
            if !*e {
                self.out.put(",")?;
            }
            *e = false;
        }
        Ok(())
    }

    pub fn obj(&mut self) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.put("{")?;
        self.empty.push(true);
        Ok(self)
    }

    pub fn arr(&mut self) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.put("[")?;
        self.empty.push(true);
        Ok(self)
    }

    pub fn end_obj(&mut self) -> io::Result<&mut Self> {
        self.empty.pop();
        self.out.put("}")?;
        Ok(self)
    }

    pub fn end_arr(&mut self) -> io::Result<&mut Self> {
        self.empty.pop();
        self.out.put("]")?;
        Ok(self)
    }

    pub fn key(&mut self, k: &str) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.json_str(k)?;
        self.out.put(":")?;
        self.after_key = true;
        Ok(self)
    }

    pub fn str(&mut self, v: &str) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.json_str(v)?;
        Ok(self)
    }

    pub fn num(&mut self, v: u64) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.put(&v.to_string())?;
        Ok(self)
    }

    pub fn float(&mut self, v: f64) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.put(&format!("{v:.1}"))?;
        Ok(self)
    }

    pub fn bool(&mut self, v: bool) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.put(if v { "true" } else { "false" })?;
        Ok(self)
    }

    pub fn null(&mut self) -> io::Result<&mut Self> {
        self.sep()?;
        self.out.put("null")?;
        Ok(self)
    }

    /// `"key": "value"`.
    pub fn field(&mut self, k: &str, v: &str) -> io::Result<&mut Self> {
        self.key(k)?.str(v)
    }

    /// Ends the document with a newline.
    pub fn finish(self) -> io::Result<()> {
        self.out.put("\n")
    }
}
