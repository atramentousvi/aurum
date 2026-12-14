// SPDX-License-Identifier: GPL-3.0-only

//! `aurum gen`: random passwords and passphrases. Needs no vault.

use aurum_core::generator::{self, PassphraseOptions, PasswordOptions};
use clap::ArgMatches;

use crate::failure::{Failure, Outcome};
use crate::out::{Json, Out};
use crate::session::{Ctx, note};

pub fn generate(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let g = if m.get_flag("passphrase") {
        let separator = match m.get_one::<String>("separator").map(String::as_bytes) {
            None => b' ',
            Some([c]) if c.is_ascii_graphic() || *c == b' ' => *c,
            Some(_) => {
                return Err(Failure::usage(
                    "--separator takes one printable ASCII character",
                ));
            }
        };
        generator::passphrase(&PassphraseOptions {
            words: m.get_one::<usize>("words").copied().unwrap_or(6),
            separator,
            capitalize: m.get_flag("capitalize"),
        })?
    } else {
        generator::password(&PasswordOptions {
            length: m.get_one::<usize>("length").copied().unwrap_or(24),
            lower: !m.get_flag("no-lower"),
            upper: !m.get_flag("no-upper"),
            digits: !m.get_flag("no-digits"),
            symbols: !m.get_flag("no-symbols"),
            exclude_ambiguous: m.get_flag("exclude-ambiguous"),
            require_each: true,
        })?
    };
    let secret = std::str::from_utf8(g.secret.expose())
        .map_err(|_| Failure::general("generator output is not text"))?;
    if m.get_flag("copy") {
        crate::clipboard::copy(ctx, secret.as_bytes(), "generated secret")?;
        note(&format!("{:.1} bits of entropy.", g.entropy_bits));
        return Ok(());
    }
    let mut out = Out::stdout()?;
    if ctx.json {
        let mut j = Json::new(&mut out);
        j.obj()?;
        if m.get_flag("show") {
            j.field("secret", secret)?;
        }
        j.key("entropy_bits")?.float(g.entropy_bits)?.end_obj()?;
        j.finish()?;
        if !m.get_flag("show") {
            note("The generated secret is left out of JSON output; add --show to include it.");
        }
    } else {
        out.line(secret)?;
        note(&format!("{:.1} bits of entropy.", g.entropy_bits));
    }
    Ok(())
}
