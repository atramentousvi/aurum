// SPDX-License-Identifier: GPL-3.0-only

//! Dates in UTC, proleptic Gregorian calendar, years 1970 to 9999.

const SECS_PER_DAY: u64 = 86_400;

fn leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn month_lengths(y: u64) -> [u64; 12] {
    [
        31,
        if leap(y) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}

/// `YYYY-MM-DD` and `HH:MM:SS` for seconds since 1970, or `None` past 9999.
fn civil(unix: u64) -> Option<(u64, u64, u64, u64, u64, u64)> {
    let mut days = unix / SECS_PER_DAY;
    let secs = unix % SECS_PER_DAY;
    let mut year = 1970;
    loop {
        let len = if leap(year) { 366 } else { 365 };
        if days < len {
            break;
        }
        days -= len;
        year += 1;
        if year > 9999 {
            return None;
        }
    }
    let mut month = 1;
    for len in month_lengths(year) {
        if days < len {
            break;
        }
        days -= len;
        month += 1;
    }
    Some((
        year,
        month,
        days + 1,
        secs / 3600,
        secs % 3600 / 60,
        secs % 60,
    ))
}

/// `2026-12-14T09:30:00Z`.
pub fn timestamp(unix: u64) -> String {
    match civil(unix) {
        Some((y, mo, d, h, mi, s)) => format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z"),
        None => format!("@{unix}"),
    }
}

/// `2026-12-14`.
pub fn date(unix: u64) -> String {
    match civil(unix) {
        Some((y, mo, d, ..)) => format!("{y:04}-{mo:02}-{d:02}"),
        None => format!("@{unix}"),
    }
}

/// Midnight UTC at the start of a `YYYY-MM-DD` date.
pub fn parse_date(s: &str) -> Option<u64> {
    let mut parts = s.split('-');
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    let num = |t: &str| -> Option<u64> {
        if t.bytes().all(|b| b.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let (y, m, d) = (num(y)?, num(m)?, num(d)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let lengths = month_lengths(y);
    let month_len = *lengths.get(usize::try_from(m - 1).ok()?)?;
    if d == 0 || d > month_len {
        return None;
    }
    let mut days = (1970..y)
        .map(|yy| if leap(yy) { 366 } else { 365 })
        .sum::<u64>();
    days += lengths
        .iter()
        .take(usize::try_from(m - 1).ok()?)
        .sum::<u64>();
    days += d - 1;
    Some(days * SECS_PER_DAY)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(timestamp(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(timestamp(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(timestamp(4_107_542_400), "2100-03-01T00:00:00Z");
        assert_eq!(timestamp(253_402_300_800), "@253402300800");
        assert_eq!(date(1_700_000_000), "2023-11-14");
    }

    #[test]
    fn parsing_round_trips_and_refuses_bad_dates() {
        for unix in [0, 951_782_400, 1_699_920_000, 4_107_542_400] {
            assert_eq!(parse_date(&date(unix)).unwrap(), unix);
        }
        for bad in [
            "2023-02-29",
            "2100-02-29",
            "2023-13-01",
            "2023-00-10",
            "1969-12-31",
            "2023-1-01",
            "+023-01-01",
            "2023-01-01-01",
            "",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
        assert_eq!(parse_date("2000-02-29"), Some(951_782_400));
    }
}
