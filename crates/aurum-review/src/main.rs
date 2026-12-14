// SPDX-License-Identifier: GPL-3.0-only

//! `cargo review`: the review every change gets before a pull request.
//!
//! It drives every Aurum feature that exists, through the same public API
//! the apps use; runs the repository's own checks; checks the built
//! programs from outside; lists the features not built yet as BLOCKED; and
//! writes a report with a transcript of every command it ran.
//! docs/review.md describes the statuses, suites and limits.

#![forbid(unsafe_code)]

mod harness;
mod pe;
mod suites;
mod vault;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use harness::{Recorder, Status, json, md};

const SUITES: &[(&str, &str)] = &[
    ("setup", "what was reviewed: commit, tree hash, toolchain"),
    (
        "build",
        "format, clippy (default, all features, other platform), tests",
    ),
    (
        "policy",
        "network ban, source rules, unsafe confinement, lint tables",
    ),
    (
        "supply",
        "dependency tree, cargo deny, cargo audit, cargo vet",
    ),
    (
        "vault",
        "the vault back end, end to end, with mock security keys",
    ),
    (
        "format",
        "reference vectors from the independent Python implementations",
    ),
    (
        "robustness",
        "mutated vault files are refused without a crash",
    ),
    ("hardware", "security key discovery on this system"),
    (
        "offline",
        "release binaries import no network functions; no network system calls",
    ),
    (
        "frontend",
        "command-line app checks; desktop app BLOCKED until built",
    ),
    ("planned", "roadmap features not built yet (BLOCKED)"),
    (
        "audit",
        "negative control, coverage, secrets and paths in the output",
    ),
];

struct Options {
    strict: bool,
    only: Option<Vec<String>>,
    skip: Vec<String>,
    out: Option<PathBuf>,
}

fn usage() -> &'static str {
    "usage: cargo review [--strict] [--suite a,b] [--skip a,b] [--out DIR] [--list]\n\
     \n  --strict   a SKIP fails the review (CI and pull requests use this)\n\
     \x20 --suite    run only these suites\n  --skip     leave these suites out\n\
     \x20 --out      results folder (default: review-results/)\n  --list     list the suites\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--exercise") {
        let dir = PathBuf::from(args.get(2).cloned().unwrap_or_default());
        let code = match args.get(1).map(String::as_str) {
            Some("open-all") => vault::open_all(&dir),
            Some("lifecycle") => vault::lifecycle(&dir),
            _ => 2,
        };
        return ExitCode::from(u8::try_from(code).unwrap_or(2));
    }
    let mut opts = Options {
        strict: false,
        only: None,
        skip: Vec::new(),
        out: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let list =
            |v: Option<&String>| v.map(|s| s.split(',').map(str::to_owned).collect::<Vec<_>>());
        match a.as_str() {
            "--strict" => opts.strict = true,
            "--suite" => opts.only = list(it.next()),
            "--skip" => opts.skip = list(it.next()).unwrap_or_default(),
            "--out" => opts.out = it.next().map(PathBuf::from),
            "--list" => {
                for (name, what) in SUITES {
                    println!("{name:<11} {what}");
                }
                return ExitCode::SUCCESS;
            }
            _ => {
                eprint!("unknown argument {a:?}\n{}", usage());
                return ExitCode::from(2);
            }
        }
    }
    let known = |s: &String| SUITES.iter().any(|(n, _)| n == s);
    if let Some(bad) = opts
        .only
        .iter()
        .flatten()
        .chain(&opts.skip)
        .find(|s| !known(s))
    {
        eprint!("unknown suite {bad:?}\n{}", usage());
        return ExitCode::from(2);
    }
    match review(&opts) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("the review could not start: {e}");
            ExitCode::from(2)
        }
    }
}

/// The repository root: the nearest folder above the current one with a
/// Cargo.toml that declares a workspace.
fn repo_root() -> std::io::Result<PathBuf> {
    let start = std::env::current_dir()?;
    start
        .ancestors()
        .find(|d| fs::read_to_string(d.join("Cargo.toml")).is_ok_and(|t| t.contains("[workspace]")))
        .map(Path::to_path_buf)
        .ok_or_else(|| std::io::Error::other("run the review inside the Aurum repository"))
}

/// UTC timestamp, YYYYMMDD-HHMMSS, without a date crate (civil-from-days).
fn utc_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn review(opts: &Options) -> std::io::Result<bool> {
    let started = Instant::now();
    let repo = repo_root()?;
    let name = format!("Aurum_Review_{}", utc_stamp());
    let results = opts
        .out
        .clone()
        .unwrap_or_else(|| repo.join("review-results"));
    let out = results.join(&name);
    let work = tempfile::Builder::new().prefix("aurum-review-").tempdir()?;
    let work_path = work.path().to_path_buf();
    let mut rec = Recorder::new(out.clone(), work_path.clone(), repo.clone(), opts.strict)?;
    vault::register_secrets(&mut rec);
    println!(
        "Aurum review{}  ->  {}",
        if opts.strict { " (strict)" } else { "" },
        rec.sanitize(&out.display().to_string())
    );

    let selected = |s: &str| {
        opts.only.as_ref().is_none_or(|o| o.iter().any(|x| x == s))
            && !opts.skip.iter().any(|x| x == s)
    };
    let all = SUITES.iter().all(|(s, _)| selected(s));
    let mut environment = Vec::new();
    for (suite, what) in SUITES {
        rec.suite = (*suite).to_owned();
        if !selected(suite) {
            rec.record(
                &format!("SUITE-{}", suite.to_uppercase()),
                what,
                &[],
                Status::NotRun,
                "suite left out of this run",
            );
            continue;
        }
        println!("\n== {suite}: {what}");
        let t = Instant::now();
        match *suite {
            "setup" => environment = suites::setup(&mut rec),
            "build" => suites::build(&mut rec),
            "policy" => suites::policy(&mut rec),
            "supply" => suites::supply(&mut rec),
            "vault" => vault::suite(&mut rec),
            "format" => vault::format_vectors(&mut rec),
            "robustness" => vault::robustness(&mut rec),
            "hardware" => vault::discovery(&mut rec),
            "offline" => suites::offline(&mut rec),
            "frontend" => suites::frontend(&mut rec),
            "planned" => suites::planned(&mut rec, suite),
            "audit" => audit(&mut rec, all),
            _ => {}
        }
        rec.measure(
            &format!("Suite {suite}"),
            t.elapsed().as_secs_f64(),
            "s",
            None,
        );
    }

    // The work folder goes away; nothing from it may be left behind.
    rec.suite = "audit".to_owned();
    let closed = work.close();
    rec.expect(
        "AUD-CLEANUP",
        "the work folder (vault files, keys) is removed",
        &[],
        closed.is_ok() && !work_path.exists(),
        "the work folder is still there",
    );

    let elapsed = started.elapsed().as_secs_f64();
    // Scan the reports for secrets and raw paths, then write them with the
    // result of that scan included.
    let draft = reports(&rec, &environment, elapsed);
    output_hygiene(&mut rec, &draft);
    let finals = reports(&rec, &environment, elapsed);
    for (file, text) in &finals {
        fs::write(out.join(file), text)?;
    }
    let archive = results.join(format!("{name}.tar.gz"));
    let archived = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&results)
        .arg(&name)
        .status()
        .is_ok_and(|s| s.success());

    println!("\n{}", summary(&rec, elapsed));
    println!(
        "report: {}",
        rec.sanitize(&out.join("report.md").display().to_string())
    );
    if archived {
        println!("archive: {}", rec.sanitize(&archive.display().to_string()));
    }
    Ok(rec.failed() == 0)
}

fn audit(rec: &mut Recorder, all: bool) {
    negative_control(rec);
    if !all {
        rec.record(
            "AUD-COVERAGE",
            "every feature in docs/review-matrix.md has a check",
            &[],
            Status::NotRun,
            "only a full run can show coverage",
        );
        return;
    }
    let matrix = fs::read_to_string(rec.repo.join("docs/review-matrix.md")).unwrap_or_default();
    let listed: Vec<String> = matrix
        .lines()
        .filter_map(|l| {
            l.strip_prefix("| ")
                .and_then(|r| r.split(" |").next())
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|id| {
            id.contains('-')
                && id
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
        })
        .collect();
    let used: Vec<String> = rec.checks.iter().flat_map(|c| c.features.clone()).collect();
    let uncovered: Vec<&String> = listed.iter().filter(|id| !used.contains(id)).collect();
    let unknown: Vec<&String> = used.iter().filter(|id| !listed.contains(id)).collect();
    rec.expect(
        "AUD-COVERAGE",
        "every feature in docs/review-matrix.md has a check, and every check names a listed feature",
        &[],
        !listed.is_empty() && uncovered.is_empty() && unknown.is_empty(),
        format!("{} features listed; without a check: {uncovered:?}; not in the matrix: {unknown:?}", listed.len()),
    );
}

/// The harness must be able to fail. A scratch recorder is fed a failing
/// expectation, a SKIP under strict mode, a planted secret and a raw path;
/// each must be caught.
fn negative_control(rec: &mut Recorder) {
    let base = rec.work.join("negative-control");
    let caught = Recorder::scratch(&base).map(|mut s| {
        s.expect(
            "NEG-1",
            "an expectation that does not hold",
            &[],
            false,
            "deliberate",
        );
        let fails = s.verdict() == "FAILED" && s.failed() == 1;
        s.record("NEG-2", "a missing tool", &[], Status::Skip, "deliberate");
        let strict_skip = s.failed() == 2;
        let planted = format!("output with {} in it", vault::PASSWORD);
        let secret_found = !secret_hits(rec, &planted).is_empty();
        let raw = format!("{}/x", base.display());
        let path_hidden = !s.sanitize(&raw).contains(&base.display().to_string());
        let run = s.run(
            "cargo",
            &["no-such-subcommand-for-review"],
            &base,
            std::time::Duration::from_secs(60),
        );
        let failing_command = !run.ok();
        [
            fails,
            strict_skip,
            secret_found,
            path_hidden,
            failing_command,
        ]
    });
    match caught {
        Ok(c) => rec.expect(
            "AUD-NEGATIVE",
            "negative control: a failing check, a strict SKIP, a planted secret, a raw path and a failing command are all caught",
            &[],
            c.iter().all(|x| *x),
            format!("fail, strict skip, secret, path, command caught: {c:?}"),
        ),
        Err(e) => rec.record("AUD-NEGATIVE", "negative control", &[], Status::Fail, e.to_string()),
    }
}

/// Every form in which a test secret could leak: as is, hex, and as a
/// Rust byte list.
fn secret_hits(rec: &Recorder, text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let flat = text.replace(' ', "");
    for s in &rec.secrets {
        let hex: String = s.bytes().map(|b| format!("{b:02x}")).collect();
        let list: Vec<String> = s.bytes().map(|b| b.to_string()).collect();
        if text.contains(s.as_str())
            || text.to_lowercase().contains(&hex)
            || flat.contains(&list.join(","))
        {
            hits.push(s.chars().take(8).collect::<String>() + "…");
        }
    }
    hits
}

fn output_hygiene(rec: &mut Recorder, draft: &[(String, String)]) {
    let mut texts: Vec<(String, String)> = draft.to_vec();
    if let Ok(entries) = fs::read_dir(&rec.transcripts) {
        for e in entries.flatten() {
            if let Ok(t) = fs::read_to_string(e.path()) {
                texts.push((
                    format!("transcripts/{}", e.file_name().to_string_lossy()),
                    t,
                ));
            }
        }
    }
    let mut leaks = Vec::new();
    let mut paths = Vec::new();
    let raw: Vec<String> = [&rec.work, &rec.out_dir, &rec.repo]
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    for (name, text) in &texts {
        for h in secret_hits(rec, text) {
            leaks.push(format!("{h} in {name}"));
        }
        let flat_name = name.replace(['/', '\\', '.', ' '], "_");
        if raw.iter().any(|r| {
            text.contains(r.as_str())
                || flat_name.contains(&r.replace(['/', '\\', '.', ' ', ':'], "_"))
        }) {
            paths.push(name.clone());
        }
    }
    rec.expect(
        "AUD-SECRETS",
        "no test password, key file, contents or recovery code in any transcript or report",
        &["SEC-03"],
        leaks.is_empty() && texts.len() > 4,
        format!("{} files scanned; found {leaks:?}", texts.len()),
    );
    rec.expect(
        "AUD-PATHS",
        "no machine-specific path in any transcript or report",
        &[],
        paths.is_empty(),
        format!("raw paths in {paths:?}"),
    );
}

fn summary(rec: &Recorder, elapsed: f64) -> String {
    let mut s = format!("VERDICT: {}\n", rec.verdict());
    for st in [
        Status::Pass,
        Status::Fail,
        Status::Skip,
        Status::NotRun,
        Status::Blocked,
    ] {
        let _ = write!(s, "{}: {}  ", st.label(), rec.count(st));
    }
    let _ = write!(s, "\nchecks: {}  time: {elapsed:.0} s", rec.checks.len());
    if rec.strict && rec.count(Status::Skip) > 0 {
        s.push_str("\nstrict mode: every SKIP counts as a failure");
    }
    s
}

fn reports(rec: &Recorder, env: &[(String, String)], elapsed: f64) -> Vec<(String, String)> {
    let not_done: Vec<_> = rec
        .checks
        .iter()
        .filter(|c| c.status != Status::Pass)
        .collect();

    let mut txt = format!("Aurum review\n{}\n\n", summary(rec, elapsed));
    for (k, v) in env {
        let _ = writeln!(txt, "{k}: {v}");
    }
    let mut suite = "";
    for c in &rec.checks {
        if c.suite != suite {
            suite = &c.suite;
            let _ = writeln!(txt, "\n== {suite}");
        }
        let _ = writeln!(txt, "{:>7}  {:<16} {}", c.status.label(), c.id, c.title);
        if c.status != Status::Pass && !c.detail.is_empty() {
            let _ = writeln!(txt, "                          {}", c.detail);
        }
    }

    let mut m = format!("# Aurum review\n\n**{}**\n\n", rec.verdict());
    m.push_str("| Status | Count |\n|---|---|\n");
    for st in [
        Status::Pass,
        Status::Fail,
        Status::Skip,
        Status::NotRun,
        Status::Blocked,
    ] {
        let _ = writeln!(m, "| {} | {} |", st.label(), rec.count(st));
    }
    let _ = writeln!(
        m,
        "\nStrict mode: {}. Time: {elapsed:.0} s.\n\n## Environment\n\n| | |\n|---|---|",
        rec.strict
    );
    for (k, v) in env {
        let _ = writeln!(m, "| {} | `{}` |", md(k), md(v));
    }
    m.push_str("\n## Not passed\n\nEvery check below is a gap in this run, whatever its status.\n\n| Status | Check | Detail |\n|---|---|---|\n");
    for c in &not_done {
        let _ = writeln!(
            m,
            "| {} | {} {} | {} |",
            c.status.label(),
            c.id,
            md(&c.title),
            md(&c.detail)
        );
    }
    m.push_str("\n## Every check\n\n| # | Suite | Status | Check | Features | Evidence |\n|---|---|---|---|---|---|\n");
    for c in &rec.checks {
        let ev: Vec<String> = c
            .evidence
            .iter()
            .map(|e| format!("[{e}](transcripts/{e})"))
            .collect();
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} {} | {} | {} |",
            c.n,
            c.suite,
            c.status.label(),
            c.id,
            md(&c.title),
            c.features.join(" "),
            ev.join(" ")
        );
    }
    m.push_str("\n## Measurements\n\n| Measure | Value | Limit |\n|---|---|---|\n");
    for x in &rec.measures {
        let limit = x
            .limit
            .as_ref()
            .map(|(l, why)| format!("{l} ({why})"))
            .unwrap_or_else(|| "none set".to_owned());
        let _ = writeln!(
            m,
            "| {} | {:.2} {} | {} |",
            md(&x.label),
            x.value,
            x.unit,
            md(&limit)
        );
    }

    let mut j = format!(
        "{{\n  \"verdict\": {},\n  \"strict\": {},\n  \"elapsed_seconds\": {elapsed:.1},\n  \"counts\": {{",
        json(rec.verdict()),
        rec.strict
    );
    let counts: Vec<String> = [
        Status::Pass,
        Status::Fail,
        Status::Skip,
        Status::NotRun,
        Status::Blocked,
    ]
    .iter()
    .map(|s| format!("{}: {}", json(s.label()), rec.count(*s)))
    .collect();
    let _ = write!(j, "{}}},\n  \"checks\": [\n", counts.join(", "));
    let checks: Vec<String> = rec
        .checks
        .iter()
        .map(|c| {
            let feats: Vec<String> = c.features.iter().map(|f| json(f)).collect();
            let ev: Vec<String> = c.evidence.iter().map(|f| json(f)).collect();
            format!(
                "    {{\"n\": {}, \"suite\": {}, \"id\": {}, \"title\": {}, \"status\": {}, \"features\": [{}], \"detail\": {}, \"evidence\": [{}]}}",
                c.n,
                json(&c.suite),
                json(&c.id),
                json(&c.title),
                json(c.status.label()),
                feats.join(", "),
                json(&c.detail),
                ev.join(", ")
            )
        })
        .collect();
    let _ = write!(j, "{}\n  ],\n  \"measures\": [\n", checks.join(",\n"));
    let measures: Vec<String> = rec
        .measures
        .iter()
        .map(|x| {
            format!(
                "    {{\"label\": {}, \"value\": {}, \"unit\": {}}}",
                json(&x.label),
                x.value,
                json(&x.unit)
            )
        })
        .collect();
    let _ = write!(j, "{}\n  ]\n}}\n", measures.join(",\n"));

    let envj: Vec<String> = env
        .iter()
        .map(|(k, v)| format!("  {}: {}", json(k), json(v)))
        .collect();
    let envj = format!("{{\n{}\n}}\n", envj.join(",\n"));

    let manual = "# Manual checks for this change\n\n\
        The review cannot press a security key or look at a screen. Before\n\
        merging a change to the hardware code, run the matching steps in\n\
        docs/hardware-testing.md with real keys and note the result in the\n\
        pull request:\n\n\
        - FIDO2 hmac-secret: steps 1 to 12 (Linux and Windows)\n\
        - YubiKey HMAC-SHA1: steps 1 to 7\n\n\
        Once the apps exist, their screens and prompts join this list.\n"
        .to_owned();

    vec![
        ("report.txt".to_owned(), rec.sanitize(&txt)),
        ("report.md".to_owned(), rec.sanitize(&m)),
        ("report.json".to_owned(), rec.sanitize(&j)),
        ("environment.json".to_owned(), rec.sanitize(&envj)),
        ("manual-checks.md".to_owned(), manual),
    ]
}
