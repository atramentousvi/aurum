// SPDX-License-Identifier: GPL-3.0-only

//! Bookkeeping for a review run: checks and their statuses, transcripts of
//! every process the review starts, path and secret hygiene, and reports.
//!
//! Status rules (docs/review.md explains each):
//! - PASS and FAIL: the check ran, and its expectation held or did not.
//! - SKIP: the check could run here, but a tool it needs is missing. Never a
//!   pass; in strict mode it fails the review.
//! - NOT RUN: the check does not apply here (a Windows check on Linux, or a
//!   suite left out). Never a pass.
//! - BLOCKED: the feature is not built yet. Listed so the gap stays visible.
//!
//! There are no retries. A check that only passes on a second try is a
//! finding, not a pass.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Pass,
    Fail,
    Skip,
    NotRun,
    Blocked,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
            Self::NotRun => "NOT RUN",
            Self::Blocked => "BLOCKED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub n: usize,
    pub suite: String,
    pub id: String,
    pub title: String,
    /// Feature IDs from docs/review-matrix.md.
    pub features: Vec<String>,
    pub status: Status,
    pub detail: String,
    /// Transcript file names.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Measure {
    pub label: String,
    pub value: f64,
    pub unit: String,
    /// A limit only where a document sets one, with that document.
    pub limit: Option<(f64, String)>,
}

/// The result of one process the review started.
#[derive(Debug, Clone)]
pub struct Run {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
    pub timed_out: bool,
    pub transcript: String,
}

impl Run {
    pub fn ok(&self) -> bool {
        !self.timed_out && self.code == Some(0)
    }

    pub fn both(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    /// The last few non-empty lines of output, for a check's detail.
    pub fn tail(&self, lines: usize) -> String {
        let all = self.both();
        let kept: Vec<&str> = all.lines().filter(|l| !l.trim().is_empty()).collect();
        let start = kept.len().saturating_sub(lines);
        kept.get(start..).unwrap_or_default().join(" | ")
    }

    pub fn why_failed(&self) -> String {
        if self.timed_out {
            return format!(
                "timed out after {:.0} s and was killed",
                self.elapsed.as_secs_f64()
            );
        }
        match self.code {
            Some(c) => format!("exit code {c}: {}", self.tail(6)),
            None => format!("ended by a signal: {}", self.tail(6)),
        }
    }
}

pub struct Recorder {
    pub out_dir: PathBuf,
    pub transcripts: PathBuf,
    pub work: PathBuf,
    pub repo: PathBuf,
    pub strict: bool,
    pub quiet: bool,
    pub checks: Vec<Check>,
    pub measures: Vec<Measure>,
    pub suite: String,
    /// Strings that must never appear in any output: the review's test
    /// passwords, contents and recovery codes.
    pub secrets: BTreeSet<String>,
    transcript_count: usize,
    replacements: Vec<(String, String)>,
}

impl Recorder {
    pub fn new(
        out_dir: PathBuf,
        work: PathBuf,
        repo: PathBuf,
        strict: bool,
    ) -> std::io::Result<Self> {
        let transcripts = out_dir.join("transcripts");
        fs::create_dir_all(&transcripts)?;
        let mut replacements = Vec::new();
        let mut add = |p: &Path, label: &str| {
            let s = p.to_string_lossy().into_owned();
            if s.len() > 1 {
                replacements.push((s.replace('\\', "/"), label.to_owned()));
                replacements.push((s.clone(), label.to_owned()));
                replacements.push((format!("\\\\?\\{s}"), label.to_owned()));
            }
        };
        add(&work, "<work>");
        add(&out_dir, "<out>");
        add(&repo, "<repo>");
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            add(Path::new(&home), "<home>");
        }
        // Longest first, so a path inside another gets its own label.
        replacements.sort_by_key(|a| (std::cmp::Reverse(a.0.len()), a.0.clone()));
        replacements.dedup();
        Ok(Self {
            out_dir,
            transcripts,
            work,
            repo,
            strict,
            quiet: false,
            checks: Vec::new(),
            measures: Vec::new(),
            suite: String::new(),
            secrets: BTreeSet::new(),
            transcript_count: 0,
            replacements,
        })
    }

    /// A recorder that writes nothing and prints nothing: the negative
    /// control uses it to watch the harness fail on purpose.
    pub fn scratch(base: &Path) -> std::io::Result<Self> {
        let mut r = Self::new(
            base.join("scratch-out"),
            base.join("scratch-work"),
            base.to_path_buf(),
            true,
        )?;
        r.quiet = true;
        Ok(r)
    }

    pub fn sanitize(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for (from, to) in &self.replacements {
            out = out.replace(from.as_str(), to);
        }
        out
    }

    pub fn record(
        &mut self,
        id: &str,
        title: &str,
        features: &[&str],
        status: Status,
        detail: impl Into<String>,
    ) {
        self.record_with(id, title, features, status, detail, Vec::new());
    }

    pub fn record_with(
        &mut self,
        id: &str,
        title: &str,
        features: &[&str],
        status: Status,
        detail: impl Into<String>,
        evidence: Vec<String>,
    ) {
        let detail = self.sanitize(&detail.into());
        let check = Check {
            n: self.checks.len() + 1,
            suite: self.suite.clone(),
            id: id.to_owned(),
            title: title.to_owned(),
            features: features.iter().map(|f| (*f).to_owned()).collect(),
            status,
            detail,
            evidence,
        };
        if !self.quiet {
            let mut line = format!(
                "{:>7}  {:<12} {}",
                check.status.label(),
                check.id,
                check.title
            );
            if check.status != Status::Pass && !check.detail.is_empty() {
                let _ = write!(line, "\n                      {}", check.detail);
            }
            println!("{line}");
        }
        self.checks.push(check);
    }

    /// PASS if `ok`, else FAIL with `why`.
    pub fn expect(
        &mut self,
        id: &str,
        title: &str,
        features: &[&str],
        ok: bool,
        why: impl Into<String>,
    ) {
        let (status, detail) = if ok {
            (Status::Pass, String::new())
        } else {
            (Status::Fail, why.into())
        };
        self.record(id, title, features, status, detail);
    }

    pub fn measure(&mut self, label: &str, value: f64, unit: &str, limit: Option<(f64, &str)>) {
        self.measures.push(Measure {
            label: label.to_owned(),
            value,
            unit: unit.to_owned(),
            limit: limit.map(|(l, s)| (l, s.to_owned())),
        });
    }

    /// Runs a program, with a timeout, and saves a transcript: the command,
    /// folder, exit code, duration, standard output and standard error.
    pub fn run(&mut self, program: &str, args: &[&str], dir: &Path, timeout: Duration) -> Run {
        self.run_env(program, args, dir, timeout, &[])
    }

    pub fn run_env(
        &mut self,
        program: &str,
        args: &[&str],
        dir: &Path,
        timeout: Duration,
        env: &[(&str, &str)],
    ) -> Run {
        let start = Instant::now();
        let mut command = Command::new(resolve(program));
        command
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            command.env(k, v);
        }
        let (code, stdout, stderr, timed_out) = match command.spawn() {
            Err(e) => (
                None,
                String::new(),
                format!("could not start {program}: {e}"),
                false,
            ),
            Ok(mut child) => {
                let out = child.stdout.take().map(drain);
                let err = child.stderr.take().map(drain);
                let mut timed_out = false;
                let status = loop {
                    match child.try_wait() {
                        Ok(Some(s)) => break Some(s),
                        Ok(None) if start.elapsed() > timeout => {
                            timed_out = true;
                            let _ = child.kill();
                            break child.wait().ok();
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                        Err(_) => break None,
                    }
                };
                let stdout = out.and_then(|h| h.join().ok()).unwrap_or_default();
                let stderr = err.and_then(|h| h.join().ok()).unwrap_or_default();
                (status.and_then(|s| s.code()), stdout, stderr, timed_out)
            }
        };
        let elapsed = start.elapsed();
        self.transcript_count += 1;
        let shown: Vec<String> = args.iter().map(|a| self.sanitize(a)).collect();
        let shown: Vec<&str> = shown.iter().map(String::as_str).collect();
        let name = format!(
            "{:03}-{}.txt",
            self.transcript_count,
            slug(&self.sanitize(program), &shown)
        );
        let text = format!(
            "command: {program} {}\nfolder: {}\nexit code: {}\nduration: {:.2} s\ntimed out: {timed_out}\n\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n",
            args.join(" "),
            dir.display(),
            code.map_or_else(|| "none".to_owned(), |c| c.to_string()),
            elapsed.as_secs_f64(),
        );
        let _ = fs::write(self.transcripts.join(&name), self.sanitize(&text));
        Run {
            code,
            stdout,
            stderr,
            elapsed,
            timed_out,
            transcript: name,
        }
    }

    /// Whether a program can be started at all.
    pub fn have(&self, program: &str, version_arg: &str) -> bool {
        Command::new(program)
            .arg(version_arg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    pub fn count(&self, status: Status) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }

    /// In strict mode a SKIP fails the review.
    pub fn failed(&self) -> usize {
        self.count(Status::Fail)
            + if self.strict {
                self.count(Status::Skip)
            } else {
                0
            }
    }

    pub fn verdict(&self) -> &'static str {
        if self.failed() > 0 {
            "FAILED"
        } else if self.count(Status::Pass) == self.checks.len() {
            "PASSED"
        } else {
            "PASSED WHAT RAN; REVIEW NOT COMPLETE"
        }
    }
}

/// On Windows, `bash` must be Git's, not the WSL launcher in System32,
/// which the standard library searches before PATH. Elsewhere, and for
/// other programs, the name is used as given.
fn resolve(program: &str) -> PathBuf {
    if cfg!(windows) && program == "bash" {
        let system = std::env::var_os("SystemRoot").map(PathBuf::from);
        let found = std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .filter(|d| system.as_ref().is_none_or(|s| !d.starts_with(s)))
                .filter(|d| !d.to_string_lossy().contains("WindowsApps"))
                .map(|d| d.join("bash.exe"))
                .find(|p| p.is_file())
        });
        if let Some(p) = found {
            return p;
        }
    }
    PathBuf::from(program)
}

fn drain<R: Read + Send + 'static>(mut r: R) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = r.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    })
}

fn slug(program: &str, args: &[&str]) -> String {
    let base = Path::new(program)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut s = base;
    for a in args.iter().take(3) {
        s.push('-');
        s.push_str(a);
    }
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect()
}

/// Escapes a string for JSON.
pub fn json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapes text for Markdown table cells.
pub fn md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn json_escapes_controls() {
        assert_eq!(json("a\"b\\\n\u{1}"), "\"a\\\"b\\\\\\n\\u0001\"");
    }

    #[test]
    fn paths_are_replaced_longest_first() {
        let base = tempfile::tempdir().unwrap();
        let repo = base.path().join("repo");
        let r = Recorder::new(
            base.path().join("out"),
            repo.join("work"),
            repo.clone(),
            false,
        )
        .unwrap();
        let text = format!(
            "{} and {}",
            repo.join("work").join("x").display(),
            repo.display()
        );
        assert_eq!(
            r.sanitize(&text),
            format!("<work>{}x and <repo>", std::path::MAIN_SEPARATOR)
        );
    }

    #[test]
    fn strict_mode_fails_skips() {
        let base = tempfile::tempdir().unwrap();
        let mut r = Recorder::scratch(base.path()).unwrap();
        r.record("X", "x", &[], Status::Skip, "tool missing");
        assert_eq!(r.failed(), 1);
        assert_eq!(r.verdict(), "FAILED");
        r.strict = false;
        assert_eq!(r.verdict(), "PASSED WHAT RAN; REVIEW NOT COMPLETE");
    }
}
