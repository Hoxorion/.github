// SPDX-License-Identifier: MPL-2.0
// Copyright © 2026 NullSablex and the Hoxorion contributors

//! Checks the advisory database (Hoxorion/advisory-db) the way the registry and `hxn audit`
//! read it, so a pull request that would break either is refused before it is merged.
//!
//! Every `.toml` file outside dot-folders is one package's file, at the package's index path:
//! its name, its advisories and, optionally, the automatic unmaintained mark. Unknown keys are
//! errors, so a misspelt key is not silently ignored. Errors are printed as GitHub annotations.
//!
//! Usage: `hoxorion-advisory-check [folder]` (the current folder by default).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Deserialize;

const KINDS: [&str; 4] = ["vulnerability", "unsound", "unmaintained", "notice"];
const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
const MAX_LINKS: usize = 8;
const ADVISORY_URL: &str = "https://hoxorion.org/advisories/";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    package: String,
    #[serde(default)]
    advisories: Vec<Advisory>,
    #[serde(default)]
    unmaintained: Option<Unmaintained>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Advisory {
    id: String,
    package: String,
    kind: String,
    #[serde(default)]
    severity: Option<String>,
    title: String,
    description: String,
    #[serde(default)]
    patched: Vec<String>,
    #[serde(default)]
    unaffected: Vec<String>,
    #[serde(default)]
    links: Vec<String>,
    published: String,
    #[serde(default)]
    withdrawn: Option<String>,
    url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unmaintained {
    since: String,
    automatic: bool,
}

fn main() -> ExitCode {
    let root = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| ".".into()));
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    let mut failed = 0;
    for path in &files {
        let relative = path.strip_prefix(&root).unwrap_or(path);
        let relative = relative.to_string_lossy().replace('\\', "/");
        let errors = match std::fs::read_to_string(path) {
            Ok(text) => check(&relative, &text),
            Err(e) => vec![format!("cannot be read: {e}")],
        };
        for error in &errors {
            println!("::error file={relative}::{error}");
        }
        if !errors.is_empty() {
            failed += 1;
        }
    }
    println!("{} file(s) checked, {failed} with errors", files.len());
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Every `.toml` under `dir`, skipping dot-folders (`.git`, `.github`).
fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let hidden = entry.file_name().to_string_lossy().starts_with('.');
        if path.is_dir() {
            if !hidden {
                collect(&path, out);
            }
        } else if !hidden && path.extension().is_some_and(|e| e == "toml") {
            out.push(path);
        }
    }
}

/// What is wrong with the file at `relative` (forward slashes) holding `text`.
fn check(relative: &str, text: &str) -> Vec<String> {
    let file: File = match toml::from_str(text) {
        Ok(f) => f,
        Err(e) => return vec![format!("not a valid advisory file: {}", e.message())],
    };
    let mut errors = Vec::new();
    if !valid_name(&file.package) {
        errors.push(format!("`{}` is not a package name", file.package));
    } else {
        let expected = format!("{}.toml", index_path(&file.package));
        if relative != expected {
            errors.push(format!(
                "the file of `{}` belongs at {expected}",
                file.package
            ));
        }
    }
    if file.advisories.is_empty() && file.unmaintained.is_none() {
        errors.push("the file says nothing: no advisory and no unmaintained mark".into());
    }
    if let Some(u) = &file.unmaintained {
        if !valid_date(&u.since) {
            errors.push(format!(
                "unmaintained.since `{}` is not a date (YYYY-MM-DD)",
                u.since
            ));
        }
        let _ = u.automatic;
    }
    let mut seen = HashSet::new();
    for a in &file.advisories {
        let at = |m: String| format!("{}: {m}", a.id);
        if !valid_id(&a.id) {
            errors.push(format!("`{}` is not an advisory id (HXN-YYYY-NNNN)", a.id));
        }
        if !seen.insert(a.id.as_str()) {
            errors.push(at("the id appears twice".into()));
        }
        if a.package != file.package {
            errors.push(at(format!(
                "package `{}` is not the file's `{}`",
                a.package, file.package
            )));
        }
        if !KINDS.contains(&a.kind.as_str()) {
            errors.push(at(format!("kind `{}` is not one of {KINDS:?}", a.kind)));
        }
        match &a.severity {
            Some(s) if !SEVERITIES.contains(&s.as_str()) => {
                errors.push(at(format!("severity `{s}` is not one of {SEVERITIES:?}")));
            }
            None if a.kind == "vulnerability" => {
                errors.push(at("a vulnerability needs a severity".into()));
            }
            _ => {}
        }
        if a.title.trim().is_empty() || a.title.chars().count() > 200 {
            errors.push(at("the title is empty or longer than 200 characters".into()));
        }
        if a.description.trim().is_empty() {
            errors.push(at("the description is empty".into()));
        }
        for req in a.patched.iter().chain(&a.unaffected) {
            if !valid_requirement(req) {
                errors.push(at(format!("`{req}` is not a version requirement")));
            }
        }
        if a.links.len() > MAX_LINKS {
            errors.push(at(format!("more than {MAX_LINKS} links")));
        }
        for link in &a.links {
            if !link.starts_with("https://") || link.chars().any(char::is_whitespace) {
                errors.push(at(format!("link `{link}` is not an https address")));
            }
        }
        if !valid_date(&a.published) {
            errors.push(at(format!(
                "published `{}` is not a date (YYYY-MM-DD)",
                a.published
            )));
        }
        if let Some(w) = &a.withdrawn {
            if !valid_date(w) {
                errors.push(at(format!("withdrawn `{w}` is not a date (YYYY-MM-DD)")));
            } else if w.as_str() < a.published.as_str() {
                errors.push(at("withdrawn before it was published".into()));
            }
        }
        if a.url != format!("{ADVISORY_URL}{}", a.id) {
            errors.push(at(format!("url must be {ADVISORY_URL}{}", a.id)));
        }
    }
    errors
}

/// The registry's names: `name` or `handle/name`.
fn valid_name(name: &str) -> bool {
    let part = |s: &str, max: usize, underscore: bool| {
        let mut chars = s.chars();
        chars.next().is_some_and(|c| c.is_ascii_lowercase())
            && (2..=max).contains(&s.len())
            && chars.all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || (underscore && c == '_')
            })
    };
    match name.split_once('/') {
        Some((handle, own)) => part(handle, 24, false) && part(own, 40, true),
        None => part(name, 40, true),
    }
}

/// Where a package's file is: the registry's index layout.
fn index_path(name: &str) -> String {
    if let Some((handle, own)) = name.split_once('/') {
        return format!("@{handle}/{own}");
    }
    match name.len() {
        1 | 2 => format!("{}/{name}", name.len()),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 13
        && id.starts_with("HXN-")
        && b[4..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'-'
        && b[9..].iter().all(u8::is_ascii_digit)
}

fn valid_date(d: &str) -> bool {
    let b = d.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| d[r].parse::<u32>().ok();
    matches!((num(0..4), num(5..7), num(8..10)), (Some(_), Some(m), Some(day)) if (1..=12).contains(&m) && (1..=31).contains(&day))
}

/// Comparators joined by `,`, as `hxn audit` reads them: `=`, `>=`, `<=`, `>`, `<`, `~`, `^`
/// or bare, then a version of one to three numbers with an optional pre-release.
fn valid_requirement(req: &str) -> bool {
    !req.trim().is_empty()
        && req.split(',').all(|c| {
            let c = c.trim();
            let v = [">=", "<=", "=", ">", "<", "~", "^"]
                .iter()
                .find_map(|op| c.strip_prefix(op))
                .unwrap_or(c)
                .trim();
            let (core, pre) = v.split_once('-').unwrap_or((v, ""));
            let parts: Vec<&str> = core.split('.').collect();
            (1..=3).contains(&parts.len())
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                && pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"package = "streamer"

[[advisories]]
id = "HXN-2026-0001"
package = "streamer"
kind = "vulnerability"
severity = "high"
title = "Remote crash"
description = "A long packet crashes the server."
patched = [ ">=1.2.4" ]
unaffected = [ "<1.0.0" ]
links = [ "https://example.org/report" ]
published = "2026-12-26"
url = "https://hoxorion.org/advisories/HXN-2026-0001"
"#;

    #[test]
    fn the_registry_file_passes() {
        assert_eq!(check("st/re/streamer.toml", GOOD), Vec::<String>::new());
    }

    #[test]
    fn a_file_in_the_wrong_place_fails() {
        assert!(check("streamer.toml", GOOD)[0].contains("st/re/streamer.toml"));
    }

    #[test]
    fn unknown_keys_and_bad_values_fail() {
        let typo = GOOD.replace("severity = \"high\"", "severty = \"high\"");
        assert!(check("st/re/streamer.toml", &typo)[0].contains("not a valid advisory file"));
        let bad = GOOD
            .replace("\"high\"", "\"huge\"")
            .replace(">=1.2.4", "latest")
            .replace("https://example.org/report", "http://x");
        let errors = check("st/re/streamer.toml", &bad);
        assert_eq!(errors.len(), 3, "{errors:?}");
    }

    #[test]
    fn the_unmaintained_mark_alone_is_a_file() {
        let text =
            "package = \"old\"\n\n[unmaintained]\nsince = \"2024-03-13\"\nautomatic = true\n";
        assert_eq!(check("3/o/old.toml", text), Vec::<String>::new());
        assert!(!check("3/o/old.toml", "package = \"old\"\n").is_empty());
    }

    #[test]
    fn owned_names_live_under_their_handle() {
        let text = GOOD.replace("\"streamer\"", "\"acme/streamer\"");
        assert_eq!(check("@acme/streamer.toml", &text), Vec::<String>::new());
    }

    #[test]
    fn requirements_read_as_hxn_reads_them() {
        for ok in ["^1.2", ">=1.0.0, <2.0.0", "=2.0.0-beta.1", "~1", "1.2.3"] {
            assert!(valid_requirement(ok), "{ok}");
        }
        for bad in ["", "latest", ">=", "1.2.3.4", "1..2"] {
            assert!(!valid_requirement(bad), "{bad}");
        }
    }
}
