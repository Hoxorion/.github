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

mod cvss;

const KINDS: [&str; 4] = ["vulnerability", "unsound", "unmaintained", "notice"];
const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
const CATEGORIES: [&str; 10] = [
    "authority-bypass",
    "code-execution",
    "crypto-failure",
    "denial-of-service",
    "file-disclosure",
    "format-injection",
    "memory-corruption",
    "memory-exposure",
    "privilege-escalation",
    "thread-safety",
];
const PLATFORMS: [&str; 3] = ["windows-x86", "linux-x86", "linux-x64"];
/// The parts of a package, by the folder they install into.
const PARTS: [&str; 6] = [
    "plugins",
    "gamemodes",
    "filterscripts",
    "npcs",
    "includes",
    "scriptfiles",
];
const MAX_LINKS: usize = 8;
const MAX_TAGS: usize = 8;
const MAX_FUNCTIONS: usize = 32;
const ADVISORY_URL: &str = "https://hoxorion.org/advisories/";
/// The id of an advisory a pull request adds, until the registry gives it a code.
const PLACEHOLDER: &str = "HXN-0000-0000";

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
    #[serde(default)]
    cvss: Option<String>,
    title: String,
    description: String,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    related: Vec<String>,
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    parts: Vec<String>,
    #[serde(default)]
    functions: Vec<String>,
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
        // A new advisory in a pull request carries the placeholder until the registry gives it
        // a code, as RustSec's do; several new ones may share it.
        let new = a.id == PLACEHOLDER;
        if !new && !seen.insert(a.id.as_str()) {
            errors.push(at("the id appears twice".into()));
        }
        if new && a.withdrawn.is_some() {
            errors.push(at("a new advisory cannot be withdrawn".into()));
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
        if let Some(vector) = &a.cvss {
            match cvss::score(vector) {
                None => errors.push(at(format!("`{vector}` is not a CVSS 3.1 base vector"))),
                Some(_) if a.kind != "vulnerability" => {
                    errors.push(at("only a vulnerability has a CVSS vector".into()));
                }
                Some(s) if a.severity.as_deref() != Some(cvss::severity(s)) => {
                    errors.push(at(format!(
                        "the CVSS score {s:.1} is {}, not {}",
                        cvss::severity(s),
                        a.severity.as_deref().unwrap_or("absent")
                    )));
                }
                Some(_) => {}
            }
        }
        errors.extend(
            list_errors(
                &a.categories,
                MAX_TAGS,
                |c| CATEGORIES.contains(&c),
                "category",
            )
            .into_iter()
            .chain(list_errors(
                &a.platforms,
                PLATFORMS.len() - 1,
                |p| PLATFORMS.contains(&p),
                "platform",
            ))
            .chain(list_errors(&a.keywords, MAX_TAGS, valid_keyword, "keyword"))
            .chain(list_errors(
                &a.parts,
                PARTS.len(),
                |p| PARTS.contains(&p),
                "part",
            ))
            .chain(list_errors(
                &a.aliases,
                MAX_TAGS,
                valid_alias,
                "CVE, GHSA or RUSTSEC id",
            ))
            .chain(list_errors(
                &a.related,
                MAX_TAGS,
                valid_id,
                "related advisory id",
            ))
            .chain(list_errors(
                &a.functions,
                MAX_FUNCTIONS,
                valid_function,
                "function name",
            ))
            .map(at),
        );
        if a.related.contains(&a.id) {
            errors.push(at("an advisory is not related to itself".into()));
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

/// What is wrong with a list: items that fail `valid`, repeats, more than `max`.
fn list_errors(
    items: &[String],
    max: usize,
    valid: impl Fn(&str) -> bool,
    what: &str,
) -> Vec<String> {
    let mut errors: Vec<String> = items
        .iter()
        .filter(|i| !valid(i))
        .map(|i| format!("`{i}` is not a {what}"))
        .collect();
    let mut seen = HashSet::new();
    if items.iter().any(|i| !seen.insert(i)) {
        errors.push(format!("a {what} appears twice"));
    }
    if items.len() > max {
        errors.push(format!("more than {max} of {what}"));
    }
    errors
}

/// Lowercase letters, digits and hyphens, up to 32, not starting with a hyphen.
fn valid_keyword(k: &str) -> bool {
    (1..=32).contains(&k.len())
        && !k.starts_with('-')
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The id the same problem has elsewhere: `CVE-YYYY-N…` (4 digits or more), a GitHub
/// `GHSA-xxxx-xxxx-xxxx` or `RUSTSEC-YYYY-NNNN`.
fn valid_alias(a: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = a.strip_prefix("CVE-") {
        return rest
            .split_once('-')
            .is_some_and(|(y, n)| y.len() == 4 && digits(y) && n.len() >= 4 && digits(n));
    }
    if let Some(rest) = a.strip_prefix("RUSTSEC-") {
        return rest
            .split_once('-')
            .is_some_and(|(y, n)| y.len() == 4 && digits(y) && n.len() == 4 && digits(n));
    }
    if let Some(rest) = a.strip_prefix("GHSA-") {
        let parts: Vec<&str> = rest.split('-').collect();
        return parts.len() == 3
            && parts
                .iter()
                .all(|p| p.len() == 4 && p.bytes().all(|b| b"23456789cfghjmpqrvwx".contains(&b)));
    }
    false
}

/// A native or function: a letter, `_` or `@`, then letters, digits, `_`, `@`, `.` and `:`.
fn valid_function(f: &str) -> bool {
    let mut bytes = f.bytes();
    (1..=64).contains(&f.len())
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'@')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"_@.:".contains(&b))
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

    /// The shared contracts: `contracts/` of this repository (or HXN_CONTRACTS).
    fn contracts() -> PathBuf {
        let root = std::env::var_os("HXN_CONTRACTS").map_or_else(
            || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts"),
            PathBuf::from,
        );
        assert!(
            root.is_dir(),
            "the shared contracts are not at {}",
            root.display()
        );
        root
    }

    /// The files under `dir`, each with its path relative to `dir`.
    fn files_under(dir: &Path) -> Vec<(String, String)> {
        let mut paths = Vec::new();
        collect(dir, &mut paths);
        paths.sort();
        paths
            .iter()
            .map(|p| {
                let relative = p
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                (relative, std::fs::read_to_string(p).unwrap())
            })
            .collect()
    }

    #[test]
    fn every_valid_contract_passes() {
        let files = files_under(&contracts().join("advisory/valid"));
        assert!(files.len() >= 3, "too few samples: {files:?}");
        for (path, text) in files {
            assert_eq!(check(&path, &text), Vec::<String>::new(), "{path}");
        }
    }

    /// Each folder under `advisory/invalid` is one case: a file whose first line is
    /// `# expect: <part of the error>`.
    #[test]
    fn every_invalid_contract_fails_as_expected() {
        let root = contracts().join("advisory/invalid");
        let mut cases = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect::<Vec<_>>();
        cases.sort();
        assert!(cases.len() >= 8, "too few cases");
        for case in cases {
            let files = files_under(&case);
            assert_eq!(files.len(), 1, "{}: one file per case", case.display());
            let (path, text) = &files[0];
            let expect = text
                .lines()
                .next()
                .and_then(|l| l.strip_prefix("# expect: "))
                .unwrap_or_else(|| panic!("{}: no `# expect:` line", case.display()));
            let errors = check(path, text);
            assert!(
                errors.iter().any(|e| e.contains(expect)),
                "{}: expected an error with `{expect}`, got {errors:?}",
                case.display()
            );
        }
    }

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

    const FULL: &str = r#"package = "streamer"

[[advisories]]
id = "HXN-2026-0002"
package = "streamer"
kind = "vulnerability"
severity = "critical"
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
title = "Overflow"
description = "A long name overflows."
categories = [ "memory-corruption" ]
keywords = [ "names" ]
aliases = [ "CVE-2026-12345", "GHSA-2c4f-6h8j-9mpq" ]
related = [ "HXN-2026-0001" ]
platforms = [ "linux-x64" ]
functions = [ "SetPlayerName", "hoxorion::net::read" ]
patched = [ "^1.2.4" ]
published = "2026-12-27"
url = "https://hoxorion.org/advisories/HXN-2026-0002"
"#;

    #[test]
    fn every_optional_field_passes() {
        assert_eq!(check("st/re/streamer.toml", FULL), Vec::<String>::new());
    }

    #[test]
    fn the_cvss_score_must_agree_with_the_severity() {
        let text = FULL.replace("severity = \"critical\"", "severity = \"low\"");
        let errors = check("st/re/streamer.toml", &text);
        assert!(errors[0].contains("is critical, not low"), "{errors:?}");
        let text = FULL.replace("A:H\"", "A:X\"");
        assert!(check("st/re/streamer.toml", &text)[0].contains("not a CVSS 3.1 base vector"));
    }

    #[test]
    fn bad_list_items_fail() {
        let text = FULL
            .replace("\"memory-corruption\"", "\"cheating\"")
            .replace("\"linux-x64\"", "\"any\"")
            .replace("\"CVE-2026-12345\"", "\"CVE-26-1\"")
            .replace("\"HXN-2026-0001\"", "\"HXN-2026-0002\"")
            .replace("\"names\"", "\"two words\"")
            .replace("\"SetPlayerName\"", "\"Set Player\"");
        let errors = check("st/re/streamer.toml", &text);
        // the related id is malformed-free but points at itself: one error for each change.
        assert_eq!(errors.len(), 6, "{errors:?}");
        let every = FULL.replace(
            "[ \"linux-x64\" ]",
            "[ \"windows-x86\", \"linux-x86\", \"linux-x64\" ]",
        );
        assert!(check("st/re/streamer.toml", &every)[0].contains("more than 2"));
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
