// SPDX-License-Identifier: MPL-2.0
// Copyright © 2026 NullSablex and the Hoxorion contributors

//! The Hoxorion logo under its own terms, wherever a repository carries it: each logo's SVG
//! opens with the logo's SPDX identifier and NullSablex's copyright, the terms sit in
//! `LICENSES/LicenseRef-Hoxorion-Logo.txt`, and the README has a `## Logo` section saying
//! so. Run from a tree's root; a tree without any of the given logos is left alone, and
//! what is already right is left alone, so it can run over every commit of a history (from
//! a filter-branch tree filter) and the logo carries its terms from the commit it arrived in.
//!
//! ```text
//! hoxorion-contract logo --terms <LicenseRef-Hoxorion-Logo.txt> --list "<files, as the README names them>"
//!     [--then "<paragraph kept after the section>"] <logo.svg>...
//! ```

use std::fs;
use std::path::Path;

use crate::{Result, flag};

pub const LICENSE: &str = "LicenseRef-Hoxorion-Logo";
pub const OWNER: &str = "NullSablex";
const TERMS_PATH: &str = "LICENSES/LicenseRef-Hoxorion-Logo.txt";

pub fn run(args: &[String]) -> Result<()> {
    let terms = fs::read(flag(args, "--terms")?).map_err(|error| format!("--terms: {error}"))?;
    let list = flag(args, "--list")?;
    let then = flag(args, "--then").ok();
    let logos = positional(args);
    if logos.is_empty() {
        return Err("name at least one logo".to_owned());
    }
    let present: Vec<&str> = logos.into_iter().filter(|logo| Path::new(logo).is_file()).collect();
    if present.is_empty() {
        return Ok(()); // a commit from before the logo arrived
    }
    for logo in present {
        let text = fs::read_to_string(logo).map_err(|error| format!("{logo}: {error}"))?;
        let fixed = with_header(&text);
        if fixed != text {
            fs::write(logo, fixed).map_err(|error| format!("{logo}: {error}"))?;
        }
    }
    fs::create_dir_all("LICENSES").map_err(|error| format!("LICENSES: {error}"))?;
    if fs::read(TERMS_PATH).ok().as_deref() != Some(&terms[..]) {
        fs::write(TERMS_PATH, &terms).map_err(|error| format!("{TERMS_PATH}: {error}"))?;
    }
    if let Ok(readme) = fs::read_to_string("README.md") {
        let fixed = with_section(&readme, &section(list, then));
        if fixed != readme {
            fs::write("README.md", fixed).map_err(|error| format!("README.md: {error}"))?;
        }
    }
    Ok(())
}

/// The arguments that are neither a flag nor a flag's value.
fn positional(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
        } else if arg.starts_with("--") {
            skip = true;
        } else {
            out.push(arg.as_str());
        }
    }
    out
}

/// The SVG with the logo's two header lines on top. Header lines in another form (another
/// licence, other holders) are replaced, never stacked under the new ones.
pub fn with_header(svg: &str) -> String {
    let mut body = svg.trim_start_matches('\u{feff}');
    loop {
        let first = body.lines().next().unwrap_or_default().trim();
        if first.starts_with("<!-- SPDX-License-Identifier:") || first.starts_with("<!-- Copyright ©") {
            body = body.split_once('\n').map_or("", |(_, rest)| rest);
        } else {
            break;
        }
    }
    format!("<!-- SPDX-License-Identifier: {LICENSE} -->\n<!-- Copyright © 2026 {OWNER} -->\n{body}")
}

/// The README's `## Logo` section, naming `list` and keeping `then` after it.
pub fn section(list: &str, then: Option<&str>) -> String {
    let mut text = format!(
        "## Logo\n\nThe Hoxorion logo ({list}) and every image made from it\nare not covered by this repository's software license. They belong to NullSablex and are\nlicensed under their own terms: see\n[{TERMS_PATH}]({TERMS_PATH}).\n"
    );
    if let Some(then) = then {
        text.push('\n');
        text.push_str(then.trim_end());
        text.push('\n');
    }
    text
}

/// `readme` with `section` as its `## Logo`: an existing one is replaced, whatever it says;
/// otherwise it goes right before `## License`, or at the end when there is none.
pub fn with_section(readme: &str, section: &str) -> String {
    let lines: Vec<&str> = readme.split_inclusive('\n').collect();
    let heading = |line: &str| line.starts_with("## ");
    let mut out = String::new();
    let mut placed = false;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.trim_end() == "## Logo" {
            // Drop the old section: up to the next heading of the same level.
            i += 1;
            while i < lines.len() && !heading(lines[i]) {
                i += 1;
            }
            if !placed {
                out.push_str(section);
                out.push('\n');
                placed = true;
            }
            continue;
        }
        if !placed && line.trim_end() == "## License" && !readme.lines().any(|l| l.trim_end() == "## Logo") {
            out.push_str(section);
            out.push('\n');
            placed = true;
        }
        out.push_str(line);
        i += 1;
    }
    if !placed {
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(section);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_replaces_any_other_and_keeps_the_drawing() {
        let old = "<!-- SPDX-License-Identifier: MPL-2.0 -->\n<!-- Copyright © 2026 NullSablex and the Hoxorion contributors -->\n<svg/>\n";
        let fixed = with_header(old);
        assert_eq!(
            fixed,
            "<!-- SPDX-License-Identifier: LicenseRef-Hoxorion-Logo -->\n<!-- Copyright © 2026 NullSablex -->\n<svg/>\n"
        );
        assert_eq!(with_header(&fixed), fixed, "running again changes nothing");
        assert_eq!(with_header("<svg/>\n"), fixed, "and a bare SVG gets it too");
        // The Copyright-first order some files had is replaced as well.
        let swapped = "<!-- Copyright © 2026 NullSablex and the Hoxorion contributors -->\n<!-- SPDX-License-Identifier: LicenseRef-Hoxorion-Logo -->\n<svg/>\n";
        assert_eq!(with_header(swapped), fixed);
    }

    #[test]
    fn the_section_replaces_an_old_one_in_place_or_goes_before_the_license() {
        let new = section("`logo.svg`", Some("Kept after."));
        let with_old = "# X\n\n## Logo\n\nOld words.\nMore.\n\n## License\n\nMPL.\n";
        let fixed = with_section(with_old, &new);
        assert_eq!(fixed, format!("# X\n\n{new}\n## License\n\nMPL.\n"));
        assert_eq!(with_section(&fixed, &new), fixed, "running again changes nothing");

        let without = "# X\n\n## License\n\nMPL.\n";
        assert_eq!(with_section(without, &new), format!("# X\n\n{new}\n## License\n\nMPL.\n"));

        let bare = "# X\n\nText.\n";
        assert_eq!(with_section(bare, &new), format!("# X\n\nText.\n\n{new}"));
    }

    #[test]
    fn the_section_says_what_the_handoff_asks() {
        let text = section("`a.svg` and `b.png`", None);
        assert!(text.starts_with("## Logo\n\nThe Hoxorion logo (`a.svg` and `b.png`) and every image made from it\n"));
        assert!(text.ends_with("[LICENSES/LicenseRef-Hoxorion-Logo.txt](LICENSES/LicenseRef-Hoxorion-Logo.txt).\n"));
    }
}
