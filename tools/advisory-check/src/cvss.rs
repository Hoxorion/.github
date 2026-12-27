// SPDX-License-Identifier: MPL-2.0
// Copyright © 2026 NullSablex and the Hoxorion contributors

//! CVSS 3.1 base vectors: the score by the formulas of the FIRST specification (section 7)
//! and the severity it falls in. Only the eight base metrics, each once, in any order.

const PREFIX: &str = "CVSS:3.1/";

/// The weight of `value` for `metric`, or None when either is unknown.
fn weight(metric: &str, value: &str) -> Option<f64> {
    Some(match (metric, value) {
        ("AV", "N") => 0.85,
        ("AV", "A") => 0.62,
        ("AV", "L") => 0.55,
        ("AV", "P") => 0.2,
        ("AC", "L") => 0.77,
        ("AC", "H") => 0.44,
        ("PR", "N") => 0.85,
        ("PR", "L") => 0.62,
        ("PR", "H") => 0.27,
        ("UI", "N") => 0.85,
        ("UI", "R") => 0.62,
        ("S", "U" | "C") => 0.0,
        ("C" | "I" | "A", "H") => 0.56,
        ("C" | "I" | "A", "L") => 0.22,
        ("C" | "I" | "A", "N") => 0.0,
        _ => return None,
    })
}

const METRICS: [&str; 8] = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

/// The base score of `vector` (0.0 to 10.0), or None when it is not a complete 3.1 base vector.
pub fn score(vector: &str) -> Option<f64> {
    let rest = vector.strip_prefix(PREFIX)?;
    let mut values: [Option<&str>; 8] = [None; 8];
    for part in rest.split('/') {
        let (metric, value) = part.split_once(':')?;
        let slot = METRICS.iter().position(|m| *m == metric)?;
        weight(metric, value)?;
        if values[slot].replace(value).is_some() {
            return None;
        }
    }
    let v = |m: &str| values[METRICS.iter().position(|x| *x == m).unwrap_or(0)];
    let w = |m: &str| v(m).and_then(|value| weight(m, value));
    let changed = v("S")? == "C";
    let pr = match (changed, v("PR")?) {
        (true, "L") => 0.68,
        (true, "H") => 0.5,
        _ => w("PR")?,
    };
    let iss = 1.0 - (1.0 - w("C")?) * (1.0 - w("I")?) * (1.0 - w("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * w("AV")? * w("AC")? * pr * w("UI")?;
    let sum = if changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };
    Some(round_up(sum.min(10.0)))
}

/// The severity of a score: none, low, medium, high or critical.
pub fn severity(score: f64) -> &'static str {
    match score {
        s if s <= 0.0 => "none",
        s if s < 4.0 => "low",
        s if s < 7.0 => "medium",
        s if s < 9.0 => "high",
        _ => "critical",
    }
}

/// The smallest number with one decimal not below `x`, free of float noise (appendix A).
fn round_up(x: f64) -> f64 {
    // Scores are at most 10, so the scaled value fits an i64 with room to spare.
    #[allow(clippy::cast_possible_truncation)]
    let int = (x * 100_000.0).round() as i64;
    if int % 10_000 == 0 {
        int as f64 / 100_000.0
    } else {
        (int / 10_000 + 1) as f64 / 10.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_match_the_specification() {
        for (vector, expected) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L", 3.1),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N", 9.8),
        ] {
            assert_eq!(score(vector), Some(expected), "{vector}");
        }
    }

    #[test]
    fn incomplete_or_foreign_vectors_are_refused() {
        for bad in [
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F",
        ] {
            assert_eq!(score(bad), None, "{bad}");
        }
    }

    #[test]
    fn severity_bands() {
        assert_eq!(severity(0.0), "none");
        assert_eq!(severity(3.9), "low");
        assert_eq!(severity(4.0), "medium");
        assert_eq!(severity(8.9), "high");
        assert_eq!(severity(9.0), "critical");
    }
}
