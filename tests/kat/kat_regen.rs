// SPDX-License-Identifier: Apache-2.0

//! Regeneration machinery for the known-answer test targets
//!
//! Every committed constant a target rewrites sits between a
//! `// KAT-REGEN-BEGIN <label>` and a `// KAT-REGEN-END <label>` comment.
//! A run with the `MULTIPROOF_KAT_REGEN` environment variable equal to
//! `"1"` recomputes those constants from committed input columns only:
//! fixture seeds, recorded wire bytes, and fixed label strings. The run
//! splices exactly the marker spans of its source file, prints the state
//! of every span, and prints a loud notice when it rewrites the file. A
//! configuration whose constants already match writes nothing, so every
//! committed table under a matching feature set holds an empty diff.
//! A column that randomized signing produces carries its own
//! `REGEN-EXCLUDED` reason at the column and sits outside every marker
//! span.
//!
//! Marker rules, all checked before the first write of a run:
//!
//! - a label is a non-empty bare ASCII token of `A`-`Z`, `a`-`z`, `0`-`9`,
//!   `-`, and `_`, because some labels double as committed column names;
//! - exactly one `BEGIN` line and one `END` line carry the label;
//! - the `BEGIN` line precedes the `END` line;
//! - no other registered marker sits between the two;
//! - the regenerated content ends in a newline and carries no marker text.
//!
//! A violation panics before any write, so a failed run leaves its file
//! byte-identical.

use std::fs;
use std::path::Path;
use std::sync::Once;

/// the environment variable that turns the regeneration on
const REGEN_ENV: &str = "MULTIPROOF_KAT_REGEN";

/// one regeneration per test binary: the test threads of a target meet at
/// [`maybe_regen`], the first arrival runs, and the rest wait for it
static REGEN: Once = Once::new();

/// run `regen` once per test binary when the environment enables it, and
/// return immediately in every other run
pub fn maybe_regen(regen: fn()) {
    if std::env::var(REGEN_ENV).as_deref() != Ok("1") {
        return;
    }
    REGEN.call_once(regen);
}

/// splice every (label, content) pair into its marker span at `path`
///
/// One line prints per span, and a loud notice prints when the file is
/// rewritten. The marker rules of the module check for every label before
/// the first write.
pub fn splice_all(path: impl AsRef<Path>, blocks: &[(String, String)]) {
    // every marker pair validates against the file text before the first
    // write, so a malformed marker aborts the run with the file unchanged
    let path = path.as_ref();
    let source = fs::read_to_string(path).expect("the known-answer source reads as UTF-8");
    for (label, _) in blocks {
        let begin_line = marker_line(&source, "BEGIN", label);
        let end_line = marker_line(&source, "END", label);
        assert!(
            begin_line < end_line,
            "the {label:?} END marker does not follow its BEGIN marker"
        );
        assert!(
            source
                .lines()
                .skip(begin_line + 1)
                .take(end_line - begin_line - 1)
                .all(|line| !line.contains("KAT-REGEN-")),
            "the {label:?} marker span carries a nested or stray marker line"
        );
    }
    let mut rewrote = false;
    for (label, content) in blocks {
        if splice(path, label, content) {
            rewrote = true;
            eprintln!("KAT-REGEN: rewrote the {label:?} span");
        } else {
            eprintln!("KAT-REGEN: the {label:?} span already matches");
        }
    }
    if rewrote {
        eprintln!(
            "KAT-REGEN NOTICE: {} rewritten; re-run the target without {REGEN_ENV} to confirm it",
            path.display()
        );
    }
}

/// replace the text between the marker pair of `label` with `content`
///
/// `content` is the span text alone and closes in its own newline; the
/// caller formats it the way its file keeps it. Returns whether the file
/// changed.
fn splice(path: &Path, label: &str, content: &str) -> bool {
    assert!(
        content.ends_with('\n') && !content.contains("KAT-REGEN-"),
        "the regenerated content of {label:?} is the span text alone and ends in a newline"
    );
    let source = fs::read_to_string(path).expect("the known-answer source reads as UTF-8");
    let begin_line = marker_line(&source, "BEGIN", label);
    let end_line = marker_line(&source, "END", label);
    let total = source.lines().count();
    let mut spliced = String::with_capacity(source.len() + content.len());
    for (index, line) in source.lines().enumerate() {
        if index == begin_line {
            spliced.push_str(line);
            spliced.push('\n');
            spliced.push_str(content);
        } else if index < begin_line || index >= end_line {
            spliced.push_str(line);
            if index + 1 < total || source.ends_with('\n') {
                spliced.push('\n');
            }
        }
    }
    let changed = spliced != source;
    if changed {
        fs::write(path, spliced).expect("the known-answer source writes back");
    }
    changed
}

/// the one line index of a marker comment, or a panic before any write
fn marker_line(source: &str, kind: &str, label: &str) -> usize {
    validate_label(label);
    let needle = format!("// KAT-REGEN-{kind} {label}");
    let hits: Vec<usize> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim() == needle)
        .map(|(index, _)| index)
        .collect();
    match hits.as_slice() {
        [line] => *line,
        [] => panic!("the known-answer source carries no `{needle}` marker line"),
        _ => panic!("the known-answer source carries more than one `{needle}` marker line"),
    }
}

/// a label must be a bare ASCII token so a marker names one span cleanly
fn validate_label(label: &str) {
    let bare = !label.is_empty()
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    assert!(bare, "the marker label {label:?} is not a bare ASCII token");
}
