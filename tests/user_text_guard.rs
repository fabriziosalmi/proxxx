//! Text proxxx prints at run time (errors, prompts, TUI labels, MCP tool
//! descriptions) carries no em dash, the same rule `--help` follows
//! (`the_help_is_written_for_users` in `src/main.rs`). Every string
//! literal in the non-test code of `src/` is checked: comments and
//! `#[cfg(test)]` modules are skipped.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

/// Files compiled only for tests.
const TEST_ONLY: &[&str] = &[
    "src/cli/help_text_tests.rs",
    "src/cli/log_level_tests.rs",
    "src/cli/yes_gate_net.rs",
];

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The part of a line before a `//` comment that is not inside a
/// string. An em dash cannot be a Rust token, so outside comments it can
/// only be in a string or a char literal: text proxxx prints.
fn code_part(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => in_string = !in_string,
            '/' if !in_string && line[i..].starts_with("//") => return &line[..i],
            _ => {}
        }
    }
    line
}

#[test]
fn runtime_text_has_no_em_dash() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut hits = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if TEST_ONLY.contains(&rel.as_str()) {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let code = text.split("#[cfg(test)]").next().unwrap_or("");
        for (n, line) in code.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            if code_part(line).contains('\u{2014}') {
                hits.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "{} lines put an em dash in text proxxx prints:\n{}",
        hits.len(),
        hits.join("\n")
    );
}
