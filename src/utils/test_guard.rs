//! Helpers for the guard tests that keep `cargo test` off the real machine.
//!
//! Running the suite used to open browser windows and raise UAC prompts on
//! whoever ran it. Every action that reaches the desktop now sits behind a seam
//! whose default does nothing ([`crate::app::DesktopHost`],
//! [`crate::safety::restore_point::RestorePointService`],
//! [`crate::safety::audit::AuditLogger`], [`crate::utils::cmd::CommandRunner`],
//! [`crate::modules::system_cleaner::CleanerPaths`]); the guard tests are how
//! that stays true across both `tests/` and `src/` once the next test is
//! written.

use std::path::{Path, PathBuf};

/// Every place in `tests/` where `needle` appears in code (outside comments
/// and string literals), reported as `path:line`.
pub fn integration_test_lines_mentioning(needle: &str) -> Vec<String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut offenders = Vec::new();
    for path in rust_files_under(&manifest_dir.join("tests")) {
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in scan_source_test_lines(&source, true, needle) {
            offenders.push(format!("{}:{line}", path.display()));
        }
    }
    offenders
}

/// Every place in `src/` test files (`tests.rs`, `*_tests.rs`) or inline
/// `#[cfg(test)]` blocks where `needle` appears in code (outside comments and
/// string literals), reported as `path:line`.
///
/// `allowed_relative_paths` accepts manifest-relative forward-slash paths
/// (such as `"src/utils/cmd.rs"`) that are explicitly permitted to exercise
/// the guarded symbol in their own unit tests.
pub fn src_test_lines_mentioning(needle: &str, allowed_relative_paths: &[&str]) -> Vec<String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut offenders = Vec::new();
    for path in rust_files_under(&manifest_dir.join("src")) {
        let rel = relative_posix_path(manifest_dir, &path);
        if allowed_relative_paths.iter().any(|allowed| *allowed == rel) {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        let whole_file_is_test = is_dedicated_test_file(&path);
        for line in scan_source_test_lines(&source, whole_file_is_test, needle) {
            offenders.push(format!("{rel}:{line}"));
        }
    }
    offenders
}

/// Every place across BOTH `tests/` and `src/` test code where `needle`
/// appears outside comments and string literals, reported as `path:line`.
pub fn all_test_lines_mentioning(needle: &str, allowed_relative_paths: &[&str]) -> Vec<String> {
    let mut offenders = integration_test_lines_mentioning(needle);
    offenders.extend(src_test_lines_mentioning(needle, allowed_relative_paths));
    offenders
}

fn rust_files_under(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                files.push(path);
            }
        }
    }

    files.sort();
    files
}

fn relative_posix_path(manifest_dir: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(manifest_dir).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn is_dedicated_test_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name == "tests.rs" || name.ends_with("_tests.rs")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringMode {
    None,
    Normal,
    Raw { hashes: usize },
}

/// Blank out line comments (`//`), nested block comments (`/* ... */`),
/// string literals (`"..."`, `b"..."`, `r#"..."#`, `br#"..."#`), and char
/// literals (`'a'`, `'\''`, `b'{'`) while keeping line numbers 1:1 with the
/// input source.
fn strip_comments_and_strings(source: &str) -> Vec<String> {
    let mut block_comment_depth: usize = 0;
    let mut string_mode = StringMode::None;
    let mut stripped_lines = Vec::new();

    for line in source.lines() {
        let chars: Vec<char> = line.chars().collect();
        let mut out = String::with_capacity(line.len());
        let mut i = 0;

        while i < chars.len() {
            if block_comment_depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    block_comment_depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    block_comment_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            match string_mode {
                StringMode::Normal => {
                    if chars[i] == '\\' {
                        i = (i + 2).min(chars.len());
                    } else if chars[i] == '"' {
                        string_mode = StringMode::None;
                        i += 1;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                StringMode::Raw { hashes } => {
                    if chars[i] == '"'
                        && (1..=hashes).all(|offset| chars.get(i + offset) == Some(&'#'))
                    {
                        string_mode = StringMode::None;
                        i += 1 + hashes;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                StringMode::None => {}
            }

            let ch = chars[i];
            let prev_is_ident = i > 0 && is_ident_char(chars[i - 1]);

            if ch == '/' && chars.get(i + 1) == Some(&'/') {
                break;
            }

            if ch == '/' && chars.get(i + 1) == Some(&'*') {
                block_comment_depth += 1;
                i += 2;
                continue;
            }

            if !prev_is_ident && let Some((after_quote, hashes)) = raw_string_start(&chars, i) {
                string_mode = StringMode::Raw { hashes };
                i = after_quote;
                continue;
            }

            if !prev_is_ident && ch == 'b' && chars.get(i + 1) == Some(&'"') {
                string_mode = StringMode::Normal;
                i += 2;
                continue;
            }

            if ch == '"' {
                string_mode = StringMode::Normal;
                i += 1;
                continue;
            }

            // Char or byte-char literal (`'x'`, `'\''`, `b'{'`), careful not to
            // consume Rust lifetimes such as `'a` or `'static`.
            if let Some(after_char) = char_literal_end(&chars, i, prev_is_ident) {
                i = after_char;
                continue;
            }

            out.push(ch);
            i += 1;
        }

        stripped_lines.push(out);
    }

    stripped_lines
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn raw_string_start(chars: &[char], i: usize) -> Option<(usize, usize)> {
    let r_idx = if chars[i] == 'r' {
        i
    } else if chars[i] == 'b' && chars.get(i + 1) == Some(&'r') {
        i + 1
    } else {
        return None;
    };

    let mut j = r_idx + 1;
    let mut hashes = 0;
    while chars.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    if chars.get(j) == Some(&'"') {
        Some((j + 1, hashes))
    } else {
        None
    }
}

fn char_literal_end(chars: &[char], i: usize, prev_is_ident: bool) -> Option<usize> {
    let quote_idx = if !prev_is_ident && chars[i] == 'b' && chars.get(i + 1) == Some(&'\'') {
        i + 1
    } else if chars[i] == '\'' {
        i
    } else {
        return None;
    };

    if chars.get(quote_idx + 1) == Some(&'\\') {
        // Escaped char literal such as `'\''`, `'\\'`, `'\n'`, `'\u{1234}'`.
        let mut j = quote_idx + 2;
        if j < chars.len() {
            j += 1;
        }
        while j < chars.len() {
            if chars[j] == '\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        None
    } else if chars.get(quote_idx + 1).is_some_and(|&c| c != '\'')
        && chars.get(quote_idx + 2) == Some(&'\'')
    {
        Some(quote_idx + 3)
    } else {
        // Lifetime token like `'a` or `'static`.
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfgTestState {
    Outside,
    PendingItem,
    InBlock(usize),
}

/// Return 1-based line numbers in `source` where `needle` appears in test code
/// (outside comments and string literals).
fn scan_source_test_lines(source: &str, whole_file_is_test: bool, needle: &str) -> Vec<usize> {
    let stripped = strip_comments_and_strings(source);
    if whole_file_is_test {
        return stripped
            .iter()
            .enumerate()
            .filter_map(|(idx, code)| code.contains(needle).then_some(idx + 1))
            .collect();
    }

    let mut state = CfgTestState::Outside;
    let mut hits = Vec::new();

    for (idx, code) in stripped.iter().enumerate() {
        let scan_slice = match state {
            CfgTestState::Outside => {
                let Some(pos) = code.find("#[cfg(test)]") else {
                    continue;
                };
                state = CfgTestState::PendingItem;
                &code[pos + "#[cfg(test)]".len()..]
            }
            CfgTestState::PendingItem | CfgTestState::InBlock(_) => code.as_str(),
        };

        if scan_slice.contains(needle) {
            hits.push(idx + 1);
        }

        for ch in scan_slice.chars() {
            match state {
                CfgTestState::Outside => break,
                CfgTestState::PendingItem => match ch {
                    '{' => state = CfgTestState::InBlock(1),
                    ';' => state = CfgTestState::Outside,
                    _ => {}
                },
                CfgTestState::InBlock(depth) => match ch {
                    '{' => state = CfgTestState::InBlock(depth + 1),
                    '}' => {
                        if depth <= 1 {
                            state = CfgTestState::Outside;
                        } else {
                            state = CfgTestState::InBlock(depth - 1);
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scanner is only worth anything if it can actually find something, so
    /// look for a string this repository's tests are full of in both `tests/`
    /// and `src/`.
    #[test]
    fn the_scanner_finds_what_is_there() {
        assert!(
            !integration_test_lines_mentioning("#[test]").is_empty(),
            "the tests directory scan found nothing at all - is the path wrong?"
        );
        assert!(
            !src_test_lines_mentioning("#[test]", &[]).is_empty(),
            "the src test scan found nothing at all - is #[cfg(test)] detection broken?"
        );
        assert!(all_test_lines_mentioning("WinMedicDefinitelyNotInAnyTest", &[]).is_empty());
    }

    #[test]
    fn src_scanner_tracks_cfg_test_blocks_and_ignores_comments_and_strings() {
        let sample = r###"
fn production_code() {
    let _ = DiagnosticEngine::new(&cfg);
}

#[cfg(test)]
mod external_tests;

fn still_production() {
    let _ = DiagnosticEngine::new(&cfg);
}

#[cfg(test)]
mod tests {
    // DiagnosticEngine::new(&cfg);
    /* DiagnosticEngine::new(&cfg); */
    const GUARD_NEEDLE: &str = "DiagnosticEngine::new(";
    const RAW_WITH_BRACE: &str = r#"} DiagnosticEngine::new( {"#;
    const CHAR_BRACE: char = '}';

    fn helper<'a>(_s: &'a str) {
        let _ = DiagnosticEngine::new(&cfg);
    }
}

fn production_after_tests() {
    let _ = DiagnosticEngine::new(&cfg);
}

#[cfg(test)]
fn inline_test_helper() {
    let _ = DiagnosticEngine::new(&cfg);
}
"###;

        let hits = scan_source_test_lines(sample, false, "DiagnosticEngine::new(");
        let hit_lines: Vec<&str> = hits
            .iter()
            .map(|&n| sample.lines().nth(n - 1).unwrap().trim())
            .collect();
        assert_eq!(
            hit_lines,
            vec![
                "let _ = DiagnosticEngine::new(&cfg);",
                "let _ = DiagnosticEngine::new(&cfg);",
            ],
            "expected only the two calls inside #[cfg(test)] blocks, got lines {hits:?}: {hit_lines:?}"
        );
    }

    #[test]
    fn no_test_builds_real_engine_or_all_modules() {
        let mut offenders = all_test_lines_mentioning("DiagnosticEngine::new(", &[]);
        offenders.extend(all_test_lines_mentioning("get_all_modules(", &[]));
        assert!(
            offenders.is_empty(),
            "tests must use DiagnosticEngine::with_modules / with_runner or get_all_modules_with_runner: {offenders:?}"
        );
    }

    #[test]
    fn no_test_uses_env_cleaner_paths() {
        let mut offenders = all_test_lines_mentioning("CleanerPaths::from_env(", &[]);
        offenders.extend(all_test_lines_mentioning(
            "CleanerPaths::from_env_remembering(",
            &[],
        ));
        assert!(
            offenders.is_empty(),
            "tests must use CleanerPaths::inert() or CleanerPaths::rooted_at(...), never host env paths: {offenders:?}"
        );
    }

    #[test]
    fn no_test_calls_unmocked_registry_export() {
        let mut offenders = all_test_lines_mentioning("RegBackupManager::export_key(", &[]);
        offenders.extend(all_test_lines_mentioning(".export_key(", &[]));
        assert!(
            offenders.is_empty(),
            "tests must use RegBackupManager::export_key_with(&mock, ...), never export_key(): {offenders:?}"
        );
    }

    #[test]
    fn no_test_constructs_system_command_runner() {
        // Explicit runner unit tests in `src/utils/cmd.rs` are the only allowed exception.
        let offenders =
            all_test_lines_mentioning("SystemCommandRunner::new(", &["src/utils/cmd.rs"]);
        assert!(
            offenders.is_empty(),
            "tests must inject MockCommandRunner instead of SystemCommandRunner::new(): {offenders:?}"
        );
    }

    #[test]
    fn no_non_gui_module_references_gui_or_slint() {
        let contains_token = |code: &str, needle: &str| {
            let bytes = code.as_bytes();
            let mut offset = 0;
            while let Some(pos) = code[offset..].find(needle) {
                let start = offset + pos;
                let end = start + needle.len();
                let before_ok = start == 0 || !is_ident_char(bytes[start - 1] as char);
                let after_ok = end == bytes.len() || !is_ident_char(bytes[end] as char);
                if before_ok && after_ok {
                    return true;
                }
                offset = start + 1;
            }
            false
        };
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let needles = ["crate::gui", "slint", "winmedic_ui_slint"];
        let mut offenders = Vec::new();
        for path in rust_files_under(&manifest_dir.join("src")) {
            let rel = relative_posix_path(manifest_dir, &path);
            if rel.starts_with("src/gui/") || rel == "src/main.rs" {
                continue;
            }
            let Ok(source) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (idx, code) in strip_comments_and_strings(&source).iter().enumerate() {
                for needle in needles {
                    if contains_token(code, needle) {
                        offenders.push(format!("{rel}:{}: {needle}", idx + 1));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "non-GUI modules under src/ must not reference crate::gui, slint, or winmedic_ui_slint: {offenders:?}"
        );
    }
}
