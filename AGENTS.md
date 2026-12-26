# AI Agent Guidelines

Follow [CONTRIBUTING.md](CONTRIBUTING.md) plus these agent-specific rules.

## Ask First & Language

- Never push, force-push, open/merge PRs, or trigger releases without explicit
  maintainer approval.
- Ask before adding `>~300` net LOC for a single task or introducing complex
  elevated OS workarounds.
- Talk to the maintainer in their language. Keep code, comments, docs, commits,
  and UI strings in English.

## Git & Pull Requests

- **PR scope:** One single-purpose PR per task targeting `main` (do not chain
  PRs; avoid parallel PRs touching the same files). Do not mix broad refactors
  with feature removals or UI redesigns.
- **Commits:** One conventional commit per concern (`feat:`, `fix:`, `docs:`,
  `ci:`, `chore:`, `test:`), explaining *why* and *what was verified*.
- **Labels & merging:** Pass `--label <label>` when creating a PR
  (`CONTRIBUTING.md` table); never use `documentation` or `release` to skip CI
  on unrelated changes. Merge with a merge commit; never bypass branch
  protection (`--admin`).
- **History:** Rewrite only unpushed commits, or pushed ones with
  `--force-with-lease` after approval. Fix wrong commit messages before pushing.

## Safe Desktop Testing

Tests run directly on the maintainer's desktop and must have zero OS side
effects:

- Never open a window, browser, or UAC prompt, create a restore point, or touch
  files outside a temp directory.
- Side effects stay behind inert-by-default seams (`SystemActions`,
  `RestorePointService`, `AuditLogger`, `CommandRunner`, `CleanerPaths`). Only
  `src/main.rs` and `gui::run_native` (`src/gui/mod.rs` via
  `App::enable_real_system_actions`) enable real implementations.
- Real test subprocesses must be harmless and windowless (e.g. `ping 127.0.0.1`).
- Always enforce test timeouts. On Windows, never use `timeout 400 ...`
  (`timeout.exe` sleeps); use PowerShell `Start-Job` + `Wait-Job -Timeout 400`
  or your runner's timeout.
- Capture real command output in `tests/fixtures/` before writing/changing
  parsers ([guide](tests/fixtures/README.md)). If elevation is needed, give the
  maintainer a read-only capture script.

## Codebase Slimness & Anti-Bloat

Follow the 3-zone test architecture and anti-bloat rules in
[CONTRIBUTING.md](CONTRIBUTING.md#tests--windows-output); for bug fixes, extend
an existing table-driven test before adding a new `#[test]` function.

- **Invariants beat LOC targets:** File-size (`~500 LOC`) and test-ratio
  (`<= 0.35`) budgets are soft guidelines. Never trade safety invariants, error
  visibility, upgrade cleanup, privacy disclosures, runnable manual commands, or
  readable CLI/UI output for fewer lines.
- **Concise comments:** Maximum 1–2 lines per item, only for non-obvious "why"
  invariants. No issue-number essays, dates, or narrative diaries in comments.
- **Declarative & minimal first:** Extend existing declarative tables and shared
  primitives (`windows_rules`, `ps_json`, `CmdOutput::error_detail`,
  `emit_json_outcome`, `ui/components/`) instead of adding bespoke boilerplate,
  traits, or single-caller DTOs.

## Verification

- Locally run only `cargo fmt -- --check`, `cargo check --locked --all-targets`,
  and targeted `cargo test --locked <name>`. Leave the full suite, clippy, MSRV,
  and live `--scan` to CI unless debugging a CI failure (CI uses newest stable
  Rust).
- For UI changes, visually inspect off-screen screenshots in **dark and light
  mode** at minimum size (`960×640`) — do not rely on accessibility tests alone.
- In every PR, note the Windows version tested, how it was verified, and what
  was not verified.
