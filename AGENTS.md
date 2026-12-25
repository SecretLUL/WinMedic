# AI Agent Guidelines

Follow [CONTRIBUTING.md](CONTRIBUTING.md) plus these agent-specific rules.

## Ask First & Language

- Never push, force-push, open/merge PRs, or trigger releases without explicit
  maintainer approval.
- Talk to the maintainer in their language. Keep code, comments, docs, commits,
  and UI strings in English.

## Git & Pull Requests

- **One PR per task targeting `main`:** Large PRs are fine — do not chain PRs
  (each PR runs a full Windows CI suite). Avoid parallel PRs touching the same
  files.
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

## Test Scope & Anti-Bloat Rules

Follow the risk-based 3-zone test architecture and anti-bloat rules in
[CONTRIBUTING.md](CONTRIBUTING.md#tests--windows-output):

- **3 Zones:** Place new tests strictly in **Zone A** (safety-critical OS,
  `safe_fs`, junctions, restore-point/confirmation gates, real fixtures),
  **Zone B** (`scan()`/`fix()` behavior and contracts, not internals), or
  **Zone C** (lean UI smoke: off-screen render, WCAG contrast, critical safety
  modals).
- **No wording/copy assertions:** Do not use `.contains("...")` on UI prose or
  log sentences; assert structured types, enums, issue IDs, status codes, and
  observable effects.
- **One test location per behavior:** Put parser and module tests under `src/`;
  keep `tests/integration/` exclusively for cross-module end-to-end scenarios.
- **Table-driven cases:** Use `for (case, input, expected)` loops instead of
  copy-paste test functions for similar input/output cases.
- **UI test budget:** Never add copy, label, or timing UI tests; only add UI
  tests for safety barriers (e.g. confirmation modals, admin guards), and use
  off-screen screenshot checks otherwise.
- **Concrete value:** Every new test must prevent a concrete bug or real safety
  risk.

## Codebase Slimness & Anti-Bloat Rules

- **File size budget:** Keep new or refactored files under ~500 LOC where
  practical; simplify or use data-driven tables before splitting blindly.
- **Test ratio budget:** Target `<= 0.35` test LOC per production LOC. Prefer
  table-driven tests and shared test helpers over copy-pasted mock setups;
  never test internal helpers redundantly if behavior is covered by Zone A/B/C
  tests.
- **Concise comments:** Maximum 1–2 lines per item, only for non-obvious "why"
  invariants. No issue-number essays, dates, or narrative diaries in comments
  (that belongs in git commits).
- **Declarative first:** New checks/rules should extend existing declarative
  tables instead of adding new bespoke scan/fix boilerplate.
- **Minimal-invasive fixes:** Do not introduce new abstraction layers, traits,
  or DTO structs unless at least two real callers require them.

## Verification

- Locally run only `cargo fmt -- --check`, `cargo check --locked --all-targets`,
  and targeted `cargo test --locked <name>`. Leave the full suite, clippy, MSRV,
  and live `--scan` to CI unless debugging a CI failure (CI uses newest stable
  Rust).
- For UI changes, visually inspect off-screen screenshots in **dark and light
  mode** at minimum size (`960×640`) — do not rely on accessibility tests alone.
- In every PR, note the Windows version tested, how it was verified, and what
  was not verified.
