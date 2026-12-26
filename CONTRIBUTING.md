# Contributing to WinMedic

WinMedic runs elevated and modifies Windows settings and the registry, so repair
and safety code have a high bar. Prefer OS, browser, or package-manager flows
over custom elevated updaters/uninstallers; simplify or drop a convenience
feature if hardening it balloons complexity.

## Setup

- **OS:** Windows 10/11 (VM works; `winreg` is Windows-only).
- **Rust:** `1.95+` (MSRV in `Cargo.toml`, enforced in CI).
- **Elevation:** Admin terminal for `cargo run`; `cargo test` runs unelevated.

## Checks & CI

Before pushing, run fast local checks:

```powershell
cargo fmt -- --check
cargo check --locked --all-targets
cargo test --locked <name>           # e.g. system_cleaner
```

Every non-`documentation` PR runs the full CI matrix automatically: `rustfmt`,
`cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`,
MSRV `cargo check --locked --all-targets`, and a live read-only
`cargo run --locked -- --scan` (must have zero `[X] Module` lines).

- Always use `--locked` (matches committed `Cargo.lock`).
- Suppress clippy false positives with a targeted `#[allow(...)]` + comment,
  never crate-wide.
- Reproduce CI failures locally before pushing fixes.

## Tests & Windows Output

### Test Architecture (3 Zones)

Tests follow a risk-based 3-zone architecture:

- **Zone A — Safety-Critical OS, Safety & Fixture Invariants:** `safe_fs`,
  junctions, restore-point and confirmation gates, and real command-output
  fixtures.
- **Zone B — Domain Logic & Contracts:** Module behavior and contracts tested
  through `scan()` / `fix()` — assert behavior and contracts, not internal
  implementation details.
- **Zone C — Lean UI Smoke & Safety-Gate Tests:** Off-screen rendering, WCAG
  contrast checks, and critical safety modals.

### Anti-Bloat Test Rules

1. **No brittle prose assertions:** Never assert incidental UI/log phrasing
   with `.contains("...")`; assert structured types, enums, issue IDs, status
   codes, and observable effects instead. Do keep assertions for contractual
   outputs (runnable manual commands, bounded AI prompts, non-JSON text mode,
   surfaced error fields, and mandatory consent disclosures).
2. **One test location per behavior:** Keep parser and module-logic tests inside
   their respective module under `src/`; reserve `tests/integration/`
   exclusively for cross-module end-to-end scenarios.
3. **Table-driven tests:** Use table-driven loops (`for (case, input, expected)`)
   instead of copy-pasted test functions for similar input/output cases.
4. **UI test budget:** Do not add copy, label, or timing tests. Add new UI tests
   only for safety barriers (e.g. confirmation modals, admin guards); rely on
   off-screen screenshot checks for everything else.
5. **Prevent real defects:** Every new test must be able to prevent a concrete
   bug or a real safety risk.

### Windows Output & Mocks

- Use `MockCommandRunner` for checks/repairs; never run real `DISM`, `reg`, etc.
- Test parsers against real captures in `tests/fixtures/`
  ([guide](tests/fixtures/README.md)), never guessed output.
- WinMedic runs in any display language: prefer exit codes, numbers, XML,
  registry values, enum names, and `DISM /English`. Match localized `.mui` text
  (EN/DE) only as a last resort and fail safe elsewhere (miss a finding rather
  than invent one).
- Never manually decode stdout/stderr (`CommandRunner` handles it). Prefer
  `CmdOutput::error_detail()` (falls back to `stdout`, where many Windows tools
  write errors) and check exit codes first: a failed/refused command is
  "not checked", never "healthy".

## High-Risk Areas

- **`src/safety/`**: Test failure paths, not just happy paths.
- **`src/modules/` `fix()`**: Truthful `RiskScore` (`High` if destructive or
  needs reboot); risky fixes start unticked; dry-run lists every repair and its
  steps; back up registry keys via `safety::reg_backup` first.
- **`src/utils/updater.rs`**: Read-only GitHub release check that opens the
  release page in the browser when requested. Treat network responses as hostile
  and never make real network calls in tests.
- **PowerShell**: Never interpolate runtime values into scripts; use
  `utils::cmd::ps_single_quoted`.
- **RAII locks & rollback errors:** Never bind an RAII handle/guard to `_`
  (drops immediately; use a named binding or wrapper like `ReservedPath`). Never
  discard rollback/restore errors with `let _ =` — surface both errors.
- **CLI flags (`src/cli/command.rs`):** Do not rely solely on `clap`'s
  `requires` to block conflicting commands (`clap` waives `requires` when a
  conflicting flag is present); keep defensive checks in `CliCommand::resolve`.

## Adding New Scans & Repairs

- **Declarative first:** Add static registry/service checks as
  `windows_rules::RegRule` or `ServiceRule` (shared by online and offline modes)
  instead of bespoke per-module code. Reuse shared parser/output helpers such as
  `ps_json` and `CmdOutput::error_detail()`.
- **Strict freshness boundary:** Only truly immutable OS constants that cannot
  change without a reboot or reinstall belong in `StaticSystemFacts`. Always
  query mutable Windows state fresh live on every scan (services, registry,
  drivers, event logs, disk, network, Windows Update, BitLocker, Firewall,
  Defender, power plans). Never cache failed probes or commands.
- **GUI boundary:** Non-GUI files under `src/` (outside `src/gui/` and
  `src/main.rs`) must never reference `crate::gui`, `slint`, or
  `winmedic_ui_slint` (enforced by `test_guard`). Generated Slint UI code lives
  exclusively in `crates/winmedic-ui-slint`.

## Commits, PRs, and Labels

- Keep code, comments, docs, commits, and UI strings in English.
- Use conventional commits (`feat:`, `fix:`, `docs:`, `ci:`, `chore:`, `test:`)
  stating *why* and what was verified (including Windows version and gaps).
- Every PR requires a label (enforced by CI):

| Label | Scope | Prefix |
| --- | --- | --- |
| `bug` | Bug fixes | `fix:` |
| `enhancement` | New or changed features | `feat:` |
| `documentation` | Docs only (Markdown, `docs/`, `LICENSE`, issue templates) | `docs:` |
| `github_actions` | Workflows and CI config | `ci:` |
| `dependencies` | Dependency updates (Dependabot) | `deps:` |
| `maintenance` | Refactoring, tests, upkeep | `chore:`, `test:` |
| `release` | Version bump PRs for an already-tagged release (`scripts/set-version.ps1` only; skips CI) | `chore(release):` |

Set `--label documentation` or `--label release` **at PR creation** (adding it
later will not stop running CI); both skip build/test jobs and fail in
`labels.yml` if disallowed changes are included.

- **AI agents:** See [AGENTS.md](AGENTS.md).
- **Releases:** See [docs/RELEASING.md](docs/RELEASING.md).
