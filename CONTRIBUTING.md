# Contributing to WinMedic

WinMedic runs elevated and modifies Windows settings and the registry, so repair
and safety code have a high bar.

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

- Use `MockCommandRunner` for checks/repairs; never run real `DISM`, `reg`, etc.
- Test parsers against real captures in `tests/fixtures/`
  ([guide](tests/fixtures/README.md)), never guessed output.
- WinMedic runs in any display language: prefer exit codes, numbers, XML,
  registry values, enum names, and `DISM /English`. Match localized `.mui` text
  (EN/DE) only as a last resort and fail safe elsewhere (miss a finding rather
  than invent one).
- Never manually decode stdout/stderr (`CommandRunner` handles it). Always check
  exit codes first: a failed/refused command is "not checked", never "healthy".

## High-Risk Areas

- **`src/safety/`**: Test failure paths, not just happy paths.
- **`src/modules/` `fix()`**: Truthful `RiskScore` (`High` if destructive or
  needs reboot); risky fixes start unticked; dry-run lists every repair and its
  steps; back up registry keys via `safety::reg_backup` first.
- **`src/utils/self_update.rs`**: Download → SHA-256 verify against published
  `.sha256` → swap. Treat network input as hostile; failures leave the current
  binary untouched. Never construct `SelfUpdateService::real()` or
  `Fetcher::curl()` in tests.
- **PowerShell**: Never interpolate runtime values into scripts; use
  `utils::cmd::ps_single_quoted`.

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
