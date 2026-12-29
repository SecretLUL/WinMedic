# Releasing

Maintainer guide for cutting WinMedic releases. Not needed to use or build WinMedic.

## Release (`main`)

Run `release.yml` via **Actions → Run workflow** or CLI (`bump`: `patch` | `minor` | `major`; add `-f dry_run=true` to rehearse without tagging or publishing):

```powershell
gh workflow run release.yml --ref main -f bump=patch
```

The workflow bumps all version sites, builds (`--locked`) in a read-only `build` job, verifies `--version`, hands the bump commit to the `release` job as a git bundle to verify and tag, publishes the `.exe` + `.sha256` (keeping the PDB as a 90-day artifact), pushes the version bump to `main`, prunes older pre-releases, triggers `winget.yml`, scans on VirusTotal, and triggers `chocolatey.yml` if fewer than 6 engines flag it.

- **CI gate:** Requires green CI on the target commit (or on the merged PR if only docs changed since; skipped on `dry_run`).
- **Pinned Rust toolchain:** `release.yml` pins a fixed stable compiler (`1.100.1` in the `Setup Rust toolchain` step), while `ci.yml` tracks floating `stable` (plus the MSRV gate from `Cargo.toml`). Re-building a tag therefore uses the same compiler and never picks up a toolchain CI has not yet tested. To bump it, update `toolchain:` in `.github/workflows/release.yml` (keep it `>= rust-version` in `Cargo.toml`) after CI is green on the new stable release, and keep this version note in sync.
- **Post-release check after workflow changes:** Neither tag pushing nor build-provenance attestation runs during `dry_run`. On the first real release after changing the tag push (moved to `release` in #424) or attestation steps (#420), verify that `release` pushed the tag cleanly and that `gh attestation verify .\winmedic-<tag>.exe --repo SecretLUL/WinMedic` succeeds.
- **Versions:** Never edit versions by hand (`env!("CARGO_PKG_VERSION")` feeds UI, `--version`, reports, and updater). Use `./scripts/next-version.ps1 -Bump minor` to preview and `./scripts/set-version.ps1 <ver> -Check` to verify consistency. Hand-pushed `v*` tags also release if all version sites match.
- **Expired `RELEASE_TOKEN`:** The release still publishes, but the bump fails and lands on `release/<tag>` (red run). Renew the secret and merge that branch via PR.

## Pre-release (feature branch)

Run `release.yml` on the feature branch with `prerelease=true`:

```powershell
gh workflow run release.yml --ref <branch> -f bump=patch -f prerelease=true
```

- **Required for storage changes:** A change to where or how WinMedic stores its data (settings, logs, backups, scan state) ships as a pre-release first, never straight to stable. Update from the last stable release with it and check that the data is taken over and nothing stays behind in the old place.
- Tags `vX.Y.Z-pre.N` without pushing the bump to the branch. Requires green PR CI on `<branch>`.
- Any `-` suffix marks a pre-release everywhere: GitHub keeps *Latest* on the last stable release; WinGet and Chocolatey skip it, and the in-app updater skips it unless *Search for pre-releases* is enabled (default `on` on pre-release builds, `off` on stable builds).
- **Ordering:** Release `main` first, merge `main` into `<branch>`, then cut the pre-release so numbering stays ahead of `main`.
- **Pruning:** Every published release (stable or pre) removes older pre-releases from the Releases page (`scripts/prune-prereleases.ps1`; omit `-Delete` for a dry run). Tags and PDBs remain.

## Release notes

1. **Gemini** (`notes` job → `scripts/release-notes.ps1`, `gemini-4-neon` with `thinking_level: high`) generates the notes from commits, merged PRs, and recent published GitHub Releases as style examples. Published directly without human review — run `dry_run` to preview in the job summary first.
2. **Fallback:** GitHub's auto-generated commit list if Gemini fails or `GEMINI_API_KEY` is unset (failures warn only).

Preview locally: `./scripts/release-notes.ps1 -Tag v0.19.1 -ShowRequest` (no API call), or omit `-ShowRequest` with `GEMINI_API_KEY` set.

## VirusTotal & crash logs

- **VirusTotal (`virustotal.yml`):** Called after publish (also supports manual `workflow_dispatch` with a release tag). Warns on 1–5 detections and fails starting at 6 detections (or on timeout / zero verdicts). Report false positives to [Microsoft WDSI](https://www.microsoft.com/en-us/wdsi/filesubmission) (*Software developer → Incorrectly detected*) and [VirusTotal's vendor list](https://docs.virustotal.com/docs/false-positive-contacts). Manual local scan: `./scripts/virustotal-scan.ps1 <file>` (override threshold with `-FailThreshold <N>`).
- **Crash logs:** Panics write `%ProgramData%\WinMedic\logs\crash-*.log` (last 5 kept) with offsets. Download the exact run's PDB (`gh run download <run-id> -n winmedic-<tag>-pdb`) and symbolicate with the matching `.exe`:

```powershell
./scripts/resolve-crash-log.ps1 crash-20261012-224107-1234-1.log -Exe winmedic-v0.12.0.exe -Pdb winmedic.pdb
```

## WinGet & Chocolatey

- **WinGet (`winget.yml`):** Called by `release.yml` for stable releases (supports manual tag + `dry_run`). Uses pinned `komac` to open a PR in `microsoft/winget-pkgs` from `SecretLUL`'s fork (syncs fork first with 3 retries; if sync fails, run `gh repo sync SecretLUL/winget-pkgs --branch master` and re-run). Metadata changes go in that PR; `./scripts/winget-manifest.ps1 <ver>` builds manifests manually.
- **Chocolatey (`chocolatey.yml`):** Called only after a green VirusTotal scan (< 6 detections; supports manual tag + `dry_run`). Builds `packaging/chocolatey/` via `./scripts/chocolatey-package.ps1 <ver>` and pushes to [Chocolatey Community Repository](https://community.chocolatey.org/packages/winmedic). If held back by VirusTotal or moderation feedback, fix/clear and re-run `chocolatey.yml` with the same tag.
- **Upgrades:** WinMedic's in-app updater works on package-managed installs too, but `winget upgrade SecretLUL.WinMedic` / `choco upgrade winmedic` keeps package manager metadata in sync.

## Repository secrets

| Secret | Source / Scope | Used by & fallback |
| --- | --- | --- |
| `RELEASE_TOKEN` | Fine-grained PAT (this repo, `Contents: Read and write`, admin bypass) | Pushes version bump to `main`; if missing/expired, leaves `release/<tag>` branch |
| `GEMINI_API_KEY` | [Google AI Studio](https://aistudio.google.com/apikey) | Isolated `notes` job (never exposed to build); falls back to commit list |
| `VIRUSTOTAL_API_KEY` | VirusTotal account → *API key* | `virustotal.yml`; skips scan if unset |
| `WINGET_TOKEN` | Classic PAT (`public_repo`, `workflow`) + `SecretLUL/winget-pkgs` fork | `winget.yml`; fails until renewed and re-run with tag |
| `CHOCOLATEY_API_KEY` | community.chocolatey.org → *Account → API Keys* (`SecretLUL`) | `chocolatey.yml`; fails until set |
