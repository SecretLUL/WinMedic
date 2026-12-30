# Security Policy

WinMedic runs with Administrator privileges, invokes system tools (`DISM`, `sfc`, `reg`, `netsh`, PowerShell), and modifies Windows settings and the registry. Security reports are taken seriously — see [docs/SAFETY_AND_PRIVACY.md](docs/SAFETY_AND_PRIVACY.md) for how WinMedic protects your system and data.

---

## Supported versions

Only the latest published release receives security fixes. Please verify against the newest version before reporting.

| Version | Supported |
| :--- | :---: |
| Latest release | ✅ |
| Older releases | ❌ |

---

## Reporting a vulnerability

> [!IMPORTANT]
> **Do not open a public issue for a security vulnerability.**

Report privately through GitHub Security Advisories:

1. Open the [Security tab](https://github.com/SecretLUL/WinMedic/security) and click **Report a vulnerability** (opens a private advisory visible only to maintainers).
2. If private reporting is unavailable to you, open a public issue asking only for a private contact channel — do not include vulnerability details.

### What to include

- WinMedic version (`winmedic.exe --version`) and Windows build number
- Minimal steps to reproduce
- Impact (e.g., privilege escalation, arbitrary code execution as Administrator, unintended file/registry modification, or safety-gate bypass)
- Relevant excerpt from `%ProgramData%\WinMedic\logs\history.jsonl` (redacted if needed)

### Response & disclosure

- Best-effort acknowledgement within a few days, followed by severity assessment and fix plan.
- WinMedic is a spare-time open-source project with no bug bounty program.
- Please allow a reasonable coordinated disclosure window before publishing details.

---

## Scope

### In scope

- **Privilege escalation & code execution:** Any path allowing an unprivileged user or untrusted input to run attacker-controlled code under WinMedic's Administrator token.
- **Command or PowerShell injection:** Injection via values read from Windows, config/data files, or network responses.
- **File & registry safety escapes:** Cleanup, repair, backup, or rollback paths (including symlink/junction traversal or tampered `.reg` backups) that delete or modify data outside their declared scope.
- **Silent safety-gate failures:** A protection mechanism reporting success when it did not succeed (e.g., restore point creation, HKLM-anchored SHA-256 registry backup/rollback verification, or confirmation gates).
- **Update-check & browser-launch escapes:** Anything that lets a hostile GitHub API response hijack the `curl` check or open an arbitrary/non-GitHub URL or command.

### Out of scope

- **Requiring Administrator rights:** Needed by design to diagnose and repair Windows system state (read-only inspection commands such as `--status`, `--show`, `--list-modules`, and `--history` run unelevated).
- **Windows SmartScreen warning:** Releases are not code-signed yet; every release ships `.sha256` checksums and GitHub build provenance attestations (see [docs/CLI.md](docs/CLI.md#verify-a-download)).
- **Non-exploitable transitive advisories:** Dependency advisories with no reachable path in WinMedic (tracked in the `Dependency Audit` CI job).
- **Pre-existing Administrator access:** Scenarios requiring the attacker to already hold Administrator privileges on the machine.
