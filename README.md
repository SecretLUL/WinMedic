<div align="center">

![WinMedic: healing Windows at 1 HP. Fast. Reliable. Easy.](assets/banner.svg)

[![CI](https://img.shields.io/github/actions/workflow/status/SecretLUL/WinMedic/ci.yml?branch=main&label=CI)](https://github.com/SecretLUL/WinMedic/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/SecretLUL/WinMedic?label=Version&color=0B7285)](https://github.com/SecretLUL/WinMedic/releases/latest)
[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6)](https://www.microsoft.com/windows)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue)](LICENSE)

**Windows acting up?** WinMedic diagnoses broken updates, network issues, crashes, and system corruption — and repairs them without reinstalling Windows.

[Download](#download) · [What it checks](docs/CHECKS.md) · [Safety & Privacy](docs/SAFETY_AND_PRIVACY.md) · [CLI](docs/CLI.md) · [Build](#build-from-source)

</div>

---

- **Single portable `.exe`:** No installer, no runtimes, and no GPU drivers required — renders purely on the CPU so it runs even in Safe Mode, VMs, or RDP.
- **Read-only until you click Repair:** Shows a health score and a plain-language preview of what Repair will change first.
- **Safe by default:** Creates a Windows restore point and SHA-256 verified registry backups before repairing; telemetry is strictly opt-in ([details](docs/SAFETY_AND_PRIVACY.md)).

### Screenshots

| Dark mode | Light mode |
| :---: | :---: |
| ![WinMedic 2.0.0 in dark mode after a scan: 3 problems found, PC Health Score, scan diff, What Repair does, and Copy for AI](assets/screenshot-dark.png) | ![WinMedic 2.0.0 in light mode after a scan: 3 problems found, PC Health Score, scan diff, What Repair does, and Copy for AI](assets/screenshot-light.png) |

### 10-second walkthrough

https://github.com/user-attachments/assets/c19086ae-ce36-43d3-b916-fadab8ab0a81

---

## Download

64-bit **Windows 10 and 11**:

```powershell
winget install SecretLUL.WinMedic
```

```powershell
choco install winmedic
```

Or download `winmedic-<version>.exe` directly from the [latest release](https://github.com/SecretLUL/WinMedic/releases/latest) *(not code-signed yet — on SmartScreen click **More info → Run anyway**; see [download verification](docs/CLI.md#verify-a-download) for SHA-256 & attestation)*.

---

## How it works

1. **Start WinMedic** as Administrator.
2. **Click Scan my PC** — read-only check across [15 Windows areas](docs/CHECKS.md).
3. **Click Repair** — fixes recommended issues with an automatic restore point and registry backup.

- **Easy mode** *(default, `960 × 640`)*: Health score, clear repair forecast, and one-click repair.
- **Advanced mode (`F7`)**: Master-Detail findings list, live severity filters, search (`/`), scan/repair logs (`L`), **Scan Diff**, **Copy for AI** (`P`), dry-run simulation, and System/Light/Dark themes.

---

## Documentation

| Guide | Contents |
| :--- | :--- |
| [What it checks](docs/CHECKS.md) | All 15 diagnostic areas (system files, updates, network, crashes, hardware, disk, security, power, and more) |
| [Safety & Privacy](docs/SAFETY_AND_PRIVACY.md) | Restore points, HKLM-anchored registry rollback, network probes, and opt-in telemetry details |
| [CLI & Verification](docs/CLI.md) | Headless automation flags, JSON output, offline WinRE mode, exit codes, and SHA-256/attestation checks |
| [Releasing](docs/RELEASING.md) | Maintainer release workflow |

---

## Uninstall

Open **Settings → General → Remove WinMedic** (or run `winmedic --uninstall --purge`), then delete the `.exe` or uninstall via WinGet/Chocolatey. Windows restore points are kept.

## Build from source

Requires Windows 10/11, Rust `1.95+`, and MSVC build tools (Slint `=1.19.1` pure-CPU UI):

```powershell
git clone https://github.com/SecretLUL/WinMedic.git
cd WinMedic
cargo build --locked --release   # outputs target\release\winmedic.exe
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Copyright (c) 2026 [Ammar](https://github.com/SecretLUL). Licensed under **GPL-3.0-only** ([LICENSE](LICENSE); `v0.8.0` and earlier under MIT).
