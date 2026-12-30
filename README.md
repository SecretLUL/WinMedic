<div align="center">

![WinMedic: healing Windows at 1 HP. Fast. Reliable. Easy.](assets/banner.svg)

[![CI](https://img.shields.io/github/actions/workflow/status/SecretLUL/WinMedic/ci.yml?branch=main&label=CI)](https://github.com/SecretLUL/WinMedic/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/SecretLUL/WinMedic?label=Version&color=0B7285)](https://github.com/SecretLUL/WinMedic/releases/latest)
[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6)](https://www.microsoft.com/windows)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue)](LICENSE)

**Windows acting up?** Updates that fail, no internet, a slow or crashing PC —
WinMedic finds out why and repairs it, so you do not have to reinstall Windows.

[Download](#download) · [How to use it](#how-to-use-it) · [What it checks](#what-it-checks) · [Safety](#is-it-safe) · [Privacy](#privacy) · [CLI](#for-it-admins) · [Developers](#for-developers)

</div>

---

- **Single portable `.exe`:** Nothing to install and no extra runtimes or GPU drivers required (no OpenGL, Vulkan, Direct3D 12, or Visual C++ redistributable DLLs). It renders purely on the CPU, so it opens even in Safe Mode, with broken graphics drivers, Microsoft Basic Display Adapter, RDP sessions, or VMs.
- **Read-only until you decide:** Scanning only checks Windows and changes nothing until you click **Repair**.
- **Built-in safety net:** Creates a Windows restore point and anchored registry backups before repairing. If Windows will not create a restore point, WinMedic asks before proceeding without one.

### Screenshots

| Dark mode | Light mode |
| :---: | :---: |
| ![WinMedic 2.0.0 in dark mode after a scan: 3 problems found, PC Health Score, scan diff, What Repair does, and Copy for AI](assets/screenshot-dark.png) | ![WinMedic 2.0.0 in light mode after a scan: 3 problems found, PC Health Score, scan diff, What Repair does, and Copy for AI](assets/screenshot-light.png) |

### 10-second walkthrough

https://github.com/user-attachments/assets/c19086ae-ce36-43d3-b916-fadab8ab0a81

---

## Download

WinMedic runs on **64-bit Windows 10 and 11**.

### WinGet *(built into Windows 10 and 11)*

```powershell
winget install SecretLUL.WinMedic
```

### Chocolatey

```powershell
choco install winmedic
```

> [!NOTE]
> Chocolatey reviews every version before publishing it, so a new release can arrive there later than on GitHub.

### Direct download

Download `winmedic-<version>.exe` from the [latest release](https://github.com/SecretLUL/WinMedic/releases/latest) and start it.

> [!TIP]
> WinMedic is not code-signed yet, so Windows SmartScreen may warn you on first launch: click **More info**, then **Run anyway**.

<details>
<summary>Verify a download by hand (SHA-256 &amp; GitHub build provenance)</summary>

Every release ships a `.sha256` file next to the binary:

```powershell
$exe      = Get-Item .\winmedic-v*.exe | Select-Object -First 1
$expected = (Get-Content "$($exe.FullName).sha256").Split(' ')[0]
$actual   = (Get-FileHash $exe.FullName -Algorithm SHA256).Hash.ToLower()
if ($expected -eq $actual) { "OK - checksum matches" } else { "MISMATCH - do not run this file" }
```

Releases after `v1.1.0` also carry a GitHub build provenance attestation:

```powershell
gh attestation verify .\winmedic-<tag>.exe --repo SecretLUL/WinMedic
```

</details>

---

## How to use it

1. **Start WinMedic** and confirm the Windows UAC prompt (administrator rights are required to inspect and repair Windows).
2. **Click Scan my PC.** The read-only scan takes a minute or two and changes nothing.
3. **Click Repair.** WinMedic fixes the recommended problems and tells you if Windows needs a restart.

### Easy mode *(default)*

Opens in a compact, fixed-size (`960 × 640`) Windows 11 Fluent window showing your **PC Health Score**, a clear summary of what **Repair** will do (for example, *"Frees about 8.4 GB of disk space"*), an estimated duration, and two main actions.

On the very first start (no settings file and no saved scan), a compact *Before you start* modal asks once whether to check for updates automatically (*Recommended*) and whether to share anonymous usage data before you begin.

### Advanced mode (`F7`)

Press **F7** (or click **Switch to Advanced** top right) for a resizable Master-Detail workspace with:

- Every finding with live severity filter counts and instant search (`/`)
- Collapsible scan and repair logs (`L`)
- A before/after **Scan Diff** summary after re-scans (`resolved · still open · new`)
- **Copy for AI** (`P`) for a privacy-redacted troubleshooting prompt ready for ChatGPT, Claude, or Gemini
- A **Simulation** switch that previews what a repair would do without changing anything
- Automatic Windows light/dark theme detection, or manual selection (*System*, *Light*, *Dark*) under **Settings → General**

---

## What it checks

| Area | What WinMedic looks for |
| :--- | :--- |
| **System files** | Damaged Windows files, the recovery environment, WMI, Start, Settings or the Store not opening, Windows features whose installation was rolled back |
| **Windows Update** | Stuck update services and download caches, updates that keep failing and why |
| **Internet** | A switched-off adapter, no IP address from the router (DHCP), name resolution (DNS), dead DNS servers, leftover VPN NRPT rules, stale disconnected VPN default routes, disabled TCP auto-tuning, Winsock, broken user/PAC/WinHTTP proxies, disabled NCSI internet probing, broken CAPI2 root certificate cache |
| **Crashes & Stability** | Blue screens, recurring GPU driver resets (TDR 4101), CPU firmware/thermal throttling (Event 37) and capped AC CPU power limits, low virtual memory (OOM Event 2004), what changed in the week before crashes began, the last memory test, program add-ons that crash Explorer, third-party audio enhancement (APO) crashes in `audiodg.exe` |
| **Hardware** | Processor, memory and PCIe errors Windows has logged (WHEA) |
| **Disk** | File system errors, drive health (SMART), NVMe/SSD reliability counters (wear, uncorrected errors, temperature), BitLocker / Device Encryption status, disk and controller errors Windows logged, low free space on the system drive / EFI / WinRE recovery partitions, cramped or exhausted VSS shadow storage (`volsnap` Event 36), disabled SSD TRIM, temporary files |
| **Startup** | Autostart entries and scheduled tasks that point at deleted programs or keep failing |
| **Cleanup** | Caches and leftovers that take up space, superseded OEM Driver Store packages, expired `Windows.old` installations |
| **Memory** | A switched-off or too small page file |
| **Tweaks & Security** | Disabled core, Wi-Fi, or Bluetooth services, disabled Windows system devices, BCD/`msconfig` boot traps (including `hypervisorlaunchtype off` with Hyper-V/WSL2/Sandbox), temporary `.bak` user profiles, stuck MSI installer locks, broken System `PATH`, hijacked `.lnk`/`exefile`/`Winlogon\Shell`/`Userinit`, dead IFEO or `AppInit_DLLs` entries, locked tools/mic/camera/AuthRoot policies, disabled TLS 1.2, disabled UAC (`EnableLUA`), corrupt/0-byte local Group Policy (`Registry.pol`), orphaned third-party antivirus registrations, disabled Windows Firewall profiles or outbound block-all lockouts, Secure Boot 2026 CA rollover issues, HVCI/Memory Integrity incompatible drivers, overbroad Defender exclusions, and which device keeps a service from starting |
| **Clock and restart** | A wrong clock, a PC that has not been restarted for weeks |
| **Devices** | Devices that stopped working or have no driver, a graphics card whose OpenGL or Vulkan driver Windows cannot find, stopped core Windows audio services, a stuck print queue |
| **Search Index** | Corrupted or repeatedly failing Windows Search index (`Windows.edb` / ESENT and `Microsoft-Windows-Search` errors) |
| **User Shell Folders** | Desktop, Documents, Downloads, AppData, and media folders redirected to a missing fixed-drive path |
| **Power & Battery** | Modern Standby wake loops, active sleep blockers (`powercfg /requests`), and degraded laptop batteries |

---

## Is it safe?

- **Read-only scanning:** Scanning only reads. Nothing changes until you click **Repair**.
- **Restore points & verified registry backups:** Before repairing, WinMedic creates a Windows restore point (repairing a disabled VSS service or cramped VSS shadow storage first when selected) and backs up every registry key it deletes from or rewrites. Backups can be rolled back under **Settings** — each `.reg` backup is HKLM-anchored and SHA-256 verified through a pinned file handle before `reg import`.
- **Deterministic repair order:** Multiple selected repairs execute in deterministic dependency phases (`network/time` → `policies/services` → `storage/cleanup` → `DISM` → `SFC` → `reboot-requiring fixes`).
- **Destructive & reboot repairs stay opt-in:** Repairs that delete files you may want to keep (such as emptying the Recycle Bin or a cache, which cannot be undone) or require a restart are never pre-selected for you. You decide on those in Advanced mode, and WinMedic asks before deleting.
- **Different admin account awareness:** When WinMedic runs as a different administrator account than the signed-in user, per-user checks and repairs are skipped and reported as unchecked.
- **Verify changes & get help safely:** Re-scans show a compact before/after **Scan Diff** (`resolved · still open · new`). For manual or hardware issues, **Copy for AI** (`P`) copies a privacy-redacted summary (username, computer name, and profile paths removed) ready to paste into ChatGPT, Claude, or Gemini.
- **Open source & tested against real Windows:** Checks are tested against output captured from real Windows installations, and every change runs a real read-only scan in CI.

---

## Privacy

WinMedic sends nothing about you or your PC unless you say yes. It only connects to the network for the following:

| Feature | Network activity |
| :--- | :--- |
| **Updates** | Checks GitHub for a newer release (only after you confirm the first-start modal; configurable anytime under **Settings → General** with *Check for updates automatically* and *Search for pre-releases*, which defaults to on in pre-release builds and off in stable releases) and opens the GitHub release page in your browser only when you choose to download. Subject to GitHub's [privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement). |
| **Scan** | Tests internet connectivity by looking up `dns.google` and `www.microsoft.com`, checks clock drift against `time.windows.com`, queries your configured DNS servers and proxies, and pings `1.1.1.1` by IP when name resolution fails to distinguish DNS faults from offline states. |
| **Repair** | DISM fetches intact system files from Windows Update, and time sync sets the clock from `time.windows.com`. |
| **Crash report** | If WinMedic crashed, the next start offers once to send a report. It previews the report first with your username, computer name, and user folder redacted, and only **Open on GitHub** opens GitHub's bug report form in your browser where you decide whether to submit it. |

### Anonymous usage data *(strictly opt-in)*

- **Consent & defaults:** On the very first start (no settings file and no saved scan), the *Before you start* modal asks whether to check for updates automatically (ticked by default) and whether to share anonymous usage data (unticked by default). **Sharing remains strictly off (`share_usage_data = false`) and no startup update check is sent until you click *Continue*.** Pressing **Esc** closes the modal with both off. Both toggles can be changed anytime under **Settings → General**.
- **What is sent (only when enabled):** After each GUI scan and repair, a short report with the WinMedic version, Windows build number, Easy or Advanced mode, scan/repair duration, health score, slowest check, per-check counts (`found`, `unchecked`, `repaired`, `failed`, `cancelled`), built-in repair and error categories, timestamp, and a random per-launch session number.
- **What is never sent:** Device, file, or folder names; your username or computer name; finding text; or any persistent identifier across launches.
- **Transparency & hosting:** *Show exactly what is sent* previews a real payload before anything leaves your PC, and every sent report is logged locally to `usage-data.log`. Reports go to the developer's own server in Germany via Cloudflare; both necessarily see your IP address during transit, and the developer's server neither stores it nor forwards it to statistics. CLI commands (`--scan`, `--auto-fix`) never send usage data.

---

## For IT admins

WinMedic runs headlessly for scripts, remote support, and coding agents. Scan, repair, backup, rollback, archive, and uninstall commands require an elevated Administrator console; read-only inspection commands (`--status`, `--show`, `--list-modules`, `--history`) run without elevation (subject to `%ProgramData%\WinMedic` permissions):

```powershell
# Scan & export
winmedic --scan                                 # check and print findings (+ diff since last scan)
winmedic --scan --output report.html            # save a report (.html, .md, or .json)
winmedic --scan --output-ai ai_prompt.md        # export a redacted prompt for AI assistants
winmedic --only network,storage                 # run only listed modules (preserves scan baseline)
winmedic --skip tweaks,event_log                # skip listed modules (exit code 8 on invalid IDs)
winmedic --offline D:\Windows --scan            # diagnose (or --auto-fix) an offline Windows in WinRE

# Inspect saved state (no elevation required)
winmedic --status --json --redact               # inspect the saved scan summary (no rescan)
winmedic --show <issue_id> --json --redact      # show full untruncated details for one finding
winmedic --list-modules --json                  # list all registered diagnostic module IDs
winmedic --history --last 10 --json --redact    # read recent entries from history.jsonl

# Preview, repair & rollback
winmedic --dry-run                              # show each repair and its steps, run nothing
winmedic --dry-run --fix <id1,id2> --json       # preview targeted repairs without changing anything
winmedic --fix <id> --verify --json             # repair one ID (or repeat --fix) and re-scan its module
winmedic --auto-fix                             # check and repair what is safe to repair
winmedic --backups --json                       # list anchored .reg backups (SHA-256) and VSS points
winmedic --rollback <backup_id> --dry-run       # verify a backup before importing (drop --dry-run to apply)
winmedic --archive <issue_id>                   # hide an issue ID (--unarchive restores it)
```

### Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | Healthy — no findings |
| `1` | Warnings found |
| `2` | Critical problems found *(may also accompany an incomplete scan)* |
| `3` | A repair, verification, or rollback failed *(may also accompany an incomplete scan)* |
| `4` | Missing Administrator rights |
| `7` | One or more checks could not run (findings are incomplete) |
| `8` | Invalid flags or a refused targeted action |

Without `--json`, failed modules are printed directly to the console (`[X] Module ... failed`). Run `winmedic --help` for all flags and exit codes.

---

## Uninstall

- **GUI:** Open **Settings → General → Remove WinMedic**. WinMedic asks once, closes, and removes its data folder (settings, logs, reports, and registry backups) along with legacy registrations. Delete the `.exe` yourself, or run `winget uninstall SecretLUL.WinMedic` / `choco uninstall winmedic`. Windows restore points are kept.
- **CLI:** Run `winmedic --uninstall --purge` to remove WinMedic's data folder, or `winmedic --uninstall` to remove only legacy registrations from versions up to `1.1`.

---

## For developers

WinMedic is written in Rust with a [Slint](https://slint.dev/) (`=1.19.1`, GPL-3.0-only) pure-CPU software-rendered desktop UI. Building requires Windows 10 or 11, Rust `1.95+`, and the MSVC build tools:

```powershell
git clone https://github.com/SecretLUL/WinMedic.git
cd WinMedic
cargo build --locked --release   # creates target\release\winmedic.exe
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for CI checks and engineering guidelines, and [SECURITY.md](SECURITY.md) for private security reporting.

---

## License

Copyright (c) 2026 [Ammar](https://github.com/SecretLUL).

Licensed under **GPL-3.0-only** — see [LICENSE](LICENSE). Version `0.8.0` and earlier were released under the MIT License.
