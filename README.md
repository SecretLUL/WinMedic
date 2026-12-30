<div align="center">

![WinMedic: healing Windows at 1 HP. Fast. Reliable. Easy.](assets/banner.svg)

[![CI](https://img.shields.io/github/actions/workflow/status/SecretLUL/WinMedic/ci.yml?branch=main&label=CI)](https://github.com/SecretLUL/WinMedic/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/SecretLUL/WinMedic?label=Version&color=0B7285)](https://github.com/SecretLUL/WinMedic/releases/latest)
[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6)](https://www.microsoft.com/windows)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue)](LICENSE)

</div>

**Windows acting up?** Updates that fail, no internet, a slow or crashing PC:
WinMedic finds out why and repairs it, so you do not have to reinstall Windows.

It is a single portable executable. Nothing to install, no extra runtimes or
GPU drivers to download (no OpenGL, Vulkan, Direct3D 12, or Visual C++
redistributable DLLs required — it renders purely on the CPU, so it opens even
in Safe Mode, with broken graphics drivers, Microsoft Basic Display Adapter,
RDP sessions, or VMs). It only looks until you click **Repair**, and it creates
a restore point first, so you can go back. If Windows will not create one,
WinMedic asks before it repairs without it.

| Dark mode | Light mode |
| :---: | :---: |
| ![WinMedic 2.0.0 in dark mode after a scan: 3 problems found, PC Health Score, scan diff, What Repair does, and Copy for AI](assets/screenshot-dark.png) | ![WinMedic 2.0.0 in light mode after a scan: 3 problems found, PC Health Score, scan diff, What Repair does, and Copy for AI](assets/screenshot-light.png) |

https://github.com/user-attachments/assets/c19086ae-ce36-43d3-b916-fadab8ab0a81

## Download

WinMedic runs on 64-bit Windows 10 and 11.

**With WinGet**, which comes with Windows 10 and 11:

```powershell
winget install SecretLUL.WinMedic
```

**With Chocolatey:**

```powershell
choco install winmedic
```

Chocolatey checks every version before it offers it, so a new release can
arrive there later than here.

**Or by hand:** download `winmedic-<version>.exe` from the
[latest release](https://github.com/SecretLUL/WinMedic/releases/latest) and
start it. WinMedic is not code-signed yet, so Windows may warn you the first
time: click *More info*, then *Run anyway*.

<details>
<summary>Verify a download by hand</summary>

Every release ships a `.sha256` file next to the binary:

```powershell
$exe      = Get-Item .\winmedic-v*.exe | Select-Object -First 1
$expected = (Get-Content "$($exe.FullName).sha256").Split(' ')[0]
$actual   = (Get-FileHash $exe.FullName -Algorithm SHA256).Hash.ToLower()
if ($expected -eq $actual) { "OK - checksum matches" } else { "MISMATCH - do not run this file" }
```

Releases after v1.1.0 also carry a GitHub build provenance attestation:
`gh attestation verify .\winmedic-<tag>.exe --repo SecretLUL/WinMedic`.

</details>

## How to use it

1. **Start WinMedic** and confirm the Windows prompt. WinMedic needs
   administrator rights to check and repair Windows.
2. **Click Scan now.** It takes a minute or two and changes nothing.
3. **Click Repair.** WinMedic fixes what it can and tells you if Windows needs
   a restart.

WinMedic opens straight into **Easy mode** in a compact, fixed-size
(`960 × 640`) Windows 11 Fluent window: how your PC is doing, what Repair will
do (for example "Frees about 8.4 GB of disk space"), about how long that takes,
and two big buttons. On the very first start (no settings file and no saved
scan), a compact welcome modal asks once whether to check for updates
automatically (*Recommended*) and whether to share anonymous usage data before
you begin.

Press **F7**, or click *Switch to Advanced* top right, for **Advanced mode**: a
resizable Master-Detail workspace with every finding, live severity filter
counts, search, collapsible scan and repair logs (`[L]`), a before/after
**Scan Diff** summary after re-scans, **Copy for AI** (`[P]`) for a
privacy-redacted troubleshooting prompt, and a simulation switch that shows
what a repair would do without doing it. WinMedic follows your Windows light or
dark theme by default, and **Settings → General** lets you choose *System*,
*Light*, or *Dark* directly.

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

## Is it safe?

- Scanning only reads. Nothing changes until you click **Repair**.
- Before a repair, WinMedic creates a Windows restore point (repairing a disabled VSS service or cramped VSS shadow storage first when selected) and backs up the
  registry keys it deletes from or rewrites; those can be rolled back under
  **Settings** (each `.reg` backup is HKLM-anchored and SHA-256 verified through
  a pinned file handle before `reg import`). Multiple selected repairs execute in deterministic dependency phases (network/time → policies/services → storage/cleanup → DISM → SFC → reboot-requiring fixes). Emptying the Recycle Bin or a cache cannot be undone, which is
  why WinMedic asks you first.
- When WinMedic runs as a different administrator account than the signed-in user, per-user checks and repairs are skipped and noted as unchecked.
- After a re-scan, WinMedic shows a compact **before/after scan diff** (`resolved · still open · new`) so you can verify what changed. For manual or hardware issues, **Copy for AI** (`[P]`) copies a privacy-redacted summary (with username, computer name, and profile paths removed) ready to paste into ChatGPT, Claude, or Gemini.
- Repairs that delete something you may want to keep, or need a restart, are
  never picked for you. You decide on those in Advanced mode.
- WinMedic is open source. Its checks are tested against output captured from
  real Windows installations, and every change runs a real scan in CI.

## Privacy

WinMedic sends nothing about you or your PC unless you say yes. It goes online
only for this:

- **Updates:** it asks GitHub whether there is a newer version (only after you
  confirm the first-start modal, and controllable anytime under
  **Settings → General** with *Check for updates automatically* and *Search for
  pre-releases*, which defaults to on in pre-release builds and off in stable
  releases) and opens the GitHub release page in your browser only when you choose to download an update. GitHub's
  [privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
  applies to both.
- **Scan:** it tests your internet connection by looking up `dns.google` and
  `www.microsoft.com`, and compares your clock with `time.windows.com`. It
  asks the DNS servers and proxies set on your PC whether they answer, and
  when names do not resolve it pings `1.1.1.1` by address, to tell a DNS
  fault from no connection at all.
- **Repair:** DISM takes intact system files from Windows Update, and the
  clock is set from `time.windows.com`.
- **Crash report:** if WinMedic crashed, its next start offers once to send a
  report. It shows the report first, with your user name, computer name and
  user folder replaced, and only *Open on GitHub* opens GitHub's bug report
  form with it in your browser, where you post it or not.
- **Anonymous usage data, only after you confirm:** on the very first start
  (no settings file and no saved scan), WinMedic opens Easy mode with a compact
  *Before you start* modal asking whether to check for updates automatically
  and whether to share anonymous usage data. The update box starts ticked, the
  usage-data box does not, **and sharing remains strictly off
  (`share_usage_data = false`) and no startup update check is sent until you
  click *Continue***. A box that is not ticked then leaves that option off, and
  pressing **Esc** closes with both off. You can change both switches under **Settings → General** at
  any time. With it on, the window sends a short report after each scan and
  each repair: the WinMedic version, the Windows build number, Easy or Advanced
  mode, how long the scan or repair took, the health score, which check took
  longest, and for each check only counts (found, unchecked, repaired, failed,
  cancelled) plus built-in repair and error categories, with the time and a
  random session number that is new at every start. Never names of devices,
  files or folders, your user or computer name, the text of a finding, or an
  identifier that stays the same from one start to the next. *Show exactly what
  is sent* previews a real report before anything goes out, and every report
  that was sent is also written to `usage-data.log` in the log folder. The
  reports go to the developer's own server in Germany, by way of Cloudflare;
  like every server, both see your IP address. The developer's server does not
  write it down and does not pass it on to the statistics. `--scan` and
  `--auto-fix` send nothing.

## For IT admins

WinMedic also runs without its window, for scripts, remote support, and coding
agents. Scan, repair, backup, rollback, archive, and uninstall commands require
a console started as Administrator; read-only inspection commands (`--status`,
`--show`, `--list-modules`, `--history`) run without elevation (subject to
`%ProgramData%\WinMedic` permissions):

```powershell
winmedic --scan                                 # check and print findings (+ diff since last scan)
winmedic --scan --output report.html            # ... and save a report (.html, .md or .json)
winmedic --scan --output-ai ai_prompt.md        # ... or export a redacted prompt for AI assistants
winmedic --status --json --redact               # inspect the saved scan summary (no rescan)
winmedic --show <issue_id> --json --redact      # show full untruncated details for one finding
winmedic --list-modules --json                  # list all registered diagnostic module IDs
winmedic --history --last 10 --json --redact    # read recent entries from history.jsonl
winmedic --dry-run                              # show each repair and its steps, run nothing
winmedic --dry-run --fix <id1,id2> --json       # preview targeted repairs without changing anything
winmedic --fix <id> --verify --json             # repair one ID (or repeat --fix) and re-scan its module
winmedic --auto-fix                             # check and repair what is safe to repair
winmedic --only network,storage                 # run only the listed modules (preserves scan baseline)
winmedic --skip tweaks,event_log                # skip the listed modules (exit code 8 on invalid IDs)
winmedic --backups --json                       # list anchored .reg backups (SHA-256) and VSS points
winmedic --rollback <backup_id> --dry-run       # verify a backup before importing (drop --dry-run to apply)
winmedic --archive <issue_id>                   # hide an issue ID (--unarchive restores it)
winmedic --offline D:\Windows --scan            # diagnose (or --auto-fix) an offline Windows in WinRE
```

The exit code tells a script how it went: `0` fine, `1` warnings, `2` critical
problems, `3` a repair, verification, or rollback failed, `4` missing
Administrator rights, `7` a check could not run, so the findings are incomplete,
`8` invalid flags or a refused targeted action. `2` and `3` can also come with
an incomplete scan; without `--json` the console names each failed module
(`[X] Module ... failed`). Run `winmedic --help` for every flag and exit code.

## Uninstall

Click *Settings → General → Remove WinMedic*. WinMedic asks once, closes, and removes its data folder (settings, logs, reports, and registry backups) along with legacy registrations. Delete the `.exe` yourself, or run `winget uninstall` / `choco uninstall winmedic` if you installed it with a package manager. Windows restore points stay.

For scripts, `winmedic --uninstall --purge` deletes the data, and
`winmedic --uninstall` only what a version up to 1.1 registered with Windows.

## For developers

WinMedic is written in Rust with a [Slint](https://slint.dev/) (`=1.19.1`,
GPL-3.0-only) pure-CPU software-rendered desktop UI. You need Windows 10 or 11,
Rust 1.95 or newer and the MSVC build tools:

```powershell
git clone https://github.com/SecretLUL/WinMedic.git
cd WinMedic
cargo build --locked --release   # creates target\release\winmedic.exe
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains what CI checks and which parts need
extra care. Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## License

Copyright (c) 2026 Ammar (https://github.com/SecretLUL)

GPL-3.0-only, see [LICENSE](LICENSE). Version 0.8.0 and earlier were released
under the MIT License.
