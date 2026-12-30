# Safety & Privacy

## Safety

- **Read-only scanning:** Scanning only reads. Nothing changes until you click **Repair**.
- **Restore points & verified registry backups:** Before repairing, WinMedic creates a Windows restore point (repairing a disabled VSS service or cramped VSS shadow storage first when selected) and backs up every registry key it deletes from or rewrites. If Windows will not create a restore point, WinMedic asks before repairing without one. Backups can be rolled back under **Settings** — each `.reg` backup is HKLM-anchored and SHA-256 verified through a pinned file handle before `reg import`.
- **Deterministic repair order:** Multiple selected repairs execute in deterministic dependency phases (`network/time` → `policies/services` → `storage/cleanup` → `DISM` → `SFC` → `reboot-requiring fixes`).
- **Destructive & reboot repairs stay opt-in:** Repairs that delete files you may want to keep (such as emptying the Recycle Bin or a cache, which cannot be undone) or require a restart are never pre-selected for you. You decide on those in Advanced mode, and WinMedic asks before deleting.
- **Different admin account awareness:** When WinMedic runs as a different administrator account than the signed-in user, per-user checks and repairs are skipped and reported as unchecked.
- **Verify changes & get help safely:** Re-scans show a compact before/after **Scan Diff** (`resolved · still open · new`). For manual or hardware issues, **Copy for AI** (`P`) copies a privacy-redacted summary (username, computer name, and profile paths removed) ready to paste into ChatGPT, Claude, or Gemini.
- **Open source & tested against real Windows:** Checks are tested against output captured from real Windows installations, and every change runs a real read-only scan in CI.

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
