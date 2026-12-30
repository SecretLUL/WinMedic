# CLI & Verification Reference

WinMedic runs headlessly for scripts, remote support, and coding agents. Scan, repair, backup, rollback, archive, and uninstall commands require an elevated Administrator console; read-only inspection commands (`--status`, `--show`, `--list-modules`, `--history`) run without elevation (subject to `%ProgramData%\WinMedic` permissions).

## Commands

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

# Uninstall
winmedic --uninstall --purge                    # remove WinMedic's data folder and legacy registrations
winmedic --uninstall                            # remove only legacy registrations (versions up to 1.1)
```

## Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | Healthy — no findings |
| `1` | Warnings found |
| `2` | Critical problems found *(may also accompany an incomplete scan)* |
| `3` | A repair, verification, or rollback failed *(may also accompany an incomplete scan)* |
| `4` | Missing Administrator rights |
| `7` | One or more checks could not run (findings are incomplete) |
| `8` | Invalid flags or a refused targeted action |

Without `--json`, failed modules are printed directly to the console (`[X] Module ... failed`). Run `winmedic --help` for every flag and exit code.

## Verify a download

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
