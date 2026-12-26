# Test Fixtures

Real Windows tool outputs used to test parsers against actual byte streams rather than assumptions.

## Rules

- **Capture, don't type:** Save raw pipe bytes as `.bin` so encoding (`src/utils/decode.rs`) is tested alongside parsing.
- **Scrub, don't invent:** Anonymize only machine names (`WINMEDIC-TEST`), user paths (`User`/`user`), SIDs (`S-1-5-21-...`), LAN IPs (`192.168.1.x`), and drive serials/unique IDs.
- **Mark constructed fixtures:** Use `*_constructed.*` and note why no real capture existed.

## Capture Environments & Encodings

Unless noted, fixtures were captured on Windows 11 Pro (25H2/26H2, builds `26200`–`26300`, German UI, OEM CP850) or Windows Sandbox (24H2 `26100`, German, SYSTEM).

- **CP850:** `dism` (DE), `reg query`, `sc`, `net`, `powercfg`, `w32tm`, `dsregcmd`, `schtasks /xml`
- **Windows-1252:** `pnputil`, `wevtutil` (German)
- **UTF-16LE:** `sfc` (no BOM), `reg export` (with BOM)
- **UTF-8 (no BOM):** `powershell` (`[Console]::OutputEncoding`), `netsh`, `curl`, `CBS.log`, `chocolatey.log`, `history.jsonl`
- **ASCII:** `dism /English`, `sc` (EN/Sandbox), `reg query` (CI Server 2025)

## Console Output — `console/`

| File(s) | Source / Command | Encoding | Notes |
| --- | --- | --- | --- |
| `curl_usage_report_{accepted,unknown_key,rate_limited,no_answer}.bin` | `curl.exe -s -w "\n%{http_code}"` vs usage receiver | UTF-8 | 200 `{}` / 200 unknown key / 429 HTML / exit 7 `000`. |
| `dism_elevation_required_{de,english}.bin` | `dism /Online /Cleanup-Image /CheckHealth` (`+ /English`) | CP850 / ASCII | Exit 740; proves `/English` overrides German UI. |
| `dism_checkhealth_healthy.bin`, `dism_scanhealth_progress.bin` | `dism /English /Online /NoRestart /Cleanup-Image /{Check,Scan}Health` | ASCII | Exit 0; `/ScanHealth` streams `\r[...]` progress bars. |
| `dism_analyze_reboot_pending.bin` | `dism /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English` | ASCII | **Exit 3010** when `RebootPending` is set (complete report). |
| `dism_restorehealth_repair_content_missing.bin`, `dism_get_wiminfo_not_a_wim.bin` | `dism /English` `/RestoreHealth` (missing payloads) & `/Get-WimInfo` | ASCII | Exit `-2146498283` (`0x800f0915`) and exit 11. |
| `sfc_{elevation_required,scannow_repaired,verifyonly_progress}_de.bin` | `sfc /verifyonly` & `/scannow` | UTF-16LE | Exit 0 even when corruptions are found; `\r`-redrawn progress. |
| `pnputil_{restart_device_denied,restart_device_no_driver_elevated,scan_devices_denied,scan_devices_elevated,enable_device_disabled_since_boot}_de.bin` | `pnputil` `/restart-device`, `/scan-devices`, `/enable-device` | Win-1252 | `/restart-device` returns **exit 0** even on access denied; disabled-since-boot returns exit 1167. |
| `pnputil_enum_drivers_de.bin` | `pnputil.exe /enum-drivers` (unelevated) | Win-1252 | 94 third-party OEM packages including `Erweiterungs-ID`, `Attribute: Declarative`/`Universal`, and `WHCP-Version: Unbekannt`. |
| `sc_qc_{disabled,demand,spooler,cmservice,hvhost,hvservice,vmcompute,group_dependency,not_installed_de,driver_disabled,depends_on_disabled_driver}.bin` | `sc qc <service>` | CP850 / ASCII | Numeric `START_TYPE`/`TYPE`, multi-line `DEPENDENCIES`, `+Group`, exit 1060 if missing. |
| `sc_query_{disabled_service,spooler,service_list,driver_disabled,depends_on_disabled_driver}.bin` | `sc query` (`type= service state= all`) | CP850 / ASCII | `STATE` + `WIN32_EXIT_CODE` (`1068`, `1077`); chain tests rename captured `WinMedicChainA`. |
| `sc_enumdepend_{cryptsvc,cryptsvc_running,spooler,none}.bin` | `sc enumdepend <svc> 65536` | CP850 / ASCII | Stopped/running dependents; `entriesread = 0` when none. |
| `net_stop_dependents_running{,_stderr}_de.bin` | `net stop cryptsvc` (stdin on NUL, without `/y`) | CP850 | Exit `-1`, prompts `(J/N)` and aborts cleanly. |
| `netsh_winsock_catalog_de.bin` | `netsh winsock show catalog` | UTF-8 | German labels, language-neutral DLL paths. |
| `netsh_tcp_global_de.bin` | `netsh interface tcp show global` | UTF-8 | German labels (`Autom. Abstimmungsgrad Empfangsfenster : normal`) alongside other `: disabled` lines (ECN, RFC 1323). |
| `dsregcmd_status.bin` | `dsregcmd /status` | CP850 | English keys even on German Windows; device name scrubbed. |
| `powercfg_{query_aspm,setacvalueindex_missing_setting}_de.bin` | `powercfg /query ... ASPM` & invalid `/setacvalueindex` | CP850 | Trailing `0x` AC/DC indices; exit 1 on missing setting. |
| `w32tm_{stripchart,stripchart_unreachable,resync_denied}_de.bin` | `w32tm /stripchart` & `/resync /force` (unelevated) | CP850 | Language-neutral offset sample; `0x800705B4` / exit 5 `0x80070005`. |
| `schtasks_query_xml_helper.bin` | `schtasks /query /tn <name> /xml` | ASCII | The background scan task of WinMedic up to 1.1; Author/SID/task scrubbed. |
| `reg_query_{wu_policy,winhttp_direct,internet_settings,run_hklm,current_build,tcpip_interfaces,clsid_find_dll_de,shell_ext_blocked,defender_policy,svchost_split_threshold,enum_configflags_disabled,display_driver_key,display_opengl_driver_name,display_opengl_driver_name_wow,session_manager_power,power,memory_management,missing_key_de,winget_portable_arp}.bin` | `reg query` across HKLM/HKCU | CP850 / ASCII | LAN IPs (`192.168.1.x`) and user paths scrubbed; proxy/EditionID/service `Start` variants **constructed** in tests from these shapes. |
| `reg_query_winsock_catalog.bin` | `reg query ...\WinSock2\Parameters\Protocol_Catalog9 /s` (CI Server 2025) | ASCII | 14× 32-bit + 14× 64-bit `PackedCatalogItem` hex blobs. |
| `reg_query_{env_path,exefile_open_command,exefile_open_unset_de,winlogon_userinit}.bin` | `reg query` for machine `Path`, `exefile\shell\open[\command] /ve`, `Winlogon\Userinit` | CP850 | Real German `(Standard)` & `(Wert nicht festgelegt)` outputs; broken/hijacked `.lnk\UserChoice`, `exefile`, `Userinit`, and `InProgress` variants **constructed** in tests. |
| `reg_query_secureboot_{state,servicing}.bin` | `reg query ...\Control\SecureBoot\{State,Servicing}` | CP850 | Real UEFI Secure Boot (`UEFISecureBootEnabled = 0x1`) & CA 2023 rollover (`UEFICA2023Status = Updated`, `WindowsUEFICA2023Capable = 0x2`). |
| `powershell_{msiexec_processes,virtualization_features}.bin` | `installer_lock::MSIEXEC_PROCESS_SCRIPT` & `bcd_hypervisor::VIRTUALIZATION_FEATURES_SCRIPT` | UTF-8 | Real JSON captures from Win32_Process (0 running) & Win32_OptionalFeature (Hyper-V/WSL2/Sandbox enabled); elevated `bcdedit` & `DISM /Get-Features` variants **constructed** in tests. |
| `powershell_firewall_status.bin` | `firewall::FIREWALL_STATUS_SCRIPT` (`Get-NetFirewallProfile`, `Get-NetConnectionProfile`, `SecurityCenter2\FirewallProduct`) | UTF-8 | All 3 profiles enabled (`NotConfigured` outbound), empty third-party firewall list; disabled/Block/3P variants **constructed** in tests. |
| `powershell_utf8.bin`, `powershell_version_info.bin` | UTF-8 encoding probe & DLL `VersionInfo` query | UTF-8 | Proves no BOM; `Company\|Product\|Version`. |
| `powershell_resolve_dns_{google,nxdomain_de,server,server_timeout_de}.bin` | `Resolve-DnsName -DnsOnly` | UTF-8 | IP lines or `FAILED\|<error_id>\|<msg>`. |
| `powershell_{appx_packages,defender_status,enable_pnpdevice_not_found_de}.bin` | `Get-AppxPackage`, Defender CIM, `Enable-PnpDevice` (missing) | UTF-8 | Enum names (`Ok`, `MP\|True`) & `FullyQualifiedErrorId`. |
| `powershell_install_media_{mount,mounted,not_an_iso}.bin` | `install_media::find_script` on Windows 11 ISO | UTF-8 | User path scrubbed; `MOUNTED`, `IMAGE`, or `FAILED`. |
| `powershell_adapters.bin` | `Get-NetAdapter -Physical` + IP interface/address | UTF-8 | LAN IP scrubbed (`192.168.1.10`); disabled variant **constructed** in tests. |
| `powershell_tcp_setting.bin` | `tcp_tuning::PS_QUERY_SCRIPT` (`Get-NetTCPSetting -SettingName Internet`) | UTF-8 | Numeric + enum name (`3\|Normal`). |
| `powershell_routes_snapshot.bin` | `routes::ROUTES_QUERY_SCRIPT` (`Get-NetAdapter -IncludeHidden` + `Get-NetIPInterface` + `Get-NetRoute`) | UTF-8 | Real Ethernet `Up` + active Radmin VPN `Up` default routes (`Store` field present); LAN IP scrubbed (`192.168.1.1`). |
| `powershell_physical_disks.bin` | `Get-PhysicalDisk` JSON (`serial`, `unique_id`, `health`, `status`, `name`) | UTF-8 | Serial/UniqueId scrubbed (`0025_3800_0000_0001.`). |
| `powershell_storage_reliability_constructed.bin` | `storage_reliability::STORAGE_RELIABILITY_SCRIPT` (`MSFT_StorageReliabilityCounter`) | UTF-8 | **Constructed:** JSON shape for NVMe/SSD wear, uncorrected read/write errors, temperature vs. `TemperatureMax`, and per-disk errors; no real worn/failing counter capture existed on the host. |
| `powershell_bitlocker_status_constructed.bin`, `powershell_bitlocker_unsupported_constructed.bin` | `storage_reliability::BITLOCKER_STATUS_SCRIPT` (`Win32_EncryptableVolume`) | UTF-8 | **Constructed:** encrypted/suspended BitLocker volume status JSON and `InvalidNamespace`/`InvalidClass` unsupported-SKU shape (never queries recovery password secrets). |
| `powershell_av_products.bin` | `uac_pol::AV_PRODUCTS_SCRIPT` (`SecurityCenter2\AntiVirusProduct`) | UTF-8 | Real JSON capture (Windows Defender only); missing-namespace, active/network/removable/locked, and orphaned 3P variants constructed in tests. |
| `powershell_special_partitions.bin` | `storage::SPECIAL_PARTITIONS_SCRIPT` JSON (`Win32_Volume`, `MSFT_Disk`, `MSFT_Partition`) | UTF-8 | 1 TB GPT disk (`partition_style` 2): ESP, MSR, `C:`, 2 GB WinRE. Unelevated (`max_shrink_bytes` null). |
| `powershell_pnp_signed_drivers.bin` | `driver_store::BOUND_DRIVERS_SCRIPT` (`Win32_PnPSignedDriver`, unelevated) | UTF-8 | 233 bound inbox and OEM PnP driver rows; printer/volume UUIDs and hardware serials/MACs scrubbed. |
| `powershell_battery_none.bin` | `power_battery::BATTERY_HEALTH_SCRIPT` (`Win32_Battery`) | UTF-8 | Real battery-less Windows 11 desktop JSON (`has_battery: false`). Laptop capacity JSON and elevated `powercfg /requests` remain constructed in tests. |
| `powershell_restore_points.txt` | `Get-ComputerRestorePoint` (transcribed, not raw pipe bytes) | ASCII | Raw WMI UTC timestamps (`YYYYMMDDHHMMSS.ffffff-000`). |

*Note:* English/German DISM verdicts in `src/modules/system_integrity.rs` come directly from `CbsProvider.dll.mui` (`en-US` / `de-DE`).

## Files — `files/`

| File(s) | Source / Notes |
| --- | --- |
| `reagent_enabled.xml` | `C:\Windows\System32\Recovery\ReAgent.xml`, `InstallState state="1"`. |
| `cbs_sfc_{verifyonly_found_damage,scannow_repaired,verifyonly_clean}.bin` | Byte-for-byte `CBS.log` slices (`DEPLOY [Pnp] Corrupt file:` / `Repaired file:`). |
| `cbs_{scanhealth,restorehealth}_backups_missing.bin` | `CBS.log` slices with 328 `CSI Payload Corrupt (n)` entries in component `r` folders. |
| `cbs_container_installer_{rolled_back,rolled_back_again,installed}.bin` | `CbsPersist_*.log` slices showing Sandbox install `0x800f0922` rollback and `S_OK` recovery. |
| `reg_export_{session_manager_power,display_driver_key}.bin` | `reg export` UTF-16LE BOM files (76-char hex line wrapping for rollback verification). |
| `hosts_blocking_update.bin` | `hosts` file (UTF-8 BOM, LAN IP scrubbed) blocking `fe3.delivery.mp.microsoft.com` and `ocsp.digicert.com`. |
| `history_{scheduled_tasks_switched_off,glued_lines}.bin` | `%APPDATA%\WinMedic\logs\history.jsonl` slices (including pre-0.8.0 glued `}{` lines). |
| `chocolatey_log_uninstall_changed_exe.bin` | Filtered `chocolatey.log` from Sandbox uninstall after in-place binary replacement. |

## Event Log — `events/`

Captured via `wevtutil qe <Log> /q:<query> /f:xml /rd:true`; `<Computer>` replaced with `WINMEDIC-TEST` and user SIDs with `S-1-5-21-0-0-0-<RID>`.

| File(s) | Notes |
| --- | --- |
| `kernel_power_41.xml`, `wer_bugcheck_1001.xml`, `system_errors.xml` | Real System log XML events (Kernel-Power 41, WER 1001 0x9F, SCM/DCOM level-2). |
| `windows_search_events.xml` | Real Application log `Microsoft-Windows-Search` (`EventSourceName='Windows Search Service'`) XML events; ESENT corruption, Kernel-Power 506/507, and Power-Troubleshooter Event 1 samples remain constructed in unit tests. |
| `wevtutil_{wu_installed_19_de,crashes_july,service_installed_7045,msi_installed_1033,system_oldest_event,wu_failed_20_store,app_error_1000,app_error_1000_winmedic}.bin` | Raw `wevtutil` pipe bytes (Win-1252 on German Windows; user paths scrubbed to `user`). |
| `wevtutil_tpm_wmi_1808.bin` | Real System log `Microsoft-Windows-TPM-WMI` Event 1808 (CA 2023 rollover complete; `<Computer>` scrubbed; 1795/1796/1801 **constructed** in tests). |
| `wevtutil_code_integrity_3033_3089.bin` | Real `Microsoft-Windows-CodeIntegrity/Operational` Event 3033 (user-mode `.dll`) + ActivityID-correlated Event 3089 (`<Computer>` and SID scrubbed; `.sys` HVCI blocks **constructed** in tests). |
| `storage_errors_constructed.xml` | **Constructed:** Classic driver events (`disk` 7/51/153, `Ntfs` 55, `stornvme`/`storahci` 129) modeled on real `volmgr` 162 shape. |
| `app_error_1000_unnamed_constructed.xml` | **Constructed:** Classic unnamed-`<Data>` `Application Error` 1000 (15- and 17-element variants). |
| `whea_constructed.xml` | **Constructed:** `WHEA-Logger` events using exact manifest `EventData` field names (`ApicId`, `MCABank`, `MciStat`, etc.). |
| `capi2_4107_constructed.xml` | **Constructed:** `Microsoft-Windows-CAPI2` Event 4107 on `Application` channel modeled on the real Windows manifest (`wevtutil gp Microsoft-Windows-CAPI2 /ge:true /gm:true`), because no real CAPI2 4107 events existed on the capture host. |
| `resource_exhaustion_2004_constructed.xml`, `resource_exhaustion_2004_single_constructed.xml` | **Constructed:** System log `Microsoft-Windows-Resource-Exhaustion-Detector` Event 2004 (`<UserData><MemoryExhaustionInfo>`) modeled on the real Windows manifest (`wevtutil gp`) and documented schema; no Event 2004 records existed on the capture host. |

## Capturing New Fixtures

```powershell
$psi = New-Object System.Diagnostics.ProcessStartInfo 'dism.exe', '/English /Online /Cleanup-Image /CheckHealth'
$psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
$p = [System.Diagnostics.Process]::Start($psi)
$ms = New-Object System.IO.MemoryStream; $p.StandardOutput.BaseStream.CopyTo($ms); $p.WaitForExit()
[IO.File]::WriteAllBytes("$PWD\tests\fixtures\console\dism_checkhealth_healthy_english.bin", $ms.ToArray())
```
