# How WinMedic works

The [README](../README.md) says what WinMedic does. This page is the detail
behind it: exactly what each check looks at and runs, how repairs are made safe,
what can be undone and how, the settings, the update check, every shortcut and the command
line.

## Core Diagnostic & Healing Modules

### System Integrity

- **What it checks:**
  - DISM Component Store corruption (not when DISM's last report lists only
    missing backup copies, which Windows 11 24H2 and later leaves behind; that
    report is read from the end of CBS.log and, when it holds none, from the
    rest of it and the `CbsPersist_*.log` archives, the newest first).
  - SFC system file integrity (the files SFC's last run gave up on or found
    damaged and left so, read from that run in the last 8 MB of CBS.log, so it
    stands until SFC runs again).
  - CBS logs, VSS shadow copy health, a switched-off Windows Recovery
    Environment (`InstallState` in `ReAgent.xml`), and WMI classes that fail to
    answer.
  - App packages of this user whose `Status` is not `Ok` (`Get-AppxPackage`:
    Start, Settings, the Store; one on a drive that is not connected,
    `PackageOffline` or `DataOffline`, is advice to connect it, and one a Store
    install or update is working on, `DeploymentInProgress` or `Servicing`, is
    no finding).
  - Feature installations Windows rolled back at a start: an advanced
    installer's `Failed execution of queue item Installer: <name> ({GUID}) with
    HRESULT ...` and then the queue's `CBS_E_INSTALLERS_FAILED` (0x800f0922), in
    the last 8 MB of CBS.log and of each `CbsPersist_*.log`, unless a later
    start ran the same installer through (a rollback found there is checked
    against the logs as a whole, read a line at a time, so an installation
    further back in a newer log still counts). For the Container Installer
    (Windows Sandbox and other container features) it names what keeps the
    service it waits for, CmService, from starting, down to the device.
- **What it fixes:**
  - Runs `DISM /RestoreHealth`, `sfc /scannow`, repairs Volume Shadow Copy
    services, `reagentc /enable`, `winmgmt /salvagerepository` — the last two
    read the state back afterwards.
  - A rolled-back feature installation is advice: repair what its installer
    waited for, restart, then install the feature again.
  - SFC exits 0 whatever it found, so its result is read from the lines it adds
    to CBS.log: files it repaired, and files it found damaged and left so.
  - A damaged app package is advice to repair or reset the app in Settings or to
    reinstall it from the Store: registering it again
    (`Add-AppxPackage -Register`) does not take the status off it.

### Windows Update & Services

- **What it checks:**
  - `wuauserv`, `bits`, `cryptsvc`, bloated `SoftwareDistribution\Download`
    cache.
  - A restart Windows Update or servicing waits for (`Auto
    Update\RebootRequired`, a CBS `RebootPending` key that still holds work; not
    `PendingFileRenameOperations`, which any installer fills and a boot can
    leave behind).
  - Updates that failed to install at least twice since the last install of the
    last 30 days (event 20 of `WindowsUpdateClient`, without Store apps and
    Defender signatures).
- **What it fixes:**
  - Sets a disabled service back to Manual and reads the start type back.
  - Empties the download cache between stopping the three services and starting
    them again, checking each one's state with `sc query`, and starts them again
    when the run ends early. Services that run and depend on them
    (`sc enumdepend`; AppLocker's Application Identity depends on `cryptsvc`)
    are stopped first and started again after them: `net stop` would ask before
    stopping them and, with nobody to answer, stop nothing.
  - A failing update's `errorCode` names the repair: DISM for a damaged
    component store, free space, the network, proxy and hosts checks, the clock,
    a disabled service. Any other code offers the component reset Microsoft
    describes (starts unticked, the update history is empty afterwards): the
    three services stopped and checked, `SoftwareDistribution` and `catroot2`
    renamed, the services started and checked; the next scan shows whether the
    update installed.
  - A restart Windows is waiting for is advice: the window offers the restart.

### Network & DNS

- **What it checks:**
  - Physical adapters switched off in Windows (`AdminStatus` Down, which the
    address check never saw).
  - Physical adapters that asked for a DHCP address and got only a 169.254.x.x
    stand-in.
  - DNS name resolution through the machine's *own* resolver
    (`Resolve-DnsName`, two independent names, never a pinned public server).
  - DNS servers typed in on a connected adapter (`NameServer` under
    `Tcpip\Parameters\Interfaces`) of which none answers
    `Resolve-DnsName -Server` (judged only while 1.1.1.1 answers a ping).
  - A ping to 1.1.1.1 by address (no name lookup), asked only when names do not
    resolve or none of the DNS servers typed in on an adapter answers.
  - Winsock catalog entries whose DLL is gone.
  - A proxy set for the user that nothing answers at, a broken Proxy Auto-Configuration (`AutoConfigURL`) script URL, and a WinHTTP proxy (the one Windows Update and the Store use) that nothing answers at (none are judged while the PC reaches nothing at all, unless the proxy is on the PC itself; `file://` PAC URLs are ignored).
  - Dead catch-all (`.`) NRPT (Name Resolution Policy Table) rules left behind by uninstalled or broken VPN clients (corporate split-DNS namespaces, DirectAccess, DNSSEC-only rules, and working VPN or localhost resolvers are never flagged; when offline or DNS still works, the finding starts unticked so an intentional VPN killswitch is never removed silently).
  - Windows NCSI active internet connectivity probing explicitly disabled in the registry (`EnableActiveProbing = 0` under `NlaSvc\Parameters\Internet`), which causes the "No internet" globe icon and Store/Office offline errors even when browsing works.
- **What it fixes:**
  - `Enable-NetAdapter` for a switched-off adapter (ticked only when no other adapter is connected), `ipconfig /renew <adapter>`, automatic DNS again for an adapter whose servers are dead (the adapter's TCP/IP key is backed up first, `Set-DnsClientServerAddress -ResetServerAddresses`, the old servers are named), `ipconfig /flushdns`, `ipconfig /registerdns`, `netsh winsock reset` (needs a restart, starts unticked), switching the dead user proxy off (its address is kept), removing a dead `AutoConfigURL` (after backing up the key, leaving `ProxyEnable`/`ProxyServer` untouched), `netsh winhttp reset proxy`, removing a dead catch-all NRPT subkey (HKLM-anchored backup first, followed by `ipconfig /flushdns`, and skipped if DNS started resolving again in between), and re-enabling NCSI `EnableActiveProbing = 1` (single-value backup first).
  - Each repair reads the result back (the adapter's `AdminStatus`, the address, the DNS servers, the resolver, the proxy switch, `AutoConfigURL`, the WinHTTP value, the NRPT subkey, `EnableActiveProbing`) and fails honestly if nothing changed. The one exception is the Winsock reset: it takes effect only after a restart, so nothing is read back, and the next scan after the restart checks the catalog again.
  - Being offline altogether is advice: the router, the cable or the Wi-Fi, not
    Windows.

### Memory Test Results

- **What it checks:**
  - The result of the last Windows Memory Diagnostic (90 days).
- **What it fixes:**
  - Nothing: a failed memory test is advice, since no software repair fixes RAM.
  - A passed one logged after every crash or WHEA error that offers the test
    turns those findings into advice: the test has been run, and the BIOS steps
    are what is left.

### Crash Dump & BSOD Analyzer

- **What it checks:**
  - Kernel minidumps of the last 30 days and bugcheck / unexpected-shutdown
    events: stop codes, GPU timeouts, memory-class stop codes. Any other crash
    is reported by its stop code; no driver is named, since a dump lists every
    driver that was loaded, not the one that crashed. One crash is reported as
    one, from two on as a recurring history.
  - When there are at least two crashes: what changed in the week before the
    first one of the last 30 days, from the event logs — updates from Windows
    Update (without Store apps and Defender signatures), kernel drivers at their
    first install (only when the System log reaches back before that week, since
    tools register their driver again on every start), programs installed with
    Windows Installer; and the newest restore point made before that first crash
    (`Get-ComputerRestorePoint`, which needs Administrator; its `CreationTime`
    is a WMI date in UTC), which System Restore can go back to — removing the
    programs, drivers and updates installed since and keeping personal files.
    With no change found, only a point from that week is named.
  - Explorer crashing at least twice in 30 days in a module outside Windows
    (Application Error 1000, `AppName` explorer.exe, `ModulePath`), named by the
    program its version resource names; not when every CLSID the module is
    registered under is in `Shell Extensions\Blocked` already, or it is no
    longer registered (its crashes stay in the log for 30 days, but Explorer no
    longer loads it), or the program was updated since: only crashes in the
    version of the file that is there now count.
  - Recurring graphics driver resets (GPU TDR, `Display` Event 4101 occurring at least twice in 30 days even without a blue screen), correlated with the same 7-day timeline of recent updates, drivers, programs, and restore points.
  - CPU firmware/thermal power throttling (`Microsoft-Windows-Kernel-Processor-Power` Event 37 occurring in at least 3 distinct episodes over 14 days; multi-core bursts within 60 seconds are grouped into one episode to avoid one-off boot noise), and an artificially capped AC maximum processor state (`powercfg /query SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX` < 100 % on AC power only; battery DC caps never trigger a finding).
- **What it fixes:**
  - Schedules the Windows Memory Diagnostic for the next start
    (`bcdedit /bootsequence {memdiag}`, needs a restart, starts unticked) for
    memory-class crashes.
  - Deletes crash dumps older than 30 days and reports how many were deleted.
  - Restores an artificially capped AC `PROCTHROTTLEMAX` power setting back to 100 % (`powercfg /setacvalueindex ... 100` + `/setactive SCHEME_CURRENT`, starts unticked), reads it back, and reports the old percentage.
  - GPU crashes, GPU TDR resets, CPU firmware throttling, the crash history and the changes and restore point before the crashes are advice: the dumps of the last 30 days are the evidence and stay, and firmware throttling points to cooling, dust, power supply, or BIOS rather than reinstalling Windows.
  - An Explorer add-on that keeps crashing it can be blocked (starts unticked;
    updating or uninstalling the program is the better fix): the CLSIDs the DLL
    is registered under (`reg query ... \CLSID /s /d /f`, HKLM and HKCU) are
    added to `Shell Extensions\Blocked` after a backup of that key, and read
    back. With nothing left to block, the repair fails and says that nothing was
    changed.

### Storage & Filesystem

- **What it checks:**
  - Dirty bit on the drive Windows is on, which is not always `C:` (WMI
    `DirtyBitSet`, `fsutil dirty query` as the fallback).
  - SMART drive health.
  - Storage errors Windows logged in the last 30 days (disk 7, 51, 153, Ntfs 55,
    stornvme and storahci 129, warnings and errors only, the newest 20; at 20,
    bad blocks, paging errors and file system damage are read again on their
    own, so a burst of resets cannot hide them).
  - Low free space on the Windows system drive (`%SystemDrive%`, independent of page file checks: warning under 10 GiB, critical under 3 GiB), on the UEFI EFI System Partition (matched by GPT GUID `{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}`: warning under 15 MiB, critical under 5 MiB; standard 100 MB ESPs with ~60 MB free are never flagged), and on the WinRE recovery partition (GPT GUID `{de94bba4-06d1-4d40-a16a-bfd50179d6ac}`: warning when under 250 MiB free or total size, explaining Windows Update errors `0x80070643`, `0xc1900104`, and `0x800f0922`). Legacy BIOS installs without ESP/WinRE partitions produce no false positives.
  - Disabled NTFS SSD TRIM (`fsutil behavior query DisableDeleteNotify` with `NtfsDisableDeleteNotify` registry fallback), checked only when at least one SSD or NVMe drive is present via `MSFT_PhysicalDisk` (`MediaType` 4/5 or `BusType` 17 — never raised on HDD-only systems).
  - Temporary files in `%TEMP%` and `%SystemRoot%\Temp` (counted in bytes), and
    an icon cache (`Explorer\iconcache_*.db`) above 256 MB.
- **What it fixes:**
  - Runs `chkdsk /scan` on that drive and reads its exit code and the dirty bit
    back (Windows checks the drive at the next start and clears the bit).
  - Re-enables SSD TRIM (`fsutil behavior set DisableDeleteNotify 0`) and reads the setting back to verify.
  - Cleans the temp folders of what was written more than a day ago and says
    what it freed.
  - Rebuilds the icon cache by stopping Explorer, deleting it and starting
    Explorer again (starts unticked).
  - Storage errors and low system/ESP/WinRE partition space are advice: back up first, free space (or run WinMedic's cleanup repairs for `%SystemDrive%`), or resize recovery partitions intentionally.

### Registry & Autostart

- **What it checks:**
  - `Run` entries (HKCU and HKLM) whose program is gone from a fixed drive of
    this PC. A program on a mapped network drive (which WinMedic, running as
    Administrator, does not see), a removable or unplugged drive, or a share
    (`\\server\share`) is left alone: that it cannot be found proves nothing. So
    is one Windows cannot look at, as on a volume that is still locked or
    damaged: only "not found" counts.
- **What it fixes:**
  - Backs up the `Run` key to `.reg`, deletes the entry by its real name and
    reads the key back.

### System & Cache Cleaner

- **What it checks:**
  - WinSxS component store bloat (`DISM /AnalyzeComponentStore`), Delivery
    Optimization cache, browser caches (Chrome, Edge, Brave, every installed
    Opera flavour incl. GX, Firefox — all profiles), setup & CBS logs (not
    CBS.log or the `CbsPersist_*.log` files, which System Integrity reads), WER
    crash archives, D3D shader & certificate caches, your Recycle Bin (this
    account's, on the fixed drives), system temp.
  - To avoid repeating the multi-minute `DISM /AnalyzeComponentStore` run on
    consecutive scans, WinMedic keeps a short-term cache (up to 24 hours) in
    `%APPDATA%\WinMedic` keyed to the Component Based Servicing registry
    markers (`LastModified_UTC`, `Packages` subkey count and last-write time).
    Any marker change, pending reboot/servicing flag, or `StartComponentCleanup`
    run invalidates the cache and triggers a fresh DISM analysis; a completed
    post-cleanup verification refreshes it for the next rescan.
- **What it fixes:**
  - Runs `StartComponentCleanup` and counts the reclaimable packages before and
    after it; "before" is the scan's count when that is less than ten minutes
    old, so DISM does not analyse the store once more. DISM counts packages the
    cleanup never removes, such as the 24H2 checkpoint cumulative update: a
    cleanup that removed none says "Nothing to remove" instead of failing, the
    number it left is kept in `%APPDATA%\WinMedic`, and the finding comes back
    only when DISM reports a different one.
  - Purges the caches you select, and skips locked files instead of aborting the
    sweep. Only raises a finding once a target actually holds something worth
    reclaiming (10 MB, 50 MB for browser caches), so a directory Windows has
    begun refilling is not reported as an unfixed issue.

### Scheduled Tasks

- **What it checks:**
  - Tasks whose action points at a deleted program on a fixed drive of this PC
    (`Get-ScheduledTask`; a program on a mapped, removable or absent drive or on
    a share is left alone, since the elevated scan cannot tell it is gone, and
    so is one named through a variable of one account, such as `%LOCALAPPDATA%`,
    which would be looked up in the profile of the account WinMedic runs as).
    Known retired Windows inbox tasks whose binary Microsoft removed while
    leaving the task registered (such as `\Microsoft\Windows\UpdateOrchestrator\`
    tasks pointing at `MusNotification.exe` on Windows 11) are logged and
    skipped rather than reported as warnings.
  - Tasks whose last run failed with a real error code rather than a `SCHED_S_*`
    status (1056 from `sc.exe` is a success: the service it was to start ran
    already; an informational value such as 0x40010004, and a COM handler's
    result without the failure bit, are no failure), and tasks with missed runs
    — tasks that are already disabled are skipped, since they fire on no
    trigger.
  - Windows' own tasks that WinMedic itself switched off and that are still off:
    up to 0.9.0 that was its only repair for a failing task. WinMedic's history
    (`history.jsonl` and its rotated files in `%APPDATA%\WinMedic\logs`) names
    each one with its date; a task it does not name was switched off by the user
    or another tool and is left alone, and so is one whose program does not
    exist, which would only fail once it is on (the scan's log names it).
- **What it fixes:**
  - Disables the task with `Disable-ScheduledTask` — reversible with
    `Enable-ScheduledTask`; nothing is deleted. A task Windows protects refuses,
    and stays as it is.
  - Windows' own tasks (`\Microsoft\Windows\`, and Explorer's
    `CreateExplorerShellUnelevatedTask`) are never switched off: switched off,
    what they look after (the clock, Secure Boot updates) stops without a word.
    One whose program is gone is advice. One whose last run failed is no
    finding: there is nothing to repair and nothing for the user to do, so the
    scan's log names it and the health score is not touched. The same holds for
    a failing Office task (`\Microsoft\Office\`): Office registers its tasks
    again with every update, which switches a disabled one back on.
  - The task's state is read back afterwards, so a disable Windows accepts
    without applying is reported as a failure rather than as a repair.
  - A task of Windows that WinMedic switched off is switched back on with
    `Enable-ScheduledTask` after the history and the task's state are read
    again, and its state is read back the same way.

### Page File & Memory

- **What it checks:**
  - No page file set up on any drive (`PagingFiles` in the registry), page file
    on a volume with under 2 GB free, or with under 10 % free where that is less
    than the file may still grow to (three times the RAM, at least 4 GB, at most
    an eighth of the volume), manually fixed limits that together are below
    RAM/8 (not while one page file is system managed), or with an inverted
    min/max range.
- **What it fixes:**
  - Hands the page file back to Windows (system managed) or re-enables automatic
    management; the nearly-full-drive finding is advisory and changes nothing.

### WHEA Hardware Logger

- **What it checks:**
  - Windows Hardware Error Architecture (WHEA) physical faults of the last week
    at least: CPU Cache Hierarchy (Event 19), Fatal Machine Checks (Event 18),
    PCIe Root Port bus errors (Event 17), RAM/Memory controller parity errors
    (Event 47), fatal hardware errors (Event 1: only the raw error record, so no
    component is named; advice).
- **What it fixes:**
  - Switches PCIe Link State Power Management off
    (`powercfg /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0`, on mains
    and battery), reads it back and names the old values; when the scan finds
    ASPM off already (`powercfg /query`), the PCIe finding is advice, since the
    errors stay in the log for a week.
  - Schedules the Windows Memory Diagnostic for the next start (starts
    unticked); names the core (APIC ID) and bus:device:function.

### Tweaks & Policies

- **What it checks:**
  - What tweak and debloat tools leave behind: 24 core services disabled (DHCP,
    DNS, Event Log, WMI, audio, update, Store, sign-in, time, search …).
  - Windows system devices disabled in Device Manager (problem code 22, matched
    by hardware ID): the Microsoft Hypervisor Service, without which HvHost
    fails and Windows Sandbox does not install, and as unticked hints the NDIS
    Virtual Network Adapter Enumerator and the High Precision Event Timer.
  - Services that stopped with an error (`sc query`: stopped, an exit code other
    than 0 and 1077, "never started"), followed through what they depend on
    (`DependOnService` from `sc qc`, at most six services deep, past services
    that run) to the drivers and the devices bound to them that report a problem
    code — the chain, such as "CmService cannot start: HvHost failed (exit code
    31) because the device 'Microsoft Hypervisor Service' is disabled", leads
    that device's finding and makes a hint a ticked warning; for a device that is
    no Windows system device the chain is a finding of its own, an unticked
    repair when the device is disabled (someone may have disabled it on purpose)
    and advice for any other problem.
  - `SvcHostSplitThresholdInKB` above the memory Windows has
    (`GlobalMemoryStatusEx`), which keeps services grouped in shared processes as
    on PCs with under 3.5 GB.
  - Windows Update and Store policies on a PC outside a domain (the Store
    policies only on Enterprise and Education, by `EditionID`: Home and Pro do
    not read them; 'Check for updates' switched off by policy,
    `SetDisableUXWUAccess`, is a hint, since updates still install;
    `DoNotConnectToWindowsUpdateInternetLocations` counts only with a WSUS
    server, without which it does nothing).
  - A service that stopped with error 1068 because a driver it depends on is
    switched off (`START_TYPE` 4 in `sc qc`) and not loaded, which is advice
    that names the driver, since WinMedic does not know which start type it had.
  - Defender switched off by policy (`DisableAntiSpyware`,
    `DisableRealtimeMonitoring` and the like) while `Get-MpComputerStatus`
    reports real-time protection off and Windows Security knows no other
    antivirus switched on.
  - Hardware-conditional services disabled while matching physical hardware is installed: `WlanSvc` (only when a physical Wi-Fi adapter is present via `MSFT_NetAdapter`) and `bthserv` (only when a physical Bluetooth adapter is present via `GUID_DEVCLASS_BLUETOOTH` on a hardware bus).
  - Boot Configuration Data (`BCD` / `msconfig`) traps queried via WMI `BcdStore` (with `bcdedit /enum {current}` fallback): `numproc` limiting logical CPU cores, `truncatememory` / `removememory` capping RAM, `useplatformclock`, stuck `safeboot`, `testsigning`, and `nointegritychecks` — all `RiskScore::High`, starting unticked and requiring a restart.
  - Temporary Windows user profile (`.bak` bug in `ProfileList`): reported as critical advice naming the original profile path from the `.bak` key so you know your files are still on disk; WinMedic never modifies or deletes user profiles automatically.
  - Broken Image File Execution Options (`IFEO`) debugger leftovers for `taskmgr.exe`, `cmd.exe`, `regedit.exe`, `msconfig.exe`, `powershell.exe`, and `explorer.exe` whose debugger executable on a fixed drive is gone (legitimate existing debuggers like Process Explorer are left untouched), plus an empty or modified `Winlogon\Shell` (starts unticked, requires restart).
  - Non-domain / non-Entra policies locking built-in tools or app privacy (`DisableTaskMgr`, `DisableRegistryTools`, `DisableCMD`, `LetAppsAccessMicrophone`, `LetAppsAccessCamera`) and `AuthRoot\DisableRootAutoUpdate = 1` (all start unticked; local Group Policy `Registry.pol` entries are respected).
  - TLS 1.2 client protocol explicitly disabled (`SCHANNEL\Protocols\TLS 1.2\Client` `Enabled = 0` or `DisabledByDefault = 1`; starts unticked, requires restart), and overbroad Windows Defender exclusions (`Get-MpPreference` / policy exclusions covering whole drives, `*`, `Windows`/`Users`/`ProgramData`, or global executable extensions such as `.exe`, `.dll`, `.ps1`, `.bat`, `.cmd`, `.vbs`, `.scr` — normal project/user folders are ignored; advice-only).
  - Hosts entries that block update, Store, activation, sign-in or
    certificate-revocation endpoints (telemetry blocks are left alone).
- **What it fixes:**
  - Sets disabled core or hardware-conditional services back to Automatic or Manual (`WlanSvc` -> Automatic + start, `bthserv` -> Manual) and reads the start type back.
    Windows does not let Administrators change six of them with `sc config` (DNS
    Client, Base Filtering Engine, Windows Defender Firewall, Windows Installer,
    AppX Deployment Service, Client License Service): for those it backs up
    `Start` under `HKLM\SYSTEM\CurrentControlSet\Services\<service>`, writes it
    and reads it back from the registry; Windows applies it at the next restart,
    so that repair starts unticked and waits for the restart.
  - Removes `BCD` boot traps with `bcdedit /deletevalue {current} <element>` and reads the BCD state back (requires restart).
  - Removes dead IFEO `Debugger` values (single-value backup + `reg delete` + read-back), restores `Winlogon\Shell` to `explorer.exe` (single-value backup + read-back, requires restart), removes non-domain tool/privacy/`AuthRoot` policy values (backup + `reg delete` + read-back), and re-enables TLS 1.2 client (`export_key_with` backup + restore + read-back, requires restart).
  - Enables a disabled system device with `Enable-PnpDevice` (once, however many
    services wait for it) after backing up its `ConfigFlags`, and reads its
    problem code back; any other disabled device the same way, but only after
    following the chain again: once no service waits for it, it stays disabled
    (not `pnputil /enable-device`, which refuses a device that has been disabled
    since Windows started).
  - Sets `SvcHostSplitThresholdInKB` back to 3.5 GB (3670016) after backing it
    up and reads it back, which takes effect after a restart.
  - Backs up and deletes exactly the policy values named (never ones from the
    local Group Policy), and for Defender has Windows announce a policy refresh
    (`gpupdate /target:computer /force`), without which Defender does not notice
    that the policy is gone, and checks that real-time protection comes on
    again.
  - Backs up the hosts file and comments out only the blocking names.

### Clock & Restart

- **What it checks:**
  - Clock offset against `time.windows.com` (`w32tm /stripchart`, 1 min =
    warning, 1 h = critical).
  - Windows running 14 days or more without a restart — counting sleep and Fast
    Startup "shutdowns", which do not end it.
- **What it fixes:**
  - `w32tm /resync /force` and a new measurement.
  - With Fast Startup on, turns it off (registry backup, read back) so "Shut
    down" starts Windows fresh, then asks for one restart. With Fast Startup
    off, the overdue restart is advice: restart Windows.

### Devices & Drivers

- **What it checks:**
  - Connected devices with a problem code, the warning sign in Device Manager,
    asked of the device manager itself (SetupAPI and CfgMgr32, no WMI): stopped,
    driver failed to load or start, no driver. Disabled, disconnected and safely
    removed devices are left alone; Windows' own system devices that tuning
    tools disable are reported by Tweaks & Policies.
  - A working graphics card whose OpenGL driver is registered at a file that is
    gone (`OpenGLDriverName`, `OpenGLDriverNameWow` in its driver key): OpenGL
    games and programs then get Windows' OpenGL 1.1 in software, or do not
    start. Judged only when the entry is one path into the driver store, as
    current drivers write it.
  - A stuck print queue: print jobs in `spool\PRINTERS` older than an hour, or a
    spooler set to start automatically that is stopped (a spooler switched off
    on purpose is left alone).
- **What it fixes:**
  - `pnputil /restart-device` for a stopped device, `pnputil /scan-devices` for
    a missing driver. Both read the device's state back, since pnputil exits 0
    even when it was refused, and a failed attempt unticks itself so subsequent
    runs (and Easy mode) do not keep looping on the same device without a
    driver or hardware change. When the Windows Update policy
    `ExcludeWUDriversInQualityUpdate = 1` keeps drivers out of Windows Update,
    missing-driver findings become advice pointing to the manufacturer and
    policy instead of offering `pnputil /scan-devices`. Before Windows 10 2004
    pnputil has neither switch, and the findings point to Device Manager
    instead. A blocked or unsigned driver, a switched-off driver service and a
    device waiting for Windows to restart are advice: restarting the device
    cannot clear them.
  - A graphics card's OpenGL entry is pointed at the file of the same name
    beside its Direct3D driver (`UserModeDriverName`), its own driver package,
    after a backup of the entry, and read back with a check that the file is
    there. The repair starts unticked, and Windows has to restart. Without that
    file, the finding says to install the graphics driver again.
  - The print queue: `net stop spooler`, after the services that run and depend
    on it (Fax, for one), and a check that it stopped, the waiting jobs deleted,
    `net start spooler` and then those services, then a check that they run and
    the folder is empty (the waiting jobs are lost).

The Recycle Bin is classified `RiskScore::High` and is **deselected by default**, so `--auto-fix` never empties it unattended. Every Page File & Memory finding is `RiskScore::High` for the same reason — each one needs a restart before it takes effect — and is likewise deselected. A scheduled task that merely *fails*, rather than pointing at a deleted program, is deselected too: switching it off is a judgement call, so it is left for you to tick. So is the overdue restart: turning Fast Startup off trades boot speed for a clean start, which is yours to decide. And a device without a driver: Windows already looked for one when the device arrived, and it is often an extra function nobody uses. The Winsock reset, the memory test, the service grouping threshold, the OpenGL entries of a graphics card and the icon cache rebuild start unticked as well: the first four need a restart, the last restarts Explorer. The installer package cache is deliberately left alone: Microsoft advises against emptying it, and repairing or uninstalling the products installed from it needs those installers.

### A repaired finding stays repaired

A scan must not re-raise what a repair has already dealt with, and must not raise anything a repair could never clear. Three rules enforce that:

- **A disabled scheduled task is not a finding.** Disabling is the only thing the repair does, and Windows never resets a task's `LastTaskResult` or restores its deleted program — so a task the scan reported again after it had been switched off could never be cleared, no matter how often you repaired it. The one exception is a task of Windows that WinMedic's own history says it switched off: that one is offered to be switched back on.
- **Cleanup targets have a floor.** Every directory the cleaner sweeps is one the system refills by itself: a service writes its next log line, Explorer rewrites the Recycle Bin's `desktop.ini` shell stub, a browser caches the next favicon. Below the floor there is nothing to decide, so nothing is reported.
- **DNS is tested through your resolver, and verified after the repair.** The check never pins a public DNS server, because networks that block outbound port 53 would otherwise produce a permanent critical finding that `ipconfig /flushdns` cannot possibly fix. After the repair the resolver is asked again, and the fix fails with the reason if names still do not resolve.
- **A service repair is read back.** After setting a disabled service to start on demand, WinMedic asks Windows for the start type again; a group policy that silently keeps the service disabled turns the repair into a failure with that reason, not into a "fixed" that the next scan contradicts. A service whose start type only the registry can change is read back from the registry: the service manager keeps reporting it disabled until Windows restarts.

### Every display language, not just English

The tools WinMedic asks — DISM, `sc`, `wevtutil`, `netsh`, `fsutil` — answer in the Windows display language, and each writes into a pipe in its own encoding: the OEM code page, UTF-16 or UTF-8. WinMedic therefore:

- reads **language-neutral values** wherever one exists: `sc qc`'s numeric start type, DISM run with `/English`, event records as XML, WMI booleans, file paths and GUIDs;
- **decodes each tool's encoding** instead of assuming UTF-8, so an umlaut is an umlaut and a streamed repair log does not stop at the first one;
- treats a command that was **refused** — DISM without elevation, a rejected query — as "not checked", never as "healthy".

Where Windows offers nothing but a translated sentence, only the English and German wordings are known, and any other language yields a missed finding rather than an invented one. The parsers are tested against output captured from real Windows installations ([tests/fixtures](../tests/fixtures/README.md)), and CI runs a real scan on every change.


## Safety, Repair Ordering & Backup Architecture

### Deterministic Repair Phases

When multiple repairs are selected in one run, WinMedic executes them in six deterministic dependency phases instead of scan-discovery order so earlier fixes unblock later ones:

1. **Phase 1 — Network & Time:** adapters, DHCP, DNS, NRPT, proxies (`AutoConfigURL`/WinHTTP), NCSI probing, and Windows clock sync (so Windows Update and DISM can reach Microsoft servers).
2. **Phase 2 — Policies, Services & Security:** disabled services (including `WlanSvc`/`bthserv`), Defender/tool/privacy/`AuthRoot` policies, dead IFEO debuggers, TLS 1.2, `Winlogon\Shell`, BCD boot traps, and AC CPU throttle limits.
3. **Phase 3 — Storage & Cleanup:** SSD TRIM, temp files, caches, and Recycle Bin (freeing disk space before servicing).
4. **Phase 4 — Component Store:** `DISM /RestoreHealth` (repairs the WinSxS source before SFC checks system files).
5. **Phase 5 — System Files:** `sfc /scannow` (repairs protected files from the healthy component store).
6. **Phase 6 — Reboot-Requiring & Remaining:** remaining fixes that require a restart (Winsock reset, page file changes, `chkdsk`, memory diagnostic scheduling, etc.).

**VSS pre-repair before Restore Point:** if the Volume Shadow Copy service (`sys_vss_disabled`) is itself broken and selected in the same repair run while restore point creation is enabled, WinMedic repairs VSS *first*, before attempting to create the pre-repair System Restore point. If enabling VSS or creating the restore point still fails, WinMedic stops before running the remaining repairs and reports the reason rather than silently bypassing protection.

Before WinMedic touches your system:
1. **Windows System Restore Point (VSS)**: A checkpoint named `"WinMedic Auto-Restore Point (before repairs)"` is created through PowerShell before the first repair. Windows creates at most one restore point a day and silently skips the rest, so WinMedic sets `SystemRestorePointCreationFrequency` to 0 for its own checkpoint, as Microsoft documents, and puts the old value back right after, also when the checkpoint ran out of time; if WinMedic itself was ended meanwhile, its next start puts it back. If System Protection is off for the system drive (`%SystemDrive%`, not always `C:`), `Enable-ComputerRestore` switches it on. WinMedic then **verifies** that a new restore point actually appeared instead of trusting the exit status. If none did, nothing is repaired: the window asks whether to repair without one, and the command line stops with exit code `3` unless it was started with `--no-vss`.
2. **Registry Snapshotting**: The registry keys WinMedic deletes values from or rewrites — `Run` entries, policy values, the Fast Startup switch — are exported into `%ProgramData%\WinMedic\backups\reg_<timestamp>.reg` first; a single value in a key too large to export whole, such as a device's `ConfigFlags` or `SvcHostSplitThresholdInKB`, a graphics card's OpenGL entry, and a service's `Start`, so that a rollback changes nothing else in its key, is backed up on its own, in a `.reg` file that holds just that value. The hosts file is copied there before it is edited; if the new hosts file does not read back as written, WinMedic puts back the bytes it read before. WinMedic creates that folder so that only Administrators and SYSTEM can change it, and writes into it only while that is so: a folder of that name that someone else made or can change is not used, and the message says to delete it. Each registry backup is then anchored in `HKLM\SOFTWARE\WinMedic\Backups`, which only Administrators and SYSTEM can change: one key per file, with the key that was backed up and the SHA-256 of the file, read through a handle that keeps the file from changing meanwhile. If the export fails or the backup cannot be anchored, the fix is aborted instead of applied. Other changes are not exported, and their message says how to undo them where that is possible: the user proxy switch (the address stays), `netsh winsock reset` and `netsh winhttp reset proxy`, service start types set with `sc config`, the page file (`PagingFiles`) and power settings (`powercfg`). The restore point covers them.
3. **One-Key Rollback**: Any stored snapshot can be restored directly from the **`[2]` Settings** view — `[B]` opens its *Undo changes* page with the arrow keys on the snapshot list, `[U]` restores the highlighted one after an explicit confirmation prompt. `reg import` writes what the file says with Administrator rights, so a file is imported only when its anchor is there and nobody but Administrators and SYSTEM can change it, when the file hashes to the SHA-256 its anchor recorded, and when it holds nothing but the anchored key and the keys below it, the way `reg export` wrote it: no other key, and no `[-...]` line, which deletes a key. WinMedic holds the file open from reading it until `reg import` is done, so nobody can change, rename or delete it, or rename a folder above it, in between. Otherwise nothing is imported, and the message says which check failed. Who can change the folders above the backup folder does not matter: they decide whether a backup is still there, not whether it is genuine. Older versions kept the backups in `%APPDATA%\WinMedic\backups`, which every program the user runs can change; nothing anchors those, so WinMedic neither lists nor imports them. Look at one before importing it by hand with `reg import`.
4. **Dry-Run First**: the simulation switch in the window or `--dry-run` on the CLI lists every repair a run would make, by its description and its steps, without running any of it.
5. **High-Performance Audit Logging**: Every scan, fix, simulation, rollback, and cancellation is appended in $O(1)$ to `%APPDATA%\WinMedic\logs\history.jsonl` (with automatic 5 MB log rotation) and formatted human-readable `%APPDATA%\WinMedic\logs\audit.log`. When WinMedic itself panics, it writes a `crash-*.log` there too, and keeps the newest five: the version and the Windows build, how it was started, the check or repair that ran and its last step, the message, and the stack as offsets into the modules. A check or repair that panics is reported as failed, and the run goes on. At its next start the window offers the newest crash once, a crash log or a crash Windows logged as Application Error 1000, and shows the report before it opens GitHub's bug report form with it.
6. **Self-Contained Report Export & Before/After Scan Diff**: Complete diagnostic findings can be exported at any time with `[E]` or `--output <file>` as responsive, standalone HTML, Markdown, or JSON reports. A report carries the audit entries of its own scan and repairs, not the whole history. After every completed online scan, WinMedic saves a compact snapshot to `%APPDATA%\WinMedic\last_scan_snapshot.json` (kept separate from `last_scan.json`, and never overwritten by cancelled, failed-module, or offline scans) and computes a before/after **Scan Diff** (resolved, still open, and new findings plus health score delta). The diff is shown as a calm summary strip in both Easy and Advanced mode, printed in headless CLI runs, and included in HTML, Markdown, and JSON reports.
7. **Copy for AI (Privacy-Redacted Troubleshooting Prompt)**: Press `[P]` or click **Copy for AI** in Advanced mode (or in Easy mode whenever open/manual problems remain), or run `--output-ai <file>` on the CLI, to produce a compact, token-efficient Markdown summary tailored for AI assistants (ChatGPT, Claude, Gemini, etc.). It includes your Windows build and architecture, the before/after scan diff (when available), and prioritized open findings with focus on advice-only issues, BSOD stop codes, WHEA errors, SMART/storage health, GPU TDR resets, CPU throttling, and the 7-day crash timeline. Before anything reaches the clipboard or file, WinMedic strictly redacts your username, computer name, and user profile paths (`%USERPROFILE%`, `<user>`, `<computer>`, preserving `.bak` suffixes and built-in `Public`/`Default` folders).


## Configuration

Settings live in the **`[2]` Settings** view and are persisted to `%APPDATA%\WinMedic\config.json` immediately on change. The view shows one page at a time, picked from the list on its left: *Repairs*, *Undo changes*, *Scans*, *Logs* and *General*. The arrow keys walk the settings and turn the page with them, `[PgUp]`/`[PgDn]` turn the pages, and `[B]` goes to *Undo changes*, which carries the registry snapshots with the `[U]` rollback and the VSS restore points, and back.

| Setting | Default | Effect |
| :--- | :--- | :--- |
| VSS restore point before repair | `on` | Creates a system checkpoint before the first fix of a run |
| Back up registry before change | `on` | Exports affected keys to `.reg`; when off, registry fixes run unprotected |
| Restart services automatically | `on` | Allows repairs to stop and start Windows services. When off, a repair that has to stop a service (the update cache, the component reset, the print queue) is skipped rather than half-applied, a repaired start type is left for Windows to start, and the clock is only set while the Windows Time service already runs |
| Appearance | `System` | Window color scheme (*Settings → General*): `System` follows the Windows light/dark app theme, or force `Light` or `Dark` directly (also updates the native Windows title bar via DWM) |
| Check for updates automatically | `on` | Queries GitHub for a newer release on startup (deferred on first start until the welcome modal is confirmed) and flags a newer version with `[U]`, which can then install it in place after verifying its checksum |
| Search for pre-releases | `on` (pre-release) / `off` (stable) | Includes preview releases (`vX.Y.Z-pre.N`) when checking GitHub for updates. Greyed out and inactive while *Check for updates automatically* is off |
| Temp file threshold | `500 MB` | Size at which temp files older than a day are reported as an issue |
| Event log window | `24 h` | How far back crash events are read (WHEA faults: at least a week) |
| Verbose / debug logs | `off` | Adds command lines, timings and tool output to the scan and repair logs |
| WinMedicHelper background scan | `off` | A scheduled task scans in the background while you are signed in, with the highest rights. Only for a `winmedic.exe` that only administrators can change, such as one in `C:\Program Files\WinMedic` or installed with `winget install SecretLUL.WinMedic --scope machine`: whoever can change the file would decide what that task runs as Administrator. In Downloads the setting is refused, and a task an older version set up there is removed |
| WinMedicHelper scan frequency | `24 h` | Every 1–23 hours or every whole number of days |
| Share anonymous usage data | `off` | With it on, the window sends a short report after each scan and each repair run: the version, the Windows build number, the mode, the scan's duration, the health score and per check only counts, to the developer's own server (what exactly, and who sees the IP address on the way: *Privacy* in the README). Switching it on opens the compact consent modal and requires clicking *Continue* with the box ticked (`Esc` declines); switching it off takes effect at once. *Show exactly what is sent* previews a report, and each one sent is written to `usage-data.log` in the log folder. `--scan`, `--auto-fix` and the background scan never send |


## Update Check & In-Place Update

On startup WinMedic asks GitHub for the latest release and, if a newer version exists, announces it in the status line. Nothing happens until you press **`[U]`**, which opens a dialog describing exactly what it is about to do; nothing is ever downloaded or installed without that explicit yes.

When the release publishes both the binary and its `.sha256` — every release cut by the release workflow does — the dialog offers **Download and restart**, which installs it in place:

1. `winmedic-<tag>.exe` is downloaded to a staging file *next to the current executable*
2. the `.sha256` published with the release is downloaded as well
3. the staged file is hashed and must match that checksum exactly
4. if the download carries an Authenticode signature Windows rejects, it is refused
5. only then is the running binary renamed aside and the new one moved into its place

While that runs, the banner across the top says how far it is: the megabytes that have arrived out of the size the release states, with a bar, and then each step by name. WinMedic's taskbar button fills with the download, as it does with a scan. The size is read from the staging file as curl writes it, five times a second; a release that states no size gets the megabytes and a spinner.

WinMedic then starts the new version and closes itself; a scan or repair still running is finished first. The old binary stays parked as `winmedic.exe.old-<tag>` — a running image cannot delete itself — and the new version deletes it as soon as the old process has exited.

If *any* of that fails — the download never arrives, the checksum does not match, the file cannot be replaced — nothing is touched, the release page opens in your browser instead, and the status line states the reason. Successful and refused updates are both written to `%APPDATA%\WinMedic\logs\history.jsonl`.

### What the verification is and is not worth

The checksum is fetched over the same channel, from the same host, as the binary. It proves the download is intact and is the file the release says it is; it does **not** independently prove the release itself is trustworthy. Since WinMedic ships unsigned (see *Download and uninstall* below), step 4 can today only reject a *broken* signature — once the project has a code-signing certificate, that step becomes the check that closes the gap. The dialog and the audit entry say which of the two you got rather than implying a guarantee that is not there.

Releases without a checksum are still announced, but are never installed in place: `[U]` offers only the browser download for them, because there would be nothing to hold the downloaded bytes to.

The check itself is deliberately conservative: release *and* asset URLs must start with `https://github.com/` and may not contain shell metacharacters, backslashes or `.`/`..` path segments, downloads additionally have to come from `https://github.com/SecretLUL/WinMedic/releases/download/`, curl is pinned to HTTPS across redirects, asset names may not contain path separators, the browser is launched via `explorer.exe` rather than a shell, drafts are always skipped, and pre-releases are skipped unless *Search for pre-releases* is enabled (defaulting to on in pre-release builds and off in stable releases). Version comparison is full SemVer including pre-release ordering, so `1.0.0-pre.1` sorts below `1.0.0-pre.2` and `1.0.0`. Disable the whole thing with the *Check for updates automatically* setting (which also greys out *Search for pre-releases*).

If you installed WinMedic through WinGet, prefer `winget upgrade SecretLUL.WinMedic`. The in-place update works there too, but WinGet keeps believing the version it installed is the one on disk. The same goes for Chocolatey and `choco upgrade winmedic`; a new version is offered there once Chocolatey's moderation has approved it, which can be later than the release.


## The Window

The desktop interface is built with [Slint](https://slint.dev/) (`=1.19.1`, GPL-3.0-only) in a Windows 11 Fluent Petrol/Teal design, with full keyboard navigation and Windows UI Automation (UIA) accessibility. It has two views, and everything you need for a checkup is on the first one:

- **Scan & Repair** — the top of the page says what state the PC is in and offers the one step that makes sense next: *Scan now* on a machine that has never been checked, *Repair* once there is something to repair, *Cancel* while something runs. What the rest of the page shows depends on the mode:
  - **First start (updates & usage consent):** on a first start (no `config.json` and no saved scan, so an update never shows it again), WinMedic opens straight into Easy mode with a compact *Before you start* modal rather than a multi-page walkthrough. The modal asks once about two online features: **Automatically check for updates (Recommended)** (GitHub release check on startup; installs only after clicking *Update now*) and **Share anonymous usage data** (explaining what is sent, what is never sent, and where it goes). Both checkboxes start ticked, **while `share_usage_data` remains strictly `false` and the startup update check stays deferred until you click *Continue***. Unchecking a box before *Continue* keeps that option off, and pressing `Esc` closes with both off. *Show exactly what is sent* opens a live JSON preview of a report before anything is enabled. Opening the consent dialog later from *Settings → General* shows only the usage-data section.
  - **Easy mode** (what WinMedic opens in) is one focused column: how many problems there are, the health score, a *What Repair does* preview card, and two primary buttons, *Repair* and *Scan again*. The preview is a forecast built only from what the scan measured: the disk space the ticked cleanups counted ("Frees about 8.4 GB", or "at least" when the component store cleanup is among them, whose size DISM cannot tell beforehand), one line for each kind of repair that changes something you notice ("Windows Update works again", "The internet connection is repaired" …), and the health score once every repair has worked. Findings WinMedic cannot repair — hardware errors, crash history, a failing drive — are advice: they cannot be ticked, a repair run leaves them alone, and they keep counting against the health score. Under the preview one line says about how long the repair takes. That line is an estimate, in three steps and without a number of minutes a run could pass: about a minute, a few minutes when the component store cleanup is among the repairs, and "15 minutes or longer" with DISM's repair, SFC or chkdsk. *Repair* repairs what the checks recommend (the findings ticked by default); the rest is counted in one line with a link to Advanced mode. A scan that runs longer than half a minute gets a patience card saying that this is normal and which checks it is still waiting for: the bar reaches 99 % within seconds and then waits for the slowest check. While a repair runs, a step that takes longer than half a minute gets a patience card too, in its own words, and from two minutes on how long it still takes at the pace its tool reports. Once only restarts are left, for repairs or for Windows' own updates, the page asks for one and offers *Restart now*; WinMedic never opens the restart dialog by itself.
  - **Advanced mode** uses a Master-Detail workspace: it shows the diagnostic checks while a scan runs, and afterwards lists every finding with a checkbox, severity filter pills with live counts (`Critical`, `Warning`, `Info`), a module filter, live search, and the technical detail pane on the right. Each finding shows its outcome (*Fixed*, *Repair failed*, *Restart*) as the run lands, the collapsible scan and repair log drawer opens with *Show log* or `[L]`, and *Simulate only* lists each repair and its steps without running them. *Archive* in a finding's details hides it for good: it leaves the list, Easy mode and the health score, no repair run touches it, and later scans keep it hidden (it is remembered by the finding's id, which names the device, task or drive). The header above the list counts the archived findings of the last scan.

  `F7`, or the button top right next to *Export report*, switches between the two, as it does in a BIOS setup screen. WinMedic remembers the choice. In Easy mode the window is locked to its minimum size, `960 × 640`, and cannot be resized or maximized; Advanced mode unlocks resizing and maximizing and restores its saved position, size, and maximized state from `%APPDATA%\WinMedic\window_geometry.json` (clamped onto the active monitor's work area so it never opens off-screen). On a screen whose work area is smaller than `960 × 640` (such as 1920 × 1080 at 175 % scaling), the window maximizes automatically and allows resizing in both modes.
- **Settings** — organized into five Fluent card pages picked from the left navigation rail: *Repairs* (the restore point, the registry backup, restarting services), *Undo changes* (registry snapshots with rollback, system restore points), *Scans* (thresholds, the background scan, and archived findings, each with *Show again*: a finding of the last scan is back at once, any other with the next scan), *Logs* (verbose logs, recent activity, the log folder) and *General* (the *Appearance* theme selector, the update check, the switch for anonymous usage data, and a highlighted Danger card for *Remove WinMedic from this PC*, which deletes it with everything it keeps).

### Appearance, Motion & Rendering

The window follows the Windows light / dark app theme by default (`System`), or can be switched explicitly to `Light` or `Dark` under *Settings → General*. The active theme also synchronizes the native Windows title bar (`DWMWA_USE_IMMERSIVE_DARK_MODE`) and honors Windows' client-area animation setting (`reduced-motion`).

WinMedic renders purely on the CPU through Slint's `winit` + `renderer-software` backend and links the C runtime statically (`+crt-static`). That gives **100 % Windows compatibility** with zero OpenGL, Vulkan, Direct3D 12, or `VCRUNTIME` DLL dependencies — every DLL the executable imports is a standard Windows `System32` library. The window therefore opens reliably even in **Safe Mode**, with broken or missing GPU drivers, on the *Microsoft Basic Display Adapter*, over Remote Desktop (RDP), or inside virtual machines.

At startup — immediately after locking DLL loading to `System32` (`SetDefaultDllDirectories` + linker `/DEPENDENTLOADFLAG`) and before initializing Slint or any threads — WinMedic scrubs all `SLINT_*` and `WGPU_*` environment variables (case-insensitively). Because WinMedic runs elevated, no inherited environment variable from an unelevated shell can redirect font loading, renderer selection, or display behavior. Only when the Windows windowing subsystem itself cannot create a window or software surface (typically due to damaged desktop session or system files) does the window fail to open: WinMedic then reports the reason in a message box and points to the command line below, where every check and repair still runs.


## Keyboard Navigation & Shortcuts

Every shortcut is also a button in the window; `[?]` lists them. Easy mode draws no tick boxes, filters or simulation switch, so on Scan & Repair it leaves the keys for them — `[Space]`, `[Enter]`, `[A]`, `[N]`, `[D]`, the filter keys and the list cursor — without effect, and `[?]` lists only the keys that work.

| Shortcut | Action |
| :--- | :--- |
| **`[F7]`** | Switch between Easy and Advanced mode — works from anywhere, even while typing in the search box |
| **`[1]` / `[2]`** | Switch views (Scan & Repair, Settings) |
| **`[Ctrl+Tab]` / `[Ctrl+Shift+Tab]`** | Cycle through the views (plain `[Tab]` moves focus between controls) |
| **`[S]`** | Start full system health scan |
| **`[R]`** | Re-run scan / refresh current view |
| **`[Space]`** | Toggle checkbox selection for highlighted issue (toggles a switch in Settings) |
| **`[c]` / `[w]` / `[i]`** | Filter findings by severity (Critical / Warning / Info) |
| **`[m]`** | Filter findings by diagnostic module (cycle through modules) |
| **`[/]`** | Fulltext live search across findings, details & descriptions |
| **`[x]`** | Reset all active filters and search queries |
| **`[A]`** | On Scan & Repair: toggle select / deselect all visible detected issues (1-Click Auto-Fix) |
| **`[N]`** | On Scan & Repair: deselect all issues |
| **`[F]`** | Repair the ticked findings |
| **`[D]`** | Toggle dry-run mode — repairs are shown, not executed |
| **`[L]`** | On Scan & Repair (Advanced mode): toggle the collapsible scan / repair log drawer |
| **`[E]`** | Export diagnostic & repair report as self-contained HTML |
| **`[P]`** | Copy a privacy-redacted diagnostic summary for AI to the clipboard |
| **`[B]`** | Settings: to the *Undo changes* page, with `[↑]`/`[↓]` on the registry snapshot list, and back |
| **`[U]`** | Settings: restore the selected registry snapshot — elsewhere: open the pending "update available" notice, which can download, verify and install the new version |
| **`[PgUp]` / `[PgDn]` / `[Home]` / `[End]`** | Move the findings selection by a page, or to the first / last finding (the logs scroll with the mouse wheel and their own scrollbars). On Settings, `[PgUp]` and `[PgDn]` turn its pages |
| **`[←]` / `[→]` or `[h]` / `[l]`** | Switch views (wraps around) |
| **`[+]` / `[-]` or `[[` / `]]`** | Adjust the highlighted numeric setting (Settings) |
| **`[↑]` / `[↓]` or `[j]` / `[k]`** | Navigate list items |
| **`[Y]` / `[N]`** | Answer a dialog. Only `[Y]` says yes: `[Enter]` and `[j]` also move through lists, and the restart dialog restarts at once |
| **`[?]`** | Open interactive Help Modal overlay |
| **`[Esc]`** | Clear filters / abort a running operation / close modal / return to Scan & Repair |
| **`[Q]`** | Exit WinMedic safely |


## CLI Headless Automation Mode

WinMedic can also run without opening its window, for automated scripts, CI/CD, or batch IT deployments. Every flag below keeps the console it was started from, so exit codes, pipes and redirects behave exactly as a script expects:

```bash
# Run headless system scan and output styled summary
winmedic.exe --scan

# Run scan and export self-contained HTML report for clients / archiving
winmedic.exe --scan --output report.html

# Export report in Markdown or JSON format
winmedic.exe --scan --output report.md
winmedic.exe --scan --output report.json

# Run scan and automatically repair all safe detected issues
winmedic.exe --auto-fix

# Run fixes and export the updated report, with this run's audit entries
winmedic.exe --auto-fix --output final_report.html

# List each repair a run would make, with its description and steps, without executing them
winmedic.exe --dry-run

# Output diagnostic findings as structured JSON for automation
winmedic.exe --json

# Run fixes without creating a VSS restore point (e.g. for speed in VM testing).
# Without it, a run stops before the first repair when Windows creates none.
winmedic.exe --auto-fix --no-vss

# Export a privacy-redacted, AI-ready troubleshooting prompt to a file
winmedic.exe --scan --output-ai ai_prompt.md

# Diagnose or repair an offline Windows installation (e.g. from WinRE or a recovery USB)
winmedic.exe --offline D:\Windows --scan
winmedic.exe --offline D:\Windows --dry-run
winmedic.exe --offline D:\Windows --auto-fix

# Before deleting winmedic.exe: remove the background scan task
winmedic.exe --uninstall

# ...and delete settings, logs, reports and registry backups as well
winmedic.exe --uninstall --purge
```

Findings archived in the window stay out here as well: the health score, the exit code, the console report, `--json` and `--auto-fix` count only the others. The HTML and Markdown reports say how many they leave out.

A running headless job can be aborted with `Ctrl+C`; WinMedic terminates the child process it is currently waiting on instead of leaving an orphaned `DISM` or `chkdsk` behind. A scan aborted that way writes no `--output` report, so the report of the last complete run stays.

### Offline / WinRE Mode (`--offline <WindowsDir>`)

When Windows no longer boots, WinMedic can run headless from Windows Recovery Environment (WinRE) or a recovery USB stick against an offline Windows folder (for example `winmedic.exe --offline D:\Windows --scan` or `--auto-fix`):

- Validates the target path (`System32\config\SYSTEM` and `SOFTWARE` must exist) and refuses to target the live running Windows directory (`exit code 8`).
- Runs offline `DISM /Image:<root> /Cleanup-Image /CheckHealth` (and `/RestoreHealth` under `--auto-fix`) and offline `sfc /SCANNOW /OFFBOOTDIR=<boot> /OFFWINDIR=<windir>`, strictly ordered Phase 4 before Phase 5.
- Mounts the offline `SYSTEM` and `SOFTWARE` registry hives read-only under unique temporary keys (`HKLM\WinMedicOffline_<pid>_<seq>_<label>`) with a drop guard and `Ctrl+C` cleanup so every mounted hive is guaranteed to be unloaded via `reg unload`.
- Checks the active offline `ControlSet` for disabled critical services (`Start = 4`), harmful policies, `.bak`/temporary `ProfileList` profiles, and modified `Winlogon\Shell`.
- Offline runs never overwrite the host machine's `last_scan_snapshot.json`, and `--offline` cannot be combined with `--helper` or `--uninstall`.

### Exit Codes

Headless runs report their outcome through `%ERRORLEVEL%`, so scripts and monitoring agents can branch on the result:

| Code | Meaning |
| :---: | :--- |
| `0` | No open issues above informational level |
| `1` | Open warnings |
| `2` | Open critical issues |
| `3` | At least one repair failed |
| `4` | Started without Administrator privileges |
| `5` | Internal WinMedic error, or the report asked for with `--output` could not be written |
| `6` | Run aborted with `Ctrl+C`; findings are incomplete |
| `7` | At least one check could not run, so the findings are incomplete |
| `8` | The command line was not understood (a mistyped option); nothing was run |

`2` and `3` can also come with an incomplete scan; without `--json`, the console names each failed module as `[X] Module ... failed`.

```powershell
winmedic.exe --scan
if ($LASTEXITCODE -ge 2) { Write-Host "Critical findings — open a ticket" }
```


## Download and uninstall

### Verify a download by hand

Grab `winmedic-<version>.exe` from the [latest release](https://github.com/SecretLUL/WinMedic/releases/latest).

WinMedic is **not code-signed**, so Windows SmartScreen will warn you on first launch ("Windows protected your PC" → *More info* → *Run anyway*). Because of that, every release ships a `.sha256` file next to the binary — verify the download before running it with Administrator rights:

```powershell
# Compare the published checksum against the file you downloaded
$exe      = Get-Item .\winmedic-v*.exe | Select-Object -First 1
$expected = (Get-Content "$($exe.FullName).sha256").Split(' ')[0]
$actual   = (Get-FileHash $exe.FullName -Algorithm SHA256).Hash.ToLower()
if ($expected -eq $actual) { "OK - checksum matches" } else { "MISMATCH - do not run this file" }
```

The checksum is generated by the release workflow from the exact binary it publishes, and release builds run with `--locked` so the published artifact is reproducible from the tagged source tree. WinMedic's own in-place updater runs this same comparison for you — see *Update Check & In-Place Update* above.

### Uninstall

WinMedic is one file with no installer, and it stays that way: it runs from a USB stick on a PC that is already in trouble, and it does not depend on the Windows Installer service, which can be broken too. So it removes itself: *Settings → General → Remove WinMedic from this PC* asks once, closes the window and deletes

- the background scan task, when you turned it on,
- `%APPDATA%\WinMedic` (settings, saved window geometry `window_geometry.json`, legacy `app.ron` if present, scan state and `last_scan_snapshot.json`, logs, saved reports),
- `%ProgramData%\WinMedic` and `HKLM\SOFTWARE\WinMedic` (the registry backups a rollback needs),
- WinGet's or Chocolatey's entry, when one of them installed it,
- and `winmedic.exe` itself, with what an update left beside it, and its folder when that is one named `WinMedic` (such as `C:\Program Files\WinMedic`) with nothing else in it.

Nothing is left to do by hand. Windows' own restore points stay, and so does what was repaired. The button is not offered while a scan, a repair, a rollback or an update runs.

The folders and the registry key are deleted by WinMedic itself, after its window has closed; when that fails, a message says what could not be deleted. A running program cannot delete its own file, so the last step is a hidden PowerShell that waits for WinMedic to end and then deletes `winmedic.exe`. For a WinGet install it first runs `winget uninstall --product-code ...`, which only finds the package when WinMedic runs as the account that installed it. For a Chocolatey install it runs `choco uninstall winmedic` with the `choco.exe` of the Chocolatey that winmedic.exe is in. Chocolatey keeps a file that changed since it installed it, which winmedic.exe is after an update it installed itself, and leaves a copy beside it; both are deleted afterwards, and the package folder with them.

A script does the same in steps, and keeps what it does not name:

```powershell
winmedic --uninstall          # removes the task and turns its setting off; data stays
winmedic --uninstall --purge  # also deletes %APPDATA%\WinMedic (settings, logs), %ProgramData%\WinMedic and HKLM\SOFTWARE\WinMedic (registry backups)
winget uninstall SecretLUL.WinMedic   # or `choco uninstall winmedic`, or just delete the .exe
```


## Building From Source

### Prerequisites
* **Windows 10 / 11** (64-bit)
* **Rust 1.95+** (`cargo` and `rustc`) — the MSRV is declared as `rust-version` in `Cargo.toml` and enforced by CI
* **MSVC build tools** — the Windows SDK supplies the `rc.exe` that `build.rs` uses to embed the icon and version resources

### Build Steps

```powershell
# 1. Clone the repository
git clone https://github.com/SecretLUL/WinMedic.git
cd WinMedic

# 2. Build optimized release binary (--locked mirrors how releases are built)
cargo build --locked --release

# 3. The executable is located at:
.\target\release\winmedic.exe
```

