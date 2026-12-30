# What WinMedic Checks

WinMedic inspects 15 diagnostic areas on Windows 10 and 11 (read-only during scanning):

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
