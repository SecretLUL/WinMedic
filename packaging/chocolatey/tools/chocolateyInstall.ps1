$ErrorActionPreference = 'Stop'

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$exe = Join-Path $toolsDir 'winmedic.exe'

# WinMedic is one executable without an installer: the same file the releases
# page offers, checked against the SHA-256 published with it.
$packageArgs = @{
  packageName    = $env:ChocolateyPackageName
  fileFullPath   = $exe
  url64bit       = 'https://github.com/SecretLUL/WinMedic/releases/download/v__VERSION__/winmedic-v__VERSION__.exe'
  checksum64     = '__SHA256__'
  checksumType64 = 'sha256'
}
Get-ChocolateyWebFile @packageArgs

# Do not create a `$exe.gui` marker: WinMedic keeps the console subsystem so
# headless flags (`--scan`, `--auto-fix`, `--dry-run`, `--json`, `--version`,
# `--uninstall`) wait for completion, keep stdout/stderr redirection, and
# return exit codes 0..8 through Chocolatey's standard console shim.
# When started with no arguments, WinMedic detaches from the console itself.
