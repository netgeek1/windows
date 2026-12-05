# Win10-HangDiag - Quick Start

**Version:** 1.0.2  |  **Author:** netgeek1 & Claude (Anthropic)

## 1. Get the script onto the machine
Copy `Win10-HangDiag.ps1` to the affected PC, for example to `C:\Temp`.

If the file came from the internet or a share, unblock it first:
```powershell
Unblock-File C:\Temp\Win10-HangDiag.ps1
```

## 2. Run it
```powershell
powershell -ExecutionPolicy Bypass -File C:\Temp\Win10-HangDiag.ps1
```
Accept the UAC prompt. The script re-launches itself elevated.

## 3. Menu
```
 1) Full diagnostic scan + top 3 causes report      <- start here
 2) Full diagnostic scan (DEEP: 60s baseline + SFC verify)
 3) Install / update hang watcher (scheduled task at logon + hotkey)   <- then this
 4) Run hang watcher in this console
 5) Capture now (manual snapshot)
 6) Status (task, tools, captures, hang log)
 7) Download / update tools (smartmontools, Sysinternals)
 8) Settings
 9) Open data folder
10) Remove hang watcher task
 0) Exit
```

## 4. Catch the next hang
- The watcher runs hidden and detects hangs on its own.
- During a freeze you can press **Ctrl+Alt+Shift+H** to force a capture.
- Each capture is saved to `C:\ProgramData\HangDiag\Captures\` and logged in
  `HangLog.csv`.

## 5. Re-scan and read the result
After one or more captured hangs, run **1** again. The HTML report opens with
the **3 most likely causes**, the evidence for each, and what to do.

## Common one-liners
```powershell
# Non-interactive scan, 30 days back
.\Win10-HangDiag.ps1 -Mode Scan -Days 30

# Watcher with results copied to a NAS share
.\Win10-HangDiag.ps1 -Mode InstallWatcher -SharePath \\truenas\diag

# Lightweight watcher (no traces, no dumps)
.\Win10-HangDiag.ps1 -Mode InstallWatcher -CaptureLevel Light

# Check what has been captured
.\Win10-HangDiag.ps1 -Mode Status

# Remove the watcher
.\Win10-HangDiag.ps1 -Mode UninstallWatcher
```

## Capture levels in one line each
- **Light**: snapshots only (under 1 MB)
- **Medium**: + pre-hang WPR trace + minidumps (default)
- **Full**: + full dumps + handle lists (several GB)
