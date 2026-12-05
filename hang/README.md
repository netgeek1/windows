# Win10-HangDiag

**Version:** 1.0.2
**Author:** netgeek1 & Claude (Anthropic)
**License:** MIT
**Requires:** Windows 10, Windows PowerShell 5.1 (also runs on PowerShell 7)

Diagnoses the Windows 10 freeze where **the mouse still moves, but every click
shows the spinning circle and no window reacts**. The script collects evidence
from everywhere such a stall can come from, scores 11 possible causes, and
reports the **3 most likely causes** with the evidence behind each and what to
do about it.

Short hangs that recover on their own leave little behind in the logs, so the
script also includes a **hang watcher**. It runs in the background, detects
the next hang as it happens, and records the system state *during* the hang,
including the seconds before it started.

---

## Features

| Area | What is checked |
|---|---|
| Storage | disk 7/11/51/52/153/154/157, controller resets (129 = 30s timeout), NTFS errors, Get-PhysicalDisk health, storage reliability counters (max latency, uncorrected errors, wear), **smartctl** SATA/NVMe SMART (reallocated / pending / CRC / media errors / spare / endurance), system disk on HDD, free space, dirty bit, PCIe ASPM, Intel RST driver age, pagefile |
| Memory | commit %, available RAM, paged / nonpaged pool (driver leaks), Resource-Exhaustion 2004, Srv 2019/2020, per-process handles, threads, private bytes and **GDI / USER objects** (exhausting the 10,000 per-process limit freezes the UI) |
| Graphics | TDR 4101, nvlddmkm errors, WER LiveKernelEvent 141/117/1a1/1a8, `LiveKernelReports\WATCHDOG` dumps, GPU driver age, Basic Display Adapter, HW GPU scheduling, MPO, multi-monitor |
| Shell | Application Hang 1002 per exe, explorer / shell-host crashes with faulting module, non-Microsoft context-menu handlers and shell extensions (resolved to DLL + company), missing-DLL extensions, icon overlays |
| Network | persistent and session mapped drives tested on TCP 445, offline or unreachable printers, DNS server reachability and lookup latency, DNS 1014, adapters |
| Security | Security Center AV products (more than one running real-time), `fltmc` minifilters resolved to vendor, known EDR agents, Defender state, AV CPU usage |
| Drivers | DPC / interrupt time, devices in error, unsigned drivers, third-party drivers older than 5 years, BSOD minidumps, MEMORY.DMP, other live kernel reports |
| Hardware | WHEA 1/17/18/19/20/46/47, Kernel-Power 41, firmware CPU throttling 37, ACPI thermal zones, drive temperature, CPU clock vs max, power plan |
| Windows | DISM CheckHealth, SFC verify (`-DeepScan`), pending reboot, last update age, build, Fast Startup, Win10 end of support |
| Software | Autoruns (non-Microsoft, signature-verified autostarts), running non-Microsoft services, CPU hogs |
| Timeline | hangs per day, and drivers / updates / software installed in the 3 days before the first hang |
| Correlation | for every recorded hang (event 1002 and watcher captures), which kinds of events happened within +/-2 minutes |

### Scoring

Each finding adds points to one of 11 causes. Points are capped per kind of
evidence, so one noisy event type cannot dominate the ranking.

Confidence levels: **High** is a score of 40 or more, **Medium** is 18 or
more, **Low** is anything above 0.

Correlation evidence (an event that happens at the same time as a hang) and
live watcher captures carry the most weight. They tie a cause directly to the
hangs you actually saw.

### Hang watcher

The watcher checks the system every 2 seconds by default:

| Probe | How it works | Triggers |
|---|---|---|
| Shell | `SendMessageTimeout(WM_NULL, SMTO_ABORTIFHUNG)` to the taskbar | `ShellNotResponding` |
| Windows | `IsHungAppWindow` on every visible top-level window | 2 or more processes hung: `MultipleWindowsHung` |
| Disk | background thread writes 4 KB with write-through every second | 5 s or more: `DiskStall` |
| Scheduler | background thread sleeps 250 ms and measures the overrun | 2 s or more: `SchedulerStall` |
| Hotkey | **Ctrl+Alt+Shift+H** | forces a capture |
| Counters | CPU, DPC, interrupt, available MB, commit %, pages/s, disk sec/transfer, queue length | kept in a 5-minute ring buffer |

The verdict for each hang tells you whether it was **system-wide** (the
watcher's own threads stalled: storage, drivers, CPU, memory) or **UI-only**
(the shell or windows hung while every resource looked normal: shell
extensions, network paths, locks inside Explorer or DWM).

#### Capture levels

| Level | Contents | Typical size |
|---|---|---|
| Light | pre-hang ring buffer, processes (CPU, handles, GDI/USER), hung windows, top I/O, events around the hang, summary + verdict | < 1 MB |
| Medium (default) | Light + **circular in-memory WPR trace** (`trace.etl`, includes the seconds *before* the hang) + ProcDump minidumps of hung processes, Explorer and DWM | 50-500 MB |
| Full | Medium + full memory dumps + Handle listings for hung processes + WPR DiskIO / Minifilter profiles | several GB |

Open `trace.etl` in **Windows Performance Analyzer** (free, from the Microsoft
Store or the ADK). Look at *CPU Usage (Precise) / Wait Analysis*, *DPC/ISR* and
*Disk I/O*.

Safety limits:
- a cooldown between captures (5 minutes by default)
- a maximum number of captures per day (12 by default)
- captures drop to Light when free space is below `MinFreeGB`
- captures are deleted after `RetentionDays` (30 by default)

Hangs that are not captured are still recorded in `HangLog.csv`.

### Tools downloaded on demand

| Tool | Source | Verification |
|---|---|---|
| smartmontools (smartctl), GPLv2 | official GitHub release `win32-setup.exe` | MD5 checked against the published `.md5` file; silent install to `Tools\smartmontools` |
| Sysinternals Autoruns, ProcDump, Handle (free, Microsoft) | `download.sysinternals.com` | Authenticode signature must be valid and signed by Microsoft Corporation, otherwise the file is deleted |

The script also uses built-in tools: `wpr.exe`, `dism.exe`, `sfc.exe`,
`fltmc.exe`, `powercfg.exe`, `fsutil.exe` and `robocopy.exe`.

To run without any downloads, use `-NoDownload`. The checks that need
those tools are then skipped, or use fallbacks.

---

## Usage

```powershell
# Interactive menu (auto-elevates via UAC)
.\Win10-HangDiag.ps1

# One-shot scan, 30-day lookback, deep mode (60s baseline + SFC verify)
.\Win10-HangDiag.ps1 -Mode Scan -Days 30 -DeepScan

# Install the watcher as a scheduled task at logon, copy results to a share
.\Win10-HangDiag.ps1 -Mode InstallWatcher -CaptureLevel Medium -SharePath \\truenas\diag

# Run the watcher in the current console (C = capture, Q = quit)
.\Win10-HangDiag.ps1 -Mode Watch

# Other modes
.\Win10-HangDiag.ps1 -Mode Capture | Status | UpdateTools | UninstallWatcher
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Mode` | `Menu` | `Menu`, `Scan`, `Watch`, `Capture`, `InstallWatcher`, `UninstallWatcher`, `UpdateTools`, `Status` |
| `-CaptureLevel` | `Medium` | `Light`, `Medium`, `Full` |
| `-SharePath` | none | UNC path. Results are copied to `<share>\<COMPUTERNAME>\` (dumps are excluded unless `ShareIncludeDumps` is on) |
| `-OutputRoot` | `C:\ProgramData\HangDiag` | data folder |
| `-Days` | `14` | event log lookback |
| `-DeepScan` | off | 60s performance baseline + `sfc /verifyonly` |
| `-NoDownload` | off | never download tools |
| `-NoHotkey` | off | do not register Ctrl+Alt+Shift+H |
| `-HangThresholdMs` | `2500` | how long the shell may take to answer before it counts as hung |
| `-PollSeconds` | `2` | watcher poll interval |
| `-CooldownMinutes` | `5` | minimum time between automatic captures |
| `-MaxCapturesPerDay` | `12` | daily capture limit (hotkey captures ignore it) |

Command-line values override `config.json`. The menu's **Settings** screen
saves values to `config.json`.

### Elevation and bitness

If the script is not running as administrator, it re-launches itself with
`-Verb RunAs` and passes the same parameters. If it is running in 32-bit
PowerShell on a 64-bit OS, it re-launches through `sysnative`. The script must
be run from a `.ps1` file, not pasted into a console.

### Scheduled task

The watcher installs as the task `\HangDiag\HangDiag-Watcher`. It runs at logon
of the **console user**, with **highest privileges**, interactive and hidden,
with unlimited run time and up to 3 restarts.

The script copies itself to `C:\ProgramData\HangDiag\bin\`, so the task does
not depend on where you downloaded it.

The task must run in the user's desktop session to probe windows and register
the hotkey. If that user is not a local administrator, the watcher still
detects and logs hangs, but WPR traces and dumps of other users' processes
will fail.

---

## Output

```
C:\ProgramData\HangDiag\
  config.json
  HangLog.csv                         every detected hang (captured or suppressed)
  Reports\HangDiag_<PC>_<time>.html   ranked report (opens automatically)
  Reports\HangDiag_<PC>_<time>.json   all data
  Reports\HangDiag_<PC>_<time>.txt    top 3 summary
  Reports\HangDiag_<PC>_<time>_raw\   event_hits.csv, smartctl.txt, dism/sfc output
  Captures\<time>_<Trigger>\          summary.json, pre_hang_ring.csv, processes.csv,
                                      hung_windows.csv, top_io.csv, events_around_hang.csv,
                                      trace.etl, dumps\*.dmp, handles_<pid>.txt
  Tools\                              smartmontools, Autoruns, Procdump, Handle
  Logs\HangDiag_<date>.log
  bin\Win10-HangDiag.ps1              copy used by the scheduled task
```

Each capture also writes Application event **9001** (source `HangDiag`) with
the verdict.

## Recommended workflow

1. Run **1) Full diagnostic scan**. That gives a baseline ranking.
2. Run **3) Install hang watcher**.
3. Use the PC normally. When a freeze happens, optionally press
   **Ctrl+Alt+Shift+H**.
4. After one or more hangs are captured, run the scan again. Watcher
   signatures and correlation now feed the ranking.
5. Act on the #1 cause. Change one thing at a time.
6. When finished, run **10) Remove hang watcher task**. The data folder is
   kept.

## Notes and limitations

- **Section health:** each scan section reports OK or FAILED. If any section fails, the report
  shows a red "ranking is INCOMPLETE" banner with the line number and error. Do not trust the top 3
  until every section passes.
- **PowerShell 5.1 rules this script follows:** never wrap a `Generic.List` in `@()` (use
  `ConvertTo-PlainArray` or `.ToArray()`); never build a `[pscustomobject]@{...}` inline inside a
  .NET method call; keep the source ASCII-only; embedded C# must stay at C# 5.

- Performance counter names are English, so on localized Windows some
  counters may be unavailable. The rest of the script still works.
- The ACPI thermal zone is often not exposed on desktops. Use HWiNFO or the
  OEM tool for temperatures.
- The scores are heuristic. They point you to the evidence; read the evidence
  before replacing hardware.
- Windows 10 reached end of support on 2025-10-14.

## Uninstall

Run menu **10** (or `-Mode UninstallWatcher`), then delete
`C:\ProgramData\HangDiag`. If you want, also remove smartmontools from
`Tools\smartmontools` with its uninstaller.
