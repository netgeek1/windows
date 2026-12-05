# Changelog

All notable changes to Win10-HangDiag are documented here.
This project follows [Semantic Versioning](https://semver.org/).

Author: netgeek1 & Claude (Anthropic)

## [1.0.2] - 2026-12-05

### Fixed
- The "Argument types do not match" failures in the Event logs, SMART, Network, Security and Windows
  integrity sections. The real cause: Windows PowerShell 5.1 throws this error when `@($x)` is
  used on a `System.Collections.Generic.List[object]`, and `Set-Data` wrapped every data table that
  way. The 1.0.1 change only moved the failure one line further.
- Added `ConvertTo-PlainArray` as the single safe List-to-array conversion. Every `@()` around a
  generic List is replaced by it or by `.ToArray()` (data tables, evidence, notes, watcher reasons,
  verdict keys).

### Added
- Section health tracking. Each scan section records OK / FAILED with the line number and error.
  If any section fails, the console, TXT and HTML reports show a red "ranking is INCOMPLETE"
  warning. The HTML report has a "Scan sections" table, and the JSON includes the section status.

### Changed
- `Set-Data`, `Add-Evidence` and `Add-Info` catch their own errors. A problem storing one
  table or one finding is logged, and the rest of the section keeps its results.

## [1.0.1] - 2026-12-05

### Fixed
- "Argument types do not match" failures in the Event logs, SMART, Network, Security and Windows
  integrity sections on Windows PowerShell 5.1. Objects whose values used a subexpression or a
  command were built inline inside a .NET `.Add()` call, which the 5.1 compiler rejects. All 27
  such calls now build the object into a variable first.
- False-positive storage evidence: Ntfs event 98 ("Volume ... is healthy") is informational and
  fires on every shadow-copy mount. Event rules now count only Critical, Error and Warning levels.

### Changed
- A failing section now logs the script line number and the source line, for faster troubleshooting.

## [1.0.0] - 2026-12-04

### Added
- Interactive menu, plus the non-interactive modes `Scan`, `Watch`, `Capture`, `InstallWatcher`,
  `UninstallWatcher`, `UpdateTools` and `Status`.
- Automatic elevation via UAC, and a 64-bit re-launch when started from 32-bit PowerShell.
  Bound parameters are preserved.
- Windows PowerShell 5.1 compatible. The embedded native helpers are C# 5, and the source is ASCII only.
- Full diagnostic scan covering storage, SMART, memory/GDI, graphics/TDR, Explorer and shell
  extensions, network drives/printers/DNS, AV/EDR and minifilters, DPC/ISR and drivers, WHEA and
  thermals, Windows integrity/servicing, and startup/services (Autoruns).
- Evidence scoring engine across 11 possible causes with capped points per evidence type, and
  a ranked "3 most likely causes" report with confidence levels and fix steps.
- Correlation of hangs (event 1002 and watcher captures) with events within +/-2 minutes.
- Hang timeline, plus the recent driver, update and software changes before the first hang.
- Hang watcher with probes for shell responsiveness, hung windows, a write-through disk probe and
  a scheduler-stall heartbeat, plus a 5-minute performance ring buffer.
- Global hotkey Ctrl+Alt+Shift+H to force a capture.
- Capture levels Light / Medium / Full, a continuous circular WPR trace, and ProcDump
  mini/full dumps. Handle listings at the Full level.
- Per-hang verdict that tells system-wide stalls (storage / driver / memory / CPU) apart from UI-only stalls.
- Scheduled task `\HangDiag\HangDiag-Watcher` (at logon, highest privileges, hidden, auto-restart).
- Cooldown, daily capture limit, minimum free space, and retention pruning.
- Optional copy of reports and captures to a UNC share. Dumps are excluded by default.
- HTML, JSON and TXT reports, raw data exports, `HangLog.csv`, and Application event 9001 entries.
- On-demand tools: smartmontools (MD5-verified GitHub release) and Sysinternals Autoruns,
  ProcDump and Handle (Microsoft Authenticode-verified).
