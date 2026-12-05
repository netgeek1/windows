#Requires -Version 5.1
<#
.SYNOPSIS
    Win10-HangDiag - Windows 10 UI hang diagnostics, live hang watcher and root-cause ranking.

.DESCRIPTION
    Investigates everything on a Windows 10 machine that commonly causes the
    "mouse still moves but every click shows the spinning circle" freeze:
    storage stalls, controller resets, GPU TDRs, memory/commit/GDI exhaustion,
    Explorer / shell extension hangs, unreachable mapped drives and printers,
    antivirus / filter driver interference, DPC/ISR driver latency, hardware
    (WHEA / thermal) errors, Windows component corruption and startup bloat.

    It runs in four ways:
      * Scan      - full diagnostic scan, evidence scoring, and a ranked
                    "3 most likely causes" report (HTML + JSON + TXT).
      * Watch     - live hang watcher. Detects shell / multi-window / disk /
                    scheduler stalls, and captures the system state DURING the
                    hang (pre-hang ring buffer, process, GDI, hung windows,
                    circular WPR trace, ProcDump dumps).
      * Hotkey    - Ctrl+Alt+Shift+H forces a capture while the watcher runs.
      * Task      - the watcher can be installed as a scheduled task at logon.

    The script auto-elevates (and re-launches 64-bit from a 32-bit host).
    FOSS / free tools are downloaded on demand into the tools folder:
      * smartmontools (smartctl) - GPLv2, from the official GitHub release
        (MD5 verified against the published checksum file)
      * Microsoft Sysinternals Autoruns, ProcDump, Handle - Authenticode
        verified as signed by Microsoft before use

.PARAMETER Mode
    Menu (default), Scan, Watch, Capture, InstallWatcher, UninstallWatcher,
    UpdateTools, Status.

.PARAMETER CaptureLevel
    Light  - in-memory snapshots only (process, GDI, hung windows, counters).
    Medium - Light + continuous circular WPR trace + minidumps of hung
             processes, Explorer and DWM.  (~50-500 MB per capture)
    Full   - Medium + full memory dumps + handle listings. (can be several GB)

.PARAMETER SharePath
    Optional UNC path. Reports and captures are also copied to
    <SharePath>\<COMPUTERNAME>\...

.EXAMPLE
    .\Win10-HangDiag.ps1
    Interactive menu.

.EXAMPLE
    .\Win10-HangDiag.ps1 -Mode Scan -Days 30 -DeepScan

.EXAMPLE
    .\Win10-HangDiag.ps1 -Mode InstallWatcher -CaptureLevel Medium -SharePath \\truenas\diag

.NOTES
    Name     : Win10-HangDiag.ps1
    Version  : 1.0.2
    Author   : netgeek1 & Claude (Anthropic)
    License  : MIT
    Requires : Windows 10, Windows PowerShell 5.1 (also runs on PowerShell 7)
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Scan', 'Watch', 'Capture', 'InstallWatcher', 'UninstallWatcher', 'UpdateTools', 'Status')]
    [string]$Mode = 'Menu',

    [ValidateSet('Light', 'Medium', 'Full')]
    [string]$CaptureLevel,

    [string]$SharePath,

    [string]$OutputRoot = (Join-Path $env:ProgramData 'HangDiag'),

    [ValidateRange(1, 365)]
    [int]$Days = 14,

    [switch]$DeepScan,
    [switch]$NoDownload,
    [switch]$NoHotkey,

    [ValidateRange(500, 30000)]
    [int]$HangThresholdMs,

    [ValidateRange(1, 60)]
    [int]$PollSeconds,

    [ValidateRange(0, 1440)]
    [int]$CooldownMinutes,

    [ValidateRange(1, 500)]
    [int]$MaxCapturesPerDay,

    # Internal: set when the script re-launched itself (prevents loops).
    [switch]$Relaunched,
    # Internal: set by the scheduled task (no console interaction).
    [switch]$Background
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$Script:Version  = '1.0.2'
$Script:Author   = 'netgeek1 & Claude (Anthropic)'
$Script:AppName  = 'Win10-HangDiag'
$Script:TaskName = 'HangDiag-Watcher'
$Script:TaskPath = '\HangDiag\'

#region ===================== Elevation / bitness =====================

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PowerShellExe {
    $exe = $null
    try { $exe = (Get-Process -Id $PID).Path } catch { }
    if (-not $exe -or $exe -match 'powershell_ise\.exe$') {
        $exe = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $native = Join-Path $env:windir 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path $native) { $exe = $native }
    }
    return $exe
}

function Invoke-SelfElevation {
    param([System.Collections.IDictionary]$BoundParams)

    $needBitness = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
    $needAdmin   = -not (Test-IsAdmin)
    if (-not ($needBitness -or $needAdmin)) { return }

    if ($BoundParams.ContainsKey('Relaunched')) {
        if ($needAdmin) {
            Write-Host '[WARN] Still not elevated after relaunch - continuing with limited diagnostics.' -ForegroundColor Yellow
        }
        return
    }
    if (-not $PSCommandPath) {
        Write-Host '[ERROR] Save this script to a .ps1 file and run it from disk so it can re-launch elevated.' -ForegroundColor Red
        exit 1
    }

    $argList = New-Object System.Collections.Generic.List[string]
    $argList.Add('-NoProfile')
    $argList.Add('-ExecutionPolicy')
    $argList.Add('Bypass')
    $argList.Add('-File')
    $argList.Add(('"{0}"' -f $PSCommandPath))
    foreach ($k in $BoundParams.Keys) {
        $v = $BoundParams[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) {
            if ($v.IsPresent) { $argList.Add("-$k") }
        }
        else {
            $argList.Add("-$k")
            $argList.Add(('"{0}"' -f ([string]$v).Replace('"', '')))
        }
    }
    $argList.Add('-Relaunched')

    $exe = Get-PowerShellExe
    $sp = @{ FilePath = $exe; ArgumentList = ($argList -join ' ') }
    if ($needAdmin) {
        $sp.Verb = 'RunAs'
        Write-Host '[INFO] Re-launching elevated (UAC prompt)...' -ForegroundColor Cyan
    }
    else {
        $sp.NoNewWindow = $true
        $sp.Wait = $true
        Write-Host '[INFO] Re-launching in 64-bit PowerShell...' -ForegroundColor Cyan
    }
    try { Start-Process @sp }
    catch {
        Write-Host ('[ERROR] Elevation was cancelled or failed: {0}' -f $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
    exit 0
}

Invoke-SelfElevation -BoundParams $PSBoundParameters

#endregion

#region ===================== Paths / config / logging =====================

$Script:Paths = @{
    Root     = $OutputRoot
    Tools    = Join-Path $OutputRoot 'Tools'
    Reports  = Join-Path $OutputRoot 'Reports'
    Captures = Join-Path $OutputRoot 'Captures'
    Bin      = Join-Path $OutputRoot 'bin'
    Logs     = Join-Path $OutputRoot 'Logs'
    Config   = Join-Path $OutputRoot 'config.json'
    HangLog  = Join-Path $OutputRoot 'HangLog.csv'
}

foreach ($k in 'Root', 'Tools', 'Reports', 'Captures', 'Bin', 'Logs') {
    if (-not (Test-Path $Script:Paths[$k])) {
        New-Item -ItemType Directory -Path $Script:Paths[$k] -Force | Out-Null
    }
}

$Script:LogFile = Join-Path $Script:Paths.Logs ('HangDiag_{0:yyyyMMdd}.log' -f (Get-Date))

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('Info', 'Ok', 'Warn', 'Error', 'Step', 'Detail')]
        [string]$Level = 'Info',
        [switch]$NoConsole
    )
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level.ToUpper(), $Message
    try { Add-Content -Path $Script:LogFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue } catch { }
    if ($NoConsole -or $Background) { return }
    switch ($Level) {
        'Ok'     { Write-Host ('[ OK ] ' + $Message) -ForegroundColor Green }
        'Warn'   { Write-Host ('[WARN] ' + $Message) -ForegroundColor Yellow }
        'Error'  { Write-Host ('[FAIL] ' + $Message) -ForegroundColor Red }
        'Step'   { Write-Host ''; Write-Host ('==> ' + $Message) -ForegroundColor Cyan }
        'Detail' { Write-Host ('       ' + $Message) -ForegroundColor DarkGray }
        default  { Write-Host ('[INFO] ' + $Message) -ForegroundColor Gray }
    }
}

$Script:DefaultConfig = [ordered]@{
    CaptureLevel      = 'Medium'
    SharePath         = ''
    ShareIncludeDumps = $false
    Hotkey            = $true
    HangThresholdMs   = 2500
    PollSeconds       = 2
    CooldownMinutes   = 5
    MaxCapturesPerDay = 12
    MinFreeGB         = 5
    RetentionDays     = 30
    ContinuousTrace   = $true
}

function Get-HangDiagConfig {
    $cfg = @{}
    foreach ($k in $Script:DefaultConfig.Keys) { $cfg[$k] = $Script:DefaultConfig[$k] }
    if (Test-Path $Script:Paths.Config) {
        try {
            $json = Get-Content -Path $Script:Paths.Config -Raw -ErrorAction Stop | ConvertFrom-Json
            foreach ($p in $json.PSObject.Properties) {
                if ($cfg.ContainsKey($p.Name)) { $cfg[$p.Name] = $p.Value }
            }
        }
        catch { Write-Log ('Config file unreadable, using defaults: {0}' -f $_.Exception.Message) 'Warn' }
    }
    # Command-line parameters override the saved config.
    if ($Script:BoundAtStart.ContainsKey('CaptureLevel'))      { $cfg.CaptureLevel      = $CaptureLevel }
    if ($Script:BoundAtStart.ContainsKey('SharePath'))         { $cfg.SharePath         = $SharePath }
    if ($Script:BoundAtStart.ContainsKey('HangThresholdMs'))   { $cfg.HangThresholdMs   = $HangThresholdMs }
    if ($Script:BoundAtStart.ContainsKey('PollSeconds'))       { $cfg.PollSeconds       = $PollSeconds }
    if ($Script:BoundAtStart.ContainsKey('CooldownMinutes'))   { $cfg.CooldownMinutes   = $CooldownMinutes }
    if ($Script:BoundAtStart.ContainsKey('MaxCapturesPerDay')) { $cfg.MaxCapturesPerDay = $MaxCapturesPerDay }
    if ($NoHotkey) { $cfg.Hotkey = $false }
    return $cfg
}

function Save-HangDiagConfig {
    param([hashtable]$Cfg)
    $o = [ordered]@{}
    foreach ($k in $Script:DefaultConfig.Keys) { $o[$k] = $Cfg[$k] }
    $o | ConvertTo-Json | Out-File -FilePath $Script:Paths.Config -Encoding UTF8 -Force
    Write-Log ('Settings saved to {0}' -f $Script:Paths.Config) 'Ok'
}

$Script:BoundAtStart = @{}
foreach ($k in $PSBoundParameters.Keys) { $Script:BoundAtStart[$k] = $PSBoundParameters[$k] }

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

#endregion

#region ===================== Native helpers (C# 5, PS 5.1 compatible) =====================

$Script:NativeSource = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace HangDiag
{
    public class WindowInfo
    {
        public long Hwnd;
        public int Pid;
        public string Title;
        public string ClassName;
        public bool Hung;
    }

    public static class Native
    {
        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr FindWindow(string lpClassName, string lpWindowName);
        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")]
        public static extern bool IsHungAppWindow(IntPtr hWnd);
        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, IntPtr lParam, uint flags, uint timeout, out UIntPtr result);
        [DllImport("user32.dll")]
        public static extern uint GetGuiResources(IntPtr hProcess, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr h);

        // Returns elapsed ms, -1 = not responding / timed out, -2 = no window.
        public static long ProbeWindow(IntPtr h, uint timeoutMs)
        {
            if (h == IntPtr.Zero) return -2;
            UIntPtr r;
            Stopwatch sw = Stopwatch.StartNew();
            IntPtr ok = SendMessageTimeout(h, 0x0000, UIntPtr.Zero, IntPtr.Zero, 0x0002, timeoutMs, out r);
            sw.Stop();
            if (ok == IntPtr.Zero) return -1;
            return sw.ElapsedMilliseconds;
        }

        public static long ProbeShell(uint timeoutMs)
        {
            return ProbeWindow(FindWindow("Shell_TrayWnd", null), timeoutMs);
        }

        public static long ProbeForeground(uint timeoutMs)
        {
            return ProbeWindow(GetForegroundWindow(), timeoutMs);
        }

        public static int ForegroundPid()
        {
            uint pid;
            IntPtr h = GetForegroundWindow();
            if (h == IntPtr.Zero) return 0;
            GetWindowThreadProcessId(h, out pid);
            return (int)pid;
        }

        public static WindowInfo[] GetTopWindows(bool hungOnly)
        {
            List<WindowInfo> list = new List<WindowInfo>();
            EnumWindows(delegate (IntPtr h, IntPtr l)
            {
                if (!IsWindowVisible(h)) return true;
                bool hung = IsHungAppWindow(h);
                if (hungOnly && !hung) return true;
                StringBuilder sb = new StringBuilder(256);
                GetWindowText(h, sb, 256);
                StringBuilder cb = new StringBuilder(256);
                GetClassName(h, cb, 256);
                uint pid;
                GetWindowThreadProcessId(h, out pid);
                WindowInfo w = new WindowInfo();
                w.Hwnd = h.ToInt64();
                w.Pid = (int)pid;
                w.Title = sb.ToString();
                w.ClassName = cb.ToString();
                w.Hung = hung;
                list.Add(w);
                return true;
            }, IntPtr.Zero);
            return list.ToArray();
        }

        // [0] = GDI objects, [1] = USER objects
        public static uint[] GetGuiCounts(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return new uint[] { 0, 0 };
            try { return new uint[] { GetGuiResources(h, 0), GetGuiResources(h, 1) }; }
            finally { CloseHandle(h); }
        }
    }

    public static class Sentinel
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            public UIntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public int ptX;
            public int ptY;
        }

        [DllImport("user32.dll", SetLastError = true)]
        static extern bool RegisterHotKey(IntPtr hWnd, int id, uint mods, uint vk);
        [DllImport("user32.dll")]
        static extern bool UnregisterHotKey(IntPtr hWnd, int id);
        [DllImport("user32.dll")]
        static extern int GetMessage(out MSG msg, IntPtr hWnd, uint min, uint max);

        static Thread _disk;
        static Thread _beat;
        static Thread _hot;
        static volatile bool _run;
        static readonly object _lock = new object();
        static string _probePath;
        static long _diskStartTicks;
        static long _diskLastMs;
        static long _diskMaxMs;
        static long _beatLastMs;
        static long _beatMaxMs;
        static uint _mods;
        static uint _vk;

        public static volatile bool HotkeyPressed;
        public static volatile bool HotkeyRegistered;
        public static volatile int HotkeyError;

        public static void Start(string probePath)
        {
            if (_run) return;
            _run = true;
            _probePath = probePath;
            _disk = new Thread(DiskLoop);
            _disk.IsBackground = true;
            _disk.Start();
            _beat = new Thread(BeatLoop);
            _beat.IsBackground = true;
            _beat.Priority = ThreadPriority.AboveNormal;
            _beat.Start();
        }

        public static void Stop() { _run = false; }

        static void DiskLoop()
        {
            byte[] buf = new byte[4096];
            while (_run)
            {
                Interlocked.Exchange(ref _diskStartTicks, Stopwatch.GetTimestamp());
                long ms;
                try
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    using (FileStream fs = new FileStream(_probePath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite, 4096, FileOptions.WriteThrough))
                    {
                        fs.Write(buf, 0, buf.Length);
                        fs.Flush(true);
                    }
                    sw.Stop();
                    ms = sw.ElapsedMilliseconds;
                }
                catch { ms = -1; }
                Interlocked.Exchange(ref _diskStartTicks, 0);
                lock (_lock)
                {
                    _diskLastMs = ms;
                    if (ms > _diskMaxMs) _diskMaxMs = ms;
                }
                Thread.Sleep(1000);
            }
        }

        public static long DiskInFlightMs()
        {
            long s = Interlocked.Read(ref _diskStartTicks);
            if (s == 0) return 0;
            return (Stopwatch.GetTimestamp() - s) * 1000 / Stopwatch.Frequency;
        }

        static void BeatLoop()
        {
            while (_run)
            {
                Stopwatch sw = Stopwatch.StartNew();
                Thread.Sleep(250);
                sw.Stop();
                long over = sw.ElapsedMilliseconds - 250;
                if (over < 0) over = 0;
                lock (_lock)
                {
                    _beatLastMs = over;
                    if (over > _beatMaxMs) _beatMaxMs = over;
                }
            }
        }

        // [0] diskLast [1] diskMax [2] beatLast [3] beatMax [4] diskInFlight
        public static long[] ReadAndReset()
        {
            lock (_lock)
            {
                long[] r = new long[] { _diskLastMs, _diskMaxMs, _beatLastMs, _beatMaxMs, DiskInFlightMs() };
                _diskMaxMs = 0;
                _beatMaxMs = 0;
                return r;
            }
        }

        public static void StartHotkey(uint mods, uint vk)
        {
            _mods = mods;
            _vk = vk;
            _hot = new Thread(HotLoop);
            _hot.IsBackground = true;
            _hot.SetApartmentState(ApartmentState.STA);
            _hot.Start();
        }

        static void HotLoop()
        {
            // 0x4000 = MOD_NOREPEAT
            if (!RegisterHotKey(IntPtr.Zero, 0x4844, _mods | 0x4000, _vk))
            {
                HotkeyError = Marshal.GetLastWin32Error();
                return;
            }
            HotkeyRegistered = true;
            MSG m;
            while (GetMessage(out m, IntPtr.Zero, 0, 0) > 0)
            {
                if (m.message == 0x0312) HotkeyPressed = true;
            }
            UnregisterHotKey(IntPtr.Zero, 0x4844);
        }

        public static bool ConsumeHotkey()
        {
            if (HotkeyPressed) { HotkeyPressed = false; return true; }
            return false;
        }
    }
}
'@

function Initialize-Native {
    if (-not ('HangDiag.Native' -as [type])) {
        try { Add-Type -TypeDefinition $Script:NativeSource -Language CSharp -ErrorAction Stop }
        catch {
            Write-Log ('Failed to compile native helpers: {0}' -f $_.Exception.Message) 'Error'
            throw
        }
    }
}

#endregion

#region ===================== Generic helpers =====================

function ConvertTo-QuotedArg {
    param([string]$Arg)
    if ($null -eq $Arg) { return '""' }
    if ($Arg -match '\s' -and $Arg -notmatch '^".*"$') { return '"' + $Arg + '"' }
    return $Arg
}

function Read-TextAuto {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return '' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0) { return '' }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        return [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    $sample = [Math]::Min($bytes.Length, 400)
    $zeros = 0
    for ($i = 0; $i -lt $sample; $i++) { if ($bytes[$i] -eq 0) { $zeros++ } }
    if ($zeros -gt ($sample * 0.3)) { return [Text.Encoding]::Unicode.GetString($bytes) }
    return [Text.Encoding]::UTF8.GetString($bytes)
}

function Invoke-External {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList,
        [int]$TimeoutSec = 300,
        [switch]$Async,
        [string]$StdOutFile
    )
    if ($StdOutFile) { $out = $StdOutFile } else { $out = [IO.Path]::GetTempFileName() }
    $err = [IO.Path]::GetTempFileName()
    $sp = @{
        FilePath               = $FilePath
        RedirectStandardOutput = $out
        RedirectStandardError  = $err
        NoNewWindow            = $true
        PassThru               = $true
        ErrorAction            = 'Stop'
    }
    if ($ArgumentList -and $ArgumentList.Count -gt 0) {
        $sp.ArgumentList = (($ArgumentList | ForEach-Object { ConvertTo-QuotedArg $_ }) -join ' ')
    }
    try { $p = Start-Process @sp }
    catch {
        return [pscustomobject]@{ ExitCode = -999; Output = ''; Error = $_.Exception.Message; TimedOut = $false; Process = $null; OutFile = $out; ErrFile = $err }
    }
    $null = $p.Handle   # cache handle so ExitCode is available on PS 5.1
    $h = [pscustomobject]@{ ExitCode = $null; Output = ''; Error = ''; TimedOut = $false; Process = $p; OutFile = $out; ErrFile = $err }
    if ($Async) { return $h }
    return (Wait-External -Handle $h -TimeoutSec $TimeoutSec)
}

function Wait-External {
    param($Handle, [int]$TimeoutSec = 300)
    if ($null -eq $Handle.Process) { return $Handle }
    if (-not $Handle.Process.WaitForExit($TimeoutSec * 1000)) {
        try { $Handle.Process.Kill() } catch { }
        $Handle.TimedOut = $true
    }
    try { $Handle.ExitCode = $Handle.Process.ExitCode } catch { $Handle.ExitCode = -1 }
    $Handle.Output = Read-TextAuto $Handle.OutFile
    $Handle.Error  = Read-TextAuto $Handle.ErrFile
    Remove-Item $Handle.ErrFile -Force -ErrorAction SilentlyContinue
    return $Handle
}

function Resolve-ImagePath {
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $p = $Raw.Trim()
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"', 1)
        if ($end -gt 1) { $p = $p.Substring(1, $end - 1) }
    }
    else {
        $m = [regex]::Match($p, '^(.+?\.(exe|sys|dll|ocx|cpl))', 'IgnoreCase')
        if ($m.Success) { $p = $m.Groups[1].Value }
    }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    $p = $p -replace '^\\\?\?\\', ''
    $p = $p -replace '^\\SystemRoot\\', ($env:windir + '\')
    if ($p -match '^(?i)system32\\') { $p = Join-Path $env:windir $p }
    return $p
}

$Script:CompanyCache = @{}
function Get-FileCompany {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $k = $Path.ToLower()
    if ($Script:CompanyCache.ContainsKey($k)) { return $Script:CompanyCache[$k] }
    $c = ''
    try {
        if (Test-Path -LiteralPath $Path) { $c = [string](Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo.CompanyName }
        else { $c = '(file missing)' }
    }
    catch { $c = '' }
    $Script:CompanyCache[$k] = $c
    return $c
}

function Test-MicrosoftCompany {
    param([string]$Company)
    return ($Company -match 'Microsoft')
}

function Test-TcpPort {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 1500)
    $c = New-Object Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($HostName, $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
            $c.EndConnect($ar)
            return $true
        }
        return $false
    }
    catch { return $false }
    finally { $c.Close() }
}

function Get-SafeCim {
    param([string]$ClassName, [string]$Namespace = 'root\cimv2', [string]$Filter)
    $p = @{ ClassName = $ClassName; Namespace = $Namespace; ErrorAction = 'Stop'; OperationTimeoutSec = 60 }
    if ($Filter) { $p.Filter = $Filter }
    try { return @(Get-CimInstance @p) } catch { return @() }
}

function Get-SafeEvents {
    param([hashtable]$Filter, [int]$Max = 3000)
    try { return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) }
    catch { return @() }
}

function Get-ShortMessage {
    param($Event, [int]$Len = 220)
    $m = ''
    try { $m = [string]$Event.Message } catch { }
    if (-not $m) { return '' }
    $m = ($m -replace '\s+', ' ').Trim()
    if ($m.Length -gt $Len) { $m = $m.Substring(0, $Len) + '...' }
    return $m
}

function Copy-ToShare {
    param([string]$Source, [hashtable]$Cfg)
    if ([string]::IsNullOrWhiteSpace($Cfg.SharePath)) { return }
    try {
        $destRoot = Join-Path $Cfg.SharePath $env:COMPUTERNAME
        if (-not (Test-Path $destRoot)) { New-Item -ItemType Directory -Path $destRoot -Force -ErrorAction Stop | Out-Null }
        if (Test-Path $Source -PathType Container) {
            $dest = Join-Path $destRoot (Split-Path $Source -Leaf)
            $rArgs = @($Source, $dest, '/E', '/R:1', '/W:2', '/NP', '/NFL', '/NDL', '/NJH', '/NJS')
            if (-not $Cfg.ShareIncludeDumps) { $rArgs += @('/XF', '*.dmp') }
            $r = Invoke-External -FilePath (Join-Path $env:windir 'System32\robocopy.exe') -ArgumentList $rArgs -TimeoutSec 1800
            if ($r.ExitCode -ge 8) { Write-Log ('Share copy reported errors (robocopy {0}) for {1}' -f $r.ExitCode, $Source) 'Warn' }
            else { Write-Log ('Copied to share: {0}' -f $dest) 'Ok' }
        }
        else {
            Copy-Item -Path $Source -Destination $destRoot -Force -ErrorAction Stop
            Write-Log ('Copied to share: {0}' -f (Join-Path $destRoot (Split-Path $Source -Leaf))) 'Ok'
        }
    }
    catch { Write-Log ('Share copy failed ({0}): {1}' -f $Cfg.SharePath, $_.Exception.Message) 'Warn' }
}

function Initialize-EventSource {
    try {
        if (-not [Diagnostics.EventLog]::SourceExists('HangDiag')) {
            New-EventLog -LogName Application -Source 'HangDiag' -ErrorAction Stop
        }
        return $true
    }
    catch { return $false }
}

function Get-FreeGB {
    param([string]$Path)
    try {
        $drive = (Get-Item $Path).PSDrive.Name
        $d = Get-PSDrive -Name $drive -ErrorAction Stop
        return [math]::Round($d.Free / 1GB, 1)
    }
    catch { return 999 }
}

#endregion

#region ===================== Tool management (FOSS + Sysinternals) =====================

$Script:SysinternalsTools = @(
    @{ Name = 'Autoruns'; Url = 'https://download.sysinternals.com/files/Autoruns.zip'; Exe64 = 'autorunsc64.exe'; Exe32 = 'autorunsc.exe' },
    @{ Name = 'Procdump'; Url = 'https://download.sysinternals.com/files/Procdump.zip'; Exe64 = 'procdump64.exe';  Exe32 = 'procdump.exe' },
    @{ Name = 'Handle';   Url = 'https://download.sysinternals.com/files/Handle.zip';   Exe64 = 'handle64.exe';    Exe32 = 'handle.exe' }
)

function Get-ToolPath {
    param([ValidateSet('Autoruns', 'Procdump', 'Handle', 'Smartctl')][string]$Name)
    if ($Name -eq 'Smartctl') {
        $cands = @(
            (Join-Path $env:ProgramFiles 'smartmontools\bin\smartctl.exe'),
            (Join-Path $Script:Paths.Tools 'smartmontools\bin\smartctl.exe')
        )
        if (${env:ProgramFiles(x86)}) { $cands += (Join-Path ${env:ProgramFiles(x86)} 'smartmontools\bin\smartctl.exe') }
        foreach ($c in $cands) { if (Test-Path $c) { return $c } }
        $cmd = Get-Command smartctl.exe -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        return $null
    }
    $def = $Script:SysinternalsTools | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    $dir = Join-Path $Script:Paths.Tools $Name
    if ([Environment]::Is64BitOperatingSystem) { $exe = Join-Path $dir $def.Exe64 } else { $exe = Join-Path $dir $def.Exe32 }
    if (Test-Path $exe) { return $exe }
    return $null
}

function Test-MicrosoftSigned {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
        return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
    }
    catch { return $false }
}

function Install-SysinternalsTool {
    param([hashtable]$Def, [switch]$Force)
    $dir = Join-Path $Script:Paths.Tools $Def.Name
    if ([Environment]::Is64BitOperatingSystem) { $exe = Join-Path $dir $Def.Exe64 } else { $exe = Join-Path $dir $Def.Exe32 }
    if ((Test-Path $exe) -and -not $Force) {
        $age = ((Get-Date) - (Get-Item $exe).LastWriteTime).TotalDays
        if ($age -lt 60) { return $exe }
    }
    if ($NoDownload) { if (Test-Path $exe) { return $exe } else { return $null } }
    Write-Log ('Downloading Sysinternals {0}...' -f $Def.Name)
    $zip = Join-Path $env:TEMP ('HangDiag_{0}.zip' -f $Def.Name)
    try {
        Invoke-WebRequest -Uri $Def.Url -OutFile $zip -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Expand-Archive -Path $zip -DestinationPath $dir -Force -ErrorAction Stop
        Remove-Item $zip -Force -ErrorAction SilentlyContinue
        if (-not (Test-MicrosoftSigned $exe)) {
            Write-Log ('{0} failed Microsoft signature verification - removed.' -f $exe) 'Error'
            Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
            return $null
        }
        Write-Log ('{0} ready (signature verified).' -f $Def.Name) 'Ok'
        return $exe
    }
    catch {
        Write-Log ('Could not download {0}: {1}' -f $Def.Name, $_.Exception.Message) 'Warn'
        if (Test-Path $exe) { return $exe }
        return $null
    }
}

function Install-Smartmontools {
    param([switch]$Force)
    $existing = Get-ToolPath -Name Smartctl
    if ($existing -and -not $Force) { return $existing }
    if ($NoDownload) { return $existing }
    Write-Log 'Locating latest smartmontools release (GitHub)...'
    try {
        $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/smartmontools/smartmontools/releases/latest' -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
        $asset = $rel.assets | Where-Object { $_.name -match 'win32-setup\.exe$' } | Select-Object -First 1
        $md5   = $rel.assets | Where-Object { $_.name -match 'win32-setup\.exe\.md5$' } | Select-Object -First 1
        if (-not $asset) { throw 'No Windows installer asset in the latest release.' }
        $setup = Join-Path $env:TEMP $asset.name
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $setup -UseBasicParsing -TimeoutSec 300 -ErrorAction Stop
        if ($md5) {
            $md5File = $setup + '.md5'
            Invoke-WebRequest -Uri $md5.browser_download_url -OutFile $md5File -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
            $expected = ((Get-Content $md5File -Raw).Trim() -split '\s+')[0].ToLower()
            $actual = (Get-FileHash -Path $setup -Algorithm MD5).Hash.ToLower()
            Remove-Item $md5File -Force -ErrorAction SilentlyContinue
            if ($expected -ne $actual) {
                Remove-Item $setup -Force -ErrorAction SilentlyContinue
                throw ('MD5 mismatch (expected {0}, got {1}) - installer discarded.' -f $expected, $actual)
            }
            Write-Log ('smartmontools installer checksum verified ({0}).' -f $rel.tag_name) 'Ok'
        }
        else { Write-Log 'No checksum file published for this release - continuing without verification.' 'Warn' }
        $dest = Join-Path $Script:Paths.Tools 'smartmontools'
        # NSIS silent install; /D must be last and unquoted.
        $p = Start-Process -FilePath $setup -ArgumentList ('/S /D={0}' -f $dest) -Wait -PassThru -ErrorAction Stop
        Remove-Item $setup -Force -ErrorAction SilentlyContinue
        $path = Get-ToolPath -Name Smartctl
        if ($path) { Write-Log ('smartctl installed: {0}' -f $path) 'Ok' } else { Write-Log ('smartmontools installer exit code {0}, smartctl not found.' -f $p.ExitCode) 'Warn' }
        return $path
    }
    catch {
        Write-Log ('smartmontools install failed: {0}' -f $_.Exception.Message) 'Warn'
        return $existing
    }
}

function Update-AllTools {
    param([switch]$Force)
    Write-Log 'Preparing diagnostic tools' 'Step'
    foreach ($d in $Script:SysinternalsTools) { [void](Install-SysinternalsTool -Def $d -Force:$Force) }
    [void](Install-Smartmontools -Force:$Force)
}

#endregion

#region ===================== Hypothesis scoring engine =====================

function Initialize-Hypotheses {
    $Script:Hyp = [ordered]@{}
    $Script:Info = New-Object System.Collections.Generic.List[string]
    $Script:Data = [ordered]@{}
    $Script:EventHits = New-Object System.Collections.Generic.List[object]

    New-Hyp 'Storage' 'Storage I/O stalls (disk / SSD / controller / cabling)' @(
        'Check the SMART / NVMe health table in this report; replace any drive with reallocated, pending, uncorrectable or media errors.',
        'Update the storage controller driver (Intel RST / AMD SATA / NVMe vendor driver) and the SSD firmware.',
        'Reseat or replace the SATA cable and port if CRC (attribute 199) errors are present.',
        'For testing, set Power Options > PCI Express > Link State Power Management to Off.',
        'Move Windows off a spinning HDD onto an SSD, and keep at least 15% free space on C:.')
    New-Hyp 'Memory' 'Memory, commit, handle or GDI exhaustion / leak' @(
        'Identify the leaking process in the Memory table (handles, GDI/USER objects, private bytes), and update or restart it.',
        'Use a system-managed pagefile on an SSD. Add RAM if commit is regularly above 80%.',
        'If paged / nonpaged pool is large, find the leaking driver tag with poolmon.exe (WDK) and update that driver.')
    New-Hyp 'GPU' 'Graphics driver / GPU timeout (TDR) or display composition stalls' @(
        'Clean-install the current GPU driver (DDU from Safe Mode, then the vendor package).',
        'Turn off Hardware-accelerated GPU scheduling and test. Avoid mixed refresh-rate multi-monitor setups while testing.',
        'Check GPU temperatures and power delivery, and reseat the card.')
    New-Hyp 'Shell' 'Explorer / shell extension / shell host hangs' @(
        'Disable non-Microsoft shell extensions (NirSoft ShellExView / ShellMenuView) and re-enable them in halves to find the culprit.',
        'Check the faulting modules listed for explorer.exe crashes, then update or uninstall the owning software.',
        'Clear Quick Access entries and recent-file links that point to dead paths, and rebuild the icon cache.')
    New-Hyp 'Network' 'Unreachable mapped drives, offline printers or DNS stalls' @(
        'Remove or repair disconnected mapped drives (net use X: /delete), or map them on demand instead of persistently.',
        'Remove offline printers and stale WSD/TCP printer ports.',
        'Make sure every configured DNS server is reachable and fast, and fix the hosts that log DNS Client 1014 events.')
    New-Hyp 'Security' 'Antivirus / EDR / file-system filter driver interference' @(
        'Run only one real-time antivirus. Remove leftovers of old AV products with the vendor removal tool.',
        'Update the security agent, and add vendor-recommended exclusions for heavy-I/O folders.',
        'With security team approval, temporarily disable the third-party filter and test whether the hangs stop.')
    New-Hyp 'Driver' 'Driver latency (DPC / ISR) or faulty device drivers' @(
        'Open the captured trace.etl in Windows Performance Analyzer (free, from the Microsoft Store / ADK) and check the DPC/ISR and CPU Usage (Precise) graphs.',
        'Update chipset, NIC, Wi-Fi, audio, USB and storage drivers from the OEM. Disable unused devices.',
        'Fix or remove any devices in an error state.')
    New-Hyp 'Hardware' 'Hardware errors (WHEA, thermals, CPU / RAM / power)' @(
        'Run memtest86+ (FOSS) for at least 4 passes.',
        'Clean the cooling, check CPU/GPU temperatures under load, and update the BIOS/UEFI.',
        'Review the WHEA-Logger events (component and bus) in this report, and reseat RAM and expansion cards.')
    New-Hyp 'OS' 'Windows component corruption, pending updates or servicing issues' @(
        'Run: DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow, then reboot.',
        'Finish any pending reboot and install outstanding cumulative updates.',
        'Windows 10 reached end of support on 2025-10-14. Enroll in ESU or plan a Windows 11 upgrade.')
    New-Hyp 'Software' 'Third-party background software / CPU contention / startup load' @(
        'Use Autoruns to disable non-essential startup items and services (OEM updaters, RGB tools, toolbars).',
        'Do a clean boot test (msconfig, hide Microsoft services, disable the rest) to isolate the cause.',
        'Uninstall utilities you do not use, especially ones installed just before the hangs started.')
    New-Hyp 'App' 'A specific application hanging (not system-wide)' @(
        'Update, repair or reinstall the named application, and disable its add-ins / plugins.',
        'Check that application vendor support pages for known hang issues.')
}

function New-Hyp {
    param([string]$Key, [string]$Name, [string[]]$Recs)
    $Script:Hyp[$Key] = [pscustomobject]@{
        Key             = $Key
        Name            = $Name
        Score           = 0.0
        Evidence        = New-Object System.Collections.Generic.List[string]
        Recommendations = $Recs
    }
}

function Add-Evidence {
    param([string]$Key, [double]$Points, [string]$Text)
    try {
        if (-not $Script:Hyp.Contains($Key)) { return }
        $h = $Script:Hyp[$Key]
        $h.Score = [double]$h.Score + $Points
        $line = '[+{0:N1}] {1}' -f $Points, $Text
        [void]$h.Evidence.Add($line)
    }
    catch { Write-Log ('Could not record evidence for {0}: {1}' -f $Key, $_.Exception.Message) 'Warn' }
}

function Add-Info {
    param([string]$Text)
    try { [void]$Script:Info.Add($Text) } catch { }
}

# Windows PowerShell 5.1 binder bug: @($x) throws "Argument types do not match" when $x is a
# System.Collections.Generic.List[object]. Never wrap a List in @(); convert with this instead.
function ConvertTo-PlainArray {
    param($InputObject)
    $out = New-Object System.Collections.ArrayList
    if ($null -eq $InputObject) { return , $out.ToArray() }
    if ($InputObject -is [string] -or $InputObject -is [System.Collections.IDictionary] -or -not ($InputObject -is [System.Collections.IEnumerable])) {
        [void]$out.Add($InputObject)
        return , $out.ToArray()
    }
    foreach ($item in $InputObject) { if ($null -ne $item) { [void]$out.Add($item) } }
    return , $out.ToArray()
}

function Set-Data {
    param([string]$Name, $Rows)
    try { $Script:Data[$Name] = ConvertTo-PlainArray $Rows }
    catch {
        $Script:Data[$Name] = @()
        Write-Log ('Could not store data table "{0}": {1}' -f $Name, $_.Exception.Message) 'Warn'
    }
}

function Get-Confidence {
    param([double]$Score)
    if ($Score -ge 40) { return 'High' }
    if ($Score -ge 18) { return 'Medium' }
    if ($Score -gt 0)  { return 'Low' }
    return 'None'
}

#endregion

#region ===================== Scan sections =====================

function Invoke-Section {
    param([string]$Title, [scriptblock]$Body)
    Write-Log $Title 'Step'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $status = 'OK'
    $detail = ''
    try { & $Body }
    catch {
        $ln = $_.InvocationInfo.ScriptLineNumber
        $status = 'FAILED'
        $detail = 'line {0}: {1}' -f $ln, $_.Exception.Message
        Write-Log ('Section "{0}" failed at {1}' -f $Title, $detail) 'Error'
        Write-Log ('  {0}' -f (([string]$_.InvocationInfo.Line).Trim())) 'Detail'
    }
    $sw.Stop()
    $st = [pscustomobject]@{ Section = $Title; Status = $status; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Detail = $detail }
    [void]$Script:SectionStatus.Add($st)
    Write-Log ('{0} completed in {1:N1}s' -f $Title, $sw.Elapsed.TotalSeconds) 'Detail'
}

function Get-SystemSummary {
    $os  = Get-SafeCim Win32_OperatingSystem | Select-Object -First 1
    $cs  = Get-SafeCim Win32_ComputerSystem | Select-Object -First 1
    $cpu = Get-SafeCim Win32_Processor | Select-Object -First 1
    $bio = Get-SafeCim Win32_BIOS | Select-Object -First 1
    $cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $plan = ''
    try { $plan = ((& powercfg.exe /getactivescheme) -join ' ') -replace '^.*\((.+)\).*$', '$1' } catch { }

    $uptime = $null
    if ($os) { $uptime = (Get-Date) - $os.LastBootUpTime }
    $Script:SysInfo = [ordered]@{
        Computer      = $env:COMPUTERNAME
        User          = $(if ($cs) { $cs.UserName } else { $env:USERNAME })
        OS            = $(if ($cv) { '{0} {1}' -f $cv.ProductName, $cv.DisplayVersion } else { '' })
        Build         = $(if ($cv) { '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR } else { '' })
        Model         = $(if ($cs) { '{0} {1}' -f $cs.Manufacturer, $cs.Model } else { '' })
        BIOS          = $(if ($bio) { '{0} ({1:yyyy-MM-dd})' -f $bio.SMBIOSBIOSVersion, $bio.ReleaseDate } else { '' })
        CPU           = $(if ($cpu) { $cpu.Name.Trim() } else { '' })
        Cores         = $(if ($cpu) { '{0}C/{1}T' -f $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors } else { '' })
        RAM_GB        = $(if ($cs) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 1) } else { 0 })
        LastBoot      = $(if ($os) { '{0:yyyy-MM-dd HH:mm}' -f $os.LastBootUpTime } else { '' })
        UptimeDays    = $(if ($uptime) { [math]::Round($uptime.TotalDays, 1) } else { 0 })
        PowerPlan     = $plan
        LookbackDays  = $Days
        ScanTime      = '{0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date)
        ScriptVersion = $Script:Version
        Elevated      = (Test-IsAdmin)
    }
    foreach ($k in $Script:SysInfo.Keys) { Write-Log ('{0,-14}: {1}' -f $k, $Script:SysInfo[$k]) 'Detail' }

    if ($cv -and [int]$cv.CurrentBuild -lt 19045) {
        Add-Evidence 'OS' 3 ('Windows 10 build {0} is older than 22H2 (19045) and no longer gets fixes.' -f $cv.CurrentBuild)
    }
    Add-Info 'Windows 10 reached end of support on 2025-10-14. Without ESU, no more fixes for known hang bugs will ship.'
    if ($uptime -and $uptime.TotalDays -gt 14) {
        Add-Evidence 'Memory' 3 ('Uptime is {0:N0} days. Leaks in drivers and long-running apps build up over time.' -f $uptime.TotalDays)
    }
}

function Get-EventEvidence {
    $start = (Get-Date).AddDays(-$Days)

    $rules = @(
        @{ Cat = 'Storage';  Log = 'System'; Ids = @(7, 11, 51, 52, 157); Prov = '^disk$'; W = 4; Cap = 28; Label = 'disk bad block / controller error / paging error / surprise removal (disk 7/11/51/52/157)' },
        @{ Cat = 'Storage';  Log = 'System'; Ids = @(153, 154); Prov = '^disk$'; W = 3; Cap = 27; Label = 'disk I/O operation retried (disk 153/154)' },
        @{ Cat = 'Storage';  Log = 'System'; Ids = @(129); Prov = '(?i)stor|iaStor|nvme|ahci|sata|raid|sas|scsi|amd'; W = 8; Cap = 48; Label = 'storage controller reset after a ~30s I/O timeout (129)' },
        @{ Cat = 'Storage';  Log = 'System'; Ids = @(55, 98, 130, 137, 140); Prov = '(?i)ntfs'; W = 3; Cap = 15; Label = 'NTFS corruption / unhealthy volume / log flush failure (Ntfs 55/98/130/137/140, errors and warnings only)' },
        @{ Cat = 'GPU';      Log = 'System'; Ids = @(4101); Prov = '(?i)display'; W = 8; Cap = 48; Label = 'display driver stopped responding and recovered (TDR 4101)' },
        @{ Cat = 'GPU';      Log = 'System'; Ids = @(13, 14, 153); Prov = '(?i)nvlddmkm'; W = 3; Cap = 15; Label = 'NVIDIA driver errors (nvlddmkm)' },
        @{ Cat = 'Hardware'; Log = 'System'; Ids = @(1, 17, 18, 19, 20, 46, 47); Prov = '(?i)WHEA'; W = 5; Cap = 30; Label = 'WHEA hardware errors (CPU / PCIe / memory)' },
        @{ Cat = 'Hardware'; Log = 'System'; Ids = @(41); Prov = '(?i)Kernel-Power'; W = 2; Cap = 10; Label = 'unexpected power loss / hard reset (Kernel-Power 41)' },
        @{ Cat = 'Hardware'; Log = 'System'; Ids = @(37); Prov = '(?i)Kernel-Processor-Power'; W = 0.5; Cap = 5; Label = 'CPU speed limited by firmware (Kernel-Processor-Power 37)' },
        @{ Cat = 'Driver';   Log = 'System'; Ids = @(1001); Prov = '(?i)BugCheck'; W = 5; Cap = 20; Label = 'bugcheck / BSOD recorded (BugCheck 1001)' },
        @{ Cat = 'Driver';   Log = 'System'; Ids = @(219); Prov = '(?i)Kernel-PnP'; W = 0.5; Cap = 4; Label = 'driver failed to load (Kernel-PnP 219)' },
        @{ Cat = 'Memory';   Log = 'System'; Ids = @(2004); Prov = '(?i)Resource-Exhaustion'; W = 8; Cap = 32; Label = 'low virtual memory condition (Resource-Exhaustion-Detector 2004)' },
        @{ Cat = 'Memory';   Log = 'System'; Ids = @(2019, 2020); Prov = '(?i)^srv$'; W = 6; Cap = 18; Label = 'nonpaged / paged pool exhausted (Srv 2019/2020)' },
        @{ Cat = 'OS';       Log = 'System'; Ids = @(7011); Prov = '(?i)Service Control Manager'; W = 1.5; Cap = 12; Label = 'service did not respond within 30s (SCM 7011)' },
        @{ Cat = 'Software'; Log = 'System'; Ids = @(7031, 7034); Prov = '(?i)Service Control Manager'; W = 0.5; Cap = 5; Label = 'service crashed (SCM 7031/7034)' },
        @{ Cat = 'OS';       Log = 'System'; Ids = @(20); Prov = '(?i)WindowsUpdateClient'; W = 1; Cap = 6; Label = 'Windows Update install failure (WU 20)' },
        @{ Cat = 'Network';  Log = 'System'; Ids = @(1014); Prov = '(?i)DNS'; W = 0.5; Cap = 8; Label = 'DNS name resolution timeout (DNS Client 1014)' }
    )

    $counts = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rules) {
        $ev = Get-SafeEvents -Filter @{ LogName = $r.Log; Id = $r.Ids; Level = @(1, 2, 3); StartTime = $start }
        $ev = @($ev | Where-Object { $_.ProviderName -match $r.Prov })
        $n = $ev.Count
        $hdRow = [pscustomobject]@{ Category = $r.Cat; Events = $r.Label; Count = $n; Last = $(if ($n) { '{0:yyyy-MM-dd HH:mm}' -f $ev[0].TimeCreated } else { '' }) }; [void]$counts.Add($hdRow)
        if ($n -gt 0) {
            $pts = [math]::Min($r.W * $n, $r.Cap)
            $sampleMsg = Get-ShortMessage $ev[0] 160
            Add-Evidence $r.Cat $pts ('{0} x {1}. Latest {2:yyyy-MM-dd HH:mm}: {3}' -f $n, $r.Label, $ev[0].TimeCreated, $sampleMsg)
            foreach ($e in ($ev | Select-Object -First 500)) {
                $hdRow = [pscustomobject]@{
                        Time = $e.TimeCreated; Category = $r.Cat; Provider = $e.ProviderName; Id = $e.Id
                        Label = $r.Label; Message = $(if ($Script:EventHits.Count -lt 400) { Get-ShortMessage $e 200 } else { '' })
                    }; [void]$Script:EventHits.Add($hdRow)
            }
        }
    }
    Set-Data 'Event log counters' $counts

    # ---- Application Hang (1002) ----
    $shellExes = 'explorer.exe', 'ShellExperienceHost.exe', 'StartMenuExperienceHost.exe', 'SearchUI.exe', 'SearchApp.exe',
    'dwm.exe', 'sihost.exe', 'RuntimeBroker.exe', 'ApplicationFrameHost.exe', 'TextInputHost.exe', 'ctfmon.exe'
    $hangs = Get-SafeEvents -Filter @{ LogName = 'Application'; ProviderName = 'Application Hang'; Id = 1002; StartTime = $start }
    $Script:AppHangTimes = @($hangs | ForEach-Object { $_.TimeCreated })
    $hangRows = @($hangs | ForEach-Object {
            $exe = ''
            try { $exe = [string]$_.Properties[0].Value } catch { }
            [pscustomobject]@{ Time = $_.TimeCreated; Exe = $exe }
        })
    $byExe = @($hangRows | Group-Object Exe | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ Application = $_.Name; Hangs = $_.Count; Last = '{0:yyyy-MM-dd HH:mm}' -f (($_.Group | Sort-Object Time -Descending | Select-Object -First 1).Time) } })
    Set-Data 'Application hangs (event 1002)' $byExe
    $Script:AppHangTotal = $hangRows.Count
    if ($hangRows.Count -gt 0) {
        $shellHangs = @($hangRows | Where-Object { $shellExes -contains $_.Exe }).Count
        if ($shellHangs -gt 0) {
            Add-Evidence 'Shell' ([math]::Min(3 * $shellHangs, 30)) ('{0} hang events for shell processes (explorer / DWM / shell hosts) in {1} days.' -f $shellHangs, $Days)
        }
        $distinct = @($byExe).Count
        if ($distinct -ge 4) {
            Add-Info ('{0} different applications logged hangs. Many unrelated apps hanging points to a system-wide cause (storage, AV, drivers, memory), not a single app.' -f $distinct)
            Add-Evidence 'Storage' 2 'Many unrelated applications hang (a system-wide pattern, typical of I/O stalls).'
            Add-Evidence 'Security' 2 'Many unrelated applications hang (a system-wide pattern, also typical of filter-driver stalls).'
        }
        $top = $byExe | Select-Object -First 1
        if ($top -and $shellExes -notcontains $top.Application -and $top.Hangs -ge 3 -and ($top.Hangs / [double]$hangRows.Count) -ge 0.6) {
            Add-Evidence 'App' ([math]::Min(3 * $top.Hangs, 25)) ('{0} accounts for {1} of {2} application hangs.' -f $top.Application, $top.Hangs, $hangRows.Count)
        }
        # Daily timeline for the report
        $timeline = @($hangRows | Group-Object { '{0:yyyy-MM-dd}' -f $_.Time } | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Date = $_.Name; Hangs = $_.Count; Apps = (($_.Group | Select-Object -ExpandProperty Exe -Unique) -join ', ') } })
        Set-Data 'Hang timeline (per day)' $timeline
        $Script:FirstHang = ($hangRows | Sort-Object Time | Select-Object -First 1).Time
    }

    # ---- Application Error (1000) - faulting modules ----
    $errs = Get-SafeEvents -Filter @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $start }
    $errRows = @($errs | ForEach-Object {
            $exe = ''; $mod = ''
            try { $exe = [string]$_.Properties[0].Value; $mod = [string]$_.Properties[3].Value } catch { }
            [pscustomobject]@{ Exe = $exe; Module = $mod }
        })
    $errGroups = @($errRows | Group-Object Exe, Module | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object {
            [pscustomobject]@{ Application = $_.Group[0].Exe; FaultingModule = $_.Group[0].Module; Crashes = $_.Count }
        })
    Set-Data 'Application crashes (event 1000)' $errGroups
    $shellCrashes = @($errRows | Where-Object { $shellExes -contains $_.Exe })
    if ($shellCrashes.Count -gt 0) {
        $mods = ($shellCrashes | Group-Object Module | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Count }) -join ', '
        Add-Evidence 'Shell' ([math]::Min(2 * $shellCrashes.Count, 14)) ('{0} shell process crashes. Top faulting modules: {1}' -f $shellCrashes.Count, $mods)
    }

    # ---- Recent changes (driver installs, updates, software) ----
    $changes = New-Object System.Collections.Generic.List[object]
    $pnp = Get-SafeEvents -Filter @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-UserPnp'; Id = @(20001, 20003); StartTime = $start.AddDays(-7) } -Max 200
    foreach ($e in $pnp) { $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd}' -f $e.TimeCreated; Type = 'Driver'; Item = (Get-ShortMessage $e 140) }; [void]$changes.Add($hdRow) }
    try {
        foreach ($hf in (Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $start.AddDays(-7) })) {
            $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd}' -f $hf.InstalledOn; Type = 'Update'; Item = ('{0} {1}' -f $hf.HotFixID, $hf.Description) }; [void]$changes.Add($hdRow)
        }
    }
    catch { }
    $uninstKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    foreach ($k in $uninstKeys) {
        foreach ($app in (Get-ItemProperty $k -ErrorAction SilentlyContinue)) {
            if ($app.DisplayName -and $app.InstallDate -match '^\d{8}$') {
                try {
                    $d = [datetime]::ParseExact($app.InstallDate, 'yyyyMMdd', $null)
                    if ($d -ge $start.AddDays(-7)) { $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd}' -f $d; Type = 'Software'; Item = ('{0} {1}' -f $app.DisplayName, $app.DisplayVersion) }; [void]$changes.Add($hdRow) }
                }
                catch { }
            }
        }
    }
    Set-Data 'Recent changes (drivers / updates / software)' ($changes | Sort-Object Date -Descending)
    if ($Script:FirstHang) {
        $before = @($changes | Where-Object { $d = [datetime]$_.Date; $d -le $Script:FirstHang -and $d -ge $Script:FirstHang.AddDays(-3) })
        if ($before.Count -gt 0) {
            Add-Info ('First hang in the lookback window was {0:yyyy-MM-dd}. Changes in the 3 days before it: {1}' -f $Script:FirstHang, (($before | Select-Object -First 6 | ForEach-Object { '[{0}] {1}' -f $_.Type, $_.Item }) -join '; '))
            if (@($before | Where-Object { $_.Type -eq 'Software' }).Count -gt 0) { Add-Evidence 'Software' 3 'Software was installed in the 3 days before hangs first appeared in the lookback window.' }
            if (@($before | Where-Object { $_.Type -eq 'Driver' }).Count -gt 0) { Add-Evidence 'Driver' 3 'A driver was installed in the 3 days before hangs first appeared in the lookback window.' }
        }
    }
}

function Get-WerEvidence {
    $start = (Get-Date).AddDays(-$Days)
    $rows = New-Object System.Collections.Generic.List[object]
    $werDirs = @((Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportArchive'), (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportQueue'))
    $gpuLke = 0; $otherLke = @(); $appHang = @{}
    foreach ($d in $werDirs) {
        if (-not (Test-Path $d)) { continue }
        foreach ($f in (Get-ChildItem $d -Directory -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $start })) {
            $n = $f.Name
            if ($n -match '^(?i)(Kernel|LiveKernelEvent)_(141|117|1a1|1a8)_') { $gpuLke++; $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd HH:mm}' -f $f.LastWriteTime; Type = 'LiveKernelEvent (GPU)'; Name = $n }; [void]$rows.Add($hdRow) }
            elseif ($n -match '^(?i)(Kernel|LiveKernelEvent)_([0-9a-f]+)_') { $otherLke += $Matches[2]; $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd HH:mm}' -f $f.LastWriteTime; Type = 'LiveKernelEvent'; Name = $n }; [void]$rows.Add($hdRow) }
            elseif ($n -match '^(?i)AppHang_(.+?)_[0-9a-f]{10,}') {
                $exe = $Matches[1]
                if ($appHang.ContainsKey($exe)) { $appHang[$exe]++ } else { $appHang[$exe] = 1 }
            }
        }
    }
    if ($gpuLke -gt 0) { Add-Evidence 'GPU' ([math]::Min(8 * $gpuLke, 32)) ('{0} WER LiveKernelEvent reports with GPU / video timeout codes (141/117/1a1/1a8).' -f $gpuLke) }
    if ($otherLke.Count -gt 0) { Add-Evidence 'Driver' ([math]::Min(3 * $otherLke.Count, 12)) ('{0} other LiveKernelEvent reports (codes: {1}).' -f $otherLke.Count, (($otherLke | Select-Object -Unique) -join ', ')) }

    $lkr = Join-Path $env:windir 'LiveKernelReports'
    if (Test-Path $lkr) {
        foreach ($f in (Get-ChildItem $lkr -Recurse -Filter *.dmp -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $start })) {
            $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd HH:mm}' -f $f.LastWriteTime; Type = 'LiveKernelReport dump'; Name = $f.FullName.Replace($lkr, '') }; [void]$rows.Add($hdRow)
        }
        $wd = @($rows | Where-Object { $_.Type -eq 'LiveKernelReport dump' -and $_.Name -match '(?i)WATCHDOG' })
        if ($wd.Count -gt 0) { Add-Evidence 'GPU' ([math]::Min(6 * $wd.Count, 30)) ('{0} WATCHDOG live kernel dumps in {1} (usually video TDR 141/117).' -f $wd.Count, $lkr) }
        $pw = @($rows | Where-Object { $_.Type -eq 'LiveKernelReport dump' -and $_.Name -match '(?i)PoW32kWatchdog|USBHUB|NDIS|WinsockAFD' })
        if ($pw.Count -gt 0) { Add-Evidence 'Driver' ([math]::Min(3 * $pw.Count, 12)) ('{0} non-video live kernel dumps (e.g. {1}).' -f $pw.Count, $pw[0].Name) }
    }
    if ($appHang.Count -gt 0) {
        foreach ($k in $appHang.Keys) { $hdRow = [pscustomobject]@{ Date = ''; Type = 'WER AppHang reports'; Name = ('{0} x {1}' -f $appHang[$k], $k) }; [void]$rows.Add($hdRow) }
    }
    $md = Join-Path $env:windir 'Minidump'
    if (Test-Path $md) {
        $dumps = @(Get-ChildItem $md -Filter *.dmp -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $start })
        foreach ($f in $dumps) { $hdRow = [pscustomobject]@{ Date = '{0:yyyy-MM-dd HH:mm}' -f $f.LastWriteTime; Type = 'BSOD minidump'; Name = $f.Name }; [void]$rows.Add($hdRow) }
        if ($dumps.Count -gt 0) { Add-Evidence 'Driver' ([math]::Min(6 * $dumps.Count, 24)) ('{0} BSOD minidumps in {1}. Analyze them with WinDbg (!analyze -v).' -f $dumps.Count, $md) }
    }
    Set-Data 'Crash / live kernel reports' ($rows | Sort-Object Date -Descending)
}

function Get-PerfBaseline {
    $seconds = 15
    if ($DeepScan) { $seconds = 60 }
    Write-Log ('Sampling performance counters for {0}s (use the PC normally)...' -f $seconds) 'Detail'
    $paths = @(
        '\Processor(_Total)\% Processor Time', '\Processor(_Total)\% DPC Time', '\Processor(_Total)\% Interrupt Time',
        '\Memory\Available MBytes', '\Memory\% Committed Bytes In Use', '\Memory\Pages/sec',
        '\Memory\Pool Nonpaged Bytes', '\Memory\Pool Paged Bytes',
        '\PhysicalDisk(_Total)\Avg. Disk sec/Transfer', '\PhysicalDisk(_Total)\Current Disk Queue Length',
        '\PhysicalDisk(_Total)\% Idle Time', '\System\Processor Queue Length'
    )
    $p1 = Get-ProcCpuSnapshot
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $samples = @()
    try { $samples = @(Get-Counter -Counter $paths -SampleInterval 1 -MaxSamples $seconds -ErrorAction SilentlyContinue) } catch { }
    $sw.Stop()
    $p2 = Get-ProcCpuSnapshot
    $stats = @{}
    foreach ($s in $samples) {
        foreach ($cs in $s.CounterSamples) {
            foreach ($p in $paths) {
                if ($cs.Path.ToLower().EndsWith($p.ToLower())) {
                    if (-not $stats.ContainsKey($p)) { $stats[$p] = New-Object System.Collections.Generic.List[double] }
                    $stats[$p].Add([double]$cs.CookedValue)
                }
            }
        }
    }
    $rows = foreach ($p in $paths) {
        if ($stats.ContainsKey($p) -and $stats[$p].Count -gt 0) {
            $m = $stats[$p] | Measure-Object -Average -Maximum
            [pscustomobject]@{ Counter = $p; Average = [math]::Round($m.Average, 3); Maximum = [math]::Round($m.Maximum, 3) }
        }
    }
    Set-Data 'Performance baseline' $rows
    $Script:Baseline = @{}
    foreach ($r in $rows) { $Script:Baseline[$r.Counter] = $r }

    function Get-B([string]$p, [string]$f) { if ($Script:Baseline.ContainsKey($p)) { return [double]$Script:Baseline[$p].$f } return $null }

    $dpcA = Get-B '\Processor(_Total)\% DPC Time' 'Average'; $dpcM = Get-B '\Processor(_Total)\% DPC Time' 'Maximum'
    $intA = Get-B '\Processor(_Total)\% Interrupt Time' 'Average'
    $cpuA = Get-B '\Processor(_Total)\% Processor Time' 'Average'
    $dskA = Get-B '\PhysicalDisk(_Total)\Avg. Disk sec/Transfer' 'Average'; $dskM = Get-B '\PhysicalDisk(_Total)\Avg. Disk sec/Transfer' 'Maximum'
    $qA   = Get-B '\PhysicalDisk(_Total)\Current Disk Queue Length' 'Average'
    $comA = Get-B '\Memory\% Committed Bytes In Use' 'Average'
    $avA  = Get-B '\Memory\Available MBytes' 'Average'
    $npM  = Get-B '\Memory\Pool Nonpaged Bytes' 'Maximum'
    $pgM  = Get-B '\Memory\Pool Paged Bytes' 'Maximum'

    if ($null -ne $dpcA -and ($dpcA -gt 3 -or $dpcM -gt 10)) { Add-Evidence 'Driver' $(if ($dpcM -gt 10) { 12 } else { 8 }) ('High DPC time during baseline (avg {0:N1}%, max {1:N1}%). A driver is spending too long in deferred procedure calls.' -f $dpcA, $dpcM) }
    if ($null -ne $intA -and $intA -gt 3) { Add-Evidence 'Driver' 6 ('High interrupt time during baseline (avg {0:N1}%).' -f $intA) }
    if ($null -ne $cpuA -and $cpuA -gt 85) { Add-Evidence 'Software' 8 ('CPU averaged {0:N0}% during an idle-ish baseline.' -f $cpuA) }
    if ($null -ne $dskA -and $dskA -gt 0.05) { Add-Evidence 'Storage' 10 ('Average disk latency {0:N0} ms per transfer during baseline (healthy SSD is under 5 ms).' -f ($dskA * 1000)) }
    if ($null -ne $dskM -and $dskM -gt 1) { Add-Evidence 'Storage' 15 ('Disk latency peaked at {0:N0} ms during the baseline sample.' -f ($dskM * 1000)) }
    if ($null -ne $qA -and $qA -gt 4) { Add-Evidence 'Storage' 5 ('Disk queue length averaged {0:N1}.' -f $qA) }
    if ($null -ne $comA -and $comA -gt 85) { Add-Evidence 'Memory' $(if ($comA -gt 95) { 20 } else { 10 }) ('Commit charge at {0:N0}% of the commit limit.' -f $comA) }
    if ($null -ne $avA -and $avA -lt 500) { Add-Evidence 'Memory' 10 ('Only {0:N0} MB of RAM available.' -f $avA) }
    if ($null -ne $npM -and $npM -gt 1.5GB) { Add-Evidence 'Memory' 10 ('Nonpaged pool is {0:N2} GB. This points to a driver memory leak.' -f ($npM / 1GB)) }
    if ($null -ne $pgM -and $pgM -gt 3GB) { Add-Evidence 'Memory' 6 ('Paged pool is {0:N2} GB.' -f ($pgM / 1GB)) }

    $top = Get-TopCpu -Before $p1 -After $p2 -Seconds ([math]::Max(1, $sw.Elapsed.TotalSeconds)) -Top 10
    Set-Data 'Top CPU processes during baseline' $top
    $hog = $top | Where-Object { $_.CpuPct -ge 25 } | Select-Object -First 3
    foreach ($h in $hog) {
        $cat = 'Software'
        if ($h.Name -match '(?i)^(MsMpEng|MsSense|CSFalcon|SentinelAgent|ekrn|avp|mcshield|mfe|ccSvcHst|SavService|bdservicehost|WRSA|cb|Cylance|SophosFS)') { $cat = 'Security' }
        if ($h.Name -match '(?i)^(SearchIndexer|SearchProtocolHost|SearchFilterHost)$') { $cat = 'Shell' }
        Add-Evidence $cat 5 ('{0} (PID {1}) used {2:N0}% of total CPU during baseline.' -f $h.Name, $h.Id, $h.CpuPct)
    }
}

function Get-ProcCpuSnapshot {
    $h = @{}
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        $ms = 0
        try { $ms = $p.TotalProcessorTime.TotalMilliseconds } catch { }
        $h[$p.Id] = @{ Name = $p.ProcessName; Cpu = $ms }
    }
    return $h
}

function Get-TopCpu {
    param($Before, $After, [double]$Seconds, [int]$Top = 10)
    $cores = [Environment]::ProcessorCount
    $list = foreach ($id in $After.Keys) {
        if ($Before.ContainsKey($id) -and $id -ne 0) {
            $d = $After[$id].Cpu - $Before[$id].Cpu
            if ($d -gt 0) { [pscustomobject]@{ Name = $After[$id].Name; Id = $id; CpuPct = [math]::Round(($d / ($Seconds * 1000 * $cores)) * 100, 1) } }
        }
    }
    return @($list | Sort-Object CpuPct -Descending | Select-Object -First $Top)
}

function Get-StorageEvidence {
    # Physical disks
    $pd = @()
    try { $pd = @(Get-PhysicalDisk -ErrorAction Stop) } catch { }
    $rel = @{}
    foreach ($d in $pd) {
        try { $rel[[string]$d.DeviceId] = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { }
    }
    $sysDiskNum = $null
    try { $sysDiskNum = (Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop | Get-Disk).Number } catch { }
    $rows = foreach ($d in $pd) {
        $r = $rel[[string]$d.DeviceId]
        $isSys = ([string]$d.DeviceId -eq [string]$sysDiskNum)
        if ($d.HealthStatus -and [string]$d.HealthStatus -ne 'Healthy') { Add-Evidence 'Storage' 25 ('Disk {0} ({1}) health status is {2}.' -f $d.DeviceId, $d.FriendlyName, $d.HealthStatus) }
        if ($isSys -and [string]$d.MediaType -eq 'HDD') { Add-Evidence 'Storage' 15 ('Windows runs from a spinning HDD ({0}). Win10 background I/O often saturates HDDs and causes UI stalls.' -f $d.FriendlyName) }
        if ($r) {
            if ($r.ReadErrorsUncorrected -gt 0) { Add-Evidence 'Storage' 10 ('Disk {0}: {1} uncorrected read errors.' -f $d.FriendlyName, $r.ReadErrorsUncorrected) }
            if ($r.Wear -ge 90) { Add-Evidence 'Storage' 10 ('Disk {0}: wear indicator {1}%.' -f $d.FriendlyName, $r.Wear) }
            $maxLat = [math]::Max([double]$r.ReadLatencyMax, [double]$r.WriteLatencyMax)
            if ($maxLat -ge 2000) { Add-Evidence 'Storage' 8 ('Disk {0}: max recorded I/O latency {1:N0} ms (storage reliability counters).' -f $d.FriendlyName, $maxLat) }
        }
        [pscustomobject]@{
            Disk = $d.DeviceId; System = $isSys; Name = $d.FriendlyName; Media = [string]$d.MediaType; Bus = [string]$d.BusType
            SizeGB = [math]::Round($d.Size / 1GB, 0); Health = [string]$d.HealthStatus; Firmware = $d.FirmwareVersion
            TempC = $(if ($r) { $r.Temperature } else { '' }); WearPct = $(if ($r) { $r.Wear } else { '' })
            ReadErrUncorr = $(if ($r) { $r.ReadErrorsUncorrected } else { '' })
            MaxReadLatMs = $(if ($r) { $r.ReadLatencyMax } else { '' }); MaxWriteLatMs = $(if ($r) { $r.WriteLatencyMax } else { '' })
            PowerOnHours = $(if ($r) { $r.PowerOnHours } else { '' })
        }
    }
    Set-Data 'Physical disks' $rows

    # Legacy SMART predict failure
    foreach ($f in (Get-SafeCim -ClassName MSStorageDriver_FailurePredictStatus -Namespace 'root\wmi')) {
        if ($f.PredictFailure) { Add-Evidence 'Storage' 30 ('SMART predicts failure for {0}.' -f $f.InstanceName) }
    }

    # Volumes / free space
    $vols = foreach ($v in (Get-SafeCim Win32_LogicalDisk -Filter 'DriveType=3')) {
        $pct = 0
        if ($v.Size -gt 0) { $pct = [math]::Round(($v.FreeSpace / $v.Size) * 100, 1) }
        if ($v.DeviceID -eq $env:SystemDrive) {
            if ($pct -lt 5) { Add-Evidence 'Storage' 15 ('System drive has only {0}% free.' -f $pct) }
            elseif ($pct -lt 10) { Add-Evidence 'Storage' 8 ('System drive has only {0}% free.' -f $pct) }
        }
        [pscustomobject]@{ Drive = $v.DeviceID; Label = $v.VolumeName; FS = $v.FileSystem; SizeGB = [math]::Round($v.Size / 1GB, 1); FreeGB = [math]::Round($v.FreeSpace / 1GB, 1); FreePct = $pct }
    }
    Set-Data 'Volumes' $vols

    try {
        $dirty = (& fsutil.exe dirty query $env:SystemDrive) -join ' '
        if ($dirty -match '(?i)is dirty' -and $dirty -notmatch '(?i)not dirty') { Add-Evidence 'Storage' 5 ('Volume {0} is flagged dirty (chkdsk pending).' -f $env:SystemDrive) }
    }
    catch { }

    # PCIe ASPM
    try {
        $q = (& powercfg.exe /q SCHEME_CURRENT SUB_PCIEXPRESS ASPM) -join "`n"
        $m = [regex]::Match($q, 'Current AC Power Setting Index:\s+0x([0-9a-fA-F]+)')
        if ($m.Success -and [Convert]::ToInt32($m.Groups[1].Value, 16) -eq 2) {
            Add-Evidence 'Storage' 3 'PCIe Link State Power Management is at Maximum power savings on AC. This can cause NVMe / GPU wake-up stalls.'
        }
    }
    catch { }

    # Storage controller drivers
    $ctrl = @(Get-SafeCim Win32_PnPSignedDriver | Where-Object { $_.DeviceClass -in @('SCSIADAPTER', 'HDC') -and $_.DeviceName })
    $crows = foreach ($c in $ctrl) {
        $age = $null
        if ($c.DriverDate) { $age = [math]::Round(((Get-Date) - $c.DriverDate).TotalDays / 365, 1) }
        if ($c.InfName -and $c.DeviceName -match '(?i)RST|Rapid Storage|iaStor|Optane' -and $age -gt 3) {
            Add-Evidence 'Storage' 4 ('Intel RST / Optane driver {0} is {1} years old. Old RST builds are a known cause of 30s I/O stalls.' -f $c.DriverVersion, $age)
        }
        [pscustomobject]@{ Controller = $c.DeviceName; Provider = $c.DriverProviderName; Version = $c.DriverVersion; Date = $(if ($c.DriverDate) { '{0:yyyy-MM-dd}' -f $c.DriverDate } else { '' }); AgeYears = $age }
    }
    Set-Data 'Storage controllers' $crows

    # Pagefile
    $cs = Get-SafeCim Win32_ComputerSystem | Select-Object -First 1
    $pf = @(Get-SafeCim Win32_PageFileUsage)
    if ($pf.Count -eq 0) { Add-Evidence 'Memory' 8 'No pagefile is configured. Commit exhaustion and app stalls become likely.' }
    Set-Data 'Pagefile' (@($pf | ForEach-Object { [pscustomobject]@{ Path = $_.Name; AllocatedMB = $_.AllocatedBaseSize; CurrentMB = $_.CurrentUsage; PeakMB = $_.PeakUsage; SystemManaged = $(if ($cs) { $cs.AutomaticManagedPagefile } else { '' }) } }))
}

function Get-SmartEvidence {
    $smartctl = Install-Smartmontools
    if (-not $smartctl) { Add-Info 'smartctl is not available, so the deep SMART check was skipped. Run with downloads enabled, or install smartmontools.'; return }
    $scan = Invoke-External -FilePath $smartctl -ArgumentList @('--scan', '-j') -TimeoutSec 60
    $devs = @()
    try { $devs = @(($scan.Output | ConvertFrom-Json).devices) } catch { }
    $rows = New-Object System.Collections.Generic.List[object]
    $raw = New-Object System.Text.StringBuilder
    foreach ($d in $devs) {
        $r = Invoke-External -FilePath $smartctl -ArgumentList @('-a', '-j', '-d', $d.type, $d.name) -TimeoutSec 90
        $hdHdr = '===== {0} ({1}) =====' -f $d.name, $d.type
        [void]$raw.AppendLine($hdHdr)
        [void]$raw.AppendLine($r.Output)
        $j = $null
        try { $j = $r.Output | ConvertFrom-Json } catch { continue }
        $model = [string]$j.model_name
        $passed = $null
        if ($j.smart_status) { $passed = $j.smart_status.passed }
        $notes = New-Object System.Collections.Generic.List[string]
        if ($passed -eq $false) { Add-Evidence 'Storage' 40 ('smartctl: {0} FAILED its overall SMART health self-assessment.' -f $model); $notes.Add('SMART FAILED') }
        if ($j.ata_smart_attributes) {
            $attrW = @{ 5 = 15; 187 = 10; 188 = 5; 197 = 20; 198 = 20; 199 = 6 }
            $attrN = @{ 5 = 'Reallocated sectors'; 187 = 'Reported uncorrectable'; 188 = 'Command timeouts'; 197 = 'Pending sectors'; 198 = 'Offline uncorrectable'; 199 = 'UDMA CRC errors (cable/port)' }
            foreach ($a in $j.ata_smart_attributes.table) {
                $id = [int]$a.id
                if ($attrW.ContainsKey($id) -and [int64]$a.raw.value -gt 0) {
                    $cat = 'Storage'
                    Add-Evidence $cat $attrW[$id] ('smartctl {0}: {1} = {2}' -f $model, $attrN[$id], $a.raw.value)
                    $notes.Add(('{0}={1}' -f $attrN[$id], $a.raw.value))
                }
            }
        }
        $nv = $j.nvme_smart_health_information_log
        if ($nv) {
            if ([int]$nv.critical_warning -gt 0) { Add-Evidence 'Storage' 30 ('smartctl {0}: NVMe critical warning flag 0x{1:x}' -f $model, [int]$nv.critical_warning); $notes.Add('NVMe critical warning') }
            if ([int64]$nv.media_errors -gt 0) { Add-Evidence 'Storage' 20 ('smartctl {0}: NVMe media/data integrity errors = {1}' -f $model, $nv.media_errors); $notes.Add(('media_errors={0}' -f $nv.media_errors)) }
            if ([int]$nv.percentage_used -ge 90) { Add-Evidence 'Storage' 15 ('smartctl {0}: NVMe endurance used {1}%' -f $model, $nv.percentage_used) }
            if ($null -ne $nv.available_spare_threshold -and [int]$nv.available_spare -lt [int]$nv.available_spare_threshold) { Add-Evidence 'Storage' 25 ('smartctl {0}: available spare {1}% is below the threshold' -f $model, $nv.available_spare) }
            if ([int64]$nv.num_err_log_entries -gt 100) { $notes.Add(('error log entries={0}' -f $nv.num_err_log_entries)) }
        }
        $temp = $null
        if ($j.temperature) { $temp = $j.temperature.current }
        if ($temp -ge 70) { Add-Evidence 'Hardware' 5 ('smartctl {0}: drive temperature {1} C. Thermal throttling causes I/O stalls.' -f $model, $temp); Add-Evidence 'Storage' 4 ('Drive {0} at {1} C (throttling risk).' -f $model, $temp) }
        $hdRow = [pscustomobject]@{
                Device = $d.name; Type = $d.type; Model = $model; Serial = [string]$j.serial_number; Firmware = [string]$j.firmware_version
                SmartPassed = $passed; TempC = $temp; PowerOnHours = $(if ($j.power_on_time) { $j.power_on_time.hours } else { '' })
                Notes = ($notes -join '; ')
            }; [void]$rows.Add($hdRow)
    }
    Set-Data 'SMART (smartctl)' $rows
    $Script:RawFiles['smartctl.txt'] = $raw.ToString()
}

function Get-MemoryEvidence {
    $os = Get-SafeCim Win32_OperatingSystem | Select-Object -First 1
    if ($os) {
        $ramGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        if ($ramGB -lt 4) { Add-Evidence 'Memory' 12 ('Only {0} GB RAM.' -f $ramGB) }
        elseif ($ramGB -lt 8) { Add-Evidence 'Memory' 5 ('{0} GB RAM. That is tight for Windows 10 with browsers and AV.' -f $ramGB) }
        $commitPct = 0
        if ($os.TotalVirtualMemorySize -gt 0) { $commitPct = [math]::Round((1 - ($os.FreeVirtualMemory / $os.TotalVirtualMemorySize)) * 100, 1) }
        Set-Data 'Memory summary' @([pscustomobject]@{
                RAM_GB = $ramGB; FreeRAM_GB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
                CommitLimit_GB = [math]::Round($os.TotalVirtualMemorySize / 1MB, 2); CommitUsedPct = $commitPct
            })
    }

    $rows = New-Object System.Collections.Generic.List[object]
    $leakFlags = 0; $guiFlags = 0
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        if ($p.Id -in 0, 4) { continue }
        $gui = [HangDiag.Native]::GetGuiCounts($p.Id)
        $priv = 0
        try { $priv = $p.PrivateMemorySize64 } catch { }
        $hdRow = [pscustomobject]@{
                Name = $p.ProcessName; Id = $p.Id; Handles = $p.HandleCount; Threads = $p.Threads.Count
                GDI = [int]$gui[0]; USER = [int]$gui[1]; PrivateMB = [math]::Round($priv / 1MB, 0); WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 0)
                Responding = $p.Responding
            }; [void]$rows.Add($hdRow)
    }
    foreach ($r in $rows) {
        if ($r.Handles -gt 20000 -and $leakFlags -lt 4) { Add-Evidence 'Memory' 4 ('{0} (PID {1}) holds {2:N0} handles (possible handle leak).' -f $r.Name, $r.Id, $r.Handles); $leakFlags++ }
        if (($r.GDI -ge 8000 -or $r.USER -ge 8000) -and $guiFlags -lt 3) { Add-Evidence 'Memory' 10 ('{0} (PID {1}) has GDI={2} USER={3}. The per-process limit is 10,000, and running out freezes the UI.' -f $r.Name, $r.Id, $r.GDI, $r.USER); $guiFlags++ }
        if ($r.Threads -gt 3000) { Add-Evidence 'Memory' 3 ('{0} (PID {1}) has {2} threads.' -f $r.Name, $r.Id, $r.Threads) }
    }
    $totalGdi = ($rows | Measure-Object GDI -Sum).Sum
    if ($totalGdi -gt 40000) { Add-Evidence 'Memory' 5 ('{0:N0} GDI objects in use in this session (the desktop heap is under pressure).' -f $totalGdi) }
    $notResp = @($rows | Where-Object { $_.Responding -eq $false })
    if ($notResp.Count -gt 0) { Add-Info ('Processes not responding right now: {0}' -f (($notResp | ForEach-Object { '{0}({1})' -f $_.Name, $_.Id }) -join ', ')) }

    Set-Data 'Top processes by handles' ($rows | Sort-Object Handles -Descending | Select-Object -First 15)
    Set-Data 'Top processes by GDI/USER objects' ($rows | Sort-Object { $_.GDI + $_.USER } -Descending | Select-Object -First 15)
    Set-Data 'Top processes by private memory' ($rows | Sort-Object PrivateMB -Descending | Select-Object -First 15)
}

function Get-GpuEvidence {
    $vc = Get-SafeCim Win32_VideoController
    $rows = foreach ($v in $vc) {
        $age = $null
        if ($v.DriverDate) { $age = [math]::Round(((Get-Date) - $v.DriverDate).TotalDays / 365, 1) }
        if ($age -gt 2 -and $v.Name -notmatch '(?i)Basic Display|Remote|Hyper-V|Citrix|VMware') { Add-Evidence 'GPU' 4 ('GPU driver for {0} is {1} years old ({2}).' -f $v.Name, $age, $v.DriverVersion) }
        if ($v.Status -and $v.Status -ne 'OK') { Add-Evidence 'GPU' 5 ('GPU {0} reports status {1}.' -f $v.Name, $v.Status) }
        if ($v.Name -match '(?i)Basic Display') { Add-Evidence 'GPU' 6 'The Microsoft Basic Display Adapter is in use, so the real GPU driver is missing or failed.' }
        [pscustomobject]@{ GPU = $v.Name; Driver = $v.DriverVersion; Date = $(if ($v.DriverDate) { '{0:yyyy-MM-dd}' -f $v.DriverDate } else { '' }); AgeYears = $age; Resolution = ('{0}x{1}@{2}' -f $v.CurrentHorizontalResolution, $v.CurrentVerticalResolution, $v.CurrentRefreshRate); Status = $v.Status }
    }
    Set-Data 'Display adapters' $rows
    $gd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -ErrorAction SilentlyContinue
    if ($gd) {
        if ($gd.HwSchMode -eq 2) { Add-Evidence 'GPU' 2 'Hardware-accelerated GPU scheduling is ON. It is a known source of stutter and hangs with some drivers.' }
        if ($null -ne $gd.TdrDelay -or $null -ne $gd.TdrLevel) { Add-Info ('TDR registry overrides present: TdrDelay={0} TdrLevel={1}' -f $gd.TdrDelay, $gd.TdrLevel) }
    }
    $dwm = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' -ErrorAction SilentlyContinue
    if ($dwm -and $dwm.OverlayTestMode -eq 5) { Add-Info 'MPO (multi-plane overlay) is already disabled via OverlayTestMode=5.' }
    $mons = @(Get-SafeCim -ClassName WmiMonitorBasicDisplayParams -Namespace 'root\wmi' | Where-Object { $_.Active })
    if ($mons.Count -gt 1) {
        $rates = @($vc | ForEach-Object { $_.CurrentRefreshRate } | Where-Object { $_ } | Select-Object -Unique)
        Add-Info ('{0} monitors active. Refresh rates reported: {1}' -f $mons.Count, ($rates -join ', '))
    }
}

function Get-ShellEvidence {
    $nonMs = New-Object System.Collections.Generic.List[object]
    $seen = @{}

    function Resolve-Clsid([string]$clsid, [string]$where, [string]$label) {
        if ($clsid -notmatch '^\{[0-9A-Fa-f\-]{36}\}$') { return }
        $key = $clsid.ToUpper() + '|' + $where
        if ($seen.ContainsKey($key)) { return }
        $seen[$key] = $true
        $dll = $null
        foreach ($root in 'Registry::HKEY_CLASSES_ROOT\CLSID', 'Registry::HKEY_CLASSES_ROOT\WOW6432Node\CLSID') {
            $ip = Get-ItemProperty -LiteralPath ('{0}\{1}\InprocServer32' -f $root, $clsid) -ErrorAction SilentlyContinue
            if ($ip) { $dll = $ip.'(default)'; break }
        }
        if (-not $dll) { return }
        $path = Resolve-ImagePath $dll
        $co = Get-FileCompany $path
        if (-not (Test-MicrosoftCompany $co)) {
            $hdRow = [pscustomobject]@{ Where = $where; Name = $label; Company = $co; Dll = $path; CLSID = $clsid }; [void]$nonMs.Add($hdRow)
        }
    }

    $cmKeys = @('*', 'Directory', 'Directory\Background', 'Folder', 'AllFilesystemObjects', 'Drive')
    foreach ($k in $cmKeys) {
        $base = 'Registry::HKEY_CLASSES_ROOT\{0}\shellex\ContextMenuHandlers' -f $k
        foreach ($sub in (Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $def = (Get-ItemProperty -LiteralPath $sub.PSPath -ErrorAction SilentlyContinue).'(default)'
            $clsid = $null
            if ($sub.PSChildName -match '^\{[0-9A-Fa-f\-]{36}\}$') { $clsid = $sub.PSChildName } elseif ($def -match '^\{[0-9A-Fa-f\-]{36}\}$') { $clsid = $def }
            if ($clsid) { Resolve-Clsid $clsid ('ContextMenu:' + $k) $sub.PSChildName }
        }
    }
    $cmCount = @($nonMs | Where-Object { $_.Where -like 'ContextMenu:*' } | Select-Object -ExpandProperty CLSID -Unique).Count

    $approved = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved' -ErrorAction SilentlyContinue
    if ($approved) {
        foreach ($p in $approved.PSObject.Properties) {
            if ($p.Name -match '^\{[0-9A-Fa-f\-]{36}\}$') { Resolve-Clsid $p.Name 'Approved' ([string]$p.Value) }
        }
    }
    $apCount = @($nonMs | Where-Object { $_.Where -eq 'Approved' }).Count

    $ovl = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers' -ErrorAction SilentlyContinue)
    Set-Data 'Non-Microsoft shell extensions' ($nonMs | Sort-Object Where, Company)

    if ($cmCount -gt 0) { Add-Evidence 'Shell' ([math]::Min(2 * $cmCount, 14)) ('{0} non-Microsoft context-menu handlers load into Explorer (and into every app''s Open/Save dialog).' -f $cmCount) }
    if ($apCount -gt 10) { Add-Evidence 'Shell' ([math]::Min(0.5 * $apCount, 6)) ('{0} non-Microsoft approved shell extensions registered.' -f $apCount) }
    if ($ovl.Count -gt 15) { Add-Info ('{0} icon overlay handlers are registered. Only the first 15 load, and each one costs Explorer time.' -f $ovl.Count) }
    $missing = @($nonMs | Where-Object { $_.Company -eq '(file missing)' })
    if ($missing.Count -gt 0) { Add-Evidence 'Shell' ([math]::Min(1.5 * $missing.Count, 6)) ('{0} shell extensions point to missing DLLs (leftovers from uninstalled software).' -f $missing.Count) }

    $ex = Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ex) {
        $g = [HangDiag.Native]::GetGuiCounts($ex.Id)
        Add-Info ('explorer.exe right now: {0:N0} handles, {1} threads, GDI {2}, USER {3}, {4:N0} MB working set.' -f $ex.HandleCount, $ex.Threads.Count, $g[0], $g[1], ($ex.WorkingSet64 / 1MB))
    }
}

function Get-NetworkEvidence {
    $rows = New-Object System.Collections.Generic.List[object]
    $hostsTested = @{}

    $maps = @()
    foreach ($k in (Get-ChildItem 'HKCU:\Network' -ErrorAction SilentlyContinue)) {
        $rp = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).RemotePath
        if ($rp) { $maps += [pscustomobject]@{ Drive = ($k.PSChildName + ':'); Remote = $rp; Source = 'Persistent (HKCU\Network)' } }
    }
    foreach ($m in (Get-SafeCim Win32_MappedLogicalDisk)) {
        if (-not ($maps | Where-Object { $_.Drive -eq $m.DeviceID })) { $maps += [pscustomobject]@{ Drive = $m.DeviceID; Remote = $m.ProviderName; Source = 'Session' } }
    }
    $unreach = 0
    foreach ($m in $maps) {
        $h = ''
        if ($m.Remote -match '^\\\\([^\\]+)\\') { $h = $Matches[1] }
        $ok = $null
        if ($h) {
            if (-not $hostsTested.ContainsKey($h)) { $hostsTested[$h] = Test-TcpPort -HostName $h -Port 445 -TimeoutMs 1500 }
            $ok = $hostsTested[$h]
        }
        if ($ok -eq $false) { $unreach++ }
        $hdRow = [pscustomobject]@{ Type = 'Mapped drive'; Name = $m.Drive; Target = $m.Remote; Reachable = $ok; Note = $m.Source }; [void]$rows.Add($hdRow)
    }
    if ($unreach -gt 0) { Add-Evidence 'Network' ([math]::Min(12 * $unreach, 36)) ('{0} mapped drive(s) point to hosts unreachable on TCP 445. Explorer and Open/Save dialogs block for 20-30s retrying them.' -f $unreach) }

    $prn = Get-SafeCim Win32_Printer
    $off = 0
    foreach ($p in $prn) {
        $offline = ($p.WorkOffline -or $p.PrinterStatus -eq 7)
        $reach = $null
        if ($p.PortName -match '^(?:IP_)?(\d{1,3}(?:\.\d{1,3}){3})') {
            $ip = $Matches[1]
            if (-not $hostsTested.ContainsKey($ip)) { $hostsTested[$ip] = (Test-TcpPort -HostName $ip -Port 9100 -TimeoutMs 1200) -or (Test-TcpPort -HostName $ip -Port 631 -TimeoutMs 800) }
            $reach = $hostsTested[$ip]
            if ($reach -eq $false) { $offline = $true }
        }
        if ($p.Network -or $p.PortName -match '^(WSD|IP_|\d|\\\\)') {
            if ($offline) { $off++ }
            $hdRow = [pscustomobject]@{ Type = 'Printer'; Name = $p.Name; Target = $p.PortName; Reachable = $(if ($offline) { $false } else { $reach }); Note = $(if ($p.Default) { 'Default printer' } else { '' }) }; [void]$rows.Add($hdRow)
        }
    }
    if ($off -gt 0) { Add-Evidence 'Network' ([math]::Min(3 * $off, 9)) ('{0} network printer(s) offline or unreachable. Apps hang on print and Open/Save dialogs while the spooler times out.' -f $off) }

    # DNS
    $dnsServers = @()
    try { $dnsServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique) } catch { }
    foreach ($d in $dnsServers) {
        $ok = Test-TcpPort -HostName $d -Port 53 -TimeoutMs 1000
        $hdRow = [pscustomobject]@{ Type = 'DNS server'; Name = $d; Target = 'TCP 53'; Reachable = $ok; Note = '' }; [void]$rows.Add($hdRow)
        if (-not $ok) { Add-Evidence 'Network' 5 ('DNS server {0} does not answer on TCP 53 (it may still answer UDP). Check it.' -f $d) }
    }
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $null = Resolve-DnsName -Name 'www.microsoft.com' -DnsOnly -QuickTimeout -ErrorAction Stop
        $sw.Stop()
        $hdRow = [pscustomobject]@{ Type = 'DNS lookup'; Name = 'www.microsoft.com'; Target = ('{0} ms' -f $sw.ElapsedMilliseconds); Reachable = $true; Note = '' }; [void]$rows.Add($hdRow)
        if ($sw.ElapsedMilliseconds -gt 1000) { Add-Evidence 'Network' 4 ('A DNS lookup took {0} ms.' -f $sw.ElapsedMilliseconds) }
    }
    catch { $hdRow = [pscustomobject]@{ Type = 'DNS lookup'; Name = 'www.microsoft.com'; Target = 'failed'; Reachable = $false; Note = $_.Exception.Message }; [void]$rows.Add($hdRow) }

    try {
        foreach ($a in (Get-NetAdapter -Physical -ErrorAction Stop)) {
            $hdRow = [pscustomobject]@{ Type = 'Adapter'; Name = $a.Name; Target = $a.InterfaceDescription; Reachable = ($a.Status -eq 'Up'); Note = ('{0} driver {1} ({2})' -f $a.LinkSpeed, $a.DriverVersion, $a.DriverDate) }; [void]$rows.Add($hdRow)
        }
    }
    catch { }
    Set-Data 'Network dependencies' $rows
}

function Get-SecurityEvidence {
    $av = @(Get-SafeCim -ClassName AntiVirusProduct -Namespace 'root\SecurityCenter2')
    $rows = foreach ($a in $av) {
        $hex = '{0:x6}' -f [int]$a.productState
        $enabled = $hex.Substring(2, 2) -in @('10', '11')
        $uptodate = $hex.Substring(4, 2) -eq '00'
        [pscustomobject]@{ Product = $a.displayName; Enabled = $enabled; UpToDate = $uptodate; State = $hex; Exe = $a.pathToSignedProductExe }
    }
    Set-Data 'Antivirus products (Security Center)' $rows
    $enabledAv = @($rows | Where-Object { $_.Enabled })
    if ($enabledAv.Count -gt 1) { Add-Evidence 'Security' 15 ('{0} antivirus products have real-time protection ON: {1}. Stacked real-time scanners are a classic cause of system-wide stalls.' -f $enabledAv.Count, (($enabledAv | ForEach-Object { $_.Product }) -join ', ')) }
    $thirdAv = @($rows | Where-Object { $_.Product -notmatch '(?i)Windows Defender|Microsoft Defender' })
    if ($thirdAv.Count -gt 0) { Add-Evidence 'Security' 2 ('Third-party AV registered: {0}' -f (($thirdAv | ForEach-Object { $_.Product }) -join ', ')) }

    # Minifilters
    $flt = New-Object System.Collections.Generic.List[object]
    try {
        $out = & fltmc.exe filters 2>$null
        foreach ($l in $out) {
            $m = [regex]::Match($l, '^\s*(\S+)\s+(\d+)\s+([\d\.]+)\s+(\d+)\s*$')
            if (-not $m.Success) { continue }
            $name = $m.Groups[1].Value
            $svc = Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\{0}' -f $name) -ErrorAction SilentlyContinue
            $img = $null
            if ($svc -and $svc.ImagePath) { $img = Resolve-ImagePath $svc.ImagePath } else { $img = Join-Path $env:windir ('System32\drivers\{0}.sys' -f $name) }
            $co = Get-FileCompany $img
            $hdRow = [pscustomobject]@{ Filter = $name; Instances = [int]$m.Groups[2].Value; Altitude = $m.Groups[3].Value; Company = $co; Driver = $img; ThirdParty = -not (Test-MicrosoftCompany $co) }; [void]$flt.Add($hdRow)
        }
    }
    catch { }
    Set-Data 'File-system minifilters (fltmc)' $flt
    $tp = @($flt | Where-Object { $_.ThirdParty })
    if ($tp.Count -gt 0) { Add-Evidence 'Security' ([math]::Min(3 * $tp.Count, 15)) ('{0} third-party file-system minifilter(s) sit in every file I/O path: {1}' -f $tp.Count, (($tp | ForEach-Object { '{0} ({1})' -f $_.Filter, $_.Company }) -join ', ')) }

    # Known EDR / AV services
    $edrPattern = '(?i)^(CSFalconService|SentinelAgent|SentinelStaticEngine|CylanceSvc|CbDefense|RepMgr|Sophos|SAVService|ekrn|MBAMService|mfemms|McAfee|SepMasterService|ccSvcHst|TmCCSF|ntrtscan|avp|WRSVC|bdredline|EPSecurityService|CarbonBlack|Tanium|XDR|cyserver|cyvrmtgn|elastic-agent|elastic-endpoint)'
    $edr = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $edrPattern -and $_.Status -eq 'Running' })
    if ($edr.Count -gt 0) { Add-Info ('Security agents running: {0}' -f (($edr | ForEach-Object { $_.DisplayName }) -join ', ')) }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        Add-Info ('Defender: mode={0}, real-time={1}, last quick scan {2:yyyy-MM-dd}, signatures {3:yyyy-MM-dd}.' -f $mp.AMRunningMode, $mp.RealTimeProtectionEnabled, $mp.QuickScanEndTime, $mp.AntivirusSignatureLastUpdated)
    }
    catch { }
}

function Get-CpuThermalEvidence {
    $tz = Get-SafeCim -ClassName MSAcpi_ThermalZoneTemperature -Namespace 'root\wmi'
    $rows = foreach ($t in $tz) {
        $c = [math]::Round(($t.CurrentTemperature / 10) - 273.15, 1)
        if ($c -gt 0 -and $c -lt 150) {
            if ($c -ge 90) { Add-Evidence 'Hardware' 10 ('ACPI thermal zone {0} reads {1} C.' -f $t.InstanceName, $c) }
            elseif ($c -ge 80) { Add-Evidence 'Hardware' 4 ('ACPI thermal zone {0} reads {1} C.' -f $t.InstanceName, $c) }
            [pscustomobject]@{ Zone = $t.InstanceName; TempC = $c }
        }
    }
    if (@($rows).Count -gt 0) { Set-Data 'Thermal zones (ACPI)' $rows } else { Add-Info 'The ACPI thermal zones did not report temperatures (common on desktops). Use HWiNFO or the OEM tool to check CPU and GPU temperatures.' }

    $cpu = Get-SafeCim Win32_Processor | Select-Object -First 1
    if ($cpu -and $cpu.MaxClockSpeed -gt 0 -and $cpu.CurrentClockSpeed -gt 0 -and ($cpu.CurrentClockSpeed / [double]$cpu.MaxClockSpeed) -lt 0.5) {
        Add-Evidence 'Hardware' 3 ('CPU is running at {0} MHz of {1} MHz max (heavy throttling or a power-saver plan).' -f $cpu.CurrentClockSpeed, $cpu.MaxClockSpeed)
    }
    if ($Script:SysInfo.PowerPlan -match '(?i)saver') { Add-Evidence 'Hardware' 2 'The Power saver plan is active.' }
}

function Get-DriverEvidence {
    $bad = @(Get-SafeCim Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -notin @(0, 22, 24, 45) })
    $rows = foreach ($d in $bad) { [pscustomobject]@{ Device = $d.Name; Class = $d.PNPClass; ErrorCode = $d.ConfigManagerErrorCode; DeviceId = $d.DeviceID } }
    Set-Data 'Devices with errors' $rows
    if ($bad.Count -gt 0) { Add-Evidence 'Driver' ([math]::Min(3 * $bad.Count, 12)) ('{0} device(s) in an error state: {1}' -f $bad.Count, (($bad | Select-Object -First 4 | ForEach-Object { '{0} (code {1})' -f $_.Name, $_.ConfigManagerErrorCode }) -join ', ')) }

    $drv = @(Get-SafeCim Win32_PnPSignedDriver | Where-Object { $_.DeviceName })
    $unsigned = @($drv | Where-Object { $_.IsSigned -eq $false })
    if ($unsigned.Count -gt 0) { Add-Evidence 'Driver' ([math]::Min($unsigned.Count, 5)) ('{0} unsigned driver(s): {1}' -f $unsigned.Count, (($unsigned | Select-Object -First 4 | ForEach-Object { $_.DeviceName }) -join ', ')) }
    $old = @($drv | Where-Object { $_.DriverProviderName -notmatch '(?i)Microsoft' -and $_.DriverDate -and ((Get-Date) - $_.DriverDate).TotalDays -gt (365 * 5) } |
        Sort-Object DriverDate | Select-Object -First 25 |
        ForEach-Object { [pscustomobject]@{ Device = $_.DeviceName; Provider = $_.DriverProviderName; Version = $_.DriverVersion; Date = '{0:yyyy-MM-dd}' -f $_.DriverDate; Class = $_.DeviceClass } })
    Set-Data 'Third-party drivers older than 5 years' $old

    if (Test-Path (Join-Path $env:windir 'MEMORY.DMP')) {
        $f = Get-Item (Join-Path $env:windir 'MEMORY.DMP')
        if ($f.LastWriteTime -ge (Get-Date).AddDays(-$Days)) { Add-Evidence 'Driver' 4 ('A full kernel crash dump was written {0:yyyy-MM-dd}.' -f $f.LastWriteTime) }
    }
}

function Get-OsIntegrityEvidence {
    $rows = New-Object System.Collections.Generic.List[object]
    $dism = Invoke-External -FilePath (Join-Path $env:windir 'System32\dism.exe') -ArgumentList @('/Online', '/Cleanup-Image', '/CheckHealth') -TimeoutSec 300
    $dismText = ($dism.Output -replace "`0", '')
    $Script:RawFiles['dism_checkhealth.txt'] = $dismText
    $state = 'Unknown'
    if ($dismText -match '(?i)repairable') { $state = 'Corruption (repairable)'; Add-Evidence 'OS' 15 'DISM reports component store corruption that can be repaired.' }
    elseif ($dismText -match '(?i)not repairable') { $state = 'Corruption (NOT repairable)'; Add-Evidence 'OS' 20 'DISM reports component store corruption that cannot be repaired.' }
    elseif ($dismText -match '(?i)No component store corruption') { $state = 'Healthy' }
    $hdRow = [pscustomobject]@{ Check = 'DISM CheckHealth'; Result = $state }; [void]$rows.Add($hdRow)

    if ($DeepScan) {
        Write-Log 'Running sfc /verifyonly (several minutes)...' 'Detail'
        $sfc = Invoke-External -FilePath (Join-Path $env:windir 'System32\sfc.exe') -ArgumentList @('/verifyonly') -TimeoutSec 1800
        $sfcText = ($sfc.Output -replace "`0", '')
        $Script:RawFiles['sfc_verifyonly.txt'] = $sfcText
        $r = 'Unknown'
        if ($sfcText -match '(?i)found integrity violations') { $r = 'Integrity violations'; Add-Evidence 'OS' 15 'SFC found integrity violations in protected system files.' }
        elseif ($sfcText -match '(?i)did not find any integrity violations') { $r = 'Clean' }
        $hdRow = [pscustomobject]@{ Check = 'SFC verifyonly'; Result = $r }; [void]$rows.Add($hdRow)
    }
    else { $hdRow = [pscustomobject]@{ Check = 'SFC verifyonly'; Result = 'Skipped (use -DeepScan)' }; [void]$rows.Add($hdRow) }

    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate' }
    $hdRow = [pscustomobject]@{ Check = 'Pending reboot'; Result = $(if ($pending) { $pending -join ', ' } else { 'No' }) }; [void]$rows.Add($hdRow)
    if ($pending) { Add-Evidence 'OS' 4 ('A reboot is pending ({0}). Half-applied servicing can cause instability.' -f ($pending -join ', ')) }

    try {
        $last = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($last) {
            $age = [math]::Round(((Get-Date) - $last.InstalledOn).TotalDays, 0)
            $hdRow = [pscustomobject]@{ Check = 'Last update installed'; Result = ('{0} on {1:yyyy-MM-dd} ({2} days ago)' -f $last.HotFixID, $last.InstalledOn, $age) }; [void]$rows.Add($hdRow)
            if ($age -gt 60) { Add-Evidence 'OS' 4 ('The last update was installed {0} days ago.' -f $age) }
        }
    }
    catch { }

    $hb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled
    $hdRow = [pscustomobject]@{ Check = 'Fast Startup'; Result = $(if ($hb -eq 1) { 'Enabled (drivers are not fully re-initialized on shutdown/start)' } else { 'Disabled' }) }; [void]$rows.Add($hdRow)
    if ($hb -eq 1 -and $Script:SysInfo.UptimeDays -gt 7) { Add-Evidence 'OS' 1 'Fast Startup is on. A shutdown does not reset driver state; use Restart instead.' }

    Set-Data 'Windows integrity / servicing' $rows
}

function Get-StartupEvidence {
    $autoruns = $null
    foreach ($d in $Script:SysinternalsTools) { if ($d.Name -eq 'Autoruns') { $autoruns = Install-SysinternalsTool -Def $d } }
    if ($autoruns) {
        Write-Log 'Running Autoruns with signature verification (1-3 minutes)...' 'Detail'
        $r = Invoke-External -FilePath $autoruns -ArgumentList @('-accepteula', '-nobanner', '-a', '*', '-c', '-m', '-s') -TimeoutSec 600
        $csvLines = @($r.Output -split "`r?`n" | Where-Object { $_ -match '\S' })
        $entries = @()
        try { $entries = @($csvLines | ConvertFrom-Csv) } catch { }
        $entries = @($entries | Where-Object { $_.Entry })
        $enabled = @($entries | Where-Object { $_.Enabled -match '(?i)enabled' })
        $unsigned = @($enabled | Where-Object { $_.Signer -match '(?i)not verified' -or [string]::IsNullOrWhiteSpace($_.Signer) })
        Set-Data 'Non-Microsoft autostart entries (Autoruns)' ($enabled | Select-Object Category, Entry, Company, Signer, 'Image Path' | Sort-Object Category)
        if ($enabled.Count -gt 40) { Add-Evidence 'Software' 6 ('{0} enabled non-Microsoft autostart entries (heavy background load).' -f $enabled.Count) }
        elseif ($enabled.Count -gt 25) { Add-Evidence 'Software' 3 ('{0} enabled non-Microsoft autostart entries.' -f $enabled.Count) }
        if ($unsigned.Count -gt 5) { Add-Evidence 'Software' 4 ('{0} enabled autostart entries are unsigned / not verified.' -f $unsigned.Count) }
        Add-Info ('Autoruns: {0} enabled non-Microsoft autostart entries, {1} unsigned or not verified.' -f $enabled.Count, $unsigned.Count)
    }
    else {
        $st = @(Get-SafeCim Win32_StartupCommand)
        Set-Data 'Startup commands (WMI)' ($st | Select-Object Name, Command, Location, User)
        if ($st.Count -gt 20) { Add-Evidence 'Software' 3 ('{0} startup commands.' -f $st.Count) }
    }

    $svc = Get-SafeCim Win32_Service -Filter "State='Running'"
    $tp = foreach ($s in $svc) {
        $img = Resolve-ImagePath $s.PathName
        $co = Get-FileCompany $img
        if (-not (Test-MicrosoftCompany $co)) { [pscustomobject]@{ Service = $s.Name; DisplayName = $s.DisplayName; Company = $co; Path = $img } }
    }
    Set-Data 'Running non-Microsoft services' ($tp | Sort-Object Company)
    if (@($tp).Count -gt 30) { Add-Evidence 'Software' 3 ('{0} non-Microsoft services running.' -f @($tp).Count) }
}

function Get-WatcherEvidence {
    if (-not (Test-Path $Script:Paths.HangLog)) {
        Add-Info 'No hang watcher data yet. Install the watcher (menu option 3) so it captures the next hang live, then re-run the scan.'
        return
    }
    $start = (Get-Date).AddDays(-$Days)
    $rows = @()
    try { $rows = @(Import-Csv $Script:Paths.HangLog | Where-Object { try { [datetime]::ParseExact($_.Time, 'yyyy-MM-dd HH:mm:ss', $null) -ge $start } catch { $false } }) } catch { }
    Set-Data 'Hang watcher log' ($rows | Sort-Object Time -Descending | Select-Object -First 60)
    $Script:WatcherTimes = @($rows | ForEach-Object { [datetime]::ParseExact($_.Time, 'yyyy-MM-dd HH:mm:ss', $null) })
    if ($rows.Count -eq 0) { Add-Info 'The hang watcher log has no entries in the lookback window.'; return }

    $sys = @($rows | Where-Object { $_.Scope -eq 'System' })
    Add-Info ('Hang watcher recorded {0} hang(s) ({1} system-wide) in {2} days.' -f $rows.Count, $sys.Count, $Days)
    $single = @($rows | Where-Object { $_.Scope -eq 'SingleApp' })
    if ($single.Count -gt 0) {
        $apps = ($single | Group-Object HungProcesses | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { '{0} ({1}x)' -f $_.Name, $_.Count }) -join ', '
        Add-Evidence 'App' ([math]::Min(2 * $single.Count, 16)) ('Hang watcher: {0} single-application hangs ({1}).' -f $single.Count, $apps)
    }
    $keyCounts = @{}
    foreach ($r in $sys) {
        foreach ($k in ([string]$r.VerdictKeys -split ';')) {
            if ($k) { if ($keyCounts.ContainsKey($k)) { $keyCounts[$k]++ } else { $keyCounts[$k] = 1 } }
        }
    }
    foreach ($k in $keyCounts.Keys) {
        Add-Evidence $k ([math]::Min(8 * $keyCounts[$k], 48)) ('Hang watcher: {0} of {1} system-wide hangs matched the {2} signature.' -f $keyCounts[$k], $sys.Count, $k)
    }
    $topProcs = @($rows | Where-Object { $_.TopCpuProcess } | Group-Object TopCpuProcess | Sort-Object Count -Descending | Select-Object -First 3)
    if ($topProcs) { Add-Info ('Top CPU process at hang time: {0}' -f (($topProcs | ForEach-Object { '{0} ({1}x)' -f $_.Name, $_.Count }) -join ', ')) }
    $hungProcs = @($rows | ForEach-Object { ([string]$_.HungProcesses -split ',') } | Where-Object { $_ } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5)
    if ($hungProcs) { Add-Info ('Processes most often hung during captures: {0}' -f (($hungProcs | ForEach-Object { '{0} ({1}x)' -f $_.Name, $_.Count }) -join ', ')) }
    $dur = @($rows | Where-Object { $_.DurationSec -match '^\d' } | ForEach-Object { [double]$_.DurationSec })
    if ($dur.Count) { $m = $dur | Measure-Object -Average -Maximum; Add-Info ('Watcher-measured hang duration: avg {0:N1}s, max {1:N1}s.' -f $m.Average, $m.Maximum) }
}

function Invoke-HangCorrelation {
    $hangTimes = @()
    if ($Script:AppHangTimes) { $hangTimes += $Script:AppHangTimes }
    if ($Script:WatcherTimes) { $hangTimes += $Script:WatcherTimes }
    $hangTimes = @($hangTimes | Sort-Object -Descending | Select-Object -First 500)
    if ($hangTimes.Count -eq 0 -or $Script:EventHits.Count -eq 0) { return }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($g in ($Script:EventHits | Group-Object Category)) {
        $times = @($g.Group | ForEach-Object { $_.Time })
        $n = 0
        foreach ($ht in $hangTimes) {
            foreach ($t in $times) {
                if ([math]::Abs(($t - $ht).TotalSeconds) -le 120) { $n++; break }
            }
        }
        $hdRow = [pscustomobject]@{ Category = $g.Name; HangsWithEventWithin2Min = $n; TotalHangs = $hangTimes.Count }; [void]$rows.Add($hdRow)
        if ($n -gt 0) { Add-Evidence $g.Name ([math]::Min(6 * $n, 36)) ('Correlation: {0} of {1} recorded hangs had {2} events within +/-2 minutes.' -f $n, $hangTimes.Count, $g.Name) }
    }
    Set-Data 'Hang / event correlation' $rows
}

#endregion

#region ===================== Report =====================

function ConvertTo-HtmlTableSafe {
    param($Rows, [int]$Max = 200)
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if ($Rows.Count -eq 0) { return '<p class="muted">No data.</p>' }
    $props = @($Rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><thead><tr>')
    foreach ($p in $props) { [void]$sb.Append('<th>' + [Net.WebUtility]::HtmlEncode($p) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in ($Rows | Select-Object -First $Max)) {
        [void]$sb.Append('<tr>')
        foreach ($p in $props) {
            $v = $r.$p
            if ($v -is [datetime]) { $v = '{0:yyyy-MM-dd HH:mm}' -f $v }
            [void]$sb.Append('<td>' + [Net.WebUtility]::HtmlEncode([string]$v) + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    if ($Rows.Count -gt $Max) { [void]$sb.Append(('<p class="muted">Showing {0} of {1} rows (all rows in the JSON export).</p>' -f $Max, $Rows.Count)) }
    return $sb.ToString()
}

function Export-HangReport {
    param([hashtable]$Cfg)
    $ranked = @($Script:Hyp.Values | Sort-Object Score -Descending)
    $top3 = @($ranked | Where-Object { $_.Score -gt 0 } | Select-Object -First 3)
    $stamp = '{0:yyyyMMdd-HHmmss}' -f (Get-Date)
    $base = Join-Path $Script:Paths.Reports ('HangDiag_{0}_{1}' -f $env:COMPUTERNAME, $stamp)
    $rawDir = $base + '_raw'
    New-Item -ItemType Directory -Path $rawDir -Force | Out-Null

    # Raw files
    foreach ($k in $Script:RawFiles.Keys) { $Script:RawFiles[$k] | Out-File -FilePath (Join-Path $rawDir $k) -Encoding UTF8 }
    $Script:EventHits | Export-Csv -Path (Join-Path $rawDir 'event_hits.csv') -NoTypeInformation -Encoding UTF8

    # JSON
    $json = [ordered]@{
        Tool        = $Script:AppName
        Version     = $Script:Version
        Author      = $Script:Author
        System      = $Script:SysInfo
        Top3        = @($top3 | ForEach-Object { [ordered]@{ Rank = ([array]::IndexOf($top3, $_) + 1); Cause = $_.Name; Score = [math]::Round($_.Score, 1); Confidence = (Get-Confidence $_.Score); Evidence = $_.Evidence.ToArray(); Recommendations = $_.Recommendations } })
        AllCauses   = @($ranked | ForEach-Object { [ordered]@{ Key = $_.Key; Cause = $_.Name; Score = [math]::Round($_.Score, 1); Evidence = $_.Evidence.ToArray() } })
        Notes       = $Script:Info.ToArray()
        Sections    = ConvertTo-PlainArray $Script:SectionStatus
        Data        = $Script:Data
    }
    $json | ConvertTo-Json -Depth 6 | Out-File -FilePath ($base + '.json') -Encoding UTF8

    # TXT
    $txt = New-Object System.Text.StringBuilder
    [void]$txt.AppendLine(('{0} v{1} - {2}' -f $Script:AppName, $Script:Version, $Script:Author))
    [void]$txt.AppendLine(('Computer: {0}   Scan: {1}   Lookback: {2} days' -f $env:COMPUTERNAME, $Script:SysInfo.ScanTime, $Days))
    [void]$txt.AppendLine('')
    foreach ($f in @($Script:SectionStatus | Where-Object { $_.Status -ne 'OK' })) { [void]$txt.AppendLine(('!! Section FAILED (ranking incomplete): {0} - {1}' -f $f.Section, $f.Detail)) }
    [void]$txt.AppendLine('THE 3 MOST LIKELY CAUSES')
    [void]$txt.AppendLine('========================')
    $i = 1
    foreach ($h in $top3) {
        [void]$txt.AppendLine(('{0}. {1}  [score {2:N1}, confidence {3}]' -f $i, $h.Name, $h.Score, (Get-Confidence $h.Score)))
        foreach ($e in ($h.Evidence | Select-Object -First 8)) { [void]$txt.AppendLine('     - ' + $e) }
        [void]$txt.AppendLine('   What to do:')
        foreach ($r in $h.Recommendations) { [void]$txt.AppendLine('     * ' + $r) }
        [void]$txt.AppendLine('')
        $i++
    }
    if ($top3.Count -eq 0) { [void]$txt.AppendLine('No significant evidence found. Install the hang watcher and wait for the next hang.') }
    [void]$txt.AppendLine('NOTES')
    foreach ($n in $Script:Info) { [void]$txt.AppendLine(' - ' + $n) }
    $txt.ToString() | Out-File -FilePath ($base + '.txt') -Encoding UTF8

    # HTML
    $css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#1d2530}
header{background:#1f2a37;color:#fff;padding:18px 28px}
header h1{margin:0;font-size:22px} header p{margin:4px 0 0;color:#b8c3cf;font-size:13px}
main{padding:20px 28px;max-width:1400px}
h2{font-size:18px;border-bottom:2px solid #d5dbe2;padding-bottom:4px;margin-top:30px}
h3{font-size:15px;margin:18px 0 6px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:16px}
.card{background:#fff;border-radius:8px;padding:16px 18px;box-shadow:0 1px 3px rgba(0,0,0,.12);border-top:5px solid #6b7785}
.card.High{border-top-color:#c62828}.card.Medium{border-top-color:#ef8f00}.card.Low{border-top-color:#2e7d32}
.card h3{margin-top:0}.badge{display:inline-block;font-size:12px;padding:2px 8px;border-radius:10px;background:#e8ecf0;margin-right:6px}
.card ul{padding-left:18px;margin:6px 0}.card li{font-size:13px;margin:3px 0}
table{border-collapse:collapse;width:100%;background:#fff;font-size:12.5px;margin-bottom:10px}
th{background:#e8ecf0;text-align:left;padding:6px 8px;position:sticky;top:0}
td{padding:5px 8px;border-top:1px solid #edf0f3;vertical-align:top;word-break:break-word}
.muted{color:#6b7785;font-size:12px}.bar{background:#e8ecf0;border-radius:4px;height:10px;width:220px;display:inline-block}
.bar span{display:block;height:10px;border-radius:4px;background:#3b6ea8}
details{background:#fff;border-radius:6px;padding:8px 12px;margin:8px 0;box-shadow:0 1px 2px rgba(0,0,0,.08)}
summary{cursor:pointer;font-weight:600}
footer{padding:20px 28px;color:#6b7785;font-size:12px}
</style>
'@
    $h = New-Object System.Text.StringBuilder
    [void]$h.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>HangDiag - ' + $env:COMPUTERNAME + '</title>' + $css + '</head><body>')
    [void]$h.Append(('<header><h1>Windows Hang Diagnostics - {0}</h1><p>{1} v{2} &middot; {3} &middot; scanned {4} &middot; lookback {5} days</p></header><main>' -f [Net.WebUtility]::HtmlEncode($env:COMPUTERNAME), $Script:AppName, $Script:Version, [Net.WebUtility]::HtmlEncode($Script:Author), $Script:SysInfo.ScanTime, $Days))
    $failedH = @($Script:SectionStatus | Where-Object { $_.Status -ne 'OK' })
    if ($failedH.Count -gt 0) {
        [void]$h.Append(('<div style="background:#fdecea;border-left:5px solid #c62828;padding:10px 14px;margin-top:16px"><b>{0} of {1} scan sections failed - the ranking is incomplete.</b><ul>' -f $failedH.Count, $Script:SectionStatus.Count))
        foreach ($f in $failedH) { [void]$h.Append('<li>' + [Net.WebUtility]::HtmlEncode(('{0}: {1}' -f $f.Section, $f.Detail)) + '</li>') }
        [void]$h.Append('</ul></div>')
    }
    [void]$h.Append('<h2>The 3 most likely causes</h2>')
    if ($top3.Count -eq 0) {
        [void]$h.Append('<p>No significant evidence was found. Install the hang watcher (menu option 3) so the next hang is captured live, then re-run the scan.</p>')
    }
    else {
        [void]$h.Append('<div class="cards">')
        $i = 1
        foreach ($c in $top3) {
            $conf = Get-Confidence $c.Score
            [void]$h.Append(('<div class="card {0}"><h3>#{1} {2}</h3><span class="badge">Score {3:N1}</span><span class="badge">Confidence: {0}</span>' -f $conf, $i, [Net.WebUtility]::HtmlEncode($c.Name), $c.Score))
            [void]$h.Append('<p><b>Evidence</b></p><ul>')
            foreach ($e in ($c.Evidence | Select-Object -First 10)) { [void]$h.Append('<li>' + [Net.WebUtility]::HtmlEncode($e) + '</li>') }
            [void]$h.Append('</ul><p><b>What to do</b></p><ul>')
            foreach ($r in $c.Recommendations) { [void]$h.Append('<li>' + [Net.WebUtility]::HtmlEncode($r) + '</li>') }
            [void]$h.Append('</ul></div>')
            $i++
        }
        [void]$h.Append('</div>')
    }

    [void]$h.Append('<h2>All causes scored</h2><table><thead><tr><th>Cause</th><th>Score</th><th></th><th>Evidence items</th></tr></thead><tbody>')
    $maxScore = [math]::Max(1, ($ranked | Measure-Object Score -Maximum).Maximum)
    foreach ($c in $ranked) {
        $w = [int](($c.Score / $maxScore) * 100)
        [void]$h.Append(('<tr><td>{0}</td><td>{1:N1}</td><td><div class="bar"><span style="width:{2}%"></span></div></td><td>{3}</td></tr>' -f [Net.WebUtility]::HtmlEncode($c.Name), $c.Score, $w, $c.Evidence.Count))
    }
    [void]$h.Append('</tbody></table>')
    foreach ($c in $ranked | Where-Object { $_.Evidence.Count -gt 0 -and $top3 -notcontains $_ }) {
        [void]$h.Append('<details><summary>' + [Net.WebUtility]::HtmlEncode($c.Name) + ' - evidence</summary><ul>')
        foreach ($e in $c.Evidence) { [void]$h.Append('<li>' + [Net.WebUtility]::HtmlEncode($e) + '</li>') }
        [void]$h.Append('</ul></details>')
    }

    [void]$h.Append('<h2>Notes</h2><ul>')
    foreach ($n in $Script:Info) { [void]$h.Append('<li>' + [Net.WebUtility]::HtmlEncode($n) + '</li>') }
    [void]$h.Append('</ul>')

    [void]$h.Append('<h2>Scan sections</h2>')
    [void]$h.Append((ConvertTo-HtmlTableSafe (ConvertTo-PlainArray $Script:SectionStatus)))
    [void]$h.Append('<h2>System</h2>')
    [void]$h.Append((ConvertTo-HtmlTableSafe @([pscustomobject]$Script:SysInfo)))

    [void]$h.Append('<h2>Details</h2>')
    foreach ($k in $Script:Data.Keys) {
        $cnt = @($Script:Data[$k]).Count
        [void]$h.Append(('<details><summary>{0} ({1})</summary>' -f [Net.WebUtility]::HtmlEncode($k), $cnt))
        [void]$h.Append((ConvertTo-HtmlTableSafe $Script:Data[$k]))
        [void]$h.Append('</details>')
    }
    [void]$h.Append(('</main><footer>Raw data: {0}<br>Generated by {1} v{2} - {3}. Scores are heuristic: they weigh how much evidence of each kind was found, so use them to decide what to investigate first.</footer></body></html>' -f [Net.WebUtility]::HtmlEncode($rawDir), $Script:AppName, $Script:Version, [Net.WebUtility]::HtmlEncode($Script:Author)))
    $h.ToString() | Out-File -FilePath ($base + '.html') -Encoding UTF8

    $failed = @($Script:SectionStatus | Where-Object { $_.Status -ne 'OK' })

    # Console summary
    Write-Host ''
    if ($failed.Count -gt 0) {
        Write-Host ('!! {0} of {1} scan sections FAILED - the ranking below is INCOMPLETE:' -f $failed.Count, $Script:SectionStatus.Count) -ForegroundColor Red
        foreach ($f in $failed) { Write-Host ('   - {0}: {1}' -f $f.Section, $f.Detail) -ForegroundColor Red }
        Write-Host ('   Send the log ({0}) so it can be fixed.' -f $Script:LogFile) -ForegroundColor Red
    }
    else { Write-Host ('All {0} scan sections completed.' -f $Script:SectionStatus.Count) -ForegroundColor Green }
    Write-Host '=====================================================================' -ForegroundColor Cyan
    Write-Host '   THE 3 MOST LIKELY CAUSES' -ForegroundColor Cyan
    Write-Host '=====================================================================' -ForegroundColor Cyan
    $i = 1
    foreach ($c in $top3) {
        $conf = Get-Confidence $c.Score
        $color = 'Green'
        if ($conf -eq 'High') { $color = 'Red' } elseif ($conf -eq 'Medium') { $color = 'Yellow' }
        Write-Host ('{0}. {1}' -f $i, $c.Name) -ForegroundColor $color
        Write-Host ('   Score {0:N1} - confidence {1}' -f $c.Score, $conf) -ForegroundColor DarkGray
        foreach ($e in ($c.Evidence | Select-Object -First 4)) { Write-Host ('   - ' + $e) -ForegroundColor Gray }
        Write-Host ('   > ' + $c.Recommendations[0]) -ForegroundColor White
        Write-Host ''
        $i++
    }
    if ($top3.Count -eq 0) { Write-Host 'No significant evidence found. Install the hang watcher and wait for the next hang.' -ForegroundColor Yellow }
    Write-Log ('Report: {0}.html' -f $base) 'Ok'

    Copy-ToShare -Source ($base + '.html') -Cfg $Cfg
    Copy-ToShare -Source ($base + '.json') -Cfg $Cfg
    Copy-ToShare -Source ($base + '.txt') -Cfg $Cfg
    return ($base + '.html')
}

function Invoke-FullScan {
    param([hashtable]$Cfg)
    Initialize-Native
    Initialize-Hypotheses
    $Script:RawFiles = @{}
    $Script:AppHangTimes = @(); $Script:WatcherTimes = @(); $Script:FirstHang = $null
    $Script:SectionStatus = New-Object System.Collections.ArrayList
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Write-Log ('Full diagnostic scan started (lookback {0} days, deep scan: {1})' -f $Days, [bool]$DeepScan) 'Step'
    if (-not (Test-IsAdmin)) { Write-Log 'Not elevated: event logs, filters, SMART and dumps will be incomplete.' 'Warn' }

    Invoke-Section 'System summary'                { Get-SystemSummary }
    Invoke-Section 'Event logs'                    { Get-EventEvidence }
    Invoke-Section 'Crash / WER / live kernel'     { Get-WerEvidence }
    Invoke-Section 'Performance baseline'          { Get-PerfBaseline }
    Invoke-Section 'Storage'                       { Get-StorageEvidence }
    Invoke-Section 'SMART (smartmontools)'         { Get-SmartEvidence }
    Invoke-Section 'Memory / handles / GDI'        { Get-MemoryEvidence }
    Invoke-Section 'Graphics'                      { Get-GpuEvidence }
    Invoke-Section 'Explorer / shell extensions'   { Get-ShellEvidence }
    Invoke-Section 'Network drives / printers / DNS' { Get-NetworkEvidence }
    Invoke-Section 'Security / filter drivers'     { Get-SecurityEvidence }
    Invoke-Section 'CPU / thermal / power'         { Get-CpuThermalEvidence }
    Invoke-Section 'Drivers / devices'             { Get-DriverEvidence }
    Invoke-Section 'Windows integrity / updates'   { Get-OsIntegrityEvidence }
    Invoke-Section 'Startup / services (Autoruns)' { Get-StartupEvidence }
    Invoke-Section 'Hang watcher data'             { Get-WatcherEvidence }
    Invoke-Section 'Hang / event correlation'      { Invoke-HangCorrelation }

    $sw.Stop()
    Write-Log ('Scan finished in {0:N0}s' -f $sw.Elapsed.TotalSeconds) 'Ok'
    $html = Export-HangReport -Cfg $Cfg
    if (-not $Background -and [Environment]::UserInteractive) {
        try { Start-Process $html } catch { }
    }
}

#endregion

#region ===================== Hang watcher =====================

function New-PerfCounterSet {
    $defs = @(
        @('Processor', '% Processor Time', '_Total', 'CpuPct'),
        @('Processor', '% DPC Time', '_Total', 'DpcPct'),
        @('Processor', '% Interrupt Time', '_Total', 'IntPct'),
        @('Memory', 'Available MBytes', '', 'AvailMB'),
        @('Memory', '% Committed Bytes In Use', '', 'CommitPct'),
        @('Memory', 'Pages/sec', '', 'PagesSec'),
        @('PhysicalDisk', 'Avg. Disk sec/Transfer', '_Total', 'DiskSecXfer'),
        @('PhysicalDisk', 'Current Disk Queue Length', '_Total', 'DiskQueue'),
        @('System', 'Processor Queue Length', '', 'ProcQueue')
    )
    $set = [ordered]@{}
    foreach ($d in $defs) {
        try {
            $pc = New-Object System.Diagnostics.PerformanceCounter($d[0], $d[1], $d[2], $true)
            [void]$pc.NextValue()
            $set[$d[3]] = $pc
        }
        catch { Write-Log ('Perf counter unavailable: {0}\{1}' -f $d[0], $d[1]) 'Detail' }
    }
    return $set
}

function Read-PerfSample {
    param($Set)
    $o = [ordered]@{}
    foreach ($k in $Set.Keys) {
        try { $o[$k] = [math]::Round($Set[$k].NextValue(), 3) } catch { $o[$k] = $null }
    }
    return $o
}

function Get-WprProfileArgs {
    param([string]$Level)
    if ($Level -eq 'Full') { return @('-start', 'GeneralProfile', '-start', 'DiskIO', '-start', 'Minifilter') }
    return @('-start', 'GeneralProfile.Light')
}

function Test-WprRecording {
    $wpr = Join-Path $env:windir 'System32\wpr.exe'
    if (-not (Test-Path $wpr)) { return $false }
    $r = Invoke-External -FilePath $wpr -ArgumentList @('-status') -TimeoutSec 30
    return ($r.Output -notmatch '(?i)not recording' -and $r.Output -match '(?i)recording')
}

function Start-WprCircular {
    param([string]$Level)
    $wpr = Join-Path $env:windir 'System32\wpr.exe'
    if (-not (Test-Path $wpr)) { Write-Log 'wpr.exe not found - continuous tracing disabled.' 'Warn'; return $false }
    [void](Invoke-External -FilePath $wpr -ArgumentList @('-cancel') -TimeoutSec 60)
    $r = Invoke-External -FilePath $wpr -ArgumentList (Get-WprProfileArgs $Level) -TimeoutSec 120
    if ($r.ExitCode -ne 0) {
        # Retry without the detail-level suffix (older WPR builds)
        $r = Invoke-External -FilePath $wpr -ArgumentList @('-start', 'GeneralProfile') -TimeoutSec 120
    }
    if ($r.ExitCode -eq 0) { Write-Log 'WPR circular in-memory trace running (it keeps the seconds before each hang).' 'Ok'; return $true }
    Write-Log ('WPR could not start (exit {0}): {1}' -f $r.ExitCode, ($r.Output + $r.Error).Trim()) 'Warn'
    return $false
}

function Get-ProcDumpTargets {
    param([object[]]$HungWindows)
    $ids = New-Object System.Collections.Generic.List[int]
    foreach ($w in $HungWindows) { if ($w.Pid -gt 0 -and -not $ids.Contains($w.Pid)) { $ids.Add($w.Pid) } }
    foreach ($n in 'explorer', 'dwm') {
        foreach ($p in (Get-Process $n -ErrorAction SilentlyContinue)) { if (-not $ids.Contains($p.Id)) { $ids.Add($p.Id) } }
    }
    return @($ids | Select-Object -First 5)
}

function Get-CaptureVerdict {
    param($M, [string[]]$Reasons, [object[]]$RecentEvents, [string]$TopCpu)
    $keys = New-Object System.Collections.Generic.List[string]
    $text = New-Object System.Collections.Generic.List[string]
    if ($M.DiskMaxMs -ge 2000 -or $M.DiskInFlightMs -ge 2000 -or $M.DiskSecXfer -ge 0.5) { $keys.Add('Storage'); $text.Add(('Storage stall: write-through probe {0} ms, in-flight {1} ms, disk latency {2:N0} ms' -f $M.DiskMaxMs, $M.DiskInFlightMs, ($M.DiskSecXfer * 1000))) }
    if ($M.DpcPct -ge 10 -or $M.IntPct -ge 10) { $keys.Add('Driver'); $text.Add(('High DPC/ISR load: DPC {0:N1}%, interrupt {1:N1}%' -f $M.DpcPct, $M.IntPct)) }
    if ($M.CommitPct -ge 90 -or ($M.AvailMB -gt 0 -and $M.AvailMB -lt 300)) { $keys.Add('Memory'); $text.Add(('Memory pressure: commit {0:N0}%, available {1:N0} MB' -f $M.CommitPct, $M.AvailMB)) }
    if ($M.CpuPct -ge 90) {
        if ($TopCpu -match '(?i)^(MsMpEng|MsSense|CSFalcon|SentinelAgent|ekrn|avp|mcshield|ccSvcHst|SavService|cb|Cylance)') { $keys.Add('Security') } else { $keys.Add('Software') }
        $text.Add(('CPU saturated ({0:N0}%), top process: {1}' -f $M.CpuPct, $TopCpu))
    }
    if ($M.BeatMaxMs -ge 1000 -and -not ($keys -contains 'Driver') -and -not ($keys -contains 'Software')) { $keys.Add('Driver'); $text.Add(('Scheduler stall: the watcher heartbeat was delayed {0} ms (CPU starvation / ISR storm / SMI)' -f $M.BeatMaxMs)) }
    foreach ($e in $RecentEvents) {
        if ($e.Id -eq 4101 -and -not ($keys -contains 'GPU')) { $keys.Add('GPU'); $text.Add('Display TDR (4101) logged around the hang') }
        if ($e.Id -eq 129 -and $e.ProviderName -match '(?i)stor|iaStor|nvme|ahci' -and -not ($keys -contains 'Storage')) { $keys.Add('Storage'); $text.Add('Storage controller reset (129) logged around the hang') }
        if ($e.Id -in 153, 154 -and $e.ProviderName -eq 'disk' -and -not ($keys -contains 'Storage')) { $keys.Add('Storage'); $text.Add('Disk I/O retry (153) logged around the hang') }
        if ($e.Id -in 17, 18, 19, 47 -and $e.ProviderName -match 'WHEA' -and -not ($keys -contains 'Hardware')) { $keys.Add('Hardware'); $text.Add('WHEA error logged around the hang') }
    }
    if ($keys.Count -eq 0 -and ($Reasons -contains 'ShellNotResponding' -or $Reasons -contains 'MultipleWindowsHung')) {
        $keys.Add('Shell'); $text.Add('UI-only hang: shell / windows hung while disk, CPU, DPC and memory looked normal (shell extension, network path, or a lock inside Explorer/DWM)')
    }
    if ($keys.Count -eq 0) { $text.Add('No resource signature detected') }
    return [pscustomobject]@{ Keys = $keys.ToArray(); Text = $text.ToArray() }
}

function Invoke-HangCapture {
    param(
        [string]$Trigger,
        [string[]]$Reasons,
        [object[]]$Ring,
        [hashtable]$Cfg,
        [datetime]$DetectedAt = (Get-Date),
        [switch]$WaitForRecovery,
        [switch]$WprActive
    )
    Initialize-Native
    $level = $Cfg.CaptureLevel
    $id = '{0:yyyyMMdd-HHmmss}_{1}' -f $DetectedAt, $Trigger
    $dir = Join-Path $Script:Paths.Captures $id
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Write-Log ('HANG CAPTURE [{0}] {1} reasons={2} level={3}' -f $Trigger, $id, ($Reasons -join ','), $level) 'Warn'

    # 1) In-memory, fast
    $hungWin = @([HangDiag.Native]::GetTopWindows($true))
    $procsA  = Get-ProcCpuSnapshot
    $procList = @(Get-Process -ErrorAction SilentlyContinue)

    # 2) Async heavy collectors
    $async = New-Object System.Collections.Generic.List[object]
    if ($level -ne 'Light') {
        if ($WprActive) {
            $async.Add((Invoke-External -FilePath (Join-Path $env:windir 'System32\wpr.exe') -ArgumentList @('-stop', (Join-Path $dir 'trace.etl'), ('HangDiag {0}' -f $Trigger)) -Async))
        }
        $pd = Get-ToolPath -Name Procdump
        if ($pd) {
            $dumpDir = Join-Path $dir 'dumps'
            New-Item -ItemType Directory -Path $dumpDir -Force | Out-Null
            $dumpType = '-mm'
            if ($level -eq 'Full') { $dumpType = '-ma' }
            foreach ($tp in (Get-ProcDumpTargets -HungWindows $hungWin)) {
                $async.Add((Invoke-External -FilePath $pd -ArgumentList @('-accepteula', $dumpType, [string]$tp, $dumpDir) -Async))
            }
        }
    }

    # 3) CPU delta + GDI
    Start-Sleep -Milliseconds 1000
    $procsB = Get-ProcCpuSnapshot
    $topCpu = Get-TopCpu -Before $procsA -After $procsB -Seconds 1 -Top 15
    $procRows = foreach ($p in $procList) {
        $g = [HangDiag.Native]::GetGuiCounts($p.Id)
        $cpu = ($topCpu | Where-Object { $_.Id -eq $p.Id } | Select-Object -First 1).CpuPct
        [pscustomobject]@{ Name = $p.ProcessName; Id = $p.Id; CpuPct = $cpu; Handles = $p.HandleCount; Threads = $p.Threads.Count; GDI = $g[0]; USER = $g[1]; WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 0); Responding = $p.Responding }
    }
    $procRows | Sort-Object CpuPct -Descending | Export-Csv (Join-Path $dir 'processes.csv') -NoTypeInformation -Encoding UTF8
    $hungWin | Select-Object Pid, @{ n = 'Process'; e = { (Get-Process -Id $_.Pid -ErrorAction SilentlyContinue).ProcessName } }, Title, ClassName, Hwnd | Export-Csv (Join-Path $dir 'hung_windows.csv') -NoTypeInformation -Encoding UTF8
    $Ring | Export-Csv (Join-Path $dir 'pre_hang_ring.csv') -NoTypeInformation -Encoding UTF8

    try {
        Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -OperationTimeoutSec 15 -ErrorAction Stop |
            Where-Object { $_.Name -notin '_Total', 'Idle' } | Sort-Object IODataBytesPersec -Descending | Select-Object -First 15 Name, IDProcess, IODataBytesPersec, IOReadBytesPersec, IOWriteBytesPersec, PageFaultsPersec |
            Export-Csv (Join-Path $dir 'top_io.csv') -NoTypeInformation -Encoding UTF8
    }
    catch { }

    # 4) Wait for recovery
    $recoveredAt = Get-Date
    if ($WaitForRecovery) {
        $deadline = (Get-Date).AddSeconds(180)
        while ((Get-Date) -lt $deadline) {
            $s = [HangDiag.Native]::ProbeShell(1000)
            $inflight = [HangDiag.Sentinel]::DiskInFlightMs()
            $hw = @([HangDiag.Native]::GetTopWindows($true))
            if ($s -ge 0 -and $inflight -lt 1000 -and $hw.Count -eq 0) { break }
            Start-Sleep -Milliseconds 500
        }
        $recoveredAt = Get-Date
    }
    $duration = [math]::Round(($recoveredAt - $DetectedAt).TotalSeconds, 1)

    # 5) Events around the hang
    $evStart = $DetectedAt.AddMinutes(-5)
    $recent = @()
    $recent += Get-SafeEvents -Filter @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $evStart } -Max 300
    $recent += Get-SafeEvents -Filter @{ LogName = 'Application'; Level = 1, 2, 3; StartTime = $evStart } -Max 300
    $recent | Sort-Object TimeCreated | Select-Object TimeCreated, LogName, ProviderName, Id, LevelDisplayName, @{ n = 'Message'; e = { Get-ShortMessage $_ 400 } } |
        Export-Csv (Join-Path $dir 'events_around_hang.csv') -NoTypeInformation -Encoding UTF8

    # 6) Full level: handles of hung processes
    if ($level -eq 'Full') {
        $hd = Get-ToolPath -Name Handle
        if ($hd) {
            foreach ($tp in (@($hungWin | ForEach-Object { $_.Pid } | Select-Object -Unique -First 3))) {
                $r = Invoke-External -FilePath $hd -ArgumentList @('-accepteula', '-nobanner', '-p', [string]$tp) -TimeoutSec 120
                $r.Output | Out-File (Join-Path $dir ('handles_{0}.txt' -f $tp)) -Encoding UTF8
            }
        }
    }

    # 7) Wait for async collectors
    foreach ($a in $async) { [void](Wait-External -Handle $a -TimeoutSec 300) }

    # Metrics for verdict: worst values in the ring since 10s before detection
    $win = @($Ring | Where-Object { $_.Time -ge $DetectedAt.AddSeconds(-10).ToString('yyyy-MM-dd HH:mm:ss') })
    if ($win.Count -eq 0) { $win = @($Ring | Select-Object -Last 3) }
    function Get-MaxOf($rows, $prop) { $v = @($rows | ForEach-Object { $_.$prop } | Where-Object { $null -ne $_ -and $_ -ne '' } | ForEach-Object { [double]$_ }); if ($v.Count) { return ($v | Measure-Object -Maximum).Maximum } return 0 }
    $m = [pscustomobject]@{
        DiskMaxMs      = Get-MaxOf $win 'DiskMaxMs'
        DiskInFlightMs = Get-MaxOf $win 'DiskInFlightMs'
        DiskSecXfer    = Get-MaxOf $win 'DiskSecXfer'
        BeatMaxMs      = Get-MaxOf $win 'BeatMaxMs'
        CpuPct         = Get-MaxOf $win 'CpuPct'
        DpcPct         = Get-MaxOf $win 'DpcPct'
        IntPct         = Get-MaxOf $win 'IntPct'
        CommitPct      = Get-MaxOf $win 'CommitPct'
        AvailMB        = $(if ($win.Count) { ($win | Select-Object -Last 1).AvailMB } else { 0 })
        ShellMs        = $(if ($win.Count) { ($win | Select-Object -Last 1).ShellMs } else { '' })
    }
    $topName = ''
    if ($topCpu.Count) { $topName = $topCpu[0].Name }
    $nearEvents = @($recent | Where-Object { $_.TimeCreated -ge $DetectedAt.AddMinutes(-2) -and $_.TimeCreated -le $recoveredAt.AddMinutes(2) })
    $verdict = Get-CaptureVerdict -M $m -Reasons $Reasons -RecentEvents $nearEvents -TopCpu $topName
    $hungNames = @($hungWin | ForEach-Object { (Get-Process -Id $_.Pid -ErrorAction SilentlyContinue).ProcessName } | Where-Object { $_ } | Select-Object -Unique)

    $summary = [ordered]@{
        CaptureId    = $id
        Trigger      = $Trigger
        Reasons      = $Reasons
        CaptureLevel = $level
        DetectedAt   = '{0:yyyy-MM-dd HH:mm:ss}' -f $DetectedAt
        RecoveredAt  = '{0:yyyy-MM-dd HH:mm:ss}' -f $recoveredAt
        DurationSec  = $duration
        HungWindows  = @($hungWin | ForEach-Object { [ordered]@{ Pid = $_.Pid; Title = $_.Title; Class = $_.ClassName } })
        Metrics      = $m
        TopCpu       = $topCpu
        Verdict      = $verdict.Text
        VerdictKeys  = $verdict.Keys
        Files        = @(Get-ChildItem $dir -Recurse -File | ForEach-Object { '{0} ({1:N1} MB)' -f $_.FullName.Replace($dir, ''), ($_.Length / 1MB) })
        Author       = $Script:Author
        Version      = $Script:Version
    }
    $summary | ConvertTo-Json -Depth 5 | Out-File (Join-Path $dir 'summary.json') -Encoding UTF8

    $scope = 'System'
    if ($Reasons.Count -eq 1 -and $Reasons[0] -eq 'ForegroundNotResponding') { $scope = 'SingleApp' }
    Add-HangLogRow -Time $DetectedAt -Trigger $Trigger -Reasons $Reasons -Scope $scope -Captured $true -CaptureId $id -Duration $duration `
        -HungProcesses ($hungNames -join ',') -M $m -TopCpu $topName -VerdictKeys ($verdict.Keys -join ';') -VerdictText ($verdict.Text -join ' | ')

    if (Initialize-EventSource) {
        try { Write-EventLog -LogName Application -Source 'HangDiag' -EventId 9001 -EntryType Warning -Message ('HangDiag captured a hang ({0}). Duration {1}s. Reasons: {2}. Verdict: {3}. Folder: {4}' -f $Trigger, $duration, ($Reasons -join ','), ($verdict.Text -join ' | '), $dir) } catch { }
    }
    Write-Log ('Capture complete: {0}s hang. {1}' -f $duration, ($verdict.Text -join ' | ')) 'Ok'
    Copy-ToShare -Source $dir -Cfg $Cfg
    Copy-ToShare -Source $Script:Paths.HangLog -Cfg $Cfg
    return $dir
}

function Add-HangLogRow {
    param([datetime]$Time, [string]$Trigger, [string[]]$Reasons, [string]$Scope, [bool]$Captured, [string]$CaptureId,
        $Duration, [string]$HungProcesses, $M, [string]$TopCpu, [string]$VerdictKeys, [string]$VerdictText)
    $row = [pscustomobject]@{
        Time = '{0:yyyy-MM-dd HH:mm:ss}' -f $Time; Trigger = $Trigger; Reasons = ($Reasons -join ','); Scope = $Scope
        Captured = $Captured; CaptureId = $CaptureId; DurationSec = $Duration; HungProcesses = $HungProcesses
        ShellMs = $M.ShellMs; DiskMaxMs = $M.DiskMaxMs; DiskInFlightMs = $M.DiskInFlightMs; SchedStallMs = $M.BeatMaxMs
        CpuPct = $M.CpuPct; DpcPct = $M.DpcPct; CommitPct = $M.CommitPct; DiskSecPerXfer = $M.DiskSecXfer
        TopCpuProcess = $TopCpu; VerdictKeys = $VerdictKeys; Verdict = $VerdictText
    }
    try { $row | Export-Csv -Path $Script:Paths.HangLog -NoTypeInformation -Append -Encoding UTF8 -Force } catch { Write-Log ('HangLog write failed: {0}' -f $_.Exception.Message) 'Warn' }
}

function Invoke-CaptureRetention {
    param([hashtable]$Cfg)
    $caps = @(Get-ChildItem $Script:Paths.Captures -Directory -ErrorAction SilentlyContinue | Sort-Object Name)
    foreach ($c in $caps) {
        if ($c.CreationTime -lt (Get-Date).AddDays(-[int]$Cfg.RetentionDays)) { Remove-Item $c.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $caps = @(Get-ChildItem $Script:Paths.Captures -Directory -ErrorAction SilentlyContinue | Sort-Object Name)
    $i = 0
    while ((Get-FreeGB $Script:Paths.Captures) -lt [double]$Cfg.MinFreeGB -and $i -lt $caps.Count) {
        Get-ChildItem $caps[$i].FullName -Recurse -Include *.dmp, *.etl -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        $i++
    }
}

function Start-HangWatcher {
    param([hashtable]$Cfg)
    Initialize-Native
    $created = $false
    $mutex = New-Object System.Threading.Mutex($false, 'Global\HangDiag-Watcher', [ref]$created)
    $got = $false
    try { $got = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) {
        Write-Log 'Another HangDiag watcher is already running on this machine (scheduled task?). Exiting.' 'Warn'
        return
    }
    $interactive = (-not $Background)
    $wprActive = $false
    try {
        [void](Initialize-EventSource)
        if (-not (Test-IsAdmin)) { Write-Log 'Watcher is not elevated: WPR traces and dumps of other users'' processes will fail.' 'Warn' }
        if ($Cfg.CaptureLevel -ne 'Light') {
            foreach ($d in $Script:SysinternalsTools) { if ($d.Name -eq 'Procdump' -or ($d.Name -eq 'Handle' -and $Cfg.CaptureLevel -eq 'Full')) { [void](Install-SysinternalsTool -Def $d) } }
            if ($Cfg.ContinuousTrace -and (Test-IsAdmin)) { $wprActive = Start-WprCircular -Level $Cfg.CaptureLevel }
        }

        [HangDiag.Sentinel]::Start((Join-Path $Script:Paths.Root 'probe.tmp'))
        if ($Cfg.Hotkey) {
            # MOD_ALT=1 MOD_CONTROL=2 MOD_SHIFT=4 ; VK 'H' = 0x48
            [HangDiag.Sentinel]::StartHotkey(7, 0x48)
            Start-Sleep -Milliseconds 400
            if ([HangDiag.Sentinel]::HotkeyRegistered) { Write-Log 'Hotkey Ctrl+Alt+Shift+H registered (forces a capture).' 'Ok' }
            else { Write-Log ('Hotkey registration failed (Win32 error {0}). Another app may own it.' -f [HangDiag.Sentinel]::HotkeyError) 'Warn' }
        }

        $counters = New-PerfCounterSet
        $ring = New-Object System.Collections.Generic.Queue[object]
        $ringMax = [int][math]::Ceiling(300 / [double]$Cfg.PollSeconds)
        $threshold = [uint32]$Cfg.HangThresholdMs
        $lastCapture = [datetime]::MinValue
        $lastRetention = Get-Date
        Invoke-CaptureRetention -Cfg $Cfg

        Write-Log ('Hang watcher running: level={0}, threshold={1} ms, poll={2}s, cooldown={3} min, max/day={4}, share={5}' -f $Cfg.CaptureLevel, $Cfg.HangThresholdMs, $Cfg.PollSeconds, $Cfg.CooldownMinutes, $Cfg.MaxCapturesPerDay, $(if ($Cfg.SharePath) { $Cfg.SharePath } else { '(none)' })) 'Ok'
        if ($interactive) { Write-Host '  Press  C = capture now   Q = quit' -ForegroundColor DarkGray }

        while ($true) {
            $loopStart = Get-Date
            $shell = [HangDiag.Native]::ProbeShell($threshold)
            $fg = 0
            if ($shell -ne -1) { $fg = [HangDiag.Native]::ProbeForeground($threshold) }
            $s = [HangDiag.Sentinel]::ReadAndReset()
            $hung = @([HangDiag.Native]::GetTopWindows($true))
            $hungPids = @($hung | ForEach-Object { $_.Pid } | Select-Object -Unique)
            $perf = Read-PerfSample $counters

            $sample = [ordered]@{
                Time = '{0:yyyy-MM-dd HH:mm:ss}' -f $loopStart; ShellMs = $shell; ForegroundMs = $fg
                DiskLastMs = $s[0]; DiskMaxMs = $s[1]; BeatMaxMs = $s[3]; DiskInFlightMs = $s[4]; HungWindowPids = ($hungPids -join ' ')
            }
            foreach ($k in $perf.Keys) { $sample[$k] = $perf[$k] }
            $ring.Enqueue([pscustomobject]$sample)
            while ($ring.Count -gt $ringMax) { [void]$ring.Dequeue() }

            $reasons = New-Object System.Collections.Generic.List[string]
            if ($shell -eq -1) { $reasons.Add('ShellNotResponding') }
            if ($hungPids.Count -ge 2) { $reasons.Add('MultipleWindowsHung') }
            if ($s[4] -ge 5000 -or $s[1] -ge 5000) { $reasons.Add('DiskStall') }
            if ($s[3] -ge 2000) { $reasons.Add('SchedulerStall') }
            $forced = [HangDiag.Sentinel]::ConsumeHotkey()
            if ($forced) { $reasons.Add('Hotkey') }
            if ($interactive) {
                try {
                    if ([Console]::KeyAvailable) {
                        $key = [Console]::ReadKey($true)
                        if ($key.Key -eq 'Q') { Write-Host ''; Write-Log 'Watcher stopped by user.' 'Info'; break }
                        if ($key.Key -eq 'C') { $forced = $true; $reasons.Add('Manual') }
                    }
                }
                catch { }
            }
            $fgOnly = ($reasons.Count -eq 0 -and $fg -eq -1)

            if ($reasons.Count -gt 0) {
                $detected = $loopStart.AddMilliseconds(-[double]$Cfg.HangThresholdMs)
                $todayCount = @(Get-ChildItem $Script:Paths.Captures -Directory -Filter ('{0:yyyyMMdd}-*' -f (Get-Date)) -ErrorAction SilentlyContinue).Count
                $cooldownOk = ((Get-Date) - $lastCapture).TotalMinutes -ge [double]$Cfg.CooldownMinutes
                $capOk = $todayCount -lt [int]$Cfg.MaxCapturesPerDay
                $spaceOk = (Get-FreeGB $Script:Paths.Captures) -ge [double]$Cfg.MinFreeGB
                $trigger = 'Auto'
                if ($reasons -contains 'Hotkey') { $trigger = 'Hotkey' } elseif ($reasons -contains 'Manual') { $trigger = 'Manual' }
                if ($forced -or ($cooldownOk -and $capOk -and $spaceOk)) {
                    if ($interactive) { Write-Host '' }
                    $level = $Cfg.CaptureLevel
                    $capCfg = @{}; foreach ($k in $Cfg.Keys) { $capCfg[$k] = $Cfg[$k] }
                    if (-not $spaceOk) { $capCfg.CaptureLevel = 'Light' }
                    [void](Invoke-HangCapture -Trigger $trigger -Reasons $reasons.ToArray() -Ring $ring.ToArray() -Cfg $capCfg -DetectedAt $detected -WaitForRecovery -WprActive:$wprActive)
                    $lastCapture = Get-Date
                    if ($wprActive) { $wprActive = Start-WprCircular -Level $level }
                }
                else {
                    $m = [pscustomobject]@{ ShellMs = $shell; DiskMaxMs = $s[1]; DiskInFlightMs = $s[4]; BeatMaxMs = $s[3]; CpuPct = $perf.CpuPct; DpcPct = $perf.DpcPct; IntPct = $perf.IntPct; CommitPct = $perf.CommitPct; AvailMB = $perf.AvailMB; DiskSecXfer = $perf.DiskSecXfer }
                    $v = Get-CaptureVerdict -M $m -Reasons $reasons.ToArray() -RecentEvents @() -TopCpu ''
                    $why = 'cooldown'; if (-not $capOk) { $why = 'daily cap' } elseif (-not $spaceOk) { $why = 'low disk space' }
                    Add-HangLogRow -Time $detected -Trigger $trigger -Reasons $reasons.ToArray() -Scope 'System' -Captured $false -CaptureId ('(suppressed: {0})' -f $why) -Duration '' `
                        -HungProcesses ((@($hungPids | ForEach-Object { (Get-Process -Id $_ -ErrorAction SilentlyContinue).ProcessName }) | Where-Object { $_ }) -join ',') -M $m -TopCpu '' -VerdictKeys ($v.Keys -join ';') -VerdictText ($v.Text -join ' | ')
                    Write-Log ('Hang detected ({0}) - capture suppressed ({1}); logged to HangLog.csv' -f ($reasons -join ','), $why) 'Warn' -NoConsole:(-not $interactive)
                    # Avoid logging the same continuous hang every poll
                    $until = (Get-Date).AddSeconds(120)
                    while ((Get-Date) -lt $until -and ([HangDiag.Native]::ProbeShell(1000)) -eq -1) { Start-Sleep -Milliseconds 500 }
                }
            }
            elseif ($fgOnly) {
                $fpid = [HangDiag.Native]::ForegroundPid()
                $pname = (Get-Process -Id $fpid -ErrorAction SilentlyContinue).ProcessName
                $m = [pscustomobject]@{ ShellMs = $shell; DiskMaxMs = $s[1]; DiskInFlightMs = $s[4]; BeatMaxMs = $s[3]; CpuPct = $perf.CpuPct; DpcPct = $perf.DpcPct; IntPct = $perf.IntPct; CommitPct = $perf.CommitPct; AvailMB = $perf.AvailMB; DiskSecXfer = $perf.DiskSecXfer }
                Add-HangLogRow -Time $loopStart -Trigger 'Auto' -Reasons @('ForegroundNotResponding') -Scope 'SingleApp' -Captured $false -CaptureId '' -Duration '' -HungProcesses $pname -M $m -TopCpu '' -VerdictKeys 'App' -VerdictText ('Foreground app not responding: {0}' -f $pname)
                $until = (Get-Date).AddSeconds(60)
                while ((Get-Date) -lt $until -and ([HangDiag.Native]::ProbeForeground(1000)) -eq -1) { Start-Sleep -Milliseconds 500 }
            }

            if ($interactive) {
                $line = ('{0:HH:mm:ss}  shell {1,5} ms | disk {2,5} ms | stall {3,5} ms | CPU {4,5:N1}% DPC {5,4:N1}% | commit {6,4:N0}% | hung wins {7}   ' -f
                    (Get-Date), $shell, $s[1], $s[3], $perf.CpuPct, $perf.DpcPct, $perf.CommitPct, $hungPids.Count)
                Write-Host ("`r" + $line) -NoNewline -ForegroundColor DarkGray
            }

            if (((Get-Date) - $lastRetention).TotalHours -ge 6) { Invoke-CaptureRetention -Cfg $Cfg; $lastRetention = Get-Date }
            $elapsed = ((Get-Date) - $loopStart).TotalMilliseconds
            $sleep = [int]([double]$Cfg.PollSeconds * 1000 - $elapsed)
            if ($sleep -gt 0) { Start-Sleep -Milliseconds $sleep }
        }
    }
    finally {
        try { [HangDiag.Sentinel]::Stop() } catch { }
        if ($wprActive) { [void](Invoke-External -FilePath (Join-Path $env:windir 'System32\wpr.exe') -ArgumentList @('-cancel') -TimeoutSec 60) }
        try { $mutex.ReleaseMutex() } catch { }
        $mutex.Dispose()
    }
}

#endregion

#region ===================== Scheduled task =====================

function Install-WatcherTask {
    param([hashtable]$Cfg)
    if (-not (Test-IsAdmin)) { Write-Log 'Installing the watcher task requires elevation.' 'Error'; return }
    Write-Log 'Installing hang watcher scheduled task' 'Step'
    $dest = Join-Path $Script:Paths.Bin 'Win10-HangDiag.ps1'
    if ($PSCommandPath -and ($PSCommandPath -ne $dest)) { Copy-Item -Path $PSCommandPath -Destination $dest -Force }
    Save-HangDiagConfig -Cfg $Cfg
    if ($Cfg.CaptureLevel -ne 'Light') {
        foreach ($d in $Script:SysinternalsTools) { if ($d.Name -ne 'Autoruns') { [void](Install-SysinternalsTool -Def $d) } }
    }

    $user = $null
    try { $user = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
    if (-not $user) { $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($user -ne $me) { Write-Log ('Task will run for the console user {0} (you elevated as {1}).' -f $user, $me) 'Warn' }

    $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Mode Watch -Background -Relaunched -OutputRoot "{1}"' -f $dest, $Script:Paths.Root
    $action = New-ScheduledTaskAction -Execute $ps -Argument $arg
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -Priority 4
    $desc = ('{0} v{1} hang watcher - {2}. Detects UI/disk/scheduler stalls and captures diagnostics to {3}' -f $Script:AppName, $Script:Version, $Script:Author, $Script:Paths.Captures)
    try {
        Register-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $desc -Force -ErrorAction Stop | Out-Null
        Write-Log ('Scheduled task {0}{1} registered (at logon, {2}, highest privileges).' -f $Script:TaskPath, $Script:TaskName, $user) 'Ok'
        Start-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction Stop
        Write-Log 'Watcher started. It runs hidden. Press Ctrl+Alt+Shift+H during a hang to force a capture.' 'Ok'
    }
    catch { Write-Log ('Task registration failed: {0}' -f $_.Exception.Message) 'Error' }
}

function Uninstall-WatcherTask {
    Write-Log 'Removing hang watcher scheduled task' 'Step'
    try {
        $t = Get-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction Stop
        Stop-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -Confirm:$false -ErrorAction Stop
        Write-Log 'Scheduled task removed.' 'Ok'
    }
    catch { Write-Log 'Watcher task was not installed.' 'Info' }
    [void](Invoke-External -FilePath (Join-Path $env:windir 'System32\wpr.exe') -ArgumentList @('-cancel') -TimeoutSec 60)
    Write-Log ('Data kept in {0}. Delete that folder manually to remove captures, reports and tools.' -f $Script:Paths.Root) 'Info'
}

function Show-Status {
    param([hashtable]$Cfg)
    Write-Log 'Status' 'Step'
    try {
        $t = Get-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction Stop
        $ti = $t | Get-ScheduledTaskInfo
        Write-Log ('Watcher task: {0} (last run {1}, result 0x{2:x})' -f $t.State, $ti.LastRunTime, $ti.LastTaskResult) 'Info'
    }
    catch { Write-Log 'Watcher task: not installed' 'Info' }
    Write-Log ('WPR recording: {0}' -f (Test-WprRecording)) 'Info'
    foreach ($n in 'Autoruns', 'Procdump', 'Handle', 'Smartctl') {
        $p = Get-ToolPath -Name $n
        Write-Log ('{0,-9}: {1}' -f $n, $(if ($p) { $p } else { 'not installed' })) 'Info'
    }
    $caps = @(Get-ChildItem $Script:Paths.Captures -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    $size = (Get-ChildItem $Script:Paths.Captures -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    Write-Log ('Captures: {0} ({1:N1} GB)  latest: {2}' -f $caps.Count, ($size / 1GB), $(if ($caps) { $caps[0].Name } else { '-' })) 'Info'
    if (Test-Path $Script:Paths.HangLog) {
        Write-Log 'Last 10 hang log entries:' 'Info'
        Import-Csv $Script:Paths.HangLog | Select-Object -Last 10 | ForEach-Object {
            Write-Log ('{0} {1,-7} {2,-9} {3,6}s  {4}' -f $_.Time, $_.Trigger, $_.Scope, $_.DurationSec, $_.Verdict) 'Detail'
        }
    }
    Write-Log ('Settings: level={0} share={1} hotkey={2} threshold={3}ms poll={4}s cooldown={5}m max/day={6}' -f $Cfg.CaptureLevel, $(if ($Cfg.SharePath) { $Cfg.SharePath } else { '(none)' }), $Cfg.Hotkey, $Cfg.HangThresholdMs, $Cfg.PollSeconds, $Cfg.CooldownMinutes, $Cfg.MaxCapturesPerDay) 'Info'
}

#endregion

#region ===================== Menu =====================

function Show-Header {
    Clear-Host
    Write-Host '=====================================================================' -ForegroundColor Cyan
    Write-Host ('  {0} v{1}  -  Windows 10 hang diagnostics' -f $Script:AppName, $Script:Version) -ForegroundColor White
    Write-Host ('  Author: {0}' -f $Script:Author) -ForegroundColor DarkGray
    Write-Host ('  Data  : {0}' -f $Script:Paths.Root) -ForegroundColor DarkGray
    Write-Host '=====================================================================' -ForegroundColor Cyan
}

function Show-SettingsMenu {
    param([hashtable]$Cfg)
    while ($true) {
        Show-Header
        Write-Host '  SETTINGS' -ForegroundColor Yellow
        Write-Host ('   1) Capture level ............ {0}' -f $Cfg.CaptureLevel)
        Write-Host ('   2) Share path (UNC) ......... {0}' -f $(if ($Cfg.SharePath) { $Cfg.SharePath } else { '(none)' }))
        Write-Host ('   3) Copy dumps to share ...... {0}' -f $Cfg.ShareIncludeDumps)
        Write-Host ('   4) Hotkey Ctrl+Alt+Shift+H .. {0}' -f $Cfg.Hotkey)
        Write-Host ('   5) Hang threshold (ms) ...... {0}' -f $Cfg.HangThresholdMs)
        Write-Host ('   6) Poll interval (s) ........ {0}' -f $Cfg.PollSeconds)
        Write-Host ('   7) Cooldown (min) ........... {0}' -f $Cfg.CooldownMinutes)
        Write-Host ('   8) Max captures per day ..... {0}' -f $Cfg.MaxCapturesPerDay)
        Write-Host ('   9) Continuous WPR trace ..... {0}' -f $Cfg.ContinuousTrace)
        Write-Host ('  10) Retention (days) ......... {0}' -f $Cfg.RetentionDays)
        Write-Host '   S) Save    0) Back'
        $c = Read-Host '  Select'
        switch ($c) {
            '1' { $v = Read-Host '  Light / Medium / Full'; if ($v -in 'Light', 'Medium', 'Full') { $Cfg.CaptureLevel = (Get-Culture).TextInfo.ToTitleCase($v.ToLower()) } }
            '2' { $v = Read-Host '  UNC path (blank = none)'; $Cfg.SharePath = $v.Trim() }
            '3' { $Cfg.ShareIncludeDumps = -not $Cfg.ShareIncludeDumps }
            '4' { $Cfg.Hotkey = -not $Cfg.Hotkey }
            '5' { $v = Read-Host '  500-30000'; if ($v -match '^\d+$' -and [int]$v -ge 500 -and [int]$v -le 30000) { $Cfg.HangThresholdMs = [int]$v } }
            '6' { $v = Read-Host '  1-60'; if ($v -match '^\d+$' -and [int]$v -ge 1 -and [int]$v -le 60) { $Cfg.PollSeconds = [int]$v } }
            '7' { $v = Read-Host '  0-1440'; if ($v -match '^\d+$') { $Cfg.CooldownMinutes = [int]$v } }
            '8' { $v = Read-Host '  1-500'; if ($v -match '^\d+$' -and [int]$v -ge 1) { $Cfg.MaxCapturesPerDay = [int]$v } }
            '9' { $Cfg.ContinuousTrace = -not $Cfg.ContinuousTrace }
            '10' { $v = Read-Host '  1-365'; if ($v -match '^\d+$' -and [int]$v -ge 1) { $Cfg.RetentionDays = [int]$v } }
            { $_ -in 'S', 's' } {
                Save-HangDiagConfig -Cfg $Cfg
                try {
                    $null = Get-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction Stop
                    $r = Read-Host '  Watcher task is installed. Restart it to apply the new settings? (Y/n)'
                    if ($r -notmatch '^[nN]') {
                        Stop-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction SilentlyContinue
                        Start-Sleep -Seconds 2
                        Start-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction SilentlyContinue
                        Write-Log 'Watcher restarted.' 'Ok'
                    }
                }
                catch { }
                Start-Sleep -Seconds 1
            }
            '0' { return }
        }
    }
}

function Show-Menu {
    $cfg = Get-HangDiagConfig
    while ($true) {
        Show-Header
        $taskState = 'not installed'
        try { $taskState = [string](Get-ScheduledTask -TaskName $Script:TaskName -TaskPath $Script:TaskPath -ErrorAction Stop).State } catch { }
        Write-Host ('  Watcher task: {0}   Capture level: {1}   Share: {2}' -f $taskState, $cfg.CaptureLevel, $(if ($cfg.SharePath) { $cfg.SharePath } else { '(none)' })) -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '   1) Full diagnostic scan + top 3 causes report'
        Write-Host '   2) Full diagnostic scan (DEEP: 60s baseline + SFC verify)'
        Write-Host '   3) Install / update hang watcher (scheduled task at logon + hotkey)'
        Write-Host '   4) Run hang watcher in this console'
        Write-Host '   5) Capture now (manual snapshot)'
        Write-Host '   6) Status (task, tools, captures, hang log)'
        Write-Host '   7) Download / update tools (smartmontools, Sysinternals)'
        Write-Host '   8) Settings'
        Write-Host '   9) Open data folder'
        Write-Host '  10) Remove hang watcher task'
        Write-Host '   0) Exit'
        Write-Host ''
        $c = Read-Host '  Select'
        switch ($c) {
            '1' { Invoke-FullScan -Cfg $cfg; Read-Host '  Press Enter to return to the menu' | Out-Null }
            '2' { Set-Variable -Name DeepScan -Value ([switch]$true) -Scope Script; Invoke-FullScan -Cfg $cfg; Set-Variable -Name DeepScan -Value ([switch]$false) -Scope Script; Read-Host '  Press Enter to return to the menu' | Out-Null }
            '3' { Install-WatcherTask -Cfg $cfg; Read-Host '  Press Enter' | Out-Null }
            '4' { Start-HangWatcher -Cfg $cfg; Read-Host '  Press Enter' | Out-Null }
            '5' {
                Initialize-Native
                [HangDiag.Sentinel]::Start((Join-Path $Script:Paths.Root 'probe.tmp'))
                Start-Sleep -Seconds 2
                $wa = Test-WprRecording
                $dir = Invoke-HangCapture -Trigger 'Manual' -Reasons @('Manual') -Ring @() -Cfg $cfg -WprActive:$wa
                if ($wa) { Write-Log 'Note: the running watcher''s WPR trace was saved into this capture; the watcher restarts it after its next capture.' 'Info' }
                Write-Log ('Saved to {0}' -f $dir) 'Ok'
                Read-Host '  Press Enter' | Out-Null
            }
            '6' { Show-Status -Cfg $cfg; Read-Host '  Press Enter' | Out-Null }
            '7' { Update-AllTools -Force; Read-Host '  Press Enter' | Out-Null }
            '8' { Show-SettingsMenu -Cfg $cfg }
            '9' { Start-Process explorer.exe $Script:Paths.Root }
            '10' { Uninstall-WatcherTask; Read-Host '  Press Enter' | Out-Null }
            '0' { return }
        }
    }
}

#endregion

#region ===================== Main =====================

$cfgMain = Get-HangDiagConfig
Write-Log ('{0} v{1} started - mode {2}, elevated {3}, PS {4}' -f $Script:AppName, $Script:Version, $Mode, (Test-IsAdmin), $PSVersionTable.PSVersion) 'Info' -NoConsole

switch ($Mode) {
    'Menu'             { Show-Menu }
    'Scan'             { Invoke-FullScan -Cfg $cfgMain }
    'Watch'            { Start-HangWatcher -Cfg $cfgMain }
    'Capture'          {
        Initialize-Native
        [HangDiag.Sentinel]::Start((Join-Path $Script:Paths.Root 'probe.tmp'))
        Start-Sleep -Seconds 2
        $dir = Invoke-HangCapture -Trigger 'Manual' -Reasons @('Manual') -Ring @() -Cfg $cfgMain -WprActive:(Test-WprRecording)
        Write-Log ('Saved to {0}' -f $dir) 'Ok'
    }
    'InstallWatcher'   { Install-WatcherTask -Cfg $cfgMain }
    'UninstallWatcher' { Uninstall-WatcherTask }
    'UpdateTools'      { Update-AllTools -Force }
    'Status'           { Show-Status -Cfg $cfgMain }
}

if ($Relaunched -and -not $Background -and $Mode -notin 'Menu', 'Watch' -and $Host.Name -eq 'ConsoleHost') {
    Read-Host 'Done. Press Enter to close this window' | Out-Null
}

#endregion
