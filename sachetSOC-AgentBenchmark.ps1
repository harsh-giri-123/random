#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Benchmarks CPU, GPU and RAM usage of the local Wazuh agent on Windows over 24 h,
    and keeps going across restarts, power-offs, sleep and hibernate.

.DESCRIPTION
    Recommended: install it as a background scheduled task (runs as SYSTEM, no window):

        .\Wazuh-AgentBenchmark.ps1 -Install

    The task starts at every boot (plus a 10-minute watchdog), resumes from a saved state
    file, appends to the same CSV, and removes itself when the 24 h window is over.

    Outputs in -OutDir (default C:\ProgramData\WazuhBenchmark):
      wazuh_raw_<stamp>.csv      every sample + cumulative columns (CPU-seconds, running avg, peak)
      wazuh_hourly_<stamp>.csv   per-hour analytics
      wazuh_summary_<stamp>.csv  min / avg / median / P95 / P99 / max per metric
      wazuh_report_<stamp>.txt   readable report
      wazuh_state.json           progress saved after every sample (used to resume)
      wazuh_service.log          start / resume / power-off gaps / finish events

.EXAMPLE
    .\Wazuh-AgentBenchmark.ps1 -Install
    Start a 24 h run in the background that survives restarts.

.EXAMPLE
    .\Wazuh-AgentBenchmark.ps1 -Status
    Show progress, reboots and current averages.

.EXAMPLE
    .\Wazuh-AgentBenchmark.ps1 -Install -ExtendForDowntime
    Collect 24 h of *monitored* time: power-off time is added to the end of the window.

.EXAMPLE
    .\Wazuh-AgentBenchmark.ps1 -Report
    Write the analytics now from the data collected so far (the run continues).

.EXAMPLE
    .\Wazuh-AgentBenchmark.ps1 -Uninstall
    Stop and remove the scheduled task (data is kept).

.EXAMPLE
    .\Wazuh-AgentBenchmark.ps1
    Foreground run in this window. If the PC restarts, run the same command again to resume.

.NOTES
    - Run from an elevated PowerShell. If scripts are blocked:
        powershell.exe -ExecutionPolicy Bypass -File .\Wazuh-AgentBenchmark.ps1 -Install
    - -DurationHours / -IntervalSeconds / -ProcessNames apply when a run starts; a resumed run keeps
      its original settings. Use -Fresh to discard an unfinished run and start over.
    - CpuPct is % of total machine capacity (same as Task Manager). CpuPctSingleCore is % of one core.
    - GPU counters need Windows 10 1709+ and English counter names; otherwise GPU columns are 0.
#>
[CmdletBinding()]
param(
    [double]   $DurationHours   = 24,
    [int]      $IntervalSeconds = 30,
    [string[]] $ProcessNames    = @('wazuh-agent', 'ossec-agent'),
    [string]   $OutDir          = (Join-Path $env:ProgramData 'WazuhBenchmark'),
    [switch]   $Install,
    [switch]   $Uninstall,
    [switch]   $Status,
    [switch]   $Report,
    [switch]   $Fresh,
    [switch]   $ExtendForDowntime,
    [switch]   $Resume,            # used by the scheduled task
    [string]   $AnalyzeOnly
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
# Keep CSV numbers in one format (decimal point) regardless of Windows regional settings.
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture

$TaskName   = 'Wazuh Agent Benchmark'
$MutexName  = 'Global\WazuhAgentBenchmark'
$StateFile  = Join-Path $OutDir 'wazuh_state.json'
$LogFile    = Join-Path $OutDir 'wazuh_service.log'
$ScriptCopy = Join-Path $OutDir 'Wazuh-AgentBenchmark.ps1'

# ----------------------------------------------------------------------------- helpers

function Write-Log {
    param([string] $Message)
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch { }
    Write-Host $line
}

function ConvertTo-UtcDate {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function Read-State {
    if (-not (Test-Path $StateFile)) { return $null }
    try { return (Get-Content -Path $StateFile -Raw | ConvertFrom-Json) }
    catch { throw "State file $StateFile is unreadable. Use -Fresh to start a new run. ($_)" }
}

function Save-State {
    param($State)
    $tmp = "$StateFile.tmp"
    $State | ConvertTo-Json -Depth 4 | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination $StateFile -Force
}

function New-State {
    $now   = [datetime]::UtcNow
    $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
    [pscustomobject]@{
        Version           = 2
        RawCsv            = (Join-Path $OutDir "wazuh_raw_$stamp.csv")
        StartUtc          = $now.ToString('o')
        EndUtc            = $now.AddHours($DurationHours).ToString('o')
        DurationHours     = $DurationHours
        IntervalSeconds   = $IntervalSeconds
        ProcessNames      = @($ProcessNames)
        ExtendForDowntime = [bool]$ExtendForDowntime
        CumCpuSec         = 0.0
        N                 = 0
        SumCpu            = 0.0
        SumWs             = 0.0
        SumGpu            = 0.0
        PeakCpu           = 0.0
        PeakWs            = 0.0
        PeakGpu           = 0.0
        Restarts          = 0
        Sessions          = 0
        MonitoredSeconds  = 0.0
        DowntimeSeconds   = 0.0
        LastSampleUtc     = $null
        Completed         = $false
    }
}

function Backup-State {
    # Keep an old state file instead of deleting it.
    if (Test-Path $StateFile) {
        $bak = Join-Path $OutDir ('wazuh_state_{0}.json' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
        Move-Item -Path $StateFile -Destination $bak -Force
    }
}

function Remove-BenchTask {
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $t) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        return $true
    }
    return $false
}

function Get-Stats {
    param([double[]] $Values)
    if ($null -eq $Values -or $Values.Count -eq 0) { return $null }
    $s = @($Values | Sort-Object)
    $n = $s.Count
    $pick = {
        param($p)
        $i = [int][math]::Ceiling($p / 100.0 * $n) - 1
        if ($i -lt 0) { $i = 0 }
        $s[$i]
    }
    [pscustomobject]@{
        Min    = [math]::Round($s[0], 3)
        Avg    = [math]::Round(($s | Measure-Object -Average).Average, 3)
        Median = [math]::Round((& $pick 50), 3)
        P95    = [math]::Round((& $pick 95), 3)
        P99    = [math]::Round((& $pick 99), 3)
        Max    = [math]::Round($s[$n - 1], 3)
    }
}

function Get-GpuSample {
    # GPU utilisation and GPU memory attributed to the given PIDs.
    param([int[]] $Pids)
    $r = [pscustomobject]@{ UtilPct = 0.0; DedicatedMB = 0.0; SharedMB = 0.0; Available = $false }
    $c = $null
    try {
        $c = Get-Counter -Counter @(
            '\GPU Engine(*)\Utilization Percentage',
            '\GPU Process Memory(*)\Dedicated Usage',
            '\GPU Process Memory(*)\Shared Usage'
        ) -ErrorAction SilentlyContinue
    } catch { $c = $null }
    if ($null -eq $c) { return $r }
    $r.Available = $true
    if ($null -eq $Pids -or $Pids.Count -eq 0) { return $r }

    $byEngine = @{}
    foreach ($s in $c.CounterSamples) {
        if ($s.InstanceName -notmatch '^pid_(\d+)_') { continue }
        if ($Pids -notcontains [int]$Matches[1]) { continue }
        if ($s.Path -like '*utilization percentage') {
            $eng = 'unknown'
            if ($s.InstanceName -match 'engtype_(.+)$') { $eng = $Matches[1] }
            if (-not $byEngine.ContainsKey($eng)) { $byEngine[$eng] = 0.0 }
            $byEngine[$eng] += $s.CookedValue
        }
        elseif ($s.Path -like '*dedicated usage') { $r.DedicatedMB += $s.CookedValue / 1MB }
        elseif ($s.Path -like '*shared usage')    { $r.SharedMB    += $s.CookedValue / 1MB }
    }
    # Same rule as Task Manager: the busiest engine type is the process' GPU %.
    if ($byEngine.Count -gt 0) {
        $r.UtilPct = ($byEngine.Values | Measure-Object -Maximum).Maximum
    }
    return $r
}

function Get-CpuSnapshot {
    # Hashtable "pid|starttime" -> total CPU seconds, plus the process objects.
    param([string[]] $Names)
    $map  = @{}
    $list = @()
    foreach ($p in @(Get-Process -Name $Names -ErrorAction SilentlyContinue)) {
        try {
            $key = '{0}|{1}' -f $p.Id, $p.StartTime.Ticks
            $map[$key] = $p.TotalProcessorTime.TotalSeconds
            $list += $p
        } catch { }   # process exited between enumeration and read
    }
    [pscustomobject]@{ Cpu = $map; Procs = $list }
}

function Invoke-Analysis {
    param([string] $RawCsv, [switch] $Partial)

    $rows = @(Import-Csv -Path $RawCsv)
    if ($rows.Count -eq 0) { Write-Warning "No samples in $RawCsv - nothing to analyse."; return }

    $base       = $RawCsv -replace 'wazuh_raw_', 'wazuh_{0}_'
    $summaryCsv = $base -f 'summary'
    $hourlyCsv  = $base -f 'hourly'
    $reportTxt  = ($base -f 'report') -replace '\.csv$', '.txt'
    $cols       = @($rows[0].PSObject.Properties.Name)
    $hasSession = $cols -contains 'Session'

    $up   = @($rows | Where-Object { [int]$_.ProcessCount -gt 0 })
    $down = $rows.Count - $up.Count
    $last = $rows[$rows.Count - 1]

    # ---- distribution summary (only samples where the agent was running)
    $metrics = @(
        @{ Name = 'CPU % (of total machine)'; Col = 'CpuPct' },
        @{ Name = 'CPU % (of one core)';      Col = 'CpuPctSingleCore' },
        @{ Name = 'RAM working set MB';       Col = 'WorkingSetMB' },
        @{ Name = 'RAM private bytes MB';     Col = 'PrivateMB' },
        @{ Name = 'GPU utilisation %';        Col = 'GpuUtilPct' },
        @{ Name = 'GPU dedicated memory MB';  Col = 'GpuDedicatedMB' },
        @{ Name = 'GPU shared memory MB';     Col = 'GpuSharedMB' },
        @{ Name = 'Handles';                  Col = 'Handles' },
        @{ Name = 'Threads';                  Col = 'Threads' }
    )
    $summary = foreach ($m in $metrics) {
        $col = $m.Col
        $st  = Get-Stats -Values ([double[]]@($up | ForEach-Object { [double]$_.$col }))
        if ($null -eq $st) { continue }
        [pscustomobject]@{
            Metric = $m.Name; Min = $st.Min; Avg = $st.Avg; Median = $st.Median
            P95 = $st.P95; P99 = $st.P99; Max = $st.Max
        }
    }
    $summary | Export-Csv -Path $summaryCsv -NoTypeInformation -Encoding UTF8

    # ---- hourly breakdown (hours since the run started; hours with the PC off are absent)
    $prevCum = 0.0
    $hourly = foreach ($g in ($rows | Group-Object { [int][math]::Floor([double]$_.ElapsedHours) } |
                              Sort-Object { [int]$_.Name })) {
        $grp    = @($g.Group)
        $cpu    = $grp | ForEach-Object { [double]$_.CpuPct }         | Measure-Object -Average -Maximum
        $ws     = $grp | ForEach-Object { [double]$_.WorkingSetMB }   | Measure-Object -Average -Maximum
        $priv   = $grp | ForEach-Object { [double]$_.PrivateMB }      | Measure-Object -Average -Maximum
        $gpu    = $grp | ForEach-Object { [double]$_.GpuUtilPct }     | Measure-Object -Average -Maximum
        $gmem   = $grp | ForEach-Object { [double]$_.GpuDedicatedMB } | Measure-Object -Average -Maximum
        $cumEnd = [double]$grp[$grp.Count - 1].CumCpuSeconds
        [pscustomobject]@{
            Hour           = [int]$g.Name
            From           = $grp[0].Timestamp
            Samples        = $grp.Count
            CpuAvgPct      = [math]::Round($cpu.Average, 3)
            CpuMaxPct      = [math]::Round($cpu.Maximum, 3)
            CpuSecondsUsed = [math]::Round($cumEnd - $prevCum, 2)
            RamAvgMB       = [math]::Round($ws.Average, 2)
            RamMaxMB       = [math]::Round($ws.Maximum, 2)
            PrivateAvgMB   = [math]::Round($priv.Average, 2)
            PrivateMaxMB   = [math]::Round($priv.Maximum, 2)
            GpuAvgPct      = [math]::Round($gpu.Average, 3)
            GpuMaxPct      = [math]::Round($gpu.Maximum, 3)
            GpuMemAvgMB    = [math]::Round($gmem.Average, 2)
            GpuMemMaxMB    = [math]::Round($gmem.Maximum, 2)
        }
        $prevCum = $cumEnd
    }
    $hourly | Export-Csv -Path $hourlyCsv -NoTypeInformation -Encoding UTF8

    # ---- memory trend (least-squares slope of private bytes vs. time) = leak indicator
    $slope = $null
    if ($up.Count -ge 3) {
        $n = $up.Count; $sx = 0.0; $sy = 0.0; $sxy = 0.0; $sxx = 0.0
        foreach ($r in $up) {
            $x = [double]$r.ElapsedHours; $y = [double]$r.PrivateMB
            $sx += $x; $sy += $y; $sxy += $x * $y; $sxx += $x * $x
        }
        $den = $n * $sxx - $sx * $sx
        if ($den -ne 0) { $slope = ($n * $sxy - $sx * $sy) / $den }
    }

    $busiest  = $hourly | Sort-Object CpuAvgPct -Descending | Select-Object -First 1
    $elapsedH = [double]$last.ElapsedHours
    $cumCpu   = [double]$last.CumCpuSeconds
    $monH     = $elapsedH
    $sessions = 1
    if ($hasSession) {
        $monH     = [double]$last.MonitoredHours
        $sessions = ($rows | ForEach-Object { [int]$_.Session } | Measure-Object -Maximum).Maximum
    }
    $gpuSeen = @($rows | Where-Object { $_.GpuCountersAvailable -eq 'True' }).Count -gt 0

    $out = New-Object System.Collections.Generic.List[string]
    $title = 'WAZUH AGENT BENCHMARK REPORT'
    if ($Partial) { $title += ' (PARTIAL - run still in progress)' }
    $out.Add("================ $title ================")
    $out.Add(('Host               : {0}' -f $env:COMPUTERNAME))
    $out.Add(('Logical cores      : {0}' -f [Environment]::ProcessorCount))
    $out.Add(('Window             : {0}  ->  {1}' -f $rows[0].Timestamp, $last.Timestamp))
    $out.Add(('Elapsed (clock)    : {0:N2} h, {1} samples' -f $elapsedH, $rows.Count))
    if ($hasSession) {
        $out.Add(('Monitored          : {0:N2} h' -f $monH))
        $out.Add(('PC off / asleep    : {0:N2} h' -f [math]::Max(0, $elapsedH - $monH)))
        $out.Add(('Boot sessions      : {0} ({1} restart/power-off resumes)' -f $sessions, ($sessions - 1)))
    }
    $out.Add(('Agent not running  : {0} samples' -f $down))
    $out.Add(('Agent restarts     : {0}' -f $last.Restarts))
    $out.Add('')
    $out.Add('---- CUMULATIVE ----')
    $out.Add(('Total CPU time used    : {0:N1} s ({1:N2} min)' -f $cumCpu, ($cumCpu / 60)))
    if ($monH -gt 0) {
        $out.Add(('CPU time per monitored hour : {0:N1} s' -f ($cumCpu / $monH)))
    }
    $out.Add(('Overall avg / peak CPU : {0} % / {1} %' -f $last.RunAvgCpuPct, $last.PeakCpuPct))
    $out.Add(('Overall avg / peak RAM : {0} MB / {1} MB (working set)' -f $last.RunAvgWorkingSetMB, $last.PeakWorkingSetMB))
    $out.Add(('Overall avg / peak GPU : {0} % / {1} %' -f $last.RunAvgGpuPct, $last.PeakGpuPct))
    if (-not $gpuSeen) {
        $out.Add('NOTE: GPU performance counters were not available on this machine; GPU values are 0.')
    }
    $out.Add('')
    $out.Add('---- DISTRIBUTION (agent running) ----')
    $out.Add((($summary | Format-Table -AutoSize | Out-String -Width 250).TrimEnd()))
    $out.Add('')
    $out.Add('---- TREND ----')
    if ($null -ne $slope) {
        $out.Add(('Private memory trend   : {0:+0.000;-0.000} MB/hour ({1:+0.0;-0.0} MB projected per 24 h)' -f $slope, ($slope * 24)))
        if ($slope -gt 1) { $out.Add('                         steady growth - check for a memory leak') }
        if ($sessions -gt 1) { $out.Add('                         (restarts reset memory, so the trend is indicative only)') }
    }
    if ($null -ne $busiest) {
        $out.Add(('Busiest hour (CPU)     : hour {0} starting {1}, avg {2} %, max {3} %' -f $busiest.Hour, $busiest.From, $busiest.CpuAvgPct, $busiest.CpuMaxPct))
    }
    $out.Add('')
    $out.Add('---- HOURLY ----')
    $out.Add((($hourly | Select-Object Hour, Samples, CpuAvgPct, CpuMaxPct, CpuSecondsUsed, RamAvgMB, RamMaxMB, GpuAvgPct, GpuMaxPct |
               Format-Table -AutoSize | Out-String -Width 250).TrimEnd()))
    $out.Add('')
    $out.Add('Files:')
    $out.Add("  raw     $RawCsv")
    $out.Add("  hourly  $hourlyCsv")
    $out.Add("  summary $summaryCsv")
    $out.Add("  report  $reportTxt")

    $out | Set-Content -Path $reportTxt -Encoding UTF8
    $out | ForEach-Object { Write-Host $_ }
}

# ----------------------------------------------------------------------------- one-shot modes

if ($AnalyzeOnly) {
    if (-not (Test-Path $AnalyzeOnly)) { throw "File not found: $AnalyzeOnly" }
    Invoke-Analysis -RawCsv (Resolve-Path $AnalyzeOnly).Path
    return
}

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        [void](Remove-BenchTask)
        Write-Host "Scheduled task '$TaskName' stopped and removed. Data kept in $OutDir"
    } else {
        Write-Host "Scheduled task '$TaskName' is not installed."
    }
    return
}

if ($Status -or $Report) {
    $s = Read-State
    if ($null -eq $s) { Write-Host "No benchmark found in $OutDir"; return }
    $start = ConvertTo-UtcDate $s.StartUtc
    $end   = ConvertTo-UtcDate $s.EndUtc
    $now   = [datetime]::UtcNow
    $pct   = [math]::Min(100, [math]::Max(0, ($now - $start).TotalSeconds / ($end - $start).TotalSeconds * 100))
    $task  = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $taskState = 'not installed'
    if ($null -ne $task) { $taskState = [string]$task.State }
    $state = 'In progress'
    if ($s.Completed) { $state = 'Completed' }
    $last = 'none yet'
    if ($s.LastSampleUtc) {
        $lu   = ConvertTo-UtcDate $s.LastSampleUtc
        $last = '{0} ({1:N0} s ago)' -f $lu.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'), ($now - $lu).TotalSeconds
    }
    $n = [math]::Max(1, [int]$s.N)
    [pscustomobject][ordered]@{
        Status           = $state
        ScheduledTask    = $taskState
        Started          = $start.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')
        Ends             = $end.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')
        Progress         = ('{0:N1} %' -f $pct)
        Samples          = $s.N
        LastSample       = $last
        BootSessions     = $s.Sessions
        MonitoredHours   = [math]::Round([double]$s.MonitoredSeconds / 3600, 2)
        OffOrAsleepHours = [math]::Round([double]$s.DowntimeSeconds / 3600, 2)
        AgentRestarts    = $s.Restarts
        AvgCpuPct        = [math]::Round([double]$s.SumCpu / $n, 3)
        PeakCpuPct       = [math]::Round([double]$s.PeakCpu, 3)
        AvgRamMB         = [math]::Round([double]$s.SumWs / $n, 2)
        PeakRamMB        = [math]::Round([double]$s.PeakWs, 2)
        AvgGpuPct        = [math]::Round([double]$s.SumGpu / $n, 3)
        RawCsv           = $s.RawCsv
        Log              = $LogFile
    } | Format-List
    if (Test-Path $LogFile) {
        Write-Host 'Recent log:'
        Get-Content -Path $LogFile -Tail 5 | ForEach-Object { Write-Host "  $_" }
    }
    if ($Report) {
        if (Test-Path $s.RawCsv) { Invoke-Analysis -RawCsv $s.RawCsv -Partial:(-not $s.Completed) }
        else { Write-Warning 'No samples yet.' }
    }
    return
}

# ----------------------------------------------------------------------------- set up / resume a run

if ($IntervalSeconds -lt 2) { throw 'IntervalSeconds must be 2 or more (a GPU counter read takes about 1 s).' }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

$state = Read-State
if ($Fresh -and $null -ne $state) {
    if ($Resume) { throw '-Fresh cannot be combined with -Resume.' }
    Backup-State
    $state = $null
    Write-Log 'Previous run discarded (-Fresh); its state file was kept as a backup.'
}
if ($null -ne $state -and $state.Completed) {
    if ($Resume) {
        # Task fired after the run finished (e.g. watchdog): clean up and exit.
        if (Remove-BenchTask) { Write-Log 'Run already complete; scheduled task removed.' }
        return
    }
    Backup-State
    $state = $null
}
if ($null -eq $state) {
    if ($Resume) { Write-Log 'Nothing to resume (no state file). Exiting.'; return }
    $state = New-State
    Save-State $state
    Write-Log ('New run: {0} h, every {1} s, processes {2}. Raw data: {3}' -f $DurationHours, $IntervalSeconds, ($ProcessNames -join '/'), $state.RawCsv)
}
elseif (-not $Resume) {
    Write-Host ('Resuming the unfinished run that started {0} (its original settings are kept; -Fresh starts over).' -f
        (ConvertTo-UtcDate $state.StartUtc).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))
}

if ($Install) {
    if ($PSCommandPath -ne $ScriptCopy) { Copy-Item -Path $PSCommandPath -Destination $ScriptCopy -Force }
    try { Unblock-File -Path $ScriptCopy } catch { }

    $psExe   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argLine = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Resume -OutDir "{1}"' -f $ScriptCopy, $OutDir
    $action  = New-ScheduledTaskAction -Execute $psExe -Argument $argLine

    $atBoot = New-ScheduledTaskTrigger -AtStartup
    $atBoot.Delay = 'PT1M'                                   # give Windows a minute to settle
    $watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) `
                    -RepetitionInterval (New-TimeSpan -Minutes 10) -RepetitionDuration (New-TimeSpan -Days 30)

    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
                    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
                    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($atBoot, $watchdog) `
        -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Log "Scheduled task '$TaskName' installed and started (runs as SYSTEM, at boot + every 10 min watchdog)."
    Write-Host ''
    Write-Host 'The benchmark now runs in the background; you can close this window, restart or power off.'
    Write-Host '  Progress : .\Wazuh-AgentBenchmark.ps1 -Status'
    Write-Host '  Report   : .\Wazuh-AgentBenchmark.ps1 -Report      (any time; final one is written automatically)'
    Write-Host '  Stop     : .\Wazuh-AgentBenchmark.ps1 -Uninstall'
    Write-Host "  Files    : $OutDir"
    return
}

# ----------------------------------------------------------------------------- single-instance guard

$mutex = $null
$owned = $false
try {
    $mutex = New-Object System.Threading.Mutex($false, $MutexName)
    $owned = $mutex.WaitOne(0)
} catch [System.Threading.AbandonedMutexException] {
    $owned = $true      # previous instance was killed (power-off); we now own it
} catch {
    $owned = $false     # exists and belongs to SYSTEM = another instance is running
}
if (-not $owned) {
    $msg = 'Another instance is already collecting (probably the scheduled task). Use -Status to see progress.'
    if ($Resume) { Write-Log $msg } else { Write-Warning $msg }
    return
}

# ----------------------------------------------------------------------------- collection loop

$I         = [int]$state.IntervalSeconds
$names     = [string[]]@($state.ProcessNames)
$cores     = [Environment]::ProcessorCount
$startUtc  = ConvertTo-UtcDate $state.StartUtc
$endUtc    = ConvertTo-UtcDate $state.EndUtc
$rawCsv    = [string]$state.RawCsv
$completed = $false
$power     = $null

function Add-Downtime {
    param([double] $Seconds, [string] $Why)
    if ($Seconds -le 0) { return }
    $state.DowntimeSeconds = [double]$state.DowntimeSeconds + $Seconds
    if ($state.ExtendForDowntime) {
        $script:endUtc = $script:endUtc.AddSeconds($Seconds)
        $state.EndUtc  = $script:endUtc.ToString('o')
    }
    Write-Log ('{0}: no samples for {1:N1} min.{2}' -f $Why, ($Seconds / 60),
        $(if ($state.ExtendForDowntime) { ' End moved to ' + $script:endUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { '' }))
}

try {
    $state.Sessions = [int]$state.Sessions + 1
    $session = [int]$state.Sessions
    if ($state.LastSampleUtc) {
        $gap = ([datetime]::UtcNow - (ConvertTo-UtcDate $state.LastSampleUtc)).TotalSeconds
        if ($gap -gt 2 * $I) { Add-Downtime -Seconds ($gap - $I) -Why 'Resumed after restart / power-off' }
    }
    $mode = 'foreground'
    if ($Resume) { $mode = 'scheduled task' }
    Write-Log ('Session {0} started ({1}, PID {2}). Window ends {3}.' -f $session, $mode, $PID, $endUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))
    Save-State $state

    # Keep Windows from sleeping while collecting.
    try {
        $power = Add-Type -Name Power -Namespace WazuhBench -PassThru -MemberDefinition `
            '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
        [void]$power::SetThreadExecutionState([uint32]2147483649)   # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
    } catch { Write-Log 'Could not block system sleep (sleep gaps are still handled).' }

    $snap0    = Get-CpuSnapshot -Names $names
    $prevCpu  = $snap0.Cpu
    $prevKeys = @($snap0.Cpu.Keys)
    $prevT    = [datetime]::UtcNow
    $seen     = $prevKeys.Count -gt 0     # agent seen in this boot session (for restart detection)

    if (-not $Resume) {
        Write-Host ('Collecting every {0} s until {1}. Ctrl+C pauses and writes a partial report; run again to resume.' -f
            $I, $endUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))
        Write-Host "Raw data: $rawCsv"
    }

    while ($true) {
        # Next sample on the grid StartUtc + k*I, at least half an interval after the previous one.
        $nowS   = ([datetime]::UtcNow - $startUtc).TotalSeconds
        $totalS = ($endUtc - $startUtc).TotalSeconds
        $nextS  = ([math]::Floor($nowS / $I) + 1) * $I
        $sinceP = ([datetime]::UtcNow - $prevT).TotalSeconds
        if (($nextS - $nowS) + $sinceP -lt $I / 2) { $nextS += $I }
        if ($nextS -gt $totalS) { $completed = $true; break }
        Start-Sleep -Milliseconds ([int][math]::Max(0, ($nextS - $nowS) * 1000))

        $snap = Get-CpuSnapshot -Names $names
        $t    = [datetime]::UtcNow
        $dt   = ($t - $prevT).TotalSeconds

        # Sleep, hibernate or Fast-Startup shutdown: the process was frozen, not killed.
        if ($dt -gt 3 * $I) {
            Add-Downtime -Seconds ($dt - $I) -Why 'Woke from sleep / hibernate'
            $prevCpu = $snap.Cpu; $prevKeys = @($snap.Cpu.Keys); $prevT = $t
            $seen = $false
            Save-State $state
            continue
        }

        # CPU seconds consumed since the previous sample (processes seen in both samples)
        $delta = 0.0
        foreach ($k in $snap.Cpu.Keys) {
            if ($prevCpu.ContainsKey($k)) {
                $d = $snap.Cpu[$k] - $prevCpu[$k]
                if ($d -gt 0) { $delta += $d }
            }
        }
        # A new pid|starttime after the agent was already seen this session = agent restart
        $curKeys = @($snap.Cpu.Keys)
        if ($seen) { foreach ($k in $curKeys) { if ($prevKeys -notcontains $k) { $state.Restarts = [int]$state.Restarts + 1 } } }
        if ($curKeys.Count -gt 0) { $seen = $true }

        $cpuOne = 0.0
        if ($dt -gt 0) { $cpuOne = $delta / $dt * 100 }
        $cpuPct = $cpuOne / $cores

        $ws = 0.0; $priv = 0.0; $handles = 0; $threads = 0
        $pids = @()
        foreach ($p in $snap.Procs) {
            try {
                $p.Refresh()
                $ws      += $p.WorkingSet64 / 1MB
                $priv    += $p.PrivateMemorySize64 / 1MB
                $handles += $p.HandleCount
                $threads += $p.Threads.Count
                $pids    += $p.Id
            } catch { }
        }
        $gpu = Get-GpuSample -Pids $pids

        # ---- cumulative state (persisted, so it survives restarts)
        $state.N                = [int]$state.N + 1
        $state.CumCpuSec        = [double]$state.CumCpuSec + $delta
        $state.MonitoredSeconds = [double]$state.MonitoredSeconds + $dt
        $state.SumCpu           = [double]$state.SumCpu + $cpuPct
        $state.SumWs            = [double]$state.SumWs  + $ws
        $state.SumGpu           = [double]$state.SumGpu + $gpu.UtilPct
        if ($cpuPct      -gt [double]$state.PeakCpu) { $state.PeakCpu = $cpuPct }
        if ($ws          -gt [double]$state.PeakWs)  { $state.PeakWs  = $ws }
        if ($gpu.UtilPct -gt [double]$state.PeakGpu) { $state.PeakGpu = $gpu.UtilPct }
        $n = [int]$state.N

        [pscustomobject][ordered]@{
            Timestamp            = $t.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')
            ElapsedHours         = [math]::Round(($t - $startUtc).TotalHours, 4)
            MonitoredHours       = [math]::Round([double]$state.MonitoredSeconds / 3600, 4)
            Session              = $session
            ProcessCount         = $pids.Count
            PIDs                 = ($pids -join ';')
            CpuPct               = [math]::Round($cpuPct, 3)
            CpuPctSingleCore     = [math]::Round($cpuOne, 3)
            WorkingSetMB         = [math]::Round($ws, 2)
            PrivateMB            = [math]::Round($priv, 2)
            GpuUtilPct           = [math]::Round($gpu.UtilPct, 3)
            GpuDedicatedMB       = [math]::Round($gpu.DedicatedMB, 2)
            GpuSharedMB          = [math]::Round($gpu.SharedMB, 2)
            Handles              = $handles
            Threads              = $threads
            # ---- cumulative columns
            CumCpuSeconds        = [math]::Round([double]$state.CumCpuSec, 3)
            RunAvgCpuPct         = [math]::Round([double]$state.SumCpu / $n, 3)
            PeakCpuPct           = [math]::Round([double]$state.PeakCpu, 3)
            RunAvgWorkingSetMB   = [math]::Round([double]$state.SumWs / $n, 2)
            PeakWorkingSetMB     = [math]::Round([double]$state.PeakWs, 2)
            RunAvgGpuPct         = [math]::Round([double]$state.SumGpu / $n, 3)
            PeakGpuPct           = [math]::Round([double]$state.PeakGpu, 3)
            Restarts             = $state.Restarts
            GpuCountersAvailable = $gpu.Available
        } | Export-Csv -Path $rawCsv -Append -NoTypeInformation -Encoding UTF8

        $state.LastSampleUtc = $t.ToString('o')
        Save-State $state

        if (-not $Resume) {
            $pct = [math]::Min(100, ($t - $startUtc).TotalSeconds / ($endUtc - $startUtc).TotalSeconds * 100)
            Write-Progress -Activity 'Wazuh agent benchmark' `
                -Status ('CPU {0:N2}%  RAM {1:N1} MB  GPU {2:N2}%  | avg CPU {3:N2}%  peak RAM {4:N1} MB  | session {5}' -f
                         $cpuPct, $ws, $gpu.UtilPct, ([double]$state.SumCpu / $n), [double]$state.PeakWs, $session) `
                -PercentComplete $pct
        }

        $prevCpu  = $snap.Cpu
        $prevKeys = $curKeys
        $prevT    = $t
    }

    $state.Completed = $true
    Save-State $state
    Write-Log 'Benchmark window finished.'
}
catch {
    Write-Log "ERROR: $_"
    throw
}
finally {
    if (-not $Resume) { Write-Progress -Activity 'Wazuh agent benchmark' -Completed }
    if ($null -ne $power) { try { [void]$power::SetThreadExecutionState([uint32]2147483648) } catch { } }
    if ($null -ne $mutex) { try { $mutex.ReleaseMutex() } catch { }; $mutex.Dispose() }

    if (Test-Path $rawCsv) {
        if ($completed) {
            Invoke-Analysis -RawCsv $rawCsv
            Write-Log 'Final report written.'
        }
        elseif (-not $Resume) {
            Invoke-Analysis -RawCsv $rawCsv -Partial
            Write-Host 'Paused. Run the same command again to resume, or add -Fresh to start over.'
        }
    }
    if ($completed -and $Resume) {
        if (Remove-BenchTask) { Write-Log "Scheduled task '$TaskName' removed." }
    }
}
