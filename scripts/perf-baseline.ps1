[CmdletBinding()]
param(
    [string]$ExePath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'IceDesk.exe'),
    [int]$StartupTimeoutSeconds = 30,
    [int]$SampleSeconds = 3
)

$ErrorActionPreference = 'Stop'
$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path
$watch = [System.Diagnostics.Stopwatch]::StartNew()
$process = $null

try {
    $process = Start-Process -FilePath $resolvedExe -PassThru
    $startupObserved = $false
    while ($watch.Elapsed.TotalSeconds -lt $StartupTimeoutSeconds) {
        Start-Sleep -Milliseconds 100
        try {
            $process.Refresh()
            if ($process.HasExited) {
                break
            }
            if ($process.MainWindowHandle -ne 0 -or $process.Responding) {
                $startupObserved = $true
                break
            }
        }
        catch [System.InvalidOperationException] {
            break
        }
    }
    $startupMilliseconds = [math]::Round($watch.Elapsed.TotalMilliseconds, 1)
    if (-not $startupObserved -and -not $process.HasExited) {
        $startupState = 'timeout'
    }
    elseif ($process.HasExited) {
        $startupState = 'exited'
    }
    else {
        $startupState = 'ready'
    }

    Start-Sleep -Seconds ([math]::Max(0, $SampleSeconds))
    $process.Refresh()
    $summary = [ordered]@{
        executable = $resolvedExe
        pid = $process.Id
        startupMilliseconds = $startupMilliseconds
        startupState = $startupState
        workingSetBytes = $process.WorkingSet64
        privateMemoryBytes = $process.PrivateMemorySize64
        threadCount = $process.Threads.Count
        handleCount = $process.HandleCount
        sampledAt = (Get-Date).ToUniversalTime().ToString('o')
    }
    $summary | ConvertTo-Json -Compress
}
finally {
    if ($null -ne $process) {
        try {
            if (-not $process.HasExited) {
                Stop-Process -Id $process.Id -Force
            }
        }
        catch [System.InvalidOperationException] {
        }
    }
}
