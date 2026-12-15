param(
    [string]$Binary = "target\debug\teams.exe",
    [int]$DurationSeconds = 60,
    [int]$IntervalSeconds = 10,
    [double]$MaxRssMb = 250.0,
    [double]$MaxDriftMb = 50.0,
    [int]$WarmupSeconds = 10
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ExePath = if ([System.IO.Path]::IsPathRooted($Binary)) { $Binary } else { Join-Path $RepoRoot $Binary }

if (-not (Test-Path $ExePath)) {
    throw "Missing binary for soak test: $ExePath"
}

$proc = Start-Process -FilePath $ExePath -ArgumentList "--demo" -PassThru
try {
    if ($WarmupSeconds -gt 0) {
        Start-Sleep -Seconds $WarmupSeconds
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $samples = 0
    $startWs = 0.0
    $peakWs = 0.0
    $startPriv = 0.0
    $endPriv = 0.0

    while ($true) {
        Start-Sleep -Seconds $IntervalSeconds
        $live = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
        if (-not $live -or $live.HasExited) {
            throw "Soak test failed: process exited early at $([math]::Round($sw.Elapsed.TotalSeconds, 1))s"
        }
        $wsMb = [math]::Round($live.WorkingSet64 / 1MB, 1)
        $privMb = [math]::Round($live.PrivateMemorySize64 / 1MB, 1)
        if ($samples -eq 0) {
            $startWs = $wsMb
            $startPriv = $privMb
        }
        if ($wsMb -gt $peakWs) {
            $peakWs = $wsMb
        }
        $endPriv = $privMb
        $samples++
        Write-Host "SAMPLE $samples elapsed=$([math]::Round($sw.Elapsed.TotalSeconds, 1))s ws_mb=$wsMb priv_mb=$privMb"

        if ($wsMb -gt $MaxRssMb) {
            throw "Soak RSS budget exceeded: ${wsMb} MB > ${MaxRssMb} MB at sample $samples"
        }
        if ($sw.Elapsed.TotalSeconds -ge $DurationSeconds) {
            break
        }
    }

    $driftMb = [math]::Round($endPriv - $startPriv, 1)
    if ($driftMb -gt $MaxDriftMb) {
        throw "Soak private memory drift exceeded: ${driftMb} MB > ${MaxDriftMb} MB"
    }

    Write-Host "SOAK_OK samples=$samples start_ws_mb=$startWs peak_ws_mb=$peakWs start_priv_mb=$startPriv end_priv_mb=$endPriv drift_mb=$driftMb"
}
finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
