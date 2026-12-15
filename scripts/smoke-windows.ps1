param(
    [string]$Binary = "target\debug\teams.exe",
    [double]$MaxRssMb = 250.0,
    [int]$WaitSeconds = 5
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ExePath = if ([System.IO.Path]::IsPathRooted($Binary)) { $Binary } else { Join-Path $RepoRoot $Binary }

if (-not (Test-Path $ExePath)) {
    throw "Missing binary for smoke test: $ExePath"
}

$proc = Start-Process -FilePath $ExePath -ArgumentList "--demo" -PassThru
try {
    Start-Sleep -Seconds $WaitSeconds
    $live = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if (-not $live -or $live.HasExited) {
        throw "Smoke test failed: process exited within ${WaitSeconds}s"
    }
    $wsMb = [math]::Round($live.WorkingSet64 / 1MB, 1)
    $privMb = [math]::Round($live.PrivateMemorySize64 / 1MB, 1)
    Write-Host "SMOKE_OK pid=$($live.Id) working_set_mb=$wsMb private_mb=$privMb budget_mb=$MaxRssMb"
    if ($wsMb -gt $MaxRssMb) {
        throw "RSS budget exceeded: ${wsMb} MB > ${MaxRssMb} MB"
    }
}
finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
