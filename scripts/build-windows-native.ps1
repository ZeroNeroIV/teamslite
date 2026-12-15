param(
    [switch]$SkipPackage
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

Write-Host "1/3 Building embedded onnxruntime.dll..."
Push-Location (Join-Path $RepoRoot "tools\onnxruntime-dll")
try {
    $env:RUSTFLAGS = "-C target-feature=-crt-static"
    cargo build --release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Remove-Item Env:\RUSTFLAGS -ErrorAction SilentlyContinue
    Pop-Location
}

$dllPath = Join-Path $RepoRoot "tools\onnxruntime-dll\target\release\onnxruntime.dll"
$env:CALLING_ONNXRUNTIME_DLL = $dllPath
Write-Host "Exported CALLING_ONNXRUNTIME_DLL=$dllPath"

Write-Host "2/3 Building release teams.exe and teamslite-runtime.exe..."
Push-Location $RepoRoot
try {
    cargo build -p app -p runtime --release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
}

if (-not $SkipPackage) {
    Write-Host "3/3 Packaging portable zip + SHA256SUMS..."
    & (Join-Path $PSScriptRoot "package-windows.ps1") -Profile release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
