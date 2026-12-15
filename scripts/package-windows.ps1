param(
    [ValidateSet("release", "debug")]
    [string]$Profile = "release",
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($Version)) {
    $toml = Get-Content (Join-Path $RepoRoot "Cargo.toml") -Raw
    if ($toml -match 'version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        $Version = "0.0.0"
    }
}

$TargetDir = Join-Path $RepoRoot "target\$Profile"
$TeamsExe = Join-Path $TargetDir "teams.exe"
$RuntimeExe = Join-Path $TargetDir "teamslite-runtime.exe"

if (-not (Test-Path $TeamsExe)) {
    throw "Missing binary: $TeamsExe. Build with: cargo build -p app$(if ($Profile -eq 'release') { ' --release' })"
}
if (-not (Test-Path $RuntimeExe)) {
    throw "Missing binary: $RuntimeExe. Build with: cargo build -p runtime$(if ($Profile -eq 'release') { ' --release' })"
}

$DistDir = Join-Path $RepoRoot "dist"
$StageDir = Join-Path $DistDir "teamslite-$Version-windows-x64"
$ZipPath = Join-Path $DistDir "teamslite-$Version-windows-x64-portable.zip"
$ChecksumsPath = Join-Path $DistDir "SHA256SUMS.txt"

if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

Copy-Item $TeamsExe (Join-Path $StageDir "teams.exe")
Copy-Item $RuntimeExe (Join-Path $StageDir "teamslite-runtime.exe")
Copy-Item (Join-Path $RepoRoot "LICENSE") (Join-Path $StageDir "LICENSE")
Copy-Item (Join-Path $RepoRoot "README.md") (Join-Path $StageDir "README.md")

if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -Force

$hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$zipName = Split-Path -Leaf $ZipPath
"$hash  $zipName" | Set-Content -Path $ChecksumsPath -Encoding ASCII

Write-Host "Packaged: $ZipPath"
Write-Host "Checksum: $hash  $zipName"
