param([string]$Version = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $Version) {
    $line = Select-String -Path Cargo.toml -Pattern '^version = "([^"]+)"' | Select-Object -First 1
    if (-not $line) { throw "cannot read version from Cargo.toml" }
    $Version = $line.Matches[0].Groups[1].Value
}

cargo build --release --locked
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$name = "gostcp-$Version-windows-x64"
$dist = Join-Path $root "dist"
$stage = Join-Path $dist $name
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage | Out-Null

Copy-Item target\release\gostcp.exe $stage
Copy-Item target\release\gostcp-ui.exe $stage
Copy-Item README.md, LICENSE $stage

$zip = Join-Path $dist "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path "$stage\*" -DestinationPath $zip -CompressionLevel Optimal

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $name.zip" | Set-Content (Join-Path $dist "$name.zip.sha256") -Encoding ascii

Write-Output "Package: $zip"
Write-Output "SHA256 : $hash"
