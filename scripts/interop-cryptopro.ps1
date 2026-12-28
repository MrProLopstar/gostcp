#requires -Version 5.1
<#
.SYNOPSIS
    Cross-checks gostcp against an installed CryptoPro CSP.

.DESCRIPTION
    Generates keys, certificates, a CSR and CMS signatures with gostcp, then asks
    CryptoPro CSP (csptest.exe) to verify them. Also compares Streebog hashes.

    Only file-based, non-interactive csptest modes are used:
        -rc -cert / -issuer / -req
        -sfsign -verify
        -hash -alg GOST12_256 / GOST12_512
    No containers are created, no UI dialogs are opened, no user keys are touched.

.PARAMETER CspTest
    Path to csptest.exe (default: CryptoPro CSP standard install path).

.PARAMETER Configuration
    Cargo build profile: debug or release (default: release).

.EXAMPLE
    pwsh -File scripts/interop-cryptopro.ps1
#>
param(
    [string]$CspTest = "C:\Program Files\Crypto Pro\CSP\csptest.exe",
    [string]$Configuration = "release"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if (-not (Test-Path -LiteralPath $CspTest)) {
    Write-Host "csptest.exe not found at: $CspTest" -ForegroundColor Red
    Write-Host "Install CryptoPro CSP or pass -CspTest <path>."
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "target\$Configuration\gostcp.exe"
if (-not (Test-Path -LiteralPath $exe)) {
    Write-Host "Building gostcp ($Configuration)..."
    Push-Location $root
    try {
        if ($Configuration -eq "release") { cargo build --release 2>&1 | Out-Null }
        else { cargo build 2>&1 | Out-Null }
    } finally { Pop-Location }
    if (-not (Test-Path -LiteralPath $exe)) { throw "Build failed: $exe not found" }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("gostcp-interop-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
Write-Host "Work dir: $work"
Write-Host "gostcp  : $exe"
Write-Host "csptest : $CspTest"
Write-Host ""

$script:failed = 0
$script:passed = 0

function Run-Gost {
    & $exe @args | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "gostcp failed ($LASTEXITCODE): $args" }
}

function Run-Csp {
    # csptest prints progress to stderr; Windows PowerShell 5.1 turns that into
    # a terminating error when ErrorActionPreference is Stop, so relax it here.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $CspTest @args 2>&1 | Out-String
    } finally {
        $ErrorActionPreference = $prev
    }
    return $out
}

function Check {
    param([string]$Name, [bool]$Condition, [string]$Details = "")
    if ($Condition) {
        $script:passed++
        Write-Host ("PASS  " + $Name) -ForegroundColor Green
    } else {
        $script:failed++
        Write-Host ("FAIL  " + $Name + " " + $Details) -ForegroundColor Red
    }
}

function Verify-Cert {
    param([string]$Name, [string]$Cert, [string]$Issuer = "")
    if ($Issuer) {
        $out = Run-Csp -rc -cert $Cert -issuer $Issuer
    } else {
        $out = Run-Csp -rc -cert $Cert
    }
    Check $Name ($out -match "Signature was VERIFIED")
}

function Verify-Cms {
    param([string]$Name, [string]$CmsFile, [string]$DataFile = "", [switch]$Detached)
    if ($Detached) {
        $out = Run-Csp -sfsign -verify -in $DataFile -signature $CmsFile -detached
        Check $Name ($out -match "Detached Signature was verified OK")
    } else {
        $out = Run-Csp -sfsign -verify -in $CmsFile
        Check $Name ($out -match "Signature was verified OK")
    }
}

Push-Location $work
try {
    # ---- test data ---------------------------------------------------------
    [IO.File]::WriteAllText((Join-Path $work "message.txt"), "Hello, GOST! gostcp interoperability test document.", [Text.Encoding]::UTF8)

    Run-Gost keygen -o key256.pem --force
    Run-Gost keygen --512 -o key512.pem --force
    Run-Gost cert self-signed --key key256.pem --dn "CN=gostcp test 256, O=gostcp, C=RU" --der -o cert256.der --force
    Run-Gost cert self-signed --key key512.pem --dn "CN=gostcp test 512, O=gostcp, C=RU" --der -o cert512.der --force
    Run-Gost cert self-signed --key key256.pem --dn "CN=gostcp test CA, O=gostcp, C=RU" --ca --der -o ca.der --force
    Run-Gost cert issue --ca-cert ca.der --ca-key key256.pem --subject-key key256.pem --dn "CN=gostcp leaf, O=gostcp, C=RU" --der -o leaf.der --force
    Run-Gost cert csr --key key256.pem --dn "CN=gostcp csr, O=gostcp, C=RU" --der -o req256.der --force

    Run-Gost cms sign message.txt --key key256.pem --cert cert256.der -o sig256-attached.p7s --force
    Run-Gost cms sign message.txt --key key256.pem --cert cert256.der -o sig256-detached.p7s --detached --force
    Run-Gost cms sign message.txt --key key256.pem --cert cert256.der -o sig256-strict.p7s --cades-strict --force
    Run-Gost cms sign message.txt --key key512.pem --cert cert512.der -o sig512-attached.p7s --force
    Run-Gost cms sign message.txt --key key512.pem --cert cert512.der -o sig512-detached.p7s --detached --force
    Run-Gost cms sign message.txt --key key256.pem --cert leaf.der -o sig-leaf.p7s --force
    Run-Gost cms sign message.txt --key key256.pem --cert cert256.der -o sig256-noattrs.p7s --no-attrs --force

    Write-Host "`n--- CryptoPro verifies gostcp certificates and CSR ---"
    Verify-Cert "cert 256-bit self-signed (-rc)" "cert256.der"
    Verify-Cert "cert 512-bit self-signed (-rc)" "cert512.der"
    Verify-Cert "cert CA 256-bit self-signed (-rc)" "ca.der"
    Verify-Cert "leaf certificate issued by CA (-rc -issuer)" "leaf.der" "ca.der"
    $out = Run-Csp -rc -req req256.der
    Check "PKCS#10 request signature (-rc -req)" ($out -match "Signature was VERIFIED")

    Write-Host "`n--- CryptoPro verifies gostcp CMS signatures ---"
    Verify-Cms "CMS attached, 256-bit, CAdES-BES" "sig256-attached.p7s"
    Verify-Cms "CMS detached, 256-bit, CAdES-BES" "sig256-detached.p7s" "message.txt" -Detached
    Verify-Cms "CMS attached, 256-bit, signingCertificateV2+issuerSerial" "sig256-strict.p7s"
    Verify-Cms "CMS attached, 512-bit, CAdES-BES" "sig512-attached.p7s"
    Verify-Cms "CMS detached, 512-bit, CAdES-BES" "sig512-detached.p7s" "message.txt" -Detached
    Verify-Cms "CMS attached, signer certificate issued by CA" "sig-leaf.p7s"
    Verify-Cms "CMS attached, 256-bit, plain PKCS#7 (no signedAttrs)" "sig256-noattrs.p7s"

    Write-Host "`n--- Streebog hashes match CryptoPro ---"
    $ours256 = (& $exe hash message.txt | Out-String).Trim()
    $ours512 = (& $exe hash --512 message.txt | Out-String).Trim()

    $h256File = Join-Path $work "csp-hash256.bin"
    Run-Csp -hash -alg GOST12_256 -in message.txt -out $h256File | Out-Null
    $b = [IO.File]::ReadAllBytes($h256File)
    $csp256 = (($b[($b.Length - 32)..($b.Length - 1)] | ForEach-Object { $_.ToString("x2") }) -join "")
    Check "Streebog-256 hash equals CryptoPro (-hash GOST12_256)" ($ours256 -eq $csp256)

    $h512File = Join-Path $work "csp-hash512.bin"
    Run-Csp -hash -alg GOST12_512 -in message.txt -out $h512File | Out-Null
    $b = [IO.File]::ReadAllBytes($h512File)
    $csp512 = (($b[($b.Length - 64)..($b.Length - 1)] | ForEach-Object { $_.ToString("x2") }) -join "")
    Check "Streebog-512 hash equals CryptoPro (-hash GOST12_512)" ($ours512 -eq $csp512)

    Write-Host "`n--- gostcp verifies its own outputs ---"
    & $exe cms verify sig-leaf.p7s --ca ca.der --quiet | Out-Null
    Check "gostcp verify attached with CA chain" ($LASTEXITCODE -eq 0)
    & $exe cms verify sig256-detached.p7s --detached message.txt --quiet | Out-Null
    Check "gostcp verify detached" ($LASTEXITCODE -eq 0)
    & $exe cert verify --cert leaf.der --issuer ca.der | Out-Null
    Check "gostcp cert verify leaf by CA" ($LASTEXITCODE -eq 0)
}
finally {
    Pop-Location
}

Write-Host ""
Write-Host ("Result: {0} passed, {1} failed" -f $script:passed, $script:failed)
if ($script:failed -gt 0) { exit 1 }
Write-Host "All interoperability checks passed." -ForegroundColor Green
