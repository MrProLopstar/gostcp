#requires -Version 5.1
<#
.SYNOPSIS
    Cross-checks gostcp against an installed CryptoPro CSP.

.DESCRIPTION
    Generates keys, certificates, a CSR and CMS signatures with gostcp, then asks
    CryptoPro CSP (csptest.exe) to verify them. Also compares Streebog hashes.

    Only file-based, non-interactive csptest modes are used by default:
        -rc -cert / -issuer / -req
        -sfsign -verify
        -hash -alg GOST12_256 / GOST12_512
    No containers are created, no UI dialogs are opened, no user keys are touched.

    With -TestCryptoProEncrypt the script additionally lets CryptoPro encrypt a
    file to gostcp's test certificates (-sfenc -encrypt) and decrypts the result
    with gostcp. For that, the public test certificates are temporarily imported
    into Cert:\CurrentUser\My and removed again in a finally block.

.PARAMETER CspTest
    Path to csptest.exe (default: CryptoPro CSP standard install path).

.PARAMETER Configuration
    Cargo build profile: debug or release (default: release).

.PARAMETER TestCryptoProEncrypt
    Opt-in: run the CryptoPro-encrypts / gostcp-decrypts check (temporarily adds
    public test certificates to the CurrentUser\My certificate store).

.EXAMPLE
    pwsh -File scripts/interop-cryptopro.ps1

.EXAMPLE
    pwsh -File scripts/interop-cryptopro.ps1 -TestCryptoProEncrypt
#>
param(
    [string]$CspTest = "C:\Program Files\Crypto Pro\CSP\csptest.exe",
    [string]$Configuration = "release",
    [switch]$TestCryptoProEncrypt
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

# Run gostcp and return its exit code (stderr is suppressed; no exception on failure).
function Get-GostExitCode {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $exe @args 2>&1 | Out-Null
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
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

    # Alternative curves: TC26 256-bit paramSetA (Edwards form), 512-bit paramSetB/C
    Run-Gost keygen --curve 256ed -o key256ed.pem --force
    Run-Gost keygen --curve 512b -o key512b.pem --force
    Run-Gost keygen --curve 512c -o key512c.pem --force
    Run-Gost cert self-signed --key key256ed.pem --dn "CN=gostcp 256ed, O=gostcp, C=RU" --der -o cert256ed.der --force
    Run-Gost cert self-signed --key key512b.pem --dn "CN=gostcp 512b, O=gostcp, C=RU" --der -o cert512b.der --force
    Run-Gost cert self-signed --key key512c.pem --dn "CN=gostcp 512c, O=gostcp, C=RU" --der -o cert512c.der --force
    Run-Gost cms sign message.txt --key key256ed.pem --cert cert256ed.der -o sig256ed.p7s --force
    Run-Gost cms sign message.txt --key key512b.pem --cert cert512b.der -o sig512b.p7s --force
    Run-Gost cms sign message.txt --key key512c.pem --cert cert512c.der -o sig512c.p7s --force

    # Legacy GOST R 34.10-2001 key (CryptoPro-A curve, GOST R 34.11-94 digest)
    Run-Gost keygen --curve 256a2001 -o key2001.pem --force
    Run-Gost cert self-signed --key key2001.pem --dn "CN=gostcp 2001, O=gostcp, C=RU" --der -o cert2001.der --force
    Run-Gost cms sign message.txt --key key2001.pem --cert cert2001.der -o sig2001.p7s --force

    # Remaining 256-bit parameter sets: TC26 paramSetB/C/D and legacy 2001 paramSetB/C
    Run-Gost keygen --curve 256b -o key256b.pem --force
    Run-Gost cert self-signed --key key256b.pem --dn "CN=gostcp 256b, O=gostcp, C=RU" --der -o cert256b.der --force
    Run-Gost cms sign message.txt --key key256b.pem --cert cert256b.der -o sig256b.p7s --force
    Run-Gost keygen --curve 256c -o key256c.pem --force
    Run-Gost cert self-signed --key key256c.pem --dn "CN=gostcp 256c, O=gostcp, C=RU" --der -o cert256c.der --force
    Run-Gost cms sign message.txt --key key256c.pem --cert cert256c.der -o sig256c.p7s --force
    Run-Gost keygen --curve 256d -o key256d.pem --force
    Run-Gost cert self-signed --key key256d.pem --dn "CN=gostcp 256d, O=gostcp, C=RU" --der -o cert256d.der --force
    Run-Gost cms sign message.txt --key key256d.pem --cert cert256d.der -o sig256d.p7s --force
    Run-Gost keygen --curve 256b2001 -o key256b2001.pem --force
    Run-Gost cert self-signed --key key256b2001.pem --dn "CN=gostcp 256b2001, O=gostcp, C=RU" --der -o cert256b2001.der --force
    Run-Gost cms sign message.txt --key key256b2001.pem --cert cert256b2001.der -o sig256b2001.p7s --force
    Run-Gost keygen --curve 256c2001 -o key256c2001.pem --force
    Run-Gost cert self-signed --key key256c2001.pem --dn "CN=gostcp 256c2001, O=gostcp, C=RU" --der -o cert256c2001.der --force
    Run-Gost cms sign message.txt --key key256c2001.pem --cert cert256c2001.der -o sig256c2001.p7s --force

    Write-Host "`n--- CryptoPro verifies gostcp certificates and CSR ---"
    Verify-Cert "cert 256-bit self-signed (-rc)" "cert256.der"
    Verify-Cert "cert 512-bit self-signed (-rc)" "cert512.der"
    Verify-Cert "cert CA 256-bit self-signed (-rc)" "ca.der"
    Verify-Cert "leaf certificate issued by CA (-rc -issuer)" "leaf.der" "ca.der"
    Verify-Cert "cert 256-bit TC26 paramSetA (Edwards form)" "cert256ed.der"
    Verify-Cert "cert 512-bit paramSetB" "cert512b.der"
    Verify-Cert "cert 512-bit paramSetC" "cert512c.der"
    Verify-Cert "cert 256-bit GOST R 34.10-2001 (legacy)" "cert2001.der"
    Verify-Cert "cert 256-bit TC26 paramSetB" "cert256b.der"
    Verify-Cert "cert 256-bit TC26 paramSetC" "cert256c.der"
    Verify-Cert "cert 256-bit TC26 paramSetD" "cert256d.der"
    Verify-Cert "cert 256-bit GOST R 34.10-2001 paramSetB" "cert256b2001.der"
    Verify-Cert "cert 256-bit GOST R 34.10-2001 paramSetC" "cert256c2001.der"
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
    Verify-Cms "CMS attached, 256-bit TC26 paramSetA (Edwards form)" "sig256ed.p7s"
    Verify-Cms "CMS attached, 512-bit paramSetB" "sig512b.p7s"
    Verify-Cms "CMS attached, 512-bit paramSetC" "sig512c.p7s"
    Verify-Cms "CMS attached, 256-bit GOST R 34.10-2001 + GOST R 34.11-94" "sig2001.p7s"
    Verify-Cms "CMS attached, 256-bit TC26 paramSetB" "sig256b.p7s"
    Verify-Cms "CMS attached, 256-bit TC26 paramSetC" "sig256c.p7s"
    Verify-Cms "CMS attached, 256-bit TC26 paramSetD" "sig256d.p7s"
    Verify-Cms "CMS attached, 256-bit 2001 paramSetB" "sig256b2001.p7s"
    Verify-Cms "CMS attached, 256-bit 2001 paramSetC" "sig256c2001.p7s"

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

    Write-Host "`n--- gostcp CMS EnvelopedData roundtrip ---"
    Run-Gost cms encrypt message.txt --recipient cert256.der -o enc-256.p7m --force
    & $exe cms decrypt enc-256.p7m --key key256.pem -o enc-256.dec --force | Out-Null
    Check "gostcp encrypt -> gostcp decrypt (256-bit)" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash enc-256.dec).Hash))

    Run-Gost cms encrypt message.txt --recipient cert256.der --recipient cert512.der -o enc-multi.p7m --force
    & $exe cms decrypt enc-multi.p7m --key key256.pem -o enc-multi-256.dec --force | Out-Null
    Check "multi-recipient envelope decrypts with recipient 1 (256-bit)" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash enc-multi-256.dec).Hash))
    & $exe cms decrypt enc-multi.p7m --key key512.pem -o enc-multi-512.dec --force | Out-Null
    Check "multi-recipient envelope decrypts with recipient 2 (512-bit)" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash enc-multi-512.dec).Hash))

    Write-Host "`n--- TC26 CMS profile (kexp15 + CTR-ACPKM-OMAC) ---"
    Run-Gost cms encrypt message.txt --recipient cert256.der --tc26 kuznyechik -o tc26-kuz.p7m --force
    & $exe cms decrypt tc26-kuz.p7m --key key256.pem -o tc26-kuz.dec --force | Out-Null
    Check "TC26 CMS kuznyechik-kexp15 encrypt -> decrypt" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash tc26-kuz.dec).Hash))
    Run-Gost cms encrypt message.txt --recipient cert256ed.der --tc26 magma -o tc26-mag.p7m --force
    & $exe cms decrypt tc26-mag.p7m --key key256ed.pem -o tc26-mag.dec --force | Out-Null
    Check "TC26 CMS magma-kexp15 encrypt -> decrypt (256ed Edwards)" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash tc26-mag.dec).Hash))
    Run-Gost cms encrypt message.txt --recipient cert256.der --recipient cert512.der --tc26 magma -o tc26-multi.p7m --force
    & $exe cms decrypt tc26-multi.p7m --key key512.pem -o tc26-multi.dec --force | Out-Null
    Check "TC26 CMS multi-recipient decrypts with recipient 2 (512-bit)" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash tc26-multi.dec).Hash))
    $badBytes = [IO.File]::ReadAllBytes((Join-Path $work "tc26-kuz.p7m"))
    $badBytes[$badBytes.Length - 1] = $badBytes[$badBytes.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $work "tc26-bad.p7m"), $badBytes)
    Check "TC26 CMS rejects tampered MAC tag" ((Get-GostExitCode cms decrypt tc26-bad.p7m --key key256.pem -o tc26-bad.dec --force) -ne 0)
    Run-Gost cms encrypt message.txt --recipient cert256.der --tc26 kuznyechik --tc26-kari -o tc26-kari.p7m --force
    & $exe cms decrypt tc26-kari.p7m --key key256.pem -o tc26-kari.dec --force | Out-Null
    Check "TC26 CMS KeyAgreeRecipientInfo (kuznyechik-kexp15) encrypt -> decrypt" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash tc26-kari.dec).Hash))
    Run-Gost cms encrypt message.txt --recipient cert256.der --recipient cert512.der --tc26 magma --tc26-kari -o tc26-kari-multi.p7m --force
    & $exe cms decrypt tc26-kari-multi.p7m --key key512.pem -o tc26-kari-multi.dec --force | Out-Null
    Check "TC26 CMS KARI multi-recipient decrypts with recipient 2 (512-bit)" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash tc26-kari-multi.dec).Hash))

    Write-Host "`n--- CMS DigestedData ---"
    Run-Gost cms digest message.txt --alg streebog512 -o message.p7d --force
    & $exe cms digest-verify message.p7d | Out-Null
    Check "cms digest (Streebog-512) -> cms digest-verify" ($LASTEXITCODE -eq 0)
    Run-Gost cms digest message.txt --detached -o message-det.p7d --force
    & $exe cms digest-verify message-det.p7d --detached message.txt | Out-Null
    Check "detached cms digest-verify with content file" ($LASTEXITCODE -eq 0)
    $ddBytes = [IO.File]::ReadAllBytes((Join-Path $work "message.p7d"))
    $ddBytes[$ddBytes.Length - 1] = $ddBytes[$ddBytes.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $work "message-bad.p7d"), $ddBytes)
    Check "cms digest-verify rejects tampered digest" ((Get-GostExitCode cms digest-verify message-bad.p7d) -ne 0)

    if ($TestCryptoProEncrypt) {
        Write-Host "`n--- CryptoPro encrypts to gostcp certificates; gostcp decrypts ---"
        foreach ($case in @(
            @{ Name = "256-bit (CryptoPro-A)"; Cert = "cert256.der"; Key = "key256.pem"; Tag = "cp-enc-256a" },
            @{ Name = "512-bit (paramSetA)"; Cert = "cert512.der"; Key = "key512.pem"; Tag = "cp-enc-512a" },
            @{ Name = "256-bit TC26 paramSetA (Edwards form)"; Cert = "cert256ed.der"; Key = "key256ed.pem"; Tag = "cp-enc-256ed" },
            @{ Name = "512-bit paramSetB"; Cert = "cert512b.der"; Key = "key512b.pem"; Tag = "cp-enc-512b" },
            @{ Name = "512-bit paramSetC (Edwards form)"; Cert = "cert512c.der"; Key = "key512c.pem"; Tag = "cp-enc-512c" },
            @{ Name = "256-bit GOST R 34.10-2001 (legacy)"; Cert = "cert2001.der"; Key = "key2001.pem"; Tag = "cp-enc-2001" },
            @{ Name = "256-bit TC26 paramSetB"; Cert = "cert256b.der"; Key = "key256b.pem"; Tag = "cp-enc-256b" },
            @{ Name = "256-bit TC26 paramSetC"; Cert = "cert256c.der"; Key = "key256c.pem"; Tag = "cp-enc-256c" },
            @{ Name = "256-bit TC26 paramSetD"; Cert = "cert256d.der"; Key = "key256d.pem"; Tag = "cp-enc-256d" },
            @{ Name = "256-bit 2001 paramSetB"; Cert = "cert256b2001.der"; Key = "key256b2001.pem"; Tag = "cp-enc-256b2001" },
            @{ Name = "256-bit 2001 paramSetC"; Cert = "cert256c2001.der"; Key = "key256c2001.pem"; Tag = "cp-enc-256c2001" }
        )) {
            $tag = $case.Tag
            $imported = Import-Certificate -FilePath (Join-Path $work $case.Cert) -CertStoreLocation "Cert:\CurrentUser\My"
            try {
                $out = Run-Csp -sfenc -encrypt -in message.txt -out "$tag.p7m" -cert $imported.Thumbprint
                Check ("CryptoPro encrypted for gostcp " + $case.Name + " (-sfenc)") ($out -match "File has been encrypted")
            } finally {
                Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $imported.Thumbprint) -ErrorAction SilentlyContinue
            }
            & $exe cms decrypt "$tag.p7m" --key $case.Key -o "$tag.dec" --force | Out-Null
            Check ("gostcp decrypts CryptoPro EnvelopedData " + $case.Name) `
                (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash "$tag.dec").Hash))
        }
    } else {
        Write-Host "`n(skipped CryptoPro encrypt -> gostcp decrypt; enable with -TestCryptoProEncrypt)"
    }

    Write-Host "`n--- Password-protected keys and PFX ---"
    Run-Gost keygen --password "test-pass" --iterations 1000 -o key-enc.pem --force
    & $exe pubkey key-enc.pem --password "test-pass" | Out-Null
    Check "encrypted PKCS#8 key opens with correct password" ($LASTEXITCODE -eq 0)
    Check "encrypted PKCS#8 key is rejected without a password" ((Get-GostExitCode pubkey key-enc.pem) -ne 0)
    Check "encrypted PKCS#8 key is rejected with a wrong password" ((Get-GostExitCode pubkey key-enc.pem --password "wrong-pass") -ne 0)

    Run-Gost cert self-signed --key key-enc.pem --password "test-pass" --dn "CN=gostcp enc key, O=gostcp, C=RU" -o cert-enc.pem --force
    Run-Gost cms sign message.txt --key key-enc.pem --password "test-pass" --cert cert-enc.pem -o sig-enc.p7s --force
    & $exe cms verify sig-enc.p7s --quiet | Out-Null
    Check "CMS sign with password-protected key and verify" ($LASTEXITCODE -eq 0)

    Run-Gost pfx export --key key-enc.pem --password "test-pass" --cert cert-enc.pem -o test.pfx --iterations 1000 --force
    & $exe pfx info test.pfx --password "test-pass" | Out-Null
    Check "PFX export -> pfx info" ($LASTEXITCODE -eq 0)
    Check "PFX with wrong password is rejected (MAC)" ((Get-GostExitCode pfx info test.pfx --password "wrong-pass") -ne 0)
    Run-Gost pfx extract test.pfx --password "test-pass" --key-out pfx-key.pem --cert-out pfx-cert.pem --force
    Check "PFX extract produces key and certificate" ((Test-Path pfx-key.pem) -and (Test-Path pfx-cert.pem))
    Run-Gost cms sign message.txt --key pfx-key.pem --cert pfx-cert.pem -o sig-pfx.p7s --force
    & $exe cms verify sig-pfx.p7s --quiet | Out-Null
    Check "CMS sign with key extracted from PFX and verify" ($LASTEXITCODE -eq 0)

    Run-Gost pfx export --key key-enc.pem --password "test-pass" --cert cert-enc.pem -o test-enc-certs.pfx --iterations 1000 --encrypt-certs --force
    & $exe pfx info test-enc-certs.pfx --password "test-pass" | Out-Null
    Check "PFX with encrypted cert bag (EncryptedData/PBES2)" ($LASTEXITCODE -eq 0)

    Run-Gost key protect key256.pem --password "prot-pass" --iterations 1000 -o key-prot.pem --force
    & $exe pubkey key-prot.pem --password "prot-pass" | Out-Null
    Check "key protect -> encrypted key opens with password" ($LASTEXITCODE -eq 0)
    Run-Gost key unprotect key-prot.pem --password "prot-pass" -o key-unprot.pem --force
    $p1 = (& $exe pubkey key256.pem | Out-String)
    $p2 = (& $exe pubkey key-unprot.pem | Out-String)
    Check "key unprotect restores the same public key" ($p1 -eq $p2)

    Write-Host "`n--- CMS verify: intermediate CA chain and content output ---"
    Run-Gost keygen -o root.key --force
    Run-Gost cert self-signed --key root.key --dn "CN=gostcp test Root CA, O=gostcp, C=RU" --ca -o root.pem --force
    Run-Gost keygen -o inter.key --force
    Run-Gost cert issue --ca-cert root.pem --ca-key root.key --subject-key inter.key --dn "CN=gostcp test Intermediate CA, O=gostcp, C=RU" --ca -o inter.pem --force
    Run-Gost keygen -o leaf2.key --force
    Run-Gost cert issue --ca-cert inter.pem --ca-key inter.key --subject-key leaf2.key --dn "CN=gostcp test Leaf 2, O=gostcp, C=RU" -o leaf2.pem --force
    Run-Gost cms sign message.txt --key leaf2.key --cert leaf2.pem -o sig-leaf2.p7s --force
    & $exe cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --quiet | Out-Null
    Check "CMS verify with root CA + intermediate CA via --cert" ($LASTEXITCODE -eq 0)
    Check "CMS verify fails without the intermediate" ((Get-GostExitCode cms verify sig-leaf2.p7s --ca root.pem --quiet) -ne 0)
    & $exe cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --content-out content-out.txt --quiet | Out-Null
    Check "CMS verify --content-out extracts the signed content" `
        (($LASTEXITCODE -eq 0) -and ((Get-FileHash message.txt).Hash -eq (Get-FileHash content-out.txt).Hash))

    Write-Host "`n--- CRL: issue, verify, revocation checks ---"
    Run-Gost crl issue --ca-cert root.pem --ca-key root.key --crl-number 1 -o root-empty.crl --force
    Run-Gost crl issue --ca-cert inter.pem --ca-key inter.key --crl-number 1 -o inter-empty.crl --force
    & $exe crl verify --crl inter-empty.crl --issuer inter.pem | Out-Null
    Check "crl issue -> crl verify with issuer certificate" ($LASTEXITCODE -eq 0)
    & $exe cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --crl inter-empty.crl --quiet | Out-Null
    Check "cms verify with CRL: signer not revoked" ($LASTEXITCODE -eq 0)
    $leaf2serial = ((& $exe cert info leaf2.pem | Select-String "^Serial") -replace '^Serial\s*:\s*', '').Trim()
    Run-Gost crl issue --ca-cert inter.pem --ca-key inter.key --revoke $leaf2serial --crl-number 2 -o inter-revoked.crl --force
    Check "cms verify rejects revoked signer (CRL)" ((Get-GostExitCode cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --crl inter-revoked.crl --quiet) -ne 0)
    Check "cert verify --crl rejects revoked certificate" ((Get-GostExitCode cert verify --cert leaf2.pem --issuer inter.pem --crl inter-revoked.crl) -ne 0)
    Check "cms verify rejects a CRL from a different issuer" ((Get-GostExitCode cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --crl root-empty.crl --quiet) -ne 0)

    Write-Host "`n--- OCSP: request, issue, verify, delegated responder ---"
    $interSerial = ((& $exe cert info inter.pem | Select-String "^Serial") -replace '^Serial\s*:\s*', '').Trim()
    Run-Gost ocsp request --issuer root.pem --serial $interSerial -o ocsp-req.der --force
    & $exe ocsp info ocsp-req.der | Out-Null
    Check "ocsp request -> ocsp info" ($LASTEXITCODE -eq 0)
    Run-Gost ocsp issue --issuer-cert root.pem --issuer-key root.key --serial $interSerial --status good --days 1 -o ocsp-good.der --force
    & $exe ocsp verify --response ocsp-good.der --issuer root.pem --serial $interSerial | Out-Null
    Check "ocsp issue (good) -> ocsp verify --issuer --serial" ($LASTEXITCODE -eq 0)
    & $exe cert verify --cert inter.pem --issuer root.pem --ocsp ocsp-good.der | Out-Null
    Check "cert verify --ocsp accepts good certificate" ($LASTEXITCODE -eq 0)
    Run-Gost ocsp issue --issuer-cert root.pem --issuer-key root.key --serial $interSerial --status revoked --revocation-reason 1 -o ocsp-revoked.der --force
    Check "cert verify --ocsp rejects revoked certificate" ((Get-GostExitCode cert verify --cert inter.pem --issuer root.pem --ocsp ocsp-revoked.der) -ne 0)
    Check "ocsp verify rejects response signed by another CA" ((Get-GostExitCode ocsp verify --response ocsp-good.der --issuer inter.pem --serial $interSerial) -ne 0)
    Run-Gost keygen -o ocsp-resp.key --force
    Run-Gost cert issue --ca-cert root.pem --ca-key root.key --subject-key ocsp-resp.key --dn "CN=OCSP Responder, O=gostcp, C=RU" --eku ocspsigning -o ocsp-resp.pem --force
    Run-Gost ocsp issue --issuer-cert root.pem --issuer-key root.key --responder-cert ocsp-resp.pem --responder-key ocsp-resp.key --serial $interSerial --status good -o ocsp-delegated.der --force
    & $exe ocsp verify --response ocsp-delegated.der --issuer root.pem --serial $interSerial | Out-Null
    Check "delegated responder (OCSPSigning EKU, embedded cert) verifies" ($LASTEXITCODE -eq 0)
    Run-Gost keygen -o noeku.key --force
    Run-Gost cert issue --ca-cert root.pem --ca-key root.key --subject-key noeku.key --dn "CN=No EKU, O=gostcp, C=RU" -o noeku.pem --force
    Check "delegated responder without OCSPSigning EKU is rejected" ((Get-GostExitCode ocsp issue --issuer-cert root.pem --issuer-key root.key --responder-cert noeku.pem --responder-key noeku.key --serial $interSerial --status good -o ocsp-bad.der --force) -ne 0)
    Run-Gost ocsp issue --issuer-cert inter.pem --issuer-key inter.key --serial $leaf2serial --status good -o ocsp-leaf-good.der --force
    & $exe cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --ocsp ocsp-leaf-good.der --quiet | Out-Null
    Check "cms verify with OCSP: signer not revoked" ($LASTEXITCODE -eq 0)
    Run-Gost ocsp issue --issuer-cert inter.pem --issuer-key inter.key --serial $leaf2serial --status revoked --revocation-reason 1 -o ocsp-leaf-revoked.der --force
    Check "cms verify rejects revoked signer (OCSP)" ((Get-GostExitCode cms verify sig-leaf2.p7s --ca root.pem --cert inter.pem --ocsp ocsp-leaf-revoked.der --quiet) -ne 0)

    Write-Host "`n--- CAdES-X Long / LT validation values ---"
    Run-Gost cms add-validation sig-leaf2.p7s --cert inter.pem --cert root.pem --ocsp ocsp-leaf-good.der -o sig-leaf2-lt.p7s --force
    $ltOut = & $exe cms verify sig-leaf2-lt.p7s --ca root.pem
    Check "cms add-validation -> cms verify uses embedded cert chain and OCSP" (($LASTEXITCODE -eq 0) -and ($ltOut -match "embedded"))
    Check "cms add-validation adds complete certificate/revocation references" (($ltOut -join "`n") -match "refs: 2 cert, 3 rev")
    Verify-Cms "CMS with CAdES-X Long/LT validation values" "sig-leaf2-lt.p7s"
    Run-Gost cms add-validation sig-leaf2.p7s --cert inter.pem --cert root.pem --ocsp ocsp-leaf-revoked.der -o sig-leaf2-lt-revoked.p7s --force
    Check "cms verify rejects signer revoked by embedded OCSP" ((Get-GostExitCode cms verify sig-leaf2-lt-revoked.p7s --ca root.pem) -ne 0)
    Run-Gost cms add-validation sig-leaf2.p7s --cert inter.pem --crl inter-empty.crl --ocsp ocsp-leaf-good.der -o sig-leaf2-lt-crl.p7s --force
    Check "embedded CRL and OCSP validation passes" ((Get-GostExitCode cms verify sig-leaf2-lt-crl.p7s --ca root.pem) -eq 0)

    Write-Host "`n--- RFC 3161 TSP and CAdES-T ---"
    Run-Gost tsp request --file message.txt --cert-req -o tsp-req.tsq --force
    $tsqInfo = & $exe tsp info tsp-req.tsq
    Check "tsp request -> tsp info" (($LASTEXITCODE -eq 0) -and ($tsqInfo -match "Digest"))
    $tsqNonce = (($tsqInfo | Select-String "^Nonce\s*:\s*") -replace '^Nonce\s*:\s*', '').Trim()
    Run-Gost tsp issue --request tsp-req.tsq --tsa-cert root.pem --tsa-key root.key -o tsp-resp.tsr --force
    & $exe tsp verify --response tsp-resp.tsr --ca root.pem --file message.txt --nonce $tsqNonce | Out-Null
    Check "tsp issue -> tsp verify (imprint, nonce, trust chain)" ($LASTEXITCODE -eq 0)
    Check "tsp verify rejects wrong nonce" ((Get-GostExitCode tsp verify --response tsp-resp.tsr --ca root.pem --file message.txt --nonce 0102) -ne 0)
    Run-Gost cms sign message.txt --key key256.pem --cert cert256.der --tsa-cert root.pem --tsa-key root.key -o sig-cades-t.p7s --force
    $tVerify = & $exe cms verify sig-cades-t.p7s --ca cert256.der
    Check "cms sign --tsa-cert/--tsa-key produces verifiable CAdES-T" (($LASTEXITCODE -eq 0) -and ($tVerify -match "CAdES-T"))
    Verify-Cms "CMS attached, CAdES-T (signature timestamp)" "sig-cades-t.p7s"

    Write-Host "`n--- CAdES-X Type 1/2 and CAdES-A archive timestamps ---"
    Run-Gost cms add-validation sig-leaf2.p7s --cert inter.pem --cert root.pem --ocsp ocsp-leaf-good.der --cades-x-type1 --tsa-cert root.pem --tsa-key root.key -o sig-leaf2-x1.p7s --force
    $x1Out = & $exe cms verify sig-leaf2-x1.p7s --ca root.pem
    Check "cms add-validation --cades-x-type1 adds CAdES-X Type 1 timestamp" (($LASTEXITCODE -eq 0) -and (($x1Out -join "`n") -match "CAdES-X Type 1"))
    Verify-Cms "CMS with CAdES-X Type 1 (escTimeStamp)" "sig-leaf2-x1.p7s"
    Run-Gost cms add-validation sig-leaf2.p7s --cert inter.pem --cert root.pem --ocsp ocsp-leaf-good.der --cades-x-type2 --tsa-cert root.pem --tsa-key root.key -o sig-leaf2-x2.p7s --force
    $x2Out = & $exe cms verify sig-leaf2-x2.p7s --ca root.pem
    Check "cms add-validation --cades-x-type2 adds CAdES-X Type 2 timestamp" (($LASTEXITCODE -eq 0) -and (($x2Out -join "`n") -match "CAdES-X Type 2"))
    Verify-Cms "CMS with CAdES-X Type 2 (certCRLTimestamp)" "sig-leaf2-x2.p7s"
    Run-Gost cms add-validation sig-leaf2-x1.p7s --cades-x-type2 --cades-a --tsa-cert root.pem --tsa-key root.key -o sig-leaf2-x12a.p7s --force
    $xaOut = & $exe cms verify sig-leaf2-x12a.p7s --ca root.pem
    $xaText = $xaOut -join "`n"
    Check "CAdES-X Long Type 1+2 -> CAdES-A archive timestamp verifies" (($LASTEXITCODE -eq 0) -and ($xaText -match "CAdES-A") -and ($xaText -match "CAdES-X Type 1") -and ($xaText -match "CAdES-X Type 2"))
    Verify-Cms "CMS with CAdES-X Type 1/2 and CAdES-A" "sig-leaf2-x12a.p7s"
    Run-Gost cms add-validation sig-leaf2-x12a.p7s --cades-a --tsa-cert root.pem --tsa-key root.key -o sig-leaf2-a2.p7s --force
    $a2Out = & $exe cms verify sig-leaf2-a2.p7s --ca root.pem
    Check "second CAdES-A archive timestamp chains over the first" (($LASTEXITCODE -eq 0) -and (($a2Out -join "`n") -match "2 archive timestamp"))
    Run-Gost cms sign message.txt --key leaf2.key --cert leaf2.pem --detached -o sig-leaf2-det.p7s --force
    Run-Gost cms add-validation sig-leaf2-det.p7s --cert inter.pem --cert root.pem --ocsp ocsp-leaf-good.der --detached message.txt --cades-a --tsa-cert root.pem --tsa-key root.key -o sig-leaf2-det-a.p7s --force
    $detOut = & $exe cms verify sig-leaf2-det-a.p7s --ca root.pem --detached message.txt
    Check "detached signature with CAdES-A archive timestamp verifies with content" (($LASTEXITCODE -eq 0) -and (($detOut -join "`n") -match "CAdES-A"))
    Verify-Cms "CMS detached with CAdES-A archive timestamp" "sig-leaf2-det-a.p7s" "message.txt" -Detached
}
finally {
    Pop-Location
}

Write-Host ""
Write-Host ("Result: {0} passed, {1} failed" -f $script:passed, $script:failed)
if ($script:failed -gt 0) { exit 1 }
Write-Host "All interoperability checks passed." -ForegroundColor Green
