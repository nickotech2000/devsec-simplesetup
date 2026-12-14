#requires -Version 7.0
# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# GenerateDocumentSigningCertificate.ps1   7.10.4
#
# Issues ONE document-signing leaf certificate for signed PDF files (Adobe Acrobat / Reader) and signed Office files
# (Word, Excel, PowerPoint in Microsoft 365). It is NOT the evidence certificate (GenerateEvidenceCertificate.ps1: no
# extended key usage) and NOT a TLS, login, code-signing or time-stamp certificate.
#
#   * leaf certificate (CA:false), delivered as a PFX (private key + leaf + chain)
#   * OV valid at least 2 years, or EV valid at most 390 days
#   * RSA 3072 bits or more (default), or ECDSA P-256, P-384 or P-521; signed with SHA-256 or stronger
#   * key usage (critical): digitalSignature + nonRepudiation
#   * extended key usage: Document Signing (Microsoft Office 1.3.6.1.4.1.311.10.3.12) and Adobe PDF signing
#     (Adobe Authentic Documents Trust 1.2.840.113583.1.1.5) - nothing else
#   * a PDF signed with it shows "identity unknown" in a viewer that does not know the private root, but the viewer still
#     shows whether the file was changed after signing. Install the root where the file is read to get the green check.
#
# It issues from the Q1 (classic, non-FIPS, RSA) OV or EV intermediate of the PKI that pki_setup.ps1 made, chosen with -Pki
# (agantra = default, raksaka, ...). Output:  leafcerts\docsign\<name>\
#
# Run  .\GenerateDocumentSigningCertificate.ps1 -Help   (or --help)   for every parameter and examples.
# Manual: docs\GenerateDocumentSigningCertificate-MANUAL.txt   (HTML: html\GenerateDocumentSigningCertificate-MANUAL.html)   Version report: -Version
# Private PKI only: not for public trust.
# ============================================================

[CmdletBinding(PositionalBinding = $false)]
param(
    # ---- what ----
    [string]$Type = 'ov',
    [Alias('Name')][string]$CommonName = '',
    [string[]]$Email = @(),
    
    # ---- key, hash, validity ----
    [Alias('Algo')][string]$Algorithm = 'RSA',
    [int]$KeySize = 3072,
    [string]$Curve = '',
    [string]$Hash = '',
    [int]$Days = 0,

    # ---- which PKI ----
    [ArgumentCompleter({ param($cmd, $par, $word) Get-ChildItem -Path (Join-Path $PWD.Path '*_pki.cnf') -ErrorAction SilentlyContinue | ForEach-Object { ($_.BaseName -replace '_pki$', '') } | Where-Object { $_ -like "$word*" } })]
    [string]$Pki = '',
    [string]$PkiRoot = '',
    [int]$Release = 0,
    [switch]$NoCaRevocationInfo,

    # ---- subject (empty = profile cnf, then the issuing CA certificates) ----
    [string]$Organization = '',
    [Alias('OU')][string]$OrganizationalUnit = '',
    [string]$Locality = '',
    [string]$State = '',
    [string]$Country = '',
    [string]$Street = '',
    [string]$PostalCode = '',
    [string]$BusinessCategory = '',
    [string]$JurisdictionCountry = '',
    [string]$JurisdictionState = '',
    [string]$JurisdictionLocality = '',
    [string]$SerialNumber = '',
    [string]$ContactName = '',
    [string]$ContactEmail = '',
    [string]$ContactPhone = '',

    # ---- PFX and files ----
    [securestring]$PfxPassword,
    [string]$PfxPasswordEnv = '',
    [string]$PasswordFile = '',
    [switch]$IncludeRoot,
    [switch]$NoLegacyPfx,
    [switch]$NoKeyFile,
    [string]$OutputFolder = '',
    [string]$OpenSslPath = '',

    # ---- run ----
    [Alias('DryRun')][switch]$Plan,
    [switch]$Force,
    [switch]$Help,
    [switch]$Version,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ScriptVersion = '7.10.4'
$script:ScriptRoot = $PSScriptRoot
$script:Work = $null
$script:Neutral = $null
$script:SslExe = $null

$script:KeySizes = @(3072, 4096, 8192)
$script:Hashes = @('sha256', 'sha384', 'sha512')
$script:EvMaxDays = 390
$script:DocEku = [ordered]@{ MicrosoftDocumentSigning = '1.3.6.1.4.1.311.10.3.12'; AdobePdfSigning = '1.2.840.113583.1.1.5' }
$script:DocEkuText = ($script:DocEku.Values -join ',')
$script:MaxDays = 3650
$script:Curves = [ordered]@{
    'P-256' = @{ Openssl = 'P-256'; Text = 'prime256v1'; Bits = 256; DefaultHash = 'sha256' }
    'P-384' = @{ Openssl = 'P-384'; Text = 'secp384r1';  Bits = 384; DefaultHash = 'sha384' }
    'P-521' = @{ Openssl = 'P-521'; Text = 'secp521r1';  Bits = 521; DefaultHash = 'sha512' }
}
# The signature on a leaf is made by the key of the ISSUER (the Q1 intermediate, RSA), whatever the key of the leaf is.
$script:SigOid = @{ sha256 = '1.2.840.113549.1.1.11'; sha384 = '1.2.840.113549.1.1.12'; sha512 = '1.2.840.113549.1.1.13' }

# ============================================================
# OUTPUT
# ============================================================

function Write-Banner {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host "GenerateDocumentSigningCertificate.ps1  $($script:ScriptVersion)" -ForegroundColor Cyan
    Write-Host 'Document signing (PDF, Office 365) leaf certificate, OV or EV, RSA or ECDSA' -ForegroundColor Cyan
    Write-Host 'Author : Nicko Satria Utama' -ForegroundColor Cyan
    Write-Host 'Company: Agantra Inovatif OÜ (NextMantra)' -ForegroundColor Cyan
    Write-Host 'Email  : nicko@nextmantra.com' -ForegroundColor Cyan
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host ''
}

function Say {
    param([ValidateSet('INFO', 'OK', 'WARN', 'FAIL')][string]$Level, [string]$Message)
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'FAIL' { 'Red' } default { 'Gray' } }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
}

function Fail {
    param([Parameter(Mandatory)][string]$Message)
    throw [System.InvalidOperationException]::new($Message)
}

# ============================================================
# HELP
# ============================================================

function Show-ToolVersion {
    # -Version: who made the script, which version, and what the computer has (100 columns, like the other scripts)
    param([string]$ScriptName, [string]$Purpose, [bool]$NeedSevenZip)
    $rule = ('=' * 100); $dash = ('-' * 100)
    $row = { param([string]$Label, [string]$Value) ' ' + $Label.PadRight(15) + ': ' + $Value }
    $ssl = 'not found (give -OpenSslPath)'
    try { $s = Find-OpenSsl -Explicit $OpenSslPath -FromTools (Get-ToolSetting -Section 'openssl' -Key 'Path' -Default ''); $sslVer = ($s.Text -split '\(')[0].Trim(); $ssl = "$sslVer   at $($s.Exe)" } catch { }
    $lines = @($rule, " $ScriptName  -  VERSION", $rule)
    $lines += & $row 'Script' "$ScriptName $($script:ScriptVersion)"
    $lines += & $row 'What it does' $Purpose
    $lines += & $row 'Author' 'Nicko Satria Utama, Agantra Inovatif OU (NextMantra)  <nicko@nextmantra.com>'
    $lines += $dash
    $lines += & $row 'PowerShell' "$($PSVersionTable.PSVersion)  ($($PSVersionTable.PSEdition))"
    $lines += & $row 'Operating system' ([System.Runtime.InteropServices.RuntimeInformation]::OSDescription)
    $lines += & $row 'OpenSSL' $ssl
    if ($NeedSevenZip) {
        $sz = 'not found (give -SevenZipPath)'
        try { $sz = Find-SevenZip -Explicit $SevenZipPath } catch { }
        $lines += & $row '7-Zip' $sz
    }
    $profiles = @(Get-ProfileList | ForEach-Object { $_.Name })
    $lines += & $row 'PKI profiles' $(if ($profiles.Count) { $profiles -join ', ' } else { '(no *_pki.cnf next to the script)' })
    $lines += $rule
    Write-Host ($lines -join "`n")
}

function Show-DsHelp {
    $t = @'
WHAT IT DOES
  Issues ONE document-signing certificate from the Q1 (classic, non-FIPS) OV or EV intermediate of your PKI, as a PFX
  that signs PDF files (Adobe Acrobat / Reader) and Office files (Word, Excel, PowerPoint in Microsoft 365):
    * a leaf (CA:false); OV valid at least 2 years (default 2 years), EV valid at most 390 days (default 390)
    * RSA 3072 bits or more (default), or ECDSA P-256 / P-384 / P-521; signed with SHA-256 or stronger
    * key usage (critical): digitalSignature + nonRepudiation
    * extended key usage: Document Signing (Microsoft Office, 1.3.6.1.4.1.311.10.3.12) and Adobe PDF signing
      (1.2.840.113583.1.1.5). Nothing else: not TLS, not client login, not code signing, not time stamping.
    * the PFX holds the private key, the leaf and the chain (no root; -IncludeRoot adds it)
  Everything else is refused. Output:  leafcerts\docsign\<name>\      Private PKI only.
  This is NOT the evidence certificate (GenerateEvidenceCertificate.ps1 has no extended key usage at all).

WHAT A READER SEES
  A signed PDF shows "identity unknown" in a viewer that does not know the private root. The viewer still shows whether
  the file was changed after signing. To get the green check, install the root (ca\root.crt) on the reader's computer or
  add it to the trusted certificates of Acrobat (see <name>.trust.txt).

USAGE
  .\GenerateDocumentSigningCertificate.ps1 [-Type ov|ev] [-Algorithm RSA|ECDSA] [options]
  Nothing given = OV, RSA 3072, SHA-256, 2 years, PKI agantra.

WHAT TO ISSUE
  -Type ov|ev               OV (default) or EV: selects the Q1 OV or Q1 EV intermediate.
  -CommonName <text>        The signer shown in Acrobat and Office (CN). A person or a company, as it must read on a
                            signature. Default: "<Organization> Document Signing".
  -Email <mail,...>         Optional: e-mail address(es) in the SAN (Office shows the first one).

WHICH PKI (the root route)
  -Pki <profile>            agantra (default), raksaka, ...: the <profile>_pki.cnf next to the script.
  -Release <n>              Release of that PKI (default: the latest).
  -NoCaRevocationInfo       Use the NoCR family of that PKI.
  -PkiRoot <folder>         One PKI folder, nothing else.

KEY, HASH, VALIDITY
  -Algorithm RSA|ECDSA      Default RSA (works everywhere). ECDSA is refused only when it is not P-256/384/521.
                            ECDSA signatures are read by current Acrobat and Office 365; older readers need RSA.
  -KeySize 3072|4096|8192   RSA only. Default 3072. Smaller is rejected.
  -Curve P-256|P-384|P-521  ECDSA only. Default P-384. Other curves are rejected.
  -Hash sha256|sha384|sha512  Default: sha256 (RSA, P-256), sha384 (P-384), sha512 (P-521). Smaller is rejected.
                            The signature on the certificate is made by the RSA key of the issuing CA (RSA + this hash).
  -Days <n>                 OV: at least 2 years (730 or 731 days), default 2 years, at most 3650.
                            EV: 1 to 390 days, default 390.

SUBJECT (empty = the profile cnf [ subject_ov ] / [ subject_ev ], then the issuing CA certificates)
  -Organization -OrganizationalUnit (-OU) -Locality -State -Country -Street -PostalCode
  -ContactName -ContactEmail -ContactPhone
  EV also: -BusinessCategory -JurisdictionCountry -JurisdictionState -JurisdictionLocality -SerialNumber
  An address you start is not completed from the profile; with -Organization the profile's contact is not used.
  Put values with spaces in quotes:  -Organization 'PT Makan Murah Bersama'

PFX AND FILES
  -PfxPassword <securestring>   -PfxPasswordEnv <variable>   (asked when neither is given; an empty answer
                                makes a random password, shown once and not saved)
  -PasswordFile <path>          Also write the PFX password to this file (never by default).
  -NoLegacyPfx                  Make only the AES-256 PFX. Default: two PFX files with the same password:
                                <name>.pfx (AES-256, Windows 10 / Office 365 / current Acrobat) and
                                <name>-legacy.pfx (3DES / SHA-1, for an Acrobat or a system that cannot open the first).
  -IncludeRoot                  Put the root into the PFX too (default: no).
  -NoKeyFile                    Do not write the .key and .pk8 files (the key stays in the PFX only).
  -OutputFolder <folder>        Default: leafcerts (next to the script). Files go to <folder>\docsign\<name>\.
  -Force                        Replace a folder of the same name (otherwise -n2, -n3 ... is added).
  -OpenSslPath <path>           OpenSSL (4.x preferred, 3.0 or newer works).
  -Plan (-DryRun)               Check everything and show what would be made. No key, no certificate, no file.
  -Version                      The version of this script and what the computer has (PowerShell, OpenSSL).
  -Help, --help                 This help. The manual is docs\GenerateDocumentSigningCertificate-MANUAL.txt (HTML: html\GenerateDocumentSigningCertificate-MANUAL.html).

FILES  (name = docsign-<cn>-<ov|ev>-q1-<rsa3072 | p256 | p384 | p521>)
  PFX           <name>.pfx (AES-256)   <name>-legacy.pfx (3DES / SHA-1)   key + leaf + chain, no root
  certificate   <name>.crt (PEM)   <name>.cer (DER)   <name>.pub (public key, PEM)
  private key   <name>.key (PKCS#8, PEM)   <name>.pk8 (PKCS#8, DER)
  chain         <name>-chain.crt (intermediates)   <name>.pem (leaf + intermediates)
  FULL CHAIN    <name>-fullchain.crt / .pem (leaf + intermediates + root, PEM)   <name>-fullchain.p7b (PKCS#7)
  other         <name>.trust.txt (how Acrobat and Office trust the root, how to import the PFX)
                <name>.sha256 (SHA-256 of every file)   ca\root.crt  classic-root.crt  q1-root.crt  <issuer>.crt

EXAMPLES
  Check first, nothing is made:
    .\GenerateDocumentSigningCertificate.ps1 -Plan
  OV, RSA 3072, two years:
    .\GenerateDocumentSigningCertificate.ps1 -CommonName 'Budi Santoso' -Organization 'PT Makan Murah Bersama' -Country ID -Locality Surabaya -Email budi@makanmurah.co.id
  EV, 390 days, Raksaka PKI:
    .\GenerateDocumentSigningCertificate.ps1 -Pki raksaka -Type ev -JurisdictionCountry ID
  ECDSA P-384, only the AES-256 PFX, password from a variable:
    .\GenerateDocumentSigningCertificate.ps1 -Algorithm ECDSA -NoLegacyPfx -PfxPasswordEnv SIGNING_PFX_PASSWORD

EXIT CODE
  0 = done, 1 = failed (nothing is left behind except what the message names).
'@
    Write-Host ''
    Write-Host '============================================================'
    Write-Host " GenerateDocumentSigningCertificate.ps1  $($script:ScriptVersion)"
    Write-Host ' Document signing leaf certificate: OV or EV, RSA or ECDSA'
    Write-Host ' Author : Nicko Satria Utama'
    Write-Host ' Company: Agantra Inovatif OÜ (NextMantra)'
    Write-Host ' Email  : nicko@nextmantra.com'
    Write-Host '============================================================'
    Write-Host ''
    Write-Host $t
}

# ============================================================
# SHARED HELPERS (the same code as GenerateDatabaseCertificate.ps1 / the other leaf generators)
# ============================================================

function ConvertTo-Ascii {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $map = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($pair in @('Ü=U', 'ü=u', 'Ö=O', 'ö=o', 'Ä=A', 'ä=a', 'Õ=O', 'õ=o', 'Š=S', 'š=s', 'Ž=Z', 'ž=z', 'É=E', 'é=e', 'è=e', 'à=a', 'ç=c', 'ñ=n', 'ß=ss', 'Å=A', 'å=a', 'Ø=O', 'ø=o', 'Æ=AE', 'æ=ae')) {
        $kv = $pair.Split('=', 2); $map[$kv[0]] = $kv[1]
    }
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $Text.ToCharArray()) {
        $s = [string]$ch
        if ([int]$ch -lt 128) { [void]$sb.Append($s) } elseif ($map.ContainsKey($s)) { [void]$sb.Append($map[$s]) }
    }
    return $sb.ToString().Trim()
}

function ConvertTo-ConfValue {
    param([AllowNull()][string]$Value)
    if ($null -eq $Value) { return '' }
    $v = $Value -replace '\\', '\\'
    $v = $v -replace '\$', '\$'
    $v = $v -replace '#', '\#'
    $v = $v -replace '"', '\"'
    $v = $v -replace "'", "\'"
    return $v
}

function ConvertTo-ConfPath { param([string]$Path) return ($Path -replace '\\', '/') }

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    [System.IO.File]::WriteAllText($Path, $Content, [System.Text.UTF8Encoding]::new($false))
}

function Convert-RelPath {
    # the catalog stores relative folders with backslashes (classical\q1\ov); make them valid on this OS
    param([string]$Rel)
    return ($Rel -replace '[\\/]', [string][System.IO.Path]::DirectorySeparatorChar)
}

function Read-Ini {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail "Configuration file not found: $Path" }
    $ini = @{}
    $section = ''
    $ini[$section] = [System.Collections.Generic.List[object]]::new()
    foreach ($raw in [System.IO.File]::ReadAllLines($Path)) {
        $line = $raw.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith('#') -or $line.StartsWith(';')) { continue }
        if ($line -match '^\[\s*(?<n>[^\]]+?)\s*\]$') {
            $section = $Matches['n'].ToLowerInvariant()
            if (-not $ini.ContainsKey($section)) { $ini[$section] = [System.Collections.Generic.List[object]]::new() }
            continue
        }
        $eq = $line.IndexOf('=')
        if ($eq -lt 1) { continue }
        $key = $line.Substring(0, $eq).Trim()
        $val = ($line.Substring($eq + 1).Trim() -replace '\s+#.*$', '').Trim()
        if ($val.Length -ge 2 -and $val.StartsWith('"') -and $val.EndsWith('"')) { $val = $val.Substring(1, $val.Length - 2) }
        [void]$ini[$section].Add([pscustomobject]@{ Key = $key; Value = $val })
    }
    return $ini
}

function Get-IniEntries {
    param($Ini, [string]$Section)
    $s = $Section.ToLowerInvariant()
    if ($null -ne $Ini -and $Ini.ContainsKey($s)) { return @($Ini[$s]) }
    return @()
}

function Get-IniValue {
    param($Ini, [string]$Section, [string]$Key, [string]$Default = '')
    $found = $null
    foreach ($e in (Get-IniEntries -Ini $Ini -Section $Section)) { if ($e.Key -ieq $Key) { $found = $e.Value } }
    if ($null -eq $found -or $found -eq '') { return $Default }
    return [string]$found
}

function Get-IniList {
    param($Ini, [string]$Section)
    return @(Get-IniEntries -Ini $Ini -Section $Section | Where-Object { $_.Value -ne '' } | ForEach-Object { $_.Value })
}

function New-Secret {
    # random text without characters a shell or a config file would treat specially
    param([int]$Length = 24)
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
    $sb = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $Length; $i++) { [void]$sb.Append($alphabet[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($alphabet.Length)]) }
    return $sb.ToString()
}

function ConvertTo-PlainText {
    param([securestring]$Secure)
    $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Secure)
    try { return [System.Runtime.InteropServices.Marshal]::PtrToStringUni($ptr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr) }
}

function Set-PrivateFile {
    # owner-only rights on a file or folder that holds keys
    param([string]$Path)
    try {
        if ($IsWindows) {
            $item = Get-Item -LiteralPath $Path -Force
            $acl = Get-Acl -LiteralPath $Path
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $inherit = if ($item.PSIsContainer) { 'ContainerInherit,ObjectInherit' } else { 'None' }
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($me, 'FullControl', $inherit, 'None', 'Allow')
            $acl.AddAccessRule($rule)
            Set-Acl -LiteralPath $Path -AclObject $acl
        }
        else {
            $mode = if ((Get-Item -LiteralPath $Path -Force).PSIsContainer) { [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite -bor [System.IO.UnixFileMode]::UserExecute } else { [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite }
            [System.IO.File]::SetUnixFileMode($Path, $mode)
        }
    }
    catch { Say WARN "Could not restrict the rights of $Path : $($_.Exception.Message.Split("`n")[0])" }
}

function Remove-WorkFolder {
    # keys are overwritten once before the folder is removed
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return }
    try {
        foreach ($f in Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue) {
            if ($f.Extension -in '.key', '.pfx', '.pk8', '.pem', '.txt') {
                try { [System.IO.File]::WriteAllBytes($f.FullName, [byte[]]::new([int][Math]::Min($f.Length, 1MB))) } catch { }
            }
        }
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
    catch { }
}

function Get-OpenSslVersionOf {
    param([string]$Exe)
    try {
        $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
        [void]$psi.ArgumentList.Add('version')
        $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.Environment['OPENSSL_CONF'] = (Get-NeutralConf)
        $p = [System.Diagnostics.Process]::Start($psi)
        $text = $p.StandardOutput.ReadToEnd().Trim(); [void]$p.StandardError.ReadToEnd(); $p.WaitForExit()
        if ($p.ExitCode -ne 0) { return $null }
        if ($text -match '^(?<prod>OpenSSL|LibreSSL)\s+(?<maj>\d+)\.(?<min>\d+)(\.(?<pat>\d+))?') {
            return [pscustomobject]@{ Exe = $Exe; Product = $Matches['prod']; Major = [int]$Matches['maj']; Minor = [int]$Matches['min']; Patch = $(if ($Matches['pat']) { [int]$Matches['pat'] } else { 0 }); Text = $text }
        }
    }
    catch { }
    return $null
}

function Get-NeutralConf {
    # default provider only; a machine-wide OPENSSL_CONF must never reach this script
    if ($null -eq $script:Neutral) {
        $path = Join-Path ([System.IO.Path]::GetTempPath()) 'agantra-dbcert-neutral-openssl.cnf'
        Write-Utf8NoBom -Path $path -Content "# Neutral OpenSSL configuration: default provider only.`nopenssl_conf = openssl_init`n`n[ openssl_init ]`nproviders = provider_sect`n`n[ provider_sect ]`ndefault = default_sect`n`n[ default_sect ]`nactivate = 1`n"
        $script:Neutral = $path
    }
    return $script:Neutral
}

function Find-OpenSsl {
    param([string]$Explicit, [string]$FromTools)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        if (-not (Test-Path -LiteralPath $Explicit -PathType Leaf)) { Fail "-OpenSslPath was not found: $Explicit" }
        $v = Get-OpenSslVersionOf -Exe $Explicit
        if ($null -eq $v -or $v.Product -ne 'OpenSSL') { Fail "-OpenSslPath is not OpenSSL: $Explicit" }
        return $v
    }
    $cands = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($FromTools)) { [void]$cands.Add($FromTools) }
    foreach ($n in 'openssl', 'openssl.exe') { $c = Get-Command $n -ErrorAction SilentlyContinue -All; foreach ($x in @($c)) { if ($x.Source) { [void]$cands.Add($x.Source) } } }
    if ($IsWindows) {
        foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\Program Files', 'C:\Program Files (x86)')) {
            if ([string]::IsNullOrWhiteSpace($base) -or -not (Test-Path -LiteralPath $base)) { continue }
            foreach ($d in Get-ChildItem -LiteralPath $base -Directory -Filter 'FireDaemon OpenSSL*' -ErrorAction SilentlyContinue) { [void]$cands.Add((Join-Path $d.FullName 'bin\openssl.exe')) }
            foreach ($d in Get-ChildItem -LiteralPath $base -Directory -Filter 'OpenSSL*' -ErrorAction SilentlyContinue) { [void]$cands.Add((Join-Path $d.FullName 'bin\openssl.exe')) }
        }
    }
    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($c in ($cands | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $c -PathType Leaf) { $v = Get-OpenSslVersionOf -Exe $c; if ($null -ne $v -and $v.Product -eq 'OpenSSL' -and $v.Major -ge 3) { [void]$found.Add($v) } }
    }
    if ($found.Count -eq 0) { Fail "OpenSSL 3.0 or newer was not found. Install it (Install-DevEnvironment.ps1 installs FireDaemon OpenSSL) or give -OpenSslPath." }
    return ($found | Sort-Object -Property @{ Expression = 'Major'; Descending = $true }, @{ Expression = 'Minor'; Descending = $true }, @{ Expression = 'Patch'; Descending = $true } | Select-Object -First 1)
}

function Invoke-Ssl {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$Conf = '',
        [hashtable]$Env = @{},
        [switch]$AllowFailure
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new($script:SslExe)
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add([string]$a) }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    try { $loc = (Get-Location -PSProvider FileSystem).ProviderPath; if ($loc -and (Test-Path -LiteralPath $loc -PathType Container)) { $psi.WorkingDirectory = $loc } } catch { }
    $psi.Environment['OPENSSL_CONF'] = $(if ($Conf) { $Conf } else { (Get-NeutralConf) })
    foreach ($k in $Env.Keys) { $psi.Environment[$k] = [string]$Env[$k] }
    $p = [System.Diagnostics.Process]::new(); $p.StartInfo = $psi
    try {
        [void]$p.Start()
        $errTask = $p.StandardError.ReadToEndAsync()
        $out = $p.StandardOutput.ReadToEnd()
        $p.WaitForExit()
        $err = $errTask.GetAwaiter().GetResult()
        $code = $p.ExitCode
    }
    finally { $p.Dispose() }
    if ($code -ne 0 -and -not $AllowFailure) {
        $shown = @(); $hide = $false
        foreach ($a in $Arguments) { if ($hide) { $shown += '[REDACTED]'; $hide = $false; continue }; $shown += $a; if ($a -in '-passin', '-passout', '-pass') { $hide = $true } }
        $msg = "OpenSSL exited with code $code (openssl $($shown -join ' '))."
        if ($err.Trim()) { $msg += "`n$($err.Trim())" }
        Fail $msg
    }
    return [pscustomobject]@{ ExitCode = $code; StdOut = $out; StdErr = $err }
}

$script:ToolsIni = $null
function Get-ToolSetting {
    param([string]$Section, [string]$Key, [string]$Default = '')
    if ($null -eq $script:ToolsIni) {
        $p = Join-Path $script:ScriptRoot 'pki_tools.cnf'
        $script:ToolsIni = if (Test-Path -LiteralPath $p -PathType Leaf) { Read-Ini -Path $p } else { @{} }
    }
    return (Get-IniValue -Ini $script:ToolsIni -Section $Section -Key $Key -Default $Default)
}

function Get-ProfileList {
    $list = @()
    foreach ($f in Get-ChildItem -LiteralPath $script:ScriptRoot -File -Filter '*_pki.cnf' -ErrorAction SilentlyContinue) {
        $list += [pscustomobject]@{ Name = ($f.BaseName -replace '_pki$', '').ToLowerInvariant(); ConfigPath = $f.FullName }
    }
    return $list
}

function Get-ProfileToken { param([string]$Name) if ($Name -eq 'agantra') { return 'default' } return $Name }
function Get-ProfileFromToken { param([string]$Token) if ($Token -eq 'default') { return 'agantra' } return $Token }
function Resolve-Profile {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { $Name = Get-ToolSetting -Section 'general' -Key 'DefaultPki' -Default 'agantra' }
    $Name = $Name.Trim().ToLowerInvariant()
    $all = @(Get-ProfileList)
    $hit = @($all | Where-Object { $_.Name -eq $Name }) | Select-Object -First 1
    if ($null -eq $hit) {
        $known = if ($all.Count) { ($all | ForEach-Object { $_.Name }) -join ', ' } else { '(none)' }
        Fail "PKI profile '$Name' not found: there is no ${Name}_pki.cnf next to the script ($($script:ScriptRoot)). Known PKIs: $known."
    }
    return $hit
}

$script:FolderRegex = '^(?i)(?:pki-(?<tok>[a-z][a-z0-9]*)-(?<nocr>nocr-)?(?<rel>\d{2,})|(?<onocr>NoCR-)?R(?<orel>\d+))$'

function Get-PkiFolderDetails {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return $null }
    $name = Split-Path -Leaf ($Path.TrimEnd('\', '/'))
    $nocr = $false; $rel = 1; $profile = 'agantra'
    if ($name -match $script:FolderRegex) {
        if ($Matches['tok']) { $profile = Get-ProfileFromToken -Token $Matches['tok'].ToLowerInvariant(); $nocr = [bool]$Matches['nocr']; $rel = [int]$Matches['rel'] }
        else { $nocr = [bool]$Matches['onocr']; $rel = [int]$Matches['orel'] }
    }
    $mp = Join-Path $Path 'pki-manifest.json'
    if (-not (Test-Path -LiteralPath $mp -PathType Leaf) -and -not (Test-Path -LiteralPath (Join-Path (Join-Path $Path 'root') 'root.crt'))) { return $null }
    if (Test-Path -LiteralPath $mp -PathType Leaf) {
        try {
            $m = Get-Content -LiteralPath $mp -Raw | ConvertFrom-Json -AsHashtable
            if ($m.ContainsKey('release') -and [int]$m['release'] -gt 0) { $rel = [int]$m['release'] }
            if ($m.ContainsKey('noCaRevocationInfo')) { $nocr = [bool]$m['noCaRevocationInfo'] }
            if ($m.ContainsKey('profile') -and -not [string]::IsNullOrWhiteSpace([string]$m['profile'])) { $profile = ([string]$m['profile']).ToLowerInvariant() }
        }
        catch { }
    }
    return [pscustomobject]@{ Path = $Path; Name = $name; Profile = $profile; NoCr = $nocr; Release = $rel }
}

function Select-PkiFolder {
    param([string]$Profile, [string]$ExplicitRoot, [int]$Release, [bool]$NoCr)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitRoot)) {
        $p = if ([System.IO.Path]::IsPathRooted($ExplicitRoot)) { $ExplicitRoot } else { Join-Path (Get-Location).Path $ExplicitRoot }
        $d = Get-PkiFolderDetails -Path $p
        if ($null -eq $d) { Fail "-PkiRoot holds no PKI (no pki-manifest.json): $p" }
        return $d
    }
    $container = Join-Path $script:ScriptRoot (Get-ToolSetting -Section 'general' -Key 'PkiFolder' -Default 'pki')
    if (-not (Test-Path -LiteralPath $container -PathType Container)) { Fail "The PKI folder does not exist: $container. Build the PKI first with pki_setup.ps1." }
    $all = @()
    foreach ($d in Get-ChildItem -LiteralPath $container -Directory -ErrorAction SilentlyContinue) {
        if ($d.Name -match $script:FolderRegex) { $x = Get-PkiFolderDetails -Path $d.FullName; if ($null -ne $x) { $all += $x } }
    }
    $flat = Get-PkiFolderDetails -Path $container
    if ($null -ne $flat -and $all.Count -eq 0) { $all += $flat }
    $mine = @($all | Where-Object { $_.Profile -eq $Profile })
    if ($mine.Count -eq 0) { Fail "No PKI of the profile '$Profile' was found in $container. Build it with pki_setup.ps1 -Pki $Profile." }
    $family = @($mine | Where-Object { $_.NoCr -eq $NoCr })
    if ($family.Count -eq 0) {
        $family = $mine
        Say WARN "Only the $(if ($NoCr) { 'normal' } else { 'NoCR' }) family of '$Profile' exists: using it."
    }
    if ($Release -gt 0) {
        $hit = @($family | Where-Object { $_.Release -eq $Release }) | Select-Object -First 1
        if ($null -ne $hit) { return $hit }
        Say WARN "Release $Release of '$Profile' does not exist: the latest release is used."
    }
    return ($family | Sort-Object Release -Descending | Select-Object -First 1)
}

function Get-CaInfo {
    # path of the CA in the PKI folder, and its record in the manifest
    param([string]$Root, [string]$Id, [string]$RelDir, $Manifest)
    $dir = Join-Path $Root (Convert-RelPath $RelDir)
    $rec = $null
    foreach ($e in @($Manifest['certificateAuthorities'])) { if ([string]$e['id'] -eq $Id) { $rec = $e } }
    if ($null -eq $rec) { Fail "The manifest of the PKI has no entry for the CA '$Id'." }
    return [pscustomobject]@{
        Id = $Id; Dir = $dir
        Crt = Join-Path $dir "$Id.crt"; Key = Join-Path $dir "$Id.key"; Cnf = Join-Path $dir "$Id.cnf"
        Index = Join-Path $dir 'index.txt'; Serial = Join-Path $dir 'serial'
        Record = $rec
        Slug = $(if ($rec.ContainsKey('slug')) { [string]$rec['slug'] } else { '' })
        CommonName = $(if ($rec.ContainsKey('commonName')) { [string]$rec['commonName'] } else { $Id })
    }
}

function Get-CertSubject {
    # OID -> first value, from a certificate file (no OpenSSL output parsing)
    param([string]$Path)
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Path)
    try {
        $h = @{}
        foreach ($rdn in $cert.SubjectName.EnumerateRelativeDistinguishedNames($false)) {
            if ($rdn.HasMultipleElements) { continue }
            $oid = $rdn.GetSingleElementType().Value
            if (-not $h.ContainsKey($oid)) { $h[$oid] = [string]$rdn.GetSingleElementValue() }
        }
        return $h
    }
    finally { $cert.Dispose() }
}

function Resolve-PkiChain {
    param($Folder, [string]$Level)
    $manifestPath = Join-Path $Folder.Path 'pki-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail "No pki-manifest.json in $($Folder.Path)." }
    $m = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
    if (-not $m.ContainsKey('certificateAuthorities')) { Fail 'This PKI was made by an older generator (no certificateAuthorities in the manifest). Rebuild it with pki_setup.ps1.' }
    $lvl = $Level.ToLowerInvariant()
    $chain = [ordered]@{
        Root    = Get-CaInfo -Root $Folder.Path -Id 'root' -RelDir 'root' -Manifest $m
        Track   = Get-CaInfo -Root $Folder.Path -Id 'classic-root' -RelDir 'classical\root' -Manifest $m
        Quad    = Get-CaInfo -Root $Folder.Path -Id 'q1-root' -RelDir 'classical\q1\root' -Manifest $m
        Issuer  = Get-CaInfo -Root $Folder.Path -Id "q1-$lvl" -RelDir "classical\q1\$lvl" -Manifest $m
    }
    foreach ($k in $chain.Keys) {
        $ca = $chain[$k]
        foreach ($f in @($ca.Crt)) { if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "CA certificate missing: $f" } }
        # classic, non-FIPS only
        if ($ca.Record.ContainsKey('fips') -and [bool]$ca.Record['fips']) { Fail "$($ca.Id) is a FIPS CA. This script uses the classic non-FIPS chain (Q1) only." }
        if ($ca.Record.ContainsKey('track') -and [string]$ca.Record['track'] -eq 'Quantum') { Fail "$($ca.Id) is a post-quantum CA. This script uses the classic non-FIPS chain (Q1) only." }
        if ($ca.Record.ContainsKey('keyAlgorithm') -and [string]$ca.Record['keyAlgorithm'] -notmatch '^(?i)RSA') { Fail "$($ca.Id) has the key algorithm '$($ca.Record['keyAlgorithm'])'. Only an RSA chain is accepted." }
        $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ca.Crt)
        try {
            if ($null -eq [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($x)) { Fail "$($ca.Id) is not an RSA certificate. Only a classic RSA chain is accepted." }
            if ($x.SignatureAlgorithm.Value -like '2.16.840.1.101.3.4.3.*') { Fail "$($ca.Id) is signed with a post-quantum algorithm. Only a classic chain is accepted." }
            $ca | Add-Member -NotePropertyName NotAfter -NotePropertyValue $x.NotAfter.ToUniversalTime() -Force
            $ca | Add-Member -NotePropertyName Thumbprint -NotePropertyValue $x.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256) -Force
        }
        finally { $x.Dispose() }
    }
    foreach ($f in @($chain.Issuer.Key, $chain.Issuer.Cnf, $chain.Issuer.Index, $chain.Issuer.Serial)) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Fail "The issuing CA ($($chain.Issuer.Id)) is incomplete, missing: $f" }
    }
    return [pscustomobject]@{ Manifest = $m; Cas = $chain }
}

function Test-ChainWithOpenSsl {
    param($Cas)
    $untrusted = Join-Path $script:Work 'untrusted-check.pem'
    Write-Utf8NoBom -Path $untrusted -Content ((Get-Content -LiteralPath $Cas.Track.Crt -Raw).TrimEnd() + "`n" + (Get-Content -LiteralPath $Cas.Quad.Crt -Raw).TrimEnd() + "`n")
    $r = Invoke-Ssl -Arguments @('verify', '-CAfile', $Cas.Root.Crt, '-untrusted', $untrusted, $Cas.Issuer.Crt) -AllowFailure
    if ($r.ExitCode -ne 0 -or $r.StdOut -notmatch ':\s*OK') { Fail "The CA chain does not verify (root -> classic root -> Q1 root -> $($Cas.Issuer.Id)):`n$($r.StdErr.Trim())$($r.StdOut.Trim())" }
}

$script:Oid = @{
    C = '2.5.4.6'; ST = '2.5.4.8'; L = '2.5.4.7'; O = '2.5.4.10'; OU = '2.5.4.11'; CN = '2.5.4.3'; serialNumber = '2.5.4.5'
    street = '2.5.4.9'; postalCode = '2.5.4.17'; businessCategory = '2.5.4.15'; name = '2.5.4.41'; telephoneNumber = '2.5.4.20'
    emailAddress = '1.2.840.113549.1.9.1'
    jurisdictionL = '1.3.6.1.4.1.311.60.2.1.1'; jurisdictionST = '1.3.6.1.4.1.311.60.2.1.2'; jurisdictionC = '1.3.6.1.4.1.311.60.2.1.3'
}
function Resolve-Subject {
    # command line > [ subject_ev ] (EV) > [ subject_ov ] > the issuing CA, then the CA above it. The CA OU is never copied
    # (it names the CA's role); a registry prefix in the CA serialNumber (EEARIREG.17344131) is removed.
    param($Ini, [string]$Level, $Cas)
    $ev = ($Level -eq 'ev')
    $caSubjects = @((Get-CertSubject -Path $Cas.Issuer.Crt), (Get-CertSubject -Path $Cas.Quad.Crt), (Get-CertSubject -Path $Cas.Track.Crt), (Get-CertSubject -Path $Cas.Root.Crt))
    $src = [ordered]@{}
    $addrGiven = -not [string]::IsNullOrWhiteSpace(($Country + $State + $Locality + $Street + $PostalCode))
    $pick = {
        param([string]$Field, [string]$ParamValue, [string]$IniKey, [string]$CaOid, [bool]$CopyFromCa = $true)
        if (-not [string]::IsNullOrWhiteSpace($ParamValue)) { $src[$Field] = 'parameter'; return (ConvertTo-Ascii $ParamValue) }
        if ($addrGiven -and $Field -in 'C', 'ST', 'L', 'street', 'postalCode') { return '' }
        if (-not [string]::IsNullOrWhiteSpace($Organization) -and $Field -in 'name', 'emailAddress', 'telephoneNumber') { return '' }   # the contact of the profile belongs to the profile's organization   # an address you start is not completed from the profile
        $v = ''
        if ($IniKey) {
            if ($ev) { $v = Get-IniValue -Ini $Ini -Section 'subject_ev' -Key $IniKey -Default '' }
            if ($v -eq '') { $v = Get-IniValue -Ini $Ini -Section 'subject_ov' -Key $IniKey -Default '' }
        }
        if ($v -ne '') { $src[$Field] = 'profile cnf'; return (ConvertTo-Ascii $v) }
        if ($CopyFromCa -and $CaOid) {
            $names = @('issuing CA', 'Q1 root', 'classic root', 'enterprise root')
            for ($i = 0; $i -lt $caSubjects.Count; $i++) {
                if ($caSubjects[$i].ContainsKey($CaOid) -and -not [string]::IsNullOrWhiteSpace($caSubjects[$i][$CaOid])) {
                    $val = [string]$caSubjects[$i][$CaOid]
                    if ($Field -eq 'serialNumber') { $val = $val -replace '^[A-Za-z]+\.', '' }
                    $src[$Field] = $names[$i]
                    return (ConvertTo-Ascii $val)
                }
            }
        }
        return ''
    }
    $s = [ordered]@{}
    $s.O  = & $pick 'O' $Organization 'O' $script:Oid.O
    $s.OU = & $pick 'OU' $OrganizationalUnit 'OU' '' $false
    $s.C  = & $pick 'C' $Country 'C' $script:Oid.C
    $s.ST = & $pick 'ST' $State 'ST' $script:Oid.ST
    $s.L  = & $pick 'L' $Locality 'L' $script:Oid.L
    $s.street = & $pick 'street' $Street 'street' $script:Oid.street
    $s.postalCode = & $pick 'postalCode' $PostalCode 'postalCode' $script:Oid.postalCode
    $s.name = & $pick 'name' $ContactName 'ContactName' $script:Oid.name
    $s.emailAddress = & $pick 'emailAddress' $ContactEmail 'ContactEmail' $script:Oid.emailAddress
    $s.telephoneNumber = & $pick 'telephoneNumber' $ContactPhone 'ContactPhone' $script:Oid.telephoneNumber
    if ($ev) {
        $s.businessCategory = & $pick 'businessCategory' $BusinessCategory 'businessCategory' $script:Oid.businessCategory
        if ($s.businessCategory -eq '') { $s.businessCategory = 'Private Organization'; $src['businessCategory'] = 'default' }
        $s.jurisdictionC = & $pick 'jurisdictionC' $JurisdictionCountry 'jurisdictionCountryName' $script:Oid.jurisdictionC
        $s.jurisdictionST = & $pick 'jurisdictionST' $JurisdictionState 'jurisdictionStateOrProvinceName' $script:Oid.jurisdictionST
        $s.jurisdictionL = & $pick 'jurisdictionL' $JurisdictionLocality 'jurisdictionLocalityName' $script:Oid.jurisdictionL
        $s.serialNumber = & $pick 'serialNumber' $SerialNumber 'serialNumber' $script:Oid.serialNumber
    }
    $missing = @()
    if ($s.O -eq '') { $missing += '-Organization' }
    if ($s.C -eq '') { $missing += '-Country' }
    if ($s.L -eq '' -and $s.ST -eq '') { $missing += '-Locality or -State' }
    if ($ev) {
        if ([string]::IsNullOrEmpty($s.jurisdictionC)) { $missing += '-JurisdictionCountry' }
        if ($s.serialNumber -eq '') { $missing += '-SerialNumber' }
    }
    if ($missing.Count -gt 0) { Fail "The $($Level.ToUpperInvariant()) subject is incomplete and the profile cnf and the CA certificates have nothing for: $($missing -join ', '). Give them as parameters." }
    if ($s.C -notmatch '^[A-Za-z]{2}$') { Fail "-Country must be a two-letter code (got '$($s.C)')." }
    $s.C = $s.C.ToUpperInvariant()
    if ($ev -and $s.jurisdictionC -notmatch '^[A-Za-z]{2}$') { Fail "-JurisdictionCountry must be a two-letter code (got '$($s.jurisdictionC)')." }
    if ($ev) { $s.jurisdictionC = $s.jurisdictionC.ToUpperInvariant() }
    return [pscustomobject]@{ Values = $s; Sources = $src }
}

function Get-DnPairs {
    # X.500 order as in the other leaf generators
    param($Subject, [string]$Level, [string]$Cn)
    $s = $Subject.Values
    $pairs = [System.Collections.Generic.List[object]]::new()
    $add = { param($k, $v) if (-not [string]::IsNullOrWhiteSpace($v)) { [void]$pairs.Add(@($k, $v)) } }
    if ($Level -eq 'ev') {
        & $add 'businessCategory' $s.businessCategory
        & $add 'jurisdictionCountryName' $s.jurisdictionC
        & $add 'jurisdictionStateOrProvinceName' $s.jurisdictionST
        & $add 'jurisdictionLocalityName' $s.jurisdictionL
        & $add 'serialNumber' $s.serialNumber
    }
    & $add 'C' $s.C
    & $add 'ST' $s.ST
    & $add 'L' $s.L
    & $add 'street' $s.street
    & $add 'postalCode' $s.postalCode
    & $add 'O' $s.O
    & $add 'OU' $s.OU
    & $add 'CN' $Cn
    & $add 'name' $s.name
    & $add 'emailAddress' $s.emailAddress
    & $add 'telephoneNumber' $s.telephoneNumber
    return ,$pairs
}

function Test-DnsName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Length -gt 253) { return $false }
    $n = $Name
    if ($n.StartsWith('*.')) { $n = $n.Substring(2) }
    foreach ($label in $n.Split('.')) {
        if ($label -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') { return $false }
    }
    return $true
}

function Get-PolicyList {
    param($Ini, [string]$Level)
    $lvl = $Level.ToUpperInvariant()
    $oidEv = Get-IniValue -Ini $Ini -Section 'policy_oids' -Key 'EV' -Default '2.23.140.1.1'
    $oidOv = Get-IniValue -Ini $Ini -Section 'policy_oids' -Key 'OV' -Default '2.23.140.1.2.2'
    $cps = if ($lvl -eq 'EV') { Get-IniValue -Ini $Ini -Section 'pki_settings' -Key 'CpsUrlEv' -Default 'https://nextmantra.com/security/certs/ev-cps.pdf' } else { Get-IniValue -Ini $Ini -Section 'pki_settings' -Key 'CpsUrl' -Default 'https://nextmantra.com/security/certs' }
    $list = [System.Collections.Generic.List[object]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new()
    $add = { param($oid, $c) if ($oid -notmatch '^[0-2](\.(0|[1-9]\d*))+$') { Fail "Invalid policy OID in the profile cnf: '$oid'" }; if ($seen.Add($oid)) { [void]$list.Add(@{ Oid = $oid; Cps = $c }) } }
    & $add $(if ($lvl -eq 'EV') { $oidEv } else { $oidOv }) $cps
    foreach ($e in (Get-IniEntries -Ini $Ini -Section 'custom_policies')) {
        if ($e.Value -eq '') { continue }
        $parts = $e.Value -split '\|', 2
        & $add $parts[0].Trim() $(if ($parts.Count -gt 1) { $parts[1].Trim() } else { '' })
    }
    $pen = (Get-IniValue -Ini $Ini -Section 'iana_pen' -Key 'PEN' -Default '').Trim()
    if ($pen -ne '') {
        $arcN = (Get-IniValue -Ini $Ini -Section 'iana_pen' -Key 'PenPolicyArc' -Default '1').Trim()
        $arc = "1.3.6.1.4.1.$pen.$arcN"
        & $add $arc $cps
        & $add "$arc.$(if ($lvl -eq 'EV') { 1 } else { 2 })" $cps
    }
    if ($lvl -eq 'OV') {
        $ha = (Get-IniValue -Ini $Ini -Section 'policy_oids' -Key 'HighAssurance' -Default '').Trim()
        if ($ha -ne 'none') {
            if ($ha -eq '' -and $pen -ne '') { $ha = "1.3.6.1.4.1.$pen.$((Get-IniValue -Ini $Ini -Section 'iana_pen' -Key 'PenPolicyArc' -Default '1').Trim()).5" }
            if ($ha -ne '') { & $add $ha $cps }
        }
    }
    return $list
}

function Add-PolicyAndLocationLines {
    param([System.Collections.Generic.List[string]]$Lines, $Policies, $Ini, [string]$Slug)
    $refs = @(); $i = 0
    foreach ($p in $Policies) {
        $i++; $n = "pol_$i"; $refs += "@$n"
        [void]$Lines.Add("[ $n ]"); [void]$Lines.Add("policyIdentifier = $($p.Oid)")
        if ($p.Cps) { [void]$Lines.Add("CPS.1 = $(ConvertTo-ConfValue $p.Cps)") }
        [void]$Lines.Add('')
    }
    $crl = @(Get-IniList -Ini $Ini -Section 'crl_urls'); $ocsp = @(Get-IniList -Ini $Ini -Section 'ocsp_urls'); $iss = @(Get-IniList -Ini $Ini -Section 'ca_issuer_urls')
    $hasCrl = $false; $hasAia = $false
    if ($crl.Count -gt 0) {
        $hasCrl = $true; [void]$Lines.Add('[ loc_crl ]'); $n = 0
        foreach ($u in $crl) { $n++; [void]$Lines.Add("URI.$n = $(ConvertTo-ConfValue ($u -replace '\{ca\}', $Slug))") }
        [void]$Lines.Add('')
    }
    if (($ocsp.Count + $iss.Count) -gt 0) {
        $hasAia = $true; [void]$Lines.Add('[ loc_aia ]'); $n = 0
        foreach ($u in $ocsp) { $n++; [void]$Lines.Add("OCSP;URI.$n = $(ConvertTo-ConfValue ($u -replace '\{ca\}', $Slug))") }
        $n = 0
        foreach ($u in $iss) { $n++; [void]$Lines.Add("caIssuers;URI.$n = $(ConvertTo-ConfValue ($u -replace '\{ca\}', $Slug))") }
        [void]$Lines.Add('')
    }
    return @{ PolicyRefs = ($refs -join ','); Crl = $hasCrl; Aia = $hasAia }
}

function Read-Pem {
    param([string]$Path)
    return (((Get-Content -LiteralPath $Path -Raw) -replace "`r", '').TrimEnd() + "`n")
}


# ============================================================
# SMALL HELPERS
# ============================================================

function Split-List {
    param([string[]]$Values)
    $out = @()
    foreach ($v in @($Values)) { if ($null -eq $v) { continue }; foreach ($p in ($v -split ',')) { $t = $p.Trim(); if ($t -ne '') { $out += $t } } }
    return $out
}

function Get-SlugName {
    param([string]$Text, [int]$Max = 40)
    $s = ($Text -replace '[^A-Za-z0-9._-]+', '-').Trim('-', '.', '_')
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max).TrimEnd('-', '.', '_') }
    if ($s -eq '') { $s = 'signer' }
    return $s
}

function Get-FreeFolder {
    param([string]$Parent, [string]$Base, [bool]$Replace)
    $name = $Base; $n = 1
    while ((Test-Path -LiteralPath (Join-Path $Parent $name)) -and -not $Replace) { $n++; $name = "$Base-n$n" }
    return $name
}

function Get-PfxSecret {
    # -PfxPassword > -PfxPasswordEnv > prompt (an empty answer = a random one)
    $generated = $false; $plain = ''
    if ($null -ne $PfxPassword) { $plain = ConvertTo-PlainText -Secure $PfxPassword }
    elseif (-not [string]::IsNullOrWhiteSpace($PfxPasswordEnv)) {
        $plain = [Environment]::GetEnvironmentVariable($PfxPasswordEnv)
        if ([string]::IsNullOrEmpty($plain)) { Fail "The environment variable '$PfxPasswordEnv' (-PfxPasswordEnv) is empty or does not exist." }
    }
    else {
        try { $sec = Read-Host -Prompt 'PFX password (at least 12 characters; just press Enter for a random one)' -AsSecureString; $plain = ConvertTo-PlainText -Secure $sec }
        catch { Fail 'No PFX password: give -PfxPassword or -PfxPasswordEnv (this run cannot ask).' }
        if ([string]::IsNullOrEmpty($plain)) { $plain = New-Secret -Length 20; $generated = $true }
    }
    if ($plain.Length -lt 12) { Fail 'The PFX password must have at least 12 characters.' }
    return [pscustomobject]@{ Value = $plain; Generated = $generated }
}

# ============================================================
# ISSUING
# ============================================================

function New-DocSignCertificate {
    param([Parameter(Mandatory)][string]$Stem, [Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$Cn)
    $c = $script:Ctx
    $cas = $c.Cas
    $key = Join-Path $Dir "$Stem.key"; $csr = Join-Path $Dir "$Stem.csr"; $crt = Join-Path $Dir "$Stem.crt"
    $cnf = Join-Path $Dir "$Stem.cnf"; $pem = Join-Path $Dir "$Stem.pem"; $pfx = Join-Path $Dir "$Stem.pfx"
    $issuerCnf = Join-Path $Dir "$Stem.issuer.tmp.cnf"; $chainFile = Join-Path $Dir "$Stem.chain.tmp"

    # ---- key ----
    if ($c.Algorithm -eq 'RSA') { [void](Invoke-Ssl -Arguments @('genpkey', '-algorithm', 'RSA', '-pkeyopt', "rsa_keygen_bits:$($c.KeySize)", '-out', $key)) }
    else { [void](Invoke-Ssl -Arguments @('genpkey', '-algorithm', 'EC', '-pkeyopt', "ec_paramgen_curve:$($script:Curves[$c.Curve].Openssl)", '-pkeyopt', 'ec_param_enc:named_curve', '-out', $key)) }
    Set-PrivateFile -Path $key

    # ---- configuration ----
    $L = [System.Collections.Generic.List[string]]::new()
    [void]$L.Add('[ req ]'); [void]$L.Add('prompt = no'); [void]$L.Add('utf8 = yes'); [void]$L.Add('string_mask = utf8only')
    [void]$L.Add('distinguished_name = dn'); [void]$L.Add('')
    [void]$L.Add('[ dn ]')
    foreach ($pair in (Get-DnPairs -Subject $c.Subject -Level $c.Level -Cn $Cn)) { [void]$L.Add("$($pair[0]) = $(ConvertTo-ConfValue $pair[1])") }
    [void]$L.Add('')
    $loc = Add-PolicyAndLocationLines -Lines $L -Policies $c.Policies -Ini $c.Ini -Slug $cas.Issuer.Slug
    if (@($c.Email).Count -gt 0) {
        [void]$L.Add('[ san ]')
        $i = 0; foreach ($m in $c.Email) { $i++; [void]$L.Add("email.$i = $(ConvertTo-ConfValue $m)") }
        [void]$L.Add('')
    }
    $ku = if ($c.NonRepudiation) { 'critical,digitalSignature,nonRepudiation' } else { 'critical,digitalSignature' }
    [void]$L.Add('[ ext ]')
    [void]$L.Add('basicConstraints = critical,CA:false')
    [void]$L.Add("keyUsage = $ku")
    [void]$L.Add('subjectKeyIdentifier = hash')
    [void]$L.Add('authorityKeyIdentifier = keyid,issuer')
    if (@($c.Email).Count -gt 0) { [void]$L.Add('subjectAltName = @san') }
    [void]$L.Add("certificatePolicies = $($loc.PolicyRefs)")
    if ($loc.Crl) { [void]$L.Add('crlDistributionPoints = @loc_crl') }
    if ($loc.Aia) { [void]$L.Add('authorityInfoAccess = @loc_aia') }
    [void]$L.Add("extendedKeyUsage = $($script:DocEkuText)")
    Write-Utf8NoBom -Path $cnf -Content (($L -join "`n") + "`n")

    # ---- CSR ----
    [void](Invoke-Ssl -Arguments @('req', '-new', '-key', $key, '-config', $cnf, '-out', $csr, "-$($c.Hash)"))

    # ---- issue: the issuer's own configuration and database ----
    $issuerText = [System.IO.File]::ReadAllText($cas.Issuer.Cnf)
    if ($issuerText -match '(?m)^\[ policy_any \]\s*$' -and $issuerText -notmatch '(?m)^organizationIdentifier\s*=') {
        $issuerText = $issuerText -replace '(?m)^(\[ policy_any \]\s*)$', "`$1`norganizationIdentifier = optional"
    }
    Write-Utf8NoBom -Path $issuerCnf -Content $issuerText
    [void](Invoke-Ssl -Conf $issuerCnf -Arguments @('ca', '-batch', '-notext', '-utf8', '-preserveDN', '-config', $issuerCnf, '-in', $csr, '-out', $crt,
            '-extfile', $cnf, '-extensions', 'ext', '-days', [string]$c.Days, '-md', $c.Hash))
    if (-not (Test-Path -LiteralPath $crt -PathType Leaf)) { Fail "OpenSSL did not write the certificate $crt" }

    # ---- chain files ----
    # intermediates = Q1 intermediate + Q1 root + classic root (no leaf, no Enterprise Root); full chain adds the leaf and the Enterprise Root
    $chainOnly = (Read-Pem $cas.Issuer.Crt) + (Read-Pem $cas.Quad.Crt) + (Read-Pem $cas.Track.Crt)
    $pfxChain = $chainOnly + $(if ($c.IncludeRoot) { Read-Pem $cas.Root.Crt } else { '' })
    Write-Utf8NoBom -Path $chainFile -Content $pfxChain
    $leafPem = Read-Pem $crt
    Write-Utf8NoBom -Path $pem -Content ($leafPem + $chainOnly)
    Write-Utf8NoBom -Path (Join-Path $Dir "$Stem-chain.crt") -Content $chainOnly
    $full = $leafPem + $chainOnly + (Read-Pem $cas.Root.Crt)
    Write-Utf8NoBom -Path (Join-Path $Dir "$Stem-fullchain.crt") -Content $full
    Write-Utf8NoBom -Path (Join-Path $Dir "$Stem-fullchain.pem") -Content $full
    [void](Invoke-Ssl -Arguments @('crl2pkcs7', '-nocrl', '-certfile', (Join-Path $Dir "$Stem-fullchain.crt"), '-out', (Join-Path $Dir "$Stem-fullchain.p7b")))
    # certificate in DER, public key, key in DER
    [void](Invoke-Ssl -Arguments @('x509', '-in', $crt, '-outform', 'DER', '-out', (Join-Path $Dir "$Stem.cer")))
    [void](Invoke-Ssl -Arguments @('pkey', '-in', $key, '-pubout', '-out', (Join-Path $Dir "$Stem.pub")))
    [void](Invoke-Ssl -Arguments @('pkey', '-in', $key, '-outform', 'DER', '-out', (Join-Path $Dir "$Stem.pk8")))
    Set-PrivateFile -Path (Join-Path $Dir "$Stem.pk8")

    # ---- PFX: key + leaf + chain (AES-256), and the same in 3DES / SHA-1 for readers that cannot open the first ----
    $pfxArgs = @('pkcs12', '-export', '-inkey', $key, '-in', $crt, '-certfile', $chainFile, '-name', $Stem, '-out', $pfx, '-passout', 'env:AGANTRA_DSCERT_PFX')
    [void](Invoke-Ssl -Arguments $pfxArgs -Env @{ AGANTRA_DSCERT_PFX = $c.PfxPassword })
    $pfxLegacy = Join-Path $Dir "$Stem-legacy.pfx"
    if ($c.LegacyPfx) {
        [void](Invoke-Ssl -Arguments ($pfxArgs[0..($pfxArgs.Count - 5)] + @('-out', $pfxLegacy, '-passout', 'env:AGANTRA_DSCERT_PFX', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1')) -Env @{ AGANTRA_DSCERT_PFX = $c.PfxPassword })
    }

    # ---- checks of what was written ----
    $info = Test-DocSignCertificate -Stem $Stem -Cn $Cn -Crt $crt -Key $key -Pfx $pfx -ChainFile $chainFile -PfxLegacy $(if ($c.LegacyPfx) { $pfxLegacy } else { '' })

    Remove-Item -LiteralPath $csr, $cnf, $issuerCnf, $chainFile -Force -ErrorAction SilentlyContinue
    foreach ($f in @($pfx, $pfxLegacy, $pem)) { if (Test-Path -LiteralPath $f) { Set-PrivateFile -Path $f } }
    if ($c.NoKeyFile) { foreach ($k in @($key, (Join-Path $Dir "$Stem.pk8"))) { [System.IO.File]::WriteAllBytes($k, [byte[]]::new(4096)); Remove-Item -LiteralPath $k -Force } }
    return $info
}

function Test-DocSignCertificate {
    param([string]$Stem, [string]$Cn, [string]$Crt, [string]$Key, [string]$Pfx, [string]$ChainFile, [string]$PfxLegacy = '')
    $c = $script:Ctx
    $Dir = Split-Path -Parent $Crt
    $name = "$Stem.crt"
    $text = (Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-text')).StdOut
    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Crt)
    try {
        # key
        if ($c.Algorithm -eq 'RSA') {
            if ($x.PublicKey.Oid.Value -ne '1.2.840.113549.1.1.1') { Fail "$name : the key is not RSA." }
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($x)
            $bits = $rsa.ExportParameters($false).Modulus.Length * 8
            if ($bits -ne $c.KeySize -or $bits -lt 3072) { Fail "$name : the key is RSA $bits bits, expected $($c.KeySize) (at least 3072)." }
        }
        else {
            if ($x.PublicKey.Oid.Value -ne '1.2.840.10045.2.1') { Fail "$name : the key is not ECDSA." }
            $want = $script:Curves[$c.Curve].Text
            if ($text -notmatch ('(?m)ASN1 OID:\s*' + [regex]::Escape($want) + '\s*$')) { Fail "$name : the curve is not $($c.Curve) ($want)." }
        }
        # signature
        $sigOid = $script:SigOid[$c.Hash]
        if ($x.SignatureAlgorithm.Value -ne $sigOid) { Fail "$name : the issuer's signature algorithm is $($x.SignatureAlgorithm.Value), expected $sigOid ($($c.Hash))." }
        # CA:false
        $bc = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } | Select-Object -First 1
        if ($null -eq $bc -or $bc.CertificateAuthority) { Fail "$name : basic constraints are not CA:false." }
        # key usage: digitalSignature (+ nonRepudiation); nothing else
        $kue = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension] } | Select-Object -First 1
        if ($null -eq $kue -or -not $kue.Critical) { Fail "$name : key usage is missing or not critical." }
        $F = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]
        $wantKu = if ($c.NonRepudiation) { [int]($F::DigitalSignature -bor $F::NonRepudiation) } else { [int]$F::DigitalSignature }
        if ([int]$kue.KeyUsages -ne $wantKu) { Fail "$name : key usage is '$($kue.KeyUsages)', expected exactly $(if ($c.NonRepudiation) { 'DigitalSignature, NonRepudiation' } else { 'DigitalSignature' }) (no encipherment, no key agreement, no certificate signing)." }
        # extended key usage: exactly Microsoft Document Signing + Adobe PDF signing
        $ekuExt = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } | Select-Object -First 1
        if ($null -eq $ekuExt) { Fail "$name : the extended key usage is missing." }
        $gotEku = @($ekuExt.EnhancedKeyUsages | ForEach-Object { $_.Value } | Sort-Object)
        $wantEku = @($script:DocEku.Values | Sort-Object)
        if (($gotEku -join ',') -ne ($wantEku -join ',')) { Fail "$name : the extended key usage is $($gotEku -join ', '), expected exactly $($wantEku -join ', ') (document signing only)." }
        # validity
        $span = ($x.NotAfter.ToUniversalTime() - $x.NotBefore.ToUniversalTime()).TotalDays
        if ($c.Level -eq 'ov' -and $span -lt ($c.MinDays - 0.01)) { Fail "$name : valid $([math]::Round($span, 2)) days, an OV certificate needs at least $($c.MinDays) (2 years)." }
        if ($c.Level -eq 'ev' -and $span -gt ($script:EvMaxDays + 0.01)) { Fail "$name : valid $([math]::Round($span, 2)) days, an EV certificate is valid at most $($script:EvMaxDays)." }
        $sha = $x.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $info = @{ Serial = $x.SerialNumber; Sha256 = $sha; NotBefore = $x.NotBefore.ToUniversalTime(); NotAfter = $x.NotAfter.ToUniversalTime(); Span = $span }
    }
    finally { $x.Dispose() }

    # policies, from OpenSSL's own text
    $polText = (Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-ext', 'certificatePolicies')).StdOut
    foreach ($p in $c.Policies) { if ($polText -notmatch ('Policy:\s*' + [regex]::Escape($p.Oid) + '(\s|$)')) { Fail "$name : the policy $($p.Oid) is not in the certificate." } }
    # the key belongs to the certificate
    if ((Test-Path -LiteralPath $Key)) {
        $p1 = ((Invoke-Ssl -Arguments @('pkey', '-in', $Key, '-pubout')).StdOut -replace '\s', '')
        $p2 = ((Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-pubkey')).StdOut -replace '\s', '')
        if ($p1 -ne $p2) { Fail "$name : the private key does not match the certificate." }
    }
    # the chain
    $r = Invoke-Ssl -AllowFailure -Arguments @('verify', '-CAfile', $c.Cas.Root.Crt, '-untrusted', $ChainFile, '-purpose', 'any', $Crt)
    if ($r.ExitCode -ne 0 -or $r.StdOut -notmatch ':\s*OK') { Fail "$name does not verify against the CA chain:`n$($r.StdErr.Trim())$($r.StdOut.Trim())" }
    # the full-chain files: leaf + 3 CA + root, ending in the root; .cer = .crt; .p7b holds the same certificates
    $fc = Read-Pem (Join-Path $Dir "$Stem-fullchain.crt")
    if (([regex]::Matches($fc, '-----BEGIN CERTIFICATE-----')).Count -ne 5) { Fail "$Stem-fullchain.crt does not hold 5 certificates (leaf, 3 CAs, root)." }
    $rootFp = (Invoke-Ssl -Arguments @('x509', '-in', $c.Cas.Root.Crt, '-noout', '-fingerprint', '-sha256')).StdOut.Trim()
    $lastCert = ([regex]::Matches($fc, '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----') | Select-Object -Last 1).Value
    $lastFile = Join-Path $script:Work 'last-check.pem'; Write-Utf8NoBom -Path $lastFile -Content ($lastCert + "`n")
    if ((Invoke-Ssl -Arguments @('x509', '-in', $lastFile, '-noout', '-fingerprint', '-sha256')).StdOut.Trim() -ne $rootFp) { Fail "$Stem-fullchain.crt does not end with the root." }
    $r2 = Invoke-Ssl -AllowFailure -Arguments @('verify', '-CAfile', (Join-Path $Dir "$Stem-fullchain.crt"), '-purpose', 'any', $Crt)
    if ($r2.ExitCode -ne 0 -or $r2.StdOut -notmatch ':\s*OK') { Fail "$Stem-fullchain.crt does not verify the certificate by itself:`n$($r2.StdErr.Trim())$($r2.StdOut.Trim())" }
    $derFp = (Invoke-Ssl -Arguments @('x509', '-inform', 'DER', '-in', (Join-Path $Dir "$Stem.cer"), '-noout', '-fingerprint', '-sha256')).StdOut.Trim()
    $crtFp = (Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-fingerprint', '-sha256')).StdOut.Trim()
    if ($derFp -ne $crtFp) { Fail "$Stem.cer is not the same certificate as $Stem.crt." }
    $p7 = (Invoke-Ssl -Arguments @('pkcs7', '-in', (Join-Path $Dir "$Stem-fullchain.p7b"), '-print_certs', '-noout')).StdOut
    if (([regex]::Matches($p7, '(?m)^subject=')).Count -ne 5) { Fail "$Stem-fullchain.p7b does not hold 5 certificates." }
    Remove-Item -LiteralPath $lastFile -Force -ErrorAction SilentlyContinue
    # the PFX: key + leaf + chain, opens with its password
    $px = Invoke-Ssl -AllowFailure -Env @{ AGANTRA_DSCERT_PFX = $c.PfxPassword } -Arguments @('pkcs12', '-in', $Pfx, '-nodes', '-passin', 'env:AGANTRA_DSCERT_PFX')
    if ($px.ExitCode -ne 0) { Fail "The PFX does not open with its password:`n$($px.StdErr.Trim())" }
    $nCert = ([regex]::Matches($px.StdOut, '-----BEGIN CERTIFICATE-----')).Count
    $nKey = ([regex]::Matches($px.StdOut, '-----BEGIN PRIVATE KEY-----')).Count
    $wantCerts = 1 + 3 + $(if ($c.IncludeRoot) { 1 } else { 0 })
    if ($nKey -ne 1 -or $nCert -ne $wantCerts) { Fail "The PFX holds $nKey private key(s) and $nCert certificate(s); expected 1 and $wantCerts (leaf + chain$(if ($c.IncludeRoot) { ' + root' }))." }

    if ($PfxLegacy -ne '') {
        $pl = Invoke-Ssl -AllowFailure -Env @{ AGANTRA_DSCERT_PFX = $c.PfxPassword } -Arguments @('pkcs12', '-in', $PfxLegacy, '-nodes', '-passin', 'env:AGANTRA_DSCERT_PFX')
        if ($pl.ExitCode -ne 0) { Fail "The legacy PFX does not open with its password:`n$($pl.StdErr.Trim())" }
        if (([regex]::Matches($pl.StdOut, '-----BEGIN CERTIFICATE-----')).Count -ne $wantCerts -or ([regex]::Matches($pl.StdOut, '-----BEGIN PRIVATE KEY-----')).Count -ne 1) { Fail 'The legacy PFX does not hold the same key and certificates as the PFX.' }
    }
    $info['SubjectRfc2253'] = ((Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-subject', '-nameopt', 'RFC2253')).StdOut.Trim() -replace '^subject\s*=\s*', '')
    $info['PfxCertificates'] = $nCert
    return [pscustomobject]$info
}

function Update-DsIndex {
    param([string]$Folder, $Entry)
    $path = Join-Path $Folder 'docsign-index.json'
    $list = @()
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try { $list = @(Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable) } catch { Say WARN "docsign-index.json could not be read and is started again: $($_.Exception.Message.Split("`n")[0])"; $list = @() }
    }
    $list = @($list | Where-Object { $_['folder'] -ne $Entry['folder'] }) + @($Entry)
    $tmp = "$path.tmp"
    Write-Utf8NoBom -Path $tmp -Content ((ConvertTo-Json -InputObject @($list) -Depth 8) + "`n")
    Move-Item -LiteralPath $tmp -Destination $path -Force
    return $path
}

function New-TrustText {
    param($Meta)
    $m = $Meta
    @"
DOCUMENT SIGNING CERTIFICATE - PDF (ADOBE) AND OFFICE 365
=========================================================
Certificate : $($m.Stem).crt
Signer (CN) : $($m.Cn)
Validation  : $($m.Level.ToUpperInvariant())    Key: $($m.KeyText)    Hash: $($m.Hash)
Policy OID  : $($m.AllOids)
Usage       : key usage digitalSignature + nonRepudiation (critical); extended key usage Document Signing (Office
              1.3.6.1.4.1.311.10.3.12) and Adobe PDF signing (1.2.840.113583.1.1.5). Not for TLS, login or code.
Valid       : $($m.NotBefore.ToString('yyyy-MM-dd')) to $($m.NotAfter.ToString('yyyy-MM-dd')) UTC  ($([int]$m.Span) days)
Issuer      : $($m.IssuerCn)
PKI         : profile $($m.Profile), folder $($m.PkiFolder)

THE ROOT (private PKI)
  File    : ca\root.crt     $($m.RootCn)
  SHA-256 : $($m.RootSha256)

WHAT THE READER SEES
  A reader that does not know the root shows the signature as "identity unknown" (Acrobat: the yellow warning /
  question mark). It still shows whether the file was changed after signing. A reader that trusts the root shows
  the signature as valid (Acrobat: green check; Office: valid signature).

SIGN
  Adobe Acrobat   Tools > Certificates > Digitally Sign, or Fill and sign > Certificates > Digitally sign.
                  Choose "Use a Digital ID from a file" and open $($m.Stem).pfx (use $($m.Stem)-legacy.pfx when the
                  first file is refused). Enter the PFX password.
  Windows         Import the PFX for the signer: Import-PfxCertificate -FilePath .\$($m.Stem).pfx -CertStoreLocation Cert:\CurrentUser\My
                  -Password (Read-Host -AsSecureString)    Word / Excel / PowerPoint: File > Info > Protect Document >
                  Add a Digital Signature, then pick this certificate. Acrobat can also use the Windows store.
  The password is not written anywhere in this folder.

TRUST THE ROOT ON THE READER'S COMPUTER (so the signature shows as valid)
  Windows (as Administrator)  Import-Certificate -FilePath .\ca\root.crt -CertStoreLocation Cert:\LocalMachine\Root
  Adobe Acrobat / Reader      Edit > Preferences > Signatures > Identities & Trusted Certificates > More >
                              Trusted Certificates > Import ca\root.crt, then Edit Trust: "Use this certificate as a
                              trusted root". (Windows root store: Preferences > Signatures > Verification > More >
                              "Validating Signatures: Windows Integration".)
  Without that step the PDF still opens and still shows "identity unknown" plus whether it was changed.

Full chain to the root: $($m.Stem)-fullchain.crt  (.pem, .p7b)
Check: openssl verify -CAfile ca/root.crt -untrusted $($m.Stem).pem -purpose any $($m.Stem).crt
"@
}

# ============================================================
# MAIN
# ============================================================

function Invoke-DocSignMain {
    # ---------------- help ----------------
    $helpWords = @($Rest | Where-Object { $_ -match '^(--help|-h|/\?|-\?|/h|--h)$' })
    if ($Help -or $helpWords.Count -gt 0) { Show-DsHelp; return 0 }
    if ($Version -or @($Rest | Where-Object { $_ -match '^(--version|-v)$' }).Count -gt 0) { Show-ToolVersion -ScriptName 'GenerateDocumentSigningCertificate.ps1' -Purpose 'Document signing (PDF, Office 365) leaf certificate, OV or EV, RSA or ECDSA' -NeedSevenZip $false; return 0 }
    if (@($Rest).Count -gt 0) { Fail "Unexpected word(s): $($Rest -join ' ').`nA value with spaces needs quotes, for example  -Organization 'PT Makan Murah Bersama'  (several values: -Email a@x.com,b@x.com).`nRun  .\GenerateDocumentSigningCertificate.ps1 -Help  for the parameters." }

    Write-Banner

    # ---------------- what is asked ----------------
    $level = $Type.Trim().ToLowerInvariant()
    if ($level -notin 'ov', 'ev') { Fail "-Type must be ov or ev (got '$Type')." }

    $algo = $Algorithm.Trim().ToUpperInvariant()
    if ($algo -eq 'EC') { $algo = 'ECDSA' }
    if ($algo -notin 'RSA', 'ECDSA') { Fail "-Algorithm '$Algorithm' is not accepted. Use RSA (default) or ECDSA." }

    $curveName = ''
    if ($algo -eq 'RSA') {
        if ($Curve.Trim() -ne '') { Fail '-Curve is for ECDSA. Add  -Algorithm ECDSA  or remove -Curve.' }
        if ($script:KeySizes -notcontains $KeySize) { Fail "-KeySize $KeySize is not allowed. RSA at least 3072 bits: $($script:KeySizes -join ', ')." }
        if ($KeySize -eq 8192) { Say WARN 'RSA 8192 is very slow to make and to verify. 3072 or 4096 is the usual choice.' }
    }
    else {
        if ($script:Bound.ContainsKey('KeySize')) { Fail '-KeySize is for RSA. ECDSA is chosen with -Curve P-256, P-384 or P-521.' }
        $cv = if ($Curve.Trim() -eq '') { 'P-384' } else { $Curve.Trim().ToUpperInvariant() -replace '^(P)-?(\d+)$', 'P-$2' -replace '^PRIME256V1$|^SECP256R1$', 'P-256' -replace '^SECP384R1$', 'P-384' -replace '^SECP521R1$', 'P-521' }
        if (-not $script:Curves.Contains($cv)) { Fail "-Curve '$Curve' is not accepted. Use P-256, P-384 or P-521." }
        $curveName = $cv
    }
    $hash = $Hash.Trim().ToLowerInvariant() -replace '^sha-', 'sha'
    if ($hash -eq '') { $hash = if ($algo -eq 'ECDSA') { $script:Curves[$curveName].DefaultHash } else { 'sha256' } }
    if ($script:Hashes -notcontains $hash) { Fail "-Hash '$Hash' is not allowed. At least SHA-256: $($script:Hashes -join ', ')." }

    $now = [DateTime]::UtcNow
    $minDays = if ($level -eq 'ov') { [int][Math]::Ceiling(($now.AddYears(2) - $now).TotalDays) } else { 1 }
    $maxDays = if ($level -eq 'ev') { $script:EvMaxDays } else { $script:MaxDays }
    if ($Days -eq 0) { $Days = if ($level -eq 'ov') { $minDays } else { $script:EvMaxDays } }
    if ($Days -lt $minDays) { Fail "-Days $Days is too short: $(if ($level -eq 'ov') { "an OV certificate is valid at least 2 years ($minDays days)" } else { 'a certificate is valid at least 1 day' })." }
    if ($Days -gt $maxDays) { Fail "-Days $Days is too long: $(if ($level -eq 'ev') { "an EV certificate is valid at most $($script:EvMaxDays) days" } else { "the most is $($script:MaxDays) days (10 years)" })." }

    $emails = @(Split-List $Email)
    foreach ($m in $emails) { if ($m -notmatch '^[^@\s,]+@[^@\s,]+\.[^@\s,]+$') { Fail "-Email '$m' is not a valid e-mail address." } }

    # ---------------- tools ----------------
    $script:Work = Join-Path ([System.IO.Path]::GetTempPath()) ("agantra-dscert-" + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $script:Work -Force)
    Set-PrivateFile -Path $script:Work
    $sslInfo = Find-OpenSsl -Explicit $OpenSslPath -FromTools (Get-ToolSetting -Section 'openssl' -Key 'Path' -Default '')
    $script:SslExe = $sslInfo.Exe

    # ---------------- the PKI (the root route) ----------------
    $prof = Resolve-Profile -Name $Pki
    $ini = Read-Ini -Path $prof.ConfigPath
    $folder = Select-PkiFolder -Profile $prof.Name -ExplicitRoot $PkiRoot -Release $Release -NoCr ([bool]$NoCaRevocationInfo)
    $pkiInfo = Resolve-PkiChain -Folder $folder -Level $level
    $cas = $pkiInfo.Cas
    Test-ChainWithOpenSsl -Cas $cas

    $endUtc = [DateTime]::UtcNow.AddDays($Days)
    foreach ($k in 'Issuer', 'Quad', 'Track', 'Root') {
        if ($cas[$k].NotAfter -lt $endUtc) { Fail "$($cas[$k].CommonName) expires $($cas[$k].NotAfter.ToString('yyyy-MM-dd')), before the certificate would ($($endUtc.ToString('yyyy-MM-dd')), $Days days). Use a smaller -Days." }
    }

    $subject = Resolve-Subject -Ini $ini -Level $level -Cas $cas
    # telephoneNumber is a PrintableString in X.520; OpenSSL writes UTF8String and strict PDF / CMS readers (pyHanko, asn1crypto) refuse the whole subject. A signature does not need it.
    if ($subject.Values.Contains('telephoneNumber') -and -not [string]::IsNullOrWhiteSpace($subject.Values.telephoneNumber)) {
        $subject.Values.telephoneNumber = ''
        Say INFO 'telephoneNumber is left out of the subject: its type (PrintableString) is not what OpenSSL writes, and strict PDF readers refuse such a subject.'
    }
    $cn = $CommonName.Trim()
    if ($cn -eq '') { $cn = "$($subject.Values.O) Document Signing" }
    $cn = ConvertTo-Ascii $cn
    if ($cn.Length -gt 64) { Fail "The common name is longer than 64 characters ($($cn.Length)): '$cn'. Give a shorter -CommonName." }

    $policies = Get-PolicyList -Ini $ini -Level $level
    $allOids = @($policies | ForEach-Object { $_.Oid })
    $pen = (Get-IniValue -Ini $ini -Section 'iana_pen' -Key 'PEN' -Default '').Trim()
    $arc = (Get-IniValue -Ini $ini -Section 'iana_pen' -Key 'PenPolicyArc' -Default '1').Trim()
    $company = if ($pen -ne '') { "1.3.6.1.4.1.$pen.$arc.$(if ($level -eq 'ev') { 1 } else { 2 })" } else { '' }
    $nameOid = if ($company -ne '' -and $allOids -contains $company) { $company } else { $allOids[0] }

    # ---------------- names and folders ----------------
    $algTag = if ($algo -eq 'RSA') { "rsa$KeySize" } else { $curveName.ToLowerInvariant().Replace('-', '') }
    $stem = "docsign-$(Get-SlugName $cn)-$level-q1-$algTag"
    $outRoot = if ($OutputFolder) { if ([System.IO.Path]::IsPathRooted($OutputFolder)) { $OutputFolder } else { Join-Path (Get-Location).Path $OutputFolder } } else { Join-Path $script:ScriptRoot 'leafcerts' }
    $outDir = Join-Path $outRoot 'docsign'
    $folderName = Get-FreeFolder -Parent $outDir -Base $stem -Replace ([bool]$Force)
    $keyText = if ($algo -eq 'RSA') { "RSA $KeySize" } else { "ECDSA $curveName" }

    Say INFO "Doc. signing  : $($level.ToUpperInvariant())   $keyText / $hash   $Days days (until $($endUtc.ToString('yyyy-MM-dd')), $(if ($level -eq 'ov') { "minimum $minDays" } else { "maximum $maxDays" }))"
    Say INFO "Signer (CN)   : $cn"
    Say INFO "Key usage     : digitalSignature + nonRepudiation   (critical)"
    Say INFO "Ext. key usage: Document Signing 1.3.6.1.4.1.311.10.3.12 (Office), Adobe PDF signing 1.2.840.113583.1.1.5"
    Say INFO "Policies      : $($allOids -join ', ')"
        Say INFO "PKI           : profile '$($prof.Name)', folder $($folder.Name) ($(if ($folder.NoCr) { 'NoCR family' } else { 'normal family' }), release $($folder.Release))"
    Say INFO "Chain         : $($cas.Root.CommonName)  >  $($cas.Track.CommonName)  >  $($cas.Quad.CommonName)  >  $($cas.Issuer.CommonName)"
    Say INFO "Issuer        : $($cas.Issuer.CommonName)  (expires $($cas.Issuer.NotAfter.ToString('yyyy-MM-dd')))   slug $($cas.Issuer.Slug)"
    $sslVer = ($sslInfo.Text -split '\(')[0].Trim()
    Say INFO "OpenSSL       : $sslVer  at $($sslInfo.Exe)"
    Say INFO "Subject       : $((($subject.Values.GetEnumerator() | Where-Object { $_.Value } | ForEach-Object { $s = $subject.Sources[$_.Key]; if ($s) { "$($_.Key)=$($_.Value) [$s]" } else { "$($_.Key)=$($_.Value)" } }) -join '; '))"
    if ($subject.Values.OU -eq '') { Say INFO 'OU is empty: the OU of a CA names the CA''s role and is not copied. Give -OrganizationalUnit or set OU in [ subject_ov ] of the profile cnf.' }
    if ($emails.Count -gt 0) { Say INFO "SAN           : e-mail $($emails -join ', ')" } else { Say INFO 'SAN           : none' }
    Say INFO "PFX           : key + leaf + chain$(if ($IncludeRoot) { ' + root' } else { ' (no root)' })$(if ($NoLegacyPfx) { '   AES-256 only' } else { '   AES-256 + legacy 3DES / SHA-1' })"
    Say INFO "Folder        : $(Join-Path $outDir $folderName)"
    Say INFO "Trusted root  : $($cas.Root.CommonName)   SHA-256 $($cas.Root.Thumbprint)"
    if ($Plan) { Say OK 'Plan only: no key, no certificate and no file was made.'; return 0 }

    # ---------------- the PFX password (asked before any key is made) ----------------
    $secret = Get-PfxSecret
    $script:Ctx = @{
        Cas = $cas; Ini = $ini; Subject = $subject; Level = $level; Algorithm = $algo; KeySize = $KeySize; Curve = $curveName; Hash = $hash
        Days = $Days; MinDays = $minDays; Policies = $policies; Email = $emails; NonRepudiation = $true
        PfxPassword = $secret.Value; LegacyPfx = (-not [bool]$NoLegacyPfx); IncludeRoot = [bool]$IncludeRoot; NoKeyFile = [bool]$NoKeyFile
    }

    # ---------------- issue ----------------
    $stage = Join-Path $script:Work 'package'
    [void](New-Item -ItemType Directory -Path (Join-Path $stage 'ca') -Force)
    $r = New-DocSignCertificate -Stem $stem -Dir $stage -Cn $cn
    Say OK "document signing certificate $stem  (serial $($r.Serial), $([int]$r.Span) days)"
    Say OK "checked: leaf CA:false, key $keyText, $hash, key usage, extended key usage, policies, chain, PFX ($($r.PfxCertificates) certificates + key)"

    # ---------------- CA files and trust text ----------------
    $caDir = Join-Path $stage 'ca'
    Copy-Item -LiteralPath $cas.Root.Crt -Destination (Join-Path $caDir 'root.crt')
    Copy-Item -LiteralPath $cas.Track.Crt -Destination (Join-Path $caDir 'classic-root.crt')
    Copy-Item -LiteralPath $cas.Quad.Crt -Destination (Join-Path $caDir 'q1-root.crt')
    Copy-Item -LiteralPath $cas.Issuer.Crt -Destination (Join-Path $caDir "$($cas.Issuer.Id).crt")
    $meta = @{
        Stem = $stem; Cn = $cn; Level = $level; KeyText = $keyText; Hash = $hash; NameOid = $nameOid; AllOids = ($allOids -join ', ')
        NotBefore = $r.NotBefore; NotAfter = $r.NotAfter; Span = $r.Span; IssuerCn = $cas.Issuer.CommonName; Profile = $prof.Name; PkiFolder = $folder.Name
        RootCn = $cas.Root.CommonName; RootSha256 = $cas.Root.Thumbprint.ToUpperInvariant(); IncludeRoot = [bool]$IncludeRoot
    }
    Write-Utf8NoBom -Path (Join-Path $stage "$stem.trust.txt") -Content ((New-TrustText -Meta $meta) + "`n")

    # ---------------- SHA-256 of every file (the same "<hash>  <file>" lines as the other generators) ----------------
    $sumLines = foreach ($f in (Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName)) {
        "$((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $((Resolve-Path -LiteralPath $f.FullName -Relative -RelativeBasePath $stage) -replace '^\.[\\/]', '' -replace '\\', '/')"
    }
    Write-Utf8NoBom -Path (Join-Path $stage "$stem.sha256") -Content (($sumLines -join "`n") + "`n")

    # ---------------- move into leafcerts\docsign\<name> ----------------
    [void](New-Item -ItemType Directory -Path $outDir -Force)
    $finalDir = Join-Path $outDir $folderName
    if (Test-Path -LiteralPath $finalDir) { Remove-Item -LiteralPath $finalDir -Recurse -Force }
    Move-Item -LiteralPath $stage -Destination $finalDir
    foreach ($f in Get-ChildItem -LiteralPath $finalDir -File -Force) { if ($f.Extension -in '.key', '.pfx', '.pk8') { Set-PrivateFile -Path $f.FullName } }

    if ($PasswordFile) {
        $pf = if ([System.IO.Path]::IsPathRooted($PasswordFile)) { $PasswordFile } else { Join-Path (Get-Location).Path $PasswordFile }
        Write-Utf8NoBom -Path $pf -Content ($secret.Value + "`n"); Set-PrivateFile -Path $pf
        Say WARN "The PFX password was written to $pf. Keep it apart from the PFX."
    }

    # ---------------- index (no keys, no passwords) ----------------
    $entry = [ordered]@{
        folder = $folderName; name = $stem; created = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz'); generator = "GenerateDocumentSigningCertificate.ps1 $($script:ScriptVersion)"
        commonName = $cn; validation = $level; algorithm = $algo; keySize = $(if ($algo -eq 'RSA') { $KeySize } else { $null }); curve = $(if ($algo -eq 'ECDSA') { $curveName } else { $null }); hash = $hash
        policyOid = $nameOid; ekus = @($script:DocEku.Values); policies = $allOids; serial = $r.Serial; sha256 = $r.Sha256.ToLowerInvariant()
        notBefore = $r.NotBefore.ToString('yyyy-MM-ddTHH:mm:ssZ'); notAfter = $r.NotAfter.ToString('yyyy-MM-ddTHH:mm:ssZ')
        profile = $prof.Name; pkiFolder = $folder.Name; issuer = $cas.Issuer.CommonName; trustedRootSha256 = $cas.Root.Thumbprint.ToUpperInvariant(); pfxIncludesRoot = [bool]$IncludeRoot
    }
    $indexPath = Update-DsIndex -Folder $outDir -Entry $entry

    # ---------------- result ----------------
    Write-Host ''
    Say OK "Done: $finalDir"
    Say INFO "Files: .pfx$(if (-not $NoLegacyPfx) { ' -legacy.pfx' }) .crt .cer .pub .pem -chain.crt -fullchain.crt/.pem/.p7b$(if (-not $NoKeyFile) { ' .key .pk8' }) .trust.txt .sha256  and  ca\   (name: $stem)"
    Say INFO "Certificate SHA-256: $($r.Sha256)"
    Say INFO "Index: $indexPath"
    Write-Host ''
    Write-Host '  Root to trust on the reader (SHA-256; also Network:PrivatePki:TrustedRootSha256):' -ForegroundColor Cyan
    Write-Host "  $($cas.Root.Thumbprint.ToUpperInvariant())   ($($cas.Root.CommonName))" -ForegroundColor Cyan
    if ($secret.Generated) {
        Write-Host ''
        Write-Host '  PFX PASSWORD (shown once, not saved anywhere):' -ForegroundColor Yellow
        Write-Host "  $($secret.Value)" -ForegroundColor Yellow
        Write-Host ''
    }
    Say INFO "How to sign and how to trust the root: $stem.trust.txt"
    $secret = $null
    return 0
}

$script:Bound = $PSBoundParameters
$exitCode = 1
try { $exitCode = Invoke-DocSignMain }
catch {
    Write-Host ''
    Say FAIL ($_.Exception.Message)
    if ($VerbosePreference -eq 'Continue') { Write-Host $_.ScriptStackTrace -ForegroundColor DarkRed }
    $exitCode = 1
}
finally {
    if ($script:Work) { Remove-WorkFolder -Path $script:Work }
    Remove-Item Env:\AGANTRA_DSCERT_PFX -ErrorAction SilentlyContinue
}
exit $exitCode
