#requires -Version 7.0
# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# GenerateDatabaseCertificate.ps1   7.10.3
#
# Generates the TLS certificates a DATABASE needs and packs them into ONE password-protected zip:
#   server certificate(s)      EKU serverAuth                     CN = host name (default localhost)
#   client certificate(s)      EKU clientAuth                     CN = database user (one certificate per user)
#   cluster-node certificate   EKU serverAuth + clientAuth        optional, for replication / cluster members
#   the CA chain               Enterprise Root -> Classic Root -> Q1 Root -> Q1 OV or EV intermediate
#
# It issues from the Q1 (classic, non-FIPS, RSA) OV or EV intermediate of the PKI that pki_setup.ps1 made. Nothing else is accepted:
# no FIPS and no post-quantum chain, no ECDSA, RSA below 3072 bits, hash below SHA-256.
# It writes certificates and the zip only. It installs nothing and never touches a database.
# The zip goes to   leafcerts\database\   with a database-index.json for other projects.
#
# Run  .\GenerateDatabaseCertificate.ps1 -Help   (or --help)   for every parameter and examples.
# Manual: docs\GenerateDatabaseCertificate-MANUAL.txt   (HTML: html\GenerateDatabaseCertificate-MANUAL.html)   Version report: -Version
# Private PKI only: these certificates are for development and project use, not for public trust.
# ============================================================

[CmdletBinding(PositionalBinding = $false)]
param(
    # ---- what ----
    [string]$Database = 'postgresql',
    [string]$Label = '',
    [string]$Type = 'ov',
    [string[]]$Hostname = @(),
    [string[]]$User = @(),
    [switch]$IncludeDefaultUser,
    [string[]]$ClusterNode = @(),

    # ---- which PKI ----
    [ArgumentCompleter({ param($cmd, $par, $word) Get-ChildItem -Path (Join-Path $PWD.Path '*_pki.cnf') -ErrorAction SilentlyContinue | ForEach-Object { ($_.BaseName -replace '_pki$', '') } | Where-Object { $_ -like "$word*" } })]
    [string]$Pki = '',
    [string]$PkiRoot = '',
    [int]$Release = 0,
    [switch]$NoCaRevocationInfo,

    # ---- more SAN (the development SAN set is always included) ----
    [string[]]$Dns = @(),
    [Alias('IP')][string[]]$IPAddress = @(),
    [string[]]$Email = @(),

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

    # ---- key, hash, validity ----
    [int]$KeySize = 3072,
    [string]$Hash = 'sha256',
    [string]$Algorithm = 'RSA',
    [string]$Curve = '',
    [int]$Days = 0,
    [switch]$LegacyPfx,

    # ---- zip ----
    [securestring]$ZipPassword,
    [string]$ZipPasswordEnv = '',
    [string]$PasswordFile = '',

    # ---- where / tools ----
    [string]$OutputFolder = '',
    [string]$SevenZipPath = '',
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

$script:ScriptVersion = '7.10.3'
$script:ScriptRoot = $PSScriptRoot
$script:Work = $null
$script:Neutral = $null
$script:SslExe = $null

# ============================================================
# TABLES
# ============================================================

# Supported databases. DefaultUser = the account a fresh installation starts with (the client certificate CN when -User is empty).
$script:Databases = [ordered]@{
    postgresql = @{ Display = 'PostgreSQL';  DefaultUser = 'postgres'; MaxUser = 63; Port = 5432;  Note = 'certificate login (pg_hba "cert")' }
    mysql      = @{ Display = 'MySQL';       DefaultUser = 'root';     MaxUser = 32; Port = 3306;  Note = 'REQUIRE X509 / SUBJECT on the account' }
    mariadb    = @{ Display = 'MariaDB';     DefaultUser = 'root';     MaxUser = 64; Port = 3306;  Note = 'REQUIRE X509 / SUBJECT on the account' }
    mongodb    = @{ Display = 'MongoDB';     DefaultUser = 'admin';    MaxUser = 64; Port = 27017; Note = 'x.509 user in $external (named by the subject DN)' }
    redis      = @{ Display = 'Redis';       DefaultUser = 'default';  MaxUser = 64; Port = 6379;  Note = 'tls-auth-clients (certificate required to connect)' }
    sqlserver  = @{ Display = 'SQL Server';  DefaultUser = 'sa';       MaxUser = 64; Port = 1433;  Note = 'encryption only: SQL Server does not log in with a client certificate' }
    oracle     = @{ Display = 'Oracle';      DefaultUser = 'system';   MaxUser = 64; Port = 2484;  Note = 'wallet + IDENTIFIED EXTERNALLY (TCPS)' }
    generic    = @{ Display = 'Generic';     DefaultUser = 'admin';    MaxUser = 64; Port = 0;     Note = 'common files only (use -Label for the product name)' }
}

# Built-in development SAN set (the same list as GenerateLeafCertificate.ps1). A [ development_san ] section in the profile cnf replaces it.
$script:DevSanDefault = @{
    Dns = @('localhost', 'local.dev', 'nextmantra.local', 'nextmantra.developer', 'nextmantra.internal', 'nextmantra.api',
            'raksakateknologi.local', 'raksakateknologi.developer', 'raksakateknologi.internal', 'raksakateknologi.api',
            '*.raksakateknologi.local', '*.raksakateknologi.developer', '*.raksakateknologi.internal', '*.raksakateknologi.api',
            '*.nextmantra.local', '*.nextmantra.developer', '*.nextmantra.internal', '*.nextmantra.api')
    Ip  = @('127.0.0.1', '10.10.2.2', '192.168.0.1', '::1')
    Email = @()
}

$script:KeySizes = @(3072, 4096, 8192)
$script:Hashes = @('sha256', 'sha384', 'sha512')
$script:OvMinDays = 1826     # 5 years (5 x 365 + 1)
$script:EvMaxDays = 390

# ============================================================
# OUTPUT
# ============================================================

function Write-Banner {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host "GenerateDatabaseCertificate.ps1  $($script:ScriptVersion)" -ForegroundColor Cyan
    Write-Host 'Database TLS certificates (server / client / cluster) in one zip' -ForegroundColor Cyan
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

function Show-DbHelp {
    $dbList = ($script:Databases.Keys | ForEach-Object { $_ }) -join ', '
    $userTable = ($script:Databases.GetEnumerator() | ForEach-Object { '      {0,-11} {1,-9}  {2}' -f $_.Key, $_.Value.DefaultUser, $_.Value.Note }) -join "`n"
    @"
============================================================
 GenerateDatabaseCertificate.ps1  $($script:ScriptVersion)
 Database TLS certificates in one password-protected zip
 Author : Nicko Satria Utama
 Company: Agantra Inovatif OÜ (NextMantra)
 Email  : nicko@nextmantra.com
============================================================

WHAT IT DOES
  Issues, from the Q1 (classic, non-FIPS, RSA) OV or EV intermediate of your PKI:
    server certificate(s)     EKU serverAuth                   CN = host name (default localhost)
    client certificate(s)     EKU clientAuth                   CN = database user, one certificate per user
    cluster-node certificates EKU serverAuth + clientAuth      optional (-ClusterNode)
  and packs them with the CA chain (Enterprise Root -> Classic Root -> Q1 Root -> intermediate) into
      leafcerts\database\leafcert-dbonly-<database>-rsa-<keysize>-<hash>-<ov|ev>-<yyyy-mm-dd>.zip
  The zip is encrypted (7-Zip, AES-256) and holds a README.txt with the install and login steps for
  the database. This script only generates and packs. It installs nothing and never touches a database.
  Private PKI: the certificates are for development and projects, not for public trust.

USAGE
  .\GenerateDatabaseCertificate.ps1 [-Database <name>] [-Type ov|ev] [options]
  Nothing given = PostgreSQL, OV, RSA 3072, SHA-256, server localhost, client user postgres.

WHAT TO ISSUE
  -Database <name>          $dbList
                            Default: postgresql. Any other name is rejected.
  -Label <name>             Only with -Database generic: the product name used in file and zip names.
  -Type ov|ev               OV (default) or EV: selects the Q1 OV or Q1 EV intermediate.
  -Hostname <name,...>      Server certificates: CN and file name. One certificate per name.
                            Default: localhost. (Aliases: -CommonName, -ServerName)
  -User <name,...>          Client certificates: CN = user, one certificate per user. The default is the
                            account a fresh installation starts with:
$userTable
  -IncludeDefaultUser       Keep the default user and add the users of -User.
  -ClusterNode <h:u,...>    Optional cluster / replication certificates, host:user (for example
                            db1:replicator). EKU serverAuth + clientAuth, CN = user, host name in the SAN.

WHICH PKI
  -Pki <profile>            agantra (default) or raksaka: the <profile>_pki.cnf next to the scripts.
  -Release <n>              Release of that PKI (default: the latest).
  -NoCaRevocationInfo       Use the NoCR family of that PKI.
  -PkiRoot <folder>         One PKI folder, nothing else.

NAMES (SAN)
  The development SAN set (localhost, local.dev, nextmantra.*, raksakateknologi.*, wildcards, 127.0.0.1,
  10.10.2.2, 192.168.0.1, ::1; or [ development_san ] of the profile cnf) is in EVERY certificate.
  -Dns <name,...>  -IPAddress <ip,...>  -Email <mail,...>    more SAN entries
  Every server host name, and the host of a cluster node, is added to the SAN automatically.

SUBJECT (empty = the profile cnf [ subject_ov ] / [ subject_ev ], then the issuing CA certificates)
  -Organization -OrganizationalUnit (-OU) -Locality -State -Country -Street -PostalCode
  -ContactName -ContactEmail -ContactPhone
  EV also: -BusinessCategory -JurisdictionCountry -JurisdictionState -JurisdictionLocality -SerialNumber
  The OU of a CA names the CA's role and is NOT copied to a leaf.

KEY, HASH, VALIDITY
  -KeySize 3072|4096|8192   RSA only. Default 3072. Smaller is rejected.
  -Hash sha256|sha384|sha512  Default sha256. Smaller is rejected.
  -Algorithm / -Curve       RSA only. ECDSA and every other algorithm are rejected.
  -Days <n>                 OV: at least $($script:OvMinDays) (5 years), default 5 years.  EV: at most $($script:EvMaxDays), default $($script:EvMaxDays).
  -LegacyPfx                PFX with 3DES / SHA-1 for very old software (an old Oracle orapki, old Windows).
  Key usage on every certificate: digitalSignature + keyEncipherment (critical).

ZIP
  -ZipPassword <securestring>   -ZipPasswordEnv <variable>   (asked when neither is given;
                                an empty answer makes a random password, shown once)
  -PasswordFile <path>          Also write the password to this file (never by default).
  -SevenZipPath <path>          7z.exe (found in PATH and Program Files\7-Zip otherwise).
  -OutputFolder <folder>        Default: leafcerts (next to the scripts). The zip goes to <folder>\database.
  -Force                        Replace a zip of the same name (otherwise -n2, -n3 ... is added).

OTHER
  -OpenSslPath <path>       OpenSSL (4.x preferred, 3.0 or newer works).
  -Plan (-DryRun)           Check everything and show what would be made. No key, no certificate, no file.
  -Version                  The version of this script and what the computer has (PowerShell, OpenSSL, 7-Zip).
  -Help, --help             This help. The manual is docs\GenerateDatabaseCertificate-MANUAL.txt (HTML: html\GenerateDatabaseCertificate-MANUAL.html).

EXAMPLES
  PostgreSQL with defaults (OV, RSA 3072, localhost, user postgres):
    .\GenerateDatabaseCertificate.ps1
  Check first, nothing is made:
    .\GenerateDatabaseCertificate.ps1 -Database mysql -Type ev -Plan
  MariaDB, own server name, three users, more SAN:
    .\GenerateDatabaseCertificate.ps1 -Database mariadb -Hostname db01.nextmantra.internal ``
        -User root,appuser,reporting -Dns db01 -IPAddress 10.10.2.20
  Raksaka PKI, EV, RSA 4096, SHA-384:
    .\GenerateDatabaseCertificate.ps1 -Pki raksaka -Type ev -KeySize 4096 -Hash sha384
  PostgreSQL cluster of two nodes with a replication user:
    .\GenerateDatabaseCertificate.ps1 -Hostname pg1,pg2 -User postgres -ClusterNode pg1:replicator,pg2:replicator
  A product that is not in the list:
    .\GenerateDatabaseCertificate.ps1 -Database generic -Label cockroachdb

EXIT CODE
  0 = done, 1 = failed (nothing is left behind except what the message names).
"@ | Write-Host
}

# ============================================================
# SMALL HELPERS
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

# ============================================================
# TOOLS: OpenSSL, 7-Zip
# ============================================================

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

function Find-SevenZip {
    param([string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        if (-not (Test-Path -LiteralPath $Explicit -PathType Leaf)) { Fail "-SevenZipPath was not found: $Explicit" }
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    foreach ($n in '7z', '7z.exe', '7zz', '7za', '7za.exe') { $c = Get-Command $n -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c -and $c.Source) { return $c.Source } }
    if ($IsWindows) {
        foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\Program Files', 'C:\Program Files (x86)')) {
            if ([string]::IsNullOrWhiteSpace($base)) { continue }
            $p = Join-Path $base '7-Zip\7z.exe'; if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
        }
    }
    Fail "7-Zip was not found. Install it (winget install 7zip.7zip, or Install-DevEnvironment.ps1), or give -SevenZipPath. A zip without a password is never made."
}

# ============================================================
# PKI: profile, folder, manifest, chain
# ============================================================

$script:ToolsIni = $null
function Get-ToolSetting {
    param([string]$Section, [string]$Key, [string]$Default = '')
    if ($null -eq $script:ToolsIni) {
        $p = Join-Path $script:ScriptRoot 'pki_tools.cnf'
        $script:ToolsIni = if (Test-Path -LiteralPath $p -PathType Leaf) { Read-Ini -Path $p } else { @{} }
    }
    return (Get-IniValue -Ini $script:ToolsIni -Section $Section -Key $Key -Default $Default)
}

function Get-ProfileToken { param([string]$Name) if ($Name -eq 'agantra') { return 'default' } return $Name }
function Get-ProfileFromToken { param([string]$Token) if ($Token -eq 'default') { return 'agantra' } return $Token }

function Get-ProfileList {
    $list = @()
    foreach ($f in Get-ChildItem -LiteralPath $script:ScriptRoot -File -Filter '*_pki.cnf' -ErrorAction SilentlyContinue) {
        $list += [pscustomobject]@{ Name = ($f.BaseName -replace '_pki$', '').ToLowerInvariant(); ConfigPath = $f.FullName }
    }
    return $list
}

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

# ============================================================
# SUBJECT
# ============================================================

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
    $pick = {
        param([string]$Field, [string]$ParamValue, [string]$IniKey, [string]$CaOid, [bool]$CopyFromCa = $true)
        if (-not [string]::IsNullOrWhiteSpace($ParamValue)) { $src[$Field] = 'parameter'; return (ConvertTo-Ascii $ParamValue) }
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

# ============================================================
# SAN
# ============================================================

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

function Expand-IpRange {
    param([string]$Range)
    $parts = $Range -split '\s*-\s*'
    $a = $null; $b = $null
    if ($parts.Count -ne 2 -or -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$a) -or -not [System.Net.IPAddress]::TryParse($parts[1], [ref]$b)) { Fail "Invalid IP range in [ development_san ]: '$Range'" }
    $x = $a.GetAddressBytes(); $y = $b.GetAddressBytes()
    if ($x.Length -ne 4 -or $y.Length -ne 4) { Fail "An IP range must be IPv4: '$Range'" }
    [array]::Reverse($x); [array]::Reverse($y)
    $from = [BitConverter]::ToUInt32($x, 0); $to = [BitConverter]::ToUInt32($y, 0)
    if ($to -lt $from -or ($to - $from) -gt 255) { Fail "An IP range may hold at most 256 addresses: '$Range'" }
    $out = @()
    for ($i = $from; $i -le $to; $i++) { $bytes = [BitConverter]::GetBytes([uint32]$i); [array]::Reverse($bytes); $out += ([System.Net.IPAddress]::new($bytes)).ToString() }
    return $out
}

function Get-DevSan {
    param($Ini)
    $entries = @(Get-IniEntries -Ini $Ini -Section 'development_san')
    $dns = [System.Collections.Generic.List[string]]::new(); $ip = [System.Collections.Generic.List[string]]::new(); $mail = [System.Collections.Generic.List[string]]::new()
    $used = 0
    foreach ($e in $entries) {
        if ([string]::IsNullOrWhiteSpace([string]$e.Value)) { continue }
        $used++
        if ($e.Key -match '^(?i)DNS(\.\d+)?$') { [void]$dns.Add($e.Value.Trim()) }
        elseif ($e.Key -match '^(?i)IP(\.\d+)?$') { [void]$ip.Add($e.Value.Trim()) }
        elseif ($e.Key -match '^(?i)IPRange(\.\d+)?$') { foreach ($x in (Expand-IpRange -Range $e.Value)) { [void]$ip.Add($x) } }
        elseif ($e.Key -match '^(?i)email(\.\d+)?$') { [void]$mail.Add($e.Value.Trim()) }
        else { Fail "[ development_san ] in the profile cnf: unknown key '$($e.Key)'. Use DNS.n, IP.n, IPRange.n or email.n." }
    }
    if ($used -eq 0) {
        foreach ($x in $script:DevSanDefault.Dns) { [void]$dns.Add($x) }
        foreach ($x in $script:DevSanDefault.Ip) { [void]$ip.Add($x) }
        foreach ($x in $script:DevSanDefault.Email) { [void]$mail.Add($x) }
        return [pscustomobject]@{ Dns = @($dns); Ip = @($ip); Email = @($mail); Source = 'built-in list' }
    }
    return [pscustomobject]@{ Dns = @($dns); Ip = @($ip); Email = @($mail); Source = 'profile cnf [ development_san ]' }
}

function New-San {
    # first = names that must come first (the host), then the development set, then the user's extras; duplicates removed
    param([string[]]$First, $Dev, [string[]]$ExtraDns, [string[]]$ExtraIp, [string[]]$ExtraEmail)
    $dns = [System.Collections.Generic.List[string]]::new(); $ip = [System.Collections.Generic.List[string]]::new(); $mail = [System.Collections.Generic.List[string]]::new()
    $seenIp = @{}
    $addDns = { param($d) $d = $d.Trim(); if (-not (Test-DnsName -Name $d)) { Fail "Invalid DNS name for the SAN: '$d'" }; if (-not ($dns | Where-Object { $_ -ieq $d })) { [void]$dns.Add($d) } }
    $addIp = { param($a) $t = $null; if (-not [System.Net.IPAddress]::TryParse($a.Trim(), [ref]$t)) { Fail "Invalid IP address for the SAN: '$a'" }; $k = $t.ToString(); if (-not $seenIp.ContainsKey($k)) { $seenIp[$k] = $true; [void]$ip.Add($k) } }
    foreach ($f in @($First)) {
        if ([string]::IsNullOrWhiteSpace($f)) { continue }
        $t = $null
        if ([System.Net.IPAddress]::TryParse($f.Trim(), [ref]$t)) { & $addIp $f } else { & $addDns $f }
    }
    foreach ($d in $Dev.Dns) { & $addDns $d }
    foreach ($a in $Dev.Ip) { & $addIp $a }
    foreach ($m in $Dev.Email) { if (-not ($mail | Where-Object { $_ -ieq $m })) { [void]$mail.Add($m) } }
    foreach ($d in @($ExtraDns)) { if (-not [string]::IsNullOrWhiteSpace($d)) { & $addDns $d } }
    foreach ($a in @($ExtraIp)) { if (-not [string]::IsNullOrWhiteSpace($a)) { & $addIp $a } }
    foreach ($m in @($ExtraEmail)) {
        if ([string]::IsNullOrWhiteSpace($m)) { continue }
        if ($m -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { Fail "Invalid e-mail address for the SAN: '$m'" }
        if (-not ($mail | Where-Object { $_ -ieq $m })) { [void]$mail.Add($m.Trim()) }
    }
    return [pscustomobject]@{ Dns = @($dns); Ip = @($ip); Email = @($mail) }
}

# ============================================================
# POLICIES AND LOCATIONS (profile cnf, same rules as the other leaf generators)
# ============================================================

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

# ============================================================
# ISSUING
# ============================================================

function Read-Pem {
    param([string]$Path)
    return (((Get-Content -LiteralPath $Path -Raw) -replace "`r", '').TrimEnd() + "`n")
}

function New-DbCertificate {
    <#
      One leaf: key -> config -> CSR -> the issuing intermediate signs it with `openssl ca` (its own index.txt / serial are
      updated, as for every other leaf of the PKI) -> certificate, chain, PFX and the files this database needs.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('server', 'client', 'serverclient')][string]$Role,
        [Parameter(Mandatory)][string]$Cn,
        [Parameter(Mandatory)][string]$Stem,
        [Parameter(Mandatory)][string]$Dir,
        [Parameter(Mandatory)]$San,
        [string]$NodeHost = '',
        [string]$UserName = ''
    )
    $c = $script:Ctx
    $cas = $c.Cas
    $key = Join-Path $Dir "$Stem.key"; $csr = Join-Path $Dir "$Stem.csr"; $crt = Join-Path $Dir "$Stem.crt"
    $cnf = Join-Path $Dir "$Stem.cnf"; $pem = Join-Path $Dir "$Stem.pem"; $pfx = Join-Path $Dir "$Stem.pfx"
    $issuerCnf = Join-Path $Dir "$Stem.issuer.tmp.cnf"

    $eku = switch ($Role) { 'server' { 'serverAuth' } 'client' { 'clientAuth' } default { 'serverAuth,clientAuth' } }

    # ---- key ----
    [void](Invoke-Ssl -Arguments @('genpkey', '-algorithm', 'RSA', '-pkeyopt', "rsa_keygen_bits:$($c.KeySize)", '-out', $key))
    Set-PrivateFile -Path $key

    # ---- configuration ----
    $L = [System.Collections.Generic.List[string]]::new()
    [void]$L.Add('[ req ]'); [void]$L.Add('prompt = no'); [void]$L.Add('utf8 = yes'); [void]$L.Add('string_mask = utf8only')
    [void]$L.Add('distinguished_name = dn'); [void]$L.Add('')
    [void]$L.Add('[ dn ]')
    foreach ($pair in (Get-DnPairs -Subject $c.Subject -Level $c.Level -Cn $Cn)) { [void]$L.Add("$($pair[0]) = $(ConvertTo-ConfValue $pair[1])") }
    [void]$L.Add('')
    $loc = Add-PolicyAndLocationLines -Lines $L -Policies $c.Policies -Ini $c.Ini -Slug $cas.Issuer.Slug
    [void]$L.Add('[ san ]')
    $i = 0; foreach ($d in $San.Dns) { $i++; [void]$L.Add("DNS.$i = $(ConvertTo-ConfValue $d)") }
    $i = 0; foreach ($a in $San.Ip) { $i++; [void]$L.Add("IP.$i = $a") }
    $i = 0; foreach ($m in $San.Email) { $i++; [void]$L.Add("email.$i = $(ConvertTo-ConfValue $m)") }
    [void]$L.Add('')
    [void]$L.Add('[ ext ]')
    [void]$L.Add('basicConstraints = critical,CA:false')
    [void]$L.Add('keyUsage = critical,digitalSignature,keyEncipherment')
    [void]$L.Add("extendedKeyUsage = $eku")
    [void]$L.Add('subjectKeyIdentifier = hash')
    [void]$L.Add('authorityKeyIdentifier = keyid,issuer')
    [void]$L.Add('subjectAltName = @san')
    [void]$L.Add("certificatePolicies = $($loc.PolicyRefs)")
    if ($loc.Crl) { [void]$L.Add('crlDistributionPoints = @loc_crl') }
    if ($loc.Aia) { [void]$L.Add('authorityInfoAccess = @loc_aia') }
    Write-Utf8NoBom -Path $cnf -Content (($L -join "`n") + "`n")

    # ---- CSR ----
    [void](Invoke-Ssl -Arguments @('req', '-new', '-key', $key, '-config', $cnf, '-out', $csr, '-sha256'))

    # ---- issue: the issuer's own configuration and database ----
    $issuerText = [System.IO.File]::ReadAllText($cas.Issuer.Cnf)
    if ($issuerText -match '(?m)^\[ policy_any \]\s*$' -and $issuerText -notmatch '(?m)^organizationIdentifier\s*=') {
        $issuerText = $issuerText -replace '(?m)^(\[ policy_any \]\s*)$', "`$1`norganizationIdentifier = optional"
    }
    Write-Utf8NoBom -Path $issuerCnf -Content $issuerText
    [void](Invoke-Ssl -Conf $issuerCnf -Arguments @('ca', '-batch', '-notext', '-utf8', '-preserveDN', '-config', $issuerCnf, '-in', $csr, '-out', $crt,
            '-extfile', $cnf, '-extensions', 'ext', '-days', [string]$c.Days, '-md', $c.Hash))
    if (-not (Test-Path -LiteralPath $crt -PathType Leaf)) { Fail "OpenSSL did not write the certificate $crt" }

    # ---- chain: leaf + intermediate + quadrant root + track root (the self-signed Enterprise Root is installed on clients) ----
    $chainOnly = (Read-Pem $cas.Issuer.Crt) + (Read-Pem $cas.Quad.Crt) + (Read-Pem $cas.Track.Crt)
    $chainFile = Join-Path $Dir "$Stem.chain.tmp"
    Write-Utf8NoBom -Path $chainFile -Content $chainOnly
    Write-Utf8NoBom -Path $pem -Content ((Read-Pem $crt) + $chainOnly)

    # ---- PFX ----
    $pfxArgs = @('pkcs12', '-export', '-inkey', $key, '-in', $crt, '-certfile', $chainFile, '-name', $Stem, '-out', $pfx, '-passout', 'env:AGANTRA_DBCERT_PFX')
    if ($c.LegacyPfx) { $pfxArgs += @('-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1') }
    [void](Invoke-Ssl -Arguments $pfxArgs -Env @{ AGANTRA_DBCERT_PFX = $c.PfxPassword })

    # ---- the files this database needs ----
    $extra = @()
    switch ($c.Database) {
        'postgresql' {
            if ($Role -ne 'server') {
                $pk8 = Join-Path $Dir "$Stem.pk8"
                [void](Invoke-Ssl -Arguments @('pkey', '-in', $key, '-outform', 'DER', '-out', $pk8))
                $extra += "$Stem.pk8"
            }
        }
        'mongodb' {
            $kc = Join-Path $Dir "$Stem.keycert.pem"
            Write-Utf8NoBom -Path $kc -Content ((Read-Pem $key) + (Read-Pem $crt) + $chainOnly)
            Set-PrivateFile -Path $kc
            $extra += "$Stem.keycert.pem"
        }
        { $_ -in 'mysql', 'mariadb' } {
            $trad = Join-Path $Dir "$Stem.key.trad"
            [void](Invoke-Ssl -Arguments @('pkey', '-in', $key, '-traditional', '-out', $trad))
            Move-Item -LiteralPath $trad -Destination $key -Force
            Set-PrivateFile -Path $key
        }
    }

    # ---- checks of what was written ----
    $info = Test-DbCertificate -Role $Role -Cn $Cn -Crt $crt -Key $key -Pem $pem -ChainFile $chainFile -San $San -NodeHost $NodeHost

    Remove-Item -LiteralPath $csr, $cnf, $issuerCnf, $chainFile -Force -ErrorAction SilentlyContinue
    foreach ($f in @($pfx, $pem)) { if (Test-Path -LiteralPath $f) { Set-PrivateFile -Path $f } }

    $files = @("$Stem.crt", "$Stem.pem", "$Stem.key", "$Stem.pfx") + $extra
    return [pscustomobject]@{
        Role = $Role; Cn = $Cn; Stem = $Stem; Dir = $Dir; NodeHost = $NodeHost; User = $UserName; Files = $files
        Serial = $info.Serial; Sha256 = $info.Sha256; NotBefore = $info.NotBefore; NotAfter = $info.NotAfter
        SubjectRfc2253 = $info.SubjectRfc2253; SubjectSlash = $info.SubjectSlash; San = $San
    }
}

function Test-DbCertificate {
    param([string]$Role, [string]$Cn, [string]$Crt, [string]$Key, [string]$Pem, [string]$ChainFile, $San, [string]$NodeHost)
    $c = $script:Ctx
    $name = Split-Path -Leaf $Crt
    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Crt)
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($x)
        if ($null -eq $rsa -or ($rsa.ExportParameters($false).Modulus.Length * 8) -ne $c.KeySize) { Fail "$name : the key is not RSA $($c.KeySize)." }
        $sigOid = @{ sha256 = '1.2.840.113549.1.1.11'; sha384 = '1.2.840.113549.1.1.12'; sha512 = '1.2.840.113549.1.1.13' }[$c.Hash]
        if ($x.SignatureAlgorithm.Value -ne $sigOid) { Fail "$name : the signature algorithm is $($x.SignatureAlgorithm.Value), expected $sigOid ($($c.Hash) with RSA)." }
        $ku = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension] } | Select-Object -First 1
        if ($null -eq $ku -or -not $ku.Critical -or -not ($ku.KeyUsages.HasFlag([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature)) -or -not ($ku.KeyUsages.HasFlag([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment))) { Fail "$name : key usage is not critical digitalSignature + keyEncipherment." }
        $ekuExt = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } | Select-Object -First 1
        $oids = @($ekuExt.EnhancedKeyUsages | ForEach-Object { $_.Value })
        $want = switch ($Role) { 'server' { @('1.3.6.1.5.5.7.3.1') } 'client' { @('1.3.6.1.5.5.7.3.2') } default { @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') } }
        if ((($oids | Sort-Object) -join ',') -ne (($want | Sort-Object) -join ',')) { Fail "$name : extended key usage is '$($oids -join ',')', expected '$($want -join ',')'." }
        $bc = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } | Select-Object -First 1
        if ($null -eq $bc -or $bc.CertificateAuthority) { Fail "$name : basic constraints are not CA:false." }
        $span = ($x.NotAfter.ToUniversalTime() - $x.NotBefore.ToUniversalTime()).TotalDays
        if ($c.Level -eq 'ev' -and $span -gt ($script:EvMaxDays + 0.01)) { Fail "$name : an EV certificate is valid $([int]$span) days (maximum $($script:EvMaxDays))." }
        if ($c.Level -eq 'ov' -and $span -lt ($script:OvMinDays - 0.01)) { Fail "$name : an OV certificate is valid $([int]$span) days (minimum $($script:OvMinDays))." }
        $sha = $x.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $info = @{ Serial = $x.SerialNumber; Sha256 = $sha; NotBefore = $x.NotBefore.ToUniversalTime(); NotAfter = $x.NotAfter.ToUniversalTime() }
    }
    finally { $x.Dispose() }

    # SAN, from OpenSSL's own text
    $sanText = (Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-ext', 'subjectAltName')).StdOut
    foreach ($d in $San.Dns) { if ($sanText -notmatch ('(?i)DNS:' + [regex]::Escape($d) + '(,|\s|$)')) { Fail "$name : the SAN lacks DNS:$d" } }
    if ($Role -eq 'server' -and $sanText -notmatch ('(?i)DNS:' + [regex]::Escape($Cn) + '(,|\s|$)') -and $sanText -notmatch ('(?i)IP Address:' + [regex]::Escape($Cn) + '(,|\s|$)')) { Fail "$name : the CN '$Cn' is not in the SAN." }

    # the key belongs to the certificate
    $p1 = ((Invoke-Ssl -Arguments @('pkey', '-in', $Key, '-pubout')).StdOut -replace '\s', '')
    $p2 = ((Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-pubkey')).StdOut -replace '\s', '')
    if ($p1 -ne $p2) { Fail "$name : the private key does not match the certificate." }

    # the chain, for the purpose(s) of this certificate
    $purposes = switch ($Role) { 'server' { @('sslserver') } 'client' { @('sslclient') } default { @('sslserver', 'sslclient') } }
    foreach ($pu in $purposes) {
        $r = Invoke-Ssl -AllowFailure -Arguments @('verify', '-CAfile', $c.Cas.Root.Crt, '-untrusted', $ChainFile, '-purpose', $pu, $Crt)
        if ($r.ExitCode -ne 0 -or $r.StdOut -notmatch ':\s*OK') { Fail "$name does not verify against the CA chain for purpose $pu :`n$($r.StdErr.Trim())$($r.StdOut.Trim())" }
    }

    $subj = (Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-subject', '-nameopt', 'RFC2253')).StdOut.Trim() -replace '^subject\s*=\s*', ''
    $slash = (Invoke-Ssl -Arguments @('x509', '-in', $Crt, '-noout', '-subject', '-nameopt', 'compat')).StdOut.Trim() -replace '^subject\s*=\s*', ''
    $info['SubjectRfc2253'] = $subj; $info['SubjectSlash'] = $slash
    return [pscustomobject]$info
}

# ============================================================
# README TEXT (one template per database; {{NAME}} markers are replaced)
# ============================================================

function Expand-Template {
    param([string]$Text, [hashtable]$Map)
    foreach ($k in $Map.Keys) { $Text = $Text.Replace("{{$k}}", [string]$Map[$k]) }
    return $Text
}

$script:ReadmeCommon = @'
{{DISPLAY}} TLS CERTIFICATES
Generated {{DATE}} by GenerateDatabaseCertificate.ps1 {{VERSION}}   (Agantra Inovatif OÜ / NextMantra)
PRIVATE PKI: for development and projects. These certificates are not publicly trusted.

PACKAGE
  Database target   : {{DATABASE}}
  Validation        : {{LEVEL}}   RSA {{KEYSIZE}} / {{HASH}}
  Valid             : {{NOTBEFORE}}  to  {{NOTAFTER}}   ({{DAYS}} days)
  Issuer            : {{ISSUER}}
  PKI               : profile {{PROFILE}}, folder {{PKIFOLDER}}
  Key usage         : digitalSignature + keyEncipherment (critical) on every certificate
  Password of every .pfx file: {{PFXPASSWORD}}
  (This README is inside the encrypted zip. Keep it there; do not copy the password into tickets or chat.)

FILES
  ca\ca-chain.pem   Enterprise Root, Classic Root, Q1 Root and the intermediate, root first.
                    The trust file: servers use it to verify clients, clients use it to verify the server.
  ca\root.crt  ca\classic-root.crt  ca\q1-root.crt  ca\{{ISSUERID}}.crt    the same certificates one by one
  <name>.crt        the certificate only
  <name>.pem        the certificate + the intermediates (what a server presents)
  <name>.key        the private key, NOT encrypted (the database starts without asking for a passphrase)
  <name>.pfx        certificate + key + chain in one PKCS#12 file (password above)
{{EXTRAFILES}}
CERTIFICATES
{{CERTLIST}}

BEFORE YOU START
  * Install ca\root.crt, ca\classic-root.crt and ca\q1-root.crt on every client machine as trusted roots,
    or point the client at ca\ca-chain.pem (the steps below do this).
  * Copy the .key files to the machine that needs them only. Linux: owner = the database account, chmod 600.
  * Every certificate has the development names (localhost, 127.0.0.1, ::1, *.nextmantra.internal ...) and
    the host name you asked for in its SAN. Connect with one of those names.

'@

$script:ReadmePostgres = @'
POSTGRESQL (port {{PORT}})
  Server
    1. Copy to the server (Linux: for example /etc/postgresql/ssl/, Windows: the data folder):
         server\{{SERVER}}.pem   ->  server.crt     (certificate + intermediates)
         server\{{SERVER}}.key   ->  server.key     (Linux: chown postgres:postgres, chmod 600)
         ca\ca-chain.pem         ->  root.crt       (verifies the client certificates)
    2. postgresql.conf (use absolute paths):
         ssl = on
         ssl_cert_file = '/etc/postgresql/ssl/server.crt'
         ssl_key_file  = '/etc/postgresql/ssl/server.key'
         ssl_ca_file   = '/etc/postgresql/ssl/root.crt'
         ssl_min_protocol_version = 'TLSv1.2'
    3. pg_hba.conf, certificate login: the role name must be the CN of the client certificate. No password.
         hostssl  all  all  127.0.0.1/32  cert
         hostssl  all  all  ::1/128       cert
       (Put these lines above any other host line for the same addresses.)
    4. Roles (one per client certificate; postgres exists already):
         CREATE ROLE appuser LOGIN;
    5. Restart:   sudo systemctl restart postgresql      Windows: Restart-Service postgresql-x64-<version>
  Client (psql)
       psql "host=localhost port={{PORT}} dbname=postgres user={{CLIENTUSER}} sslmode=verify-full sslrootcert=ca/ca-chain.pem sslcert=client/{{CLIENT}}.pem sslkey=client/{{CLIENT}}.key"
     Linux: chmod 600 client/{{CLIENT}}.key first (psql refuses a key readable by others).
     Short form: copy client\{{CLIENT}}.pem, .key and ca-chain.pem to ~/.postgresql/ as postgresql.crt,
     postgresql.key and root.crt, then:  psql "host=localhost dbname=postgres user={{CLIENTUSER}} sslmode=verify-full"
  Client (JDBC)
       jdbc:postgresql://localhost:{{PORT}}/postgres?sslmode=verify-full&sslrootcert=ca-chain.pem&sslcert=client.pem&sslkey=client.pk8
     (client\<name>.pk8 is the key in the PKCS#8 DER form the PostgreSQL JDBC driver reads.)
  Prove it works
       SELECT ssl, client_dn FROM pg_stat_ssl WHERE pid = pg_backend_pid();     -> ssl = t, client_dn = the CN you used
       openssl s_client -starttls postgres -connect localhost:{{PORT}} -CAfile ca/ca-chain.pem -cert client/{{CLIENT}}.pem -key client/{{CLIENT}}.key -verify_hostname localhost
     If the login fails: the server log says why (no pg_hba line matched / certificate verify failed / role does not exist).
  Cluster / replication
     Use the serverclient certificate of the node: ssl_cert_file / ssl_key_file as above for the server side,
     and in primary_conninfo: sslmode=verify-full sslcert=... sslkey=... sslrootcert=... user=<its CN>.
'@

$script:ReadmeMysql = @'
{{DISPLAY}} (port {{PORT}})
  Server
    1. Copy to the server (for example /etc/mysql/ssl/):
         server\{{SERVER}}.pem   ->  server.pem      (certificate + intermediates)
         server\{{SERVER}}.key   ->  server.key      (traditional RSA format; chown the database account, chmod 600)
         ca\ca-chain.pem         ->  ca-chain.pem
    2. Configuration file, section [mysqld]:
         ssl_ca   = /etc/mysql/ssl/ca-chain.pem
         ssl_cert = /etc/mysql/ssl/server.pem
         ssl_key  = /etc/mysql/ssl/server.key
         tls_version = TLSv1.2,TLSv1.3
         require_secure_transport = ON
    3. Restart the service.
  Accounts: the certificate is required IN ADDITION to the account's normal login (password or plugin):
         CREATE USER IF NOT EXISTS '{{CLIENTUSER}}'@'%' IDENTIFIED BY '<a strong password>' REQUIRE X509;
         GRANT ... ;
     A fresh root account may use socket login only: give it a password first, for example
         ALTER USER 'root'@'localhost' IDENTIFIED BY '<a strong password>' REQUIRE X509;
     To tie an account to ONE certificate instead of any certificate of this CA:
         ALTER USER '{{CLIENTUSER}}'@'%' REQUIRE SUBJECT '<subject below>' AND ISSUER '<issuer>';
     Subject of every client certificate is listed under CERTIFICATES above ("slash form").
  Client
       MySQL    mysql   --host=localhost --user={{CLIENTUSER}} -p --ssl-mode=VERIFY_IDENTITY --ssl-ca=ca/ca-chain.pem --ssl-cert=client/{{CLIENT}}.pem --ssl-key=client/{{CLIENT}}.key
       MariaDB  mariadb --host=localhost --user={{CLIENTUSER}} -p --ssl --ssl-verify-server-cert --ssl-ca=ca/ca-chain.pem --ssl-cert=client/{{CLIENT}}.pem --ssl-key=client/{{CLIENT}}.key
  Prove it works
       SHOW SESSION STATUS LIKE 'Ssl_cipher';        -> a cipher name (TLS_AES_256_GCM_SHA384 ...)
       SELECT CURRENT_USER();
'@

$script:ReadmeMongo = @'
MONGODB (port {{PORT}})
  The .keycert.pem files hold the private key AND the certificate chain in one file, as MongoDB wants them.
  Server
    1. Copy:  server\{{SERVER}}.keycert.pem   and   ca\ca-chain.pem     to the server (chmod 600 the keycert file).
    2. mongod.conf:
         net:
           tls:
             mode: requireTLS
             certificateKeyFile: /etc/mongodb/ssl/{{SERVER}}.keycert.pem
             CAFile: /etc/mongodb/ssl/ca-chain.pem
             allowConnectionsWithoutCertificates: false
         security:
           authorization: enabled
    3. Create the x.509 user once (start mongod with authorization disabled, or use the localhost exception).
       The user NAME is the subject of the client certificate, in RFC 2253 form (listed under CERTIFICATES above):
         db.getSiblingDB("$external").runCommand({ createUser: "<subject of the client certificate>", roles: [ { role: "root", db: "admin" } ] })
    4. Restart mongod with authorization enabled.
  Client (mongosh)
       mongosh --host localhost --port {{PORT}} --tls --tlsCAFile ca/ca-chain.pem --tlsCertificateKeyFile client/{{CLIENT}}.keycert.pem --authenticationDatabase '$external' --authenticationMechanism MONGODB-X509
  Prove it works
       db.runCommand({ connectionStatus: 1 })     -> authenticatedUsers shows the subject
  Replica set / cluster
     Use the serverclient certificate for net.tls.clusterFile with security.clusterAuthMode: x509.
     MongoDB requires the members' certificates to share the same O and OU: they do (same subject fields).
'@

$script:ReadmeRedis = @'
REDIS (TLS port {{PORT}})
  Server (redis.conf, Redis 6 or newer built with TLS)
         port 0
         tls-port {{PORT}}
         tls-cert-file    /etc/redis/tls/{{SERVER}}.pem
         tls-key-file     /etc/redis/tls/{{SERVER}}.key
         tls-ca-cert-file /etc/redis/tls/ca-chain.pem
         tls-auth-clients yes
         tls-protocols "TLSv1.2 TLSv1.3"
     Copy server\{{SERVER}}.pem, .key and ca\ca-chain.pem there (chown redis, chmod 600 the key), restart redis.
  Client
         redis-cli --tls --cacert ca/ca-chain.pem --cert client/{{CLIENT}}.pem --key client/{{CLIENT}}.key -h localhost -p {{PORT}} PING
     A client without a certificate is refused (tls-auth-clients yes). The certificate opens the connection; the
     Redis user is chosen by AUTH / ACL as usual (the "default" user unless you set an ACL). Newer Redis versions
     can map the certificate to an ACL user: see the documentation of your version.
  Prove it works
         redis-cli ... INFO server      and      redis-cli ... CONFIG GET tls-port
'@

$script:ReadmeSqlServer = @'
SQL SERVER (port {{PORT}})
  What the certificate does: it ENCRYPTS the connection and proves the server's name. SQL Server does not log in
  with a client certificate (logins stay SQL / Windows / Entra). The client files are generated for completeness.
  Windows
    1. Import the server certificate into the machine store (elevated PowerShell):
         Import-PfxCertificate -FilePath server\{{SERVER}}.pfx -CertStoreLocation Cert:\LocalMachine\My -Password (Read-Host 'PFX password' -AsSecureString)
    2. Give the SQL Server service account read access to the private key: certlm.msc > Personal > Certificates >
       the certificate > All Tasks > Manage Private Keys > add the service account (Read).
    3. SQL Server Configuration Manager > SQL Server Network Configuration > Protocols for <instance> > Properties:
         Certificate tab: select the certificate.    Flags tab: Force Encryption = Yes.
       Restart the SQL Server service.
    4. On every client: trust the roots and the intermediate.
         Import-Certificate -FilePath ca\root.crt         -CertStoreLocation Cert:\LocalMachine\Root
         Import-Certificate -FilePath ca\classic-root.crt -CertStoreLocation Cert:\LocalMachine\Root
         Import-Certificate -FilePath ca\q1-root.crt      -CertStoreLocation Cert:\LocalMachine\Root
         Import-Certificate -FilePath ca\{{ISSUERID}}.crt -CertStoreLocation Cert:\LocalMachine\CA
  Linux (SQL Server 2019 or newer)
         sudo cp server/{{SERVER}}.pem /etc/ssl/certs/mssql.pem
         sudo cp server/{{SERVER}}.key /etc/ssl/private/mssql.key ; sudo chown mssql:mssql /etc/ssl/private/mssql.key ; sudo chmod 600 /etc/ssl/private/mssql.key
         sudo /opt/mssql/bin/mssql-conf set network.tlscert /etc/ssl/certs/mssql.pem
         sudo /opt/mssql/bin/mssql-conf set network.tlskey /etc/ssl/private/mssql.key
         sudo /opt/mssql/bin/mssql-conf set network.tlsprotocols 1.2
         sudo /opt/mssql/bin/mssql-conf set network.forceencryption 1
         sudo systemctl restart mssql-server
       Clients: put ca/ca-chain.pem where the client library looks for trusted CAs (for example /etc/ssl/certs).
  Connect and prove it works
         sqlcmd -S localhost -E -N                    (-N = encrypt and check the certificate; do NOT add -C)
         SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID;    -> TRUE
  The certificate meets the SQL Server requirements: RSA, serverAuth, digitalSignature + keyEncipherment, the host
  name in the SAN, an exportable PFX. Connect with a name that is in the SAN.
'@

$script:ReadmeOracle = @'
ORACLE (TCPS port {{PORT}})
  Oracle keeps its certificates in a WALLET (made with orapki). Steps for a server; a client does the same with its
  own .pfx. If orapki rejects a .pfx, run the generator again with -LegacyPfx (older orapki builds read 3DES only).
  1. Wallet (use your own wallet password):
         orapki wallet create -wallet /opt/oracle/wallet -auto_login -pwd <wallet password>
         orapki wallet import_pkcs12 -wallet /opt/oracle/wallet -pkcs12file server/{{SERVER}}.pfx -pkcs12pwd {{PFXPASSWORD}} -pwd <wallet password>
         orapki wallet add -wallet /opt/oracle/wallet -trusted_cert -cert ca/root.crt -pwd <wallet password>
         orapki wallet add -wallet /opt/oracle/wallet -trusted_cert -cert ca/classic-root.crt -pwd <wallet password>
         orapki wallet add -wallet /opt/oracle/wallet -trusted_cert -cert ca/q1-root.crt -pwd <wallet password>
         orapki wallet add -wallet /opt/oracle/wallet -trusted_cert -cert ca/{{ISSUERID}}.crt -pwd <wallet password>
  2. sqlnet.ora (server and client):
         WALLET_LOCATION = (SOURCE = (METHOD = FILE) (METHOD_DATA = (DIRECTORY = /opt/oracle/wallet)))
         SSL_CLIENT_AUTHENTICATION = TRUE
         SSL_VERSION = 1.2
         SSL_SERVER_DN_MATCH = TRUE
  3. listener.ora: add an endpoint   (ADDRESS = (PROTOCOL = TCPS)(HOST = localhost)(PORT = {{PORT}}))   and reload the listener.
  4. Database user that logs in with the certificate (the DN is listed under CERTIFICATES above; compare it with
     the output of  orapki wallet display -wallet <client wallet>):
         CREATE USER "{{CLIENTUSER}}" IDENTIFIED EXTERNALLY AS '<DN of the client certificate>';
         GRANT CREATE SESSION TO "{{CLIENTUSER}}";
     (An existing account such as SYSTEM:  ALTER USER system IDENTIFIED EXTERNALLY AS '<DN>';)
  5. tnsnames.ora entry with (PROTOCOL = TCPS) (PORT = {{PORT}}), then:   sqlplus /@<entry>
  Oracle versions differ in wallet and DN-matching details: check the documentation of your release.
'@

$script:ReadmeGeneric = @'
{{DISPLAY}} (generic)
  The generic package holds the common files only. Which one a product wants:
    server certificate chain : server\{{SERVER}}.pem        server private key : server\{{SERVER}}.key
    trust file for verifying : ca\ca-chain.pem              client chain / key : client\{{CLIENT}}.pem / .key
    one-file PKCS#12         : <name>.pfx (password above)
  Check a server and a client before you configure the product:
    openssl s_server -accept 8443 -cert server/{{SERVER}}.pem -key server/{{SERVER}}.key -CAfile ca/ca-chain.pem -Verify 1
    openssl s_client -connect localhost:8443 -CAfile ca/ca-chain.pem -cert client/{{CLIENT}}.pem -key client/{{CLIENT}}.key -verify_hostname localhost
  Both sides must print "Verification: OK" / "Verify return code: 0 (ok)".
'@

# ============================================================
# PACKAGE TEXT
# ============================================================

function Get-CertListText {
    param($Certs)
    $sb = [System.Text.StringBuilder]::new()
    foreach ($c in $Certs) {
        $kind = switch ($c.Role) { 'server' { 'server' } 'client' { 'client' } default { 'cluster node' } }
        $rel = (Split-Path -Leaf $c.Dir) + '\' + $c.Stem
        [void]$sb.AppendLine("  [$kind] CN = $($c.Cn)")
        [void]$sb.AppendLine("      files      : $($c.Files -join '  ')   (in $($rel -replace '[^\\]+$', ''))")
        [void]$sb.AppendLine("      serial     : $($c.Serial)")
        [void]$sb.AppendLine("      SHA-256    : $($c.Sha256)")
        [void]$sb.AppendLine("      subject    : $($c.SubjectRfc2253)    (RFC 2253)")
        [void]$sb.AppendLine("                   $($c.SubjectSlash)    (slash form)")
        if ($c.Role -ne 'client') { [void]$sb.AppendLine("      host names : $(($c.San.Dns | Select-Object -First 4) -join ', ') ... ($($c.San.Dns.Count) DNS, $($c.San.Ip.Count) IP)") }
        [void]$sb.AppendLine('')
    }
    return $sb.ToString().TrimEnd("`r", "`n")
}

function New-ReadmeText {
    param($Meta, $Certs)
    $db = $script:Databases[$Meta.Database]
    $servers = @($Certs | Where-Object { $_.Role -eq 'server' }); $clients = @($Certs | Where-Object { $_.Role -eq 'client' }); $nodes = @($Certs | Where-Object { $_.Role -eq 'serverclient' })
    $s1 = if ($servers.Count) { $servers[0] } else { $nodes[0] }
    $c1 = if ($clients.Count) { $clients[0] } else { $nodes[0] }
    $extra = ''
    switch ($Meta.Database) {
        'postgresql' { $extra = "  <name>.pk8        (client and cluster certificates) the private key in PKCS#8 DER form, for the PostgreSQL JDBC driver`n" }
        'mongodb'    { $extra = "  <name>.keycert.pem  private key + certificate + intermediates in ONE file, as MongoDB wants it`n" }
        { $_ -in 'mysql', 'mariadb' } { $extra = "  (the .key files are in the traditional 'RSA PRIVATE KEY' format, which every MySQL and MariaDB build reads)`n" }
    }
    $map = @{
        DISPLAY = $(if ($Meta.Database -eq 'generic' -and $Meta.Label) { $Meta.Label } else { $db.Display }); DATE = $Meta.Date; VERSION = $script:ScriptVersion
        DATABASE = $Meta.Tag; LEVEL = $Meta.Level.ToUpperInvariant(); KEYSIZE = $Meta.KeySize; HASH = $Meta.Hash.ToUpperInvariant()
        NOTBEFORE = $Meta.NotBefore.ToString('yyyy-MM-dd HH:mm') + ' UTC'; NOTAFTER = $Meta.NotAfter.ToString('yyyy-MM-dd HH:mm') + ' UTC'; DAYS = $Meta.Days
        ISSUER = $Meta.IssuerCn; ISSUERID = $Meta.IssuerId; PROFILE = $Meta.Profile; PKIFOLDER = $Meta.PkiFolder
        PFXPASSWORD = $Meta.PfxPassword; EXTRAFILES = $extra; CERTLIST = (Get-CertListText -Certs $Certs)
        PORT = $db.Port; SERVER = $s1.Stem; CLIENT = $c1.Stem; CLIENTUSER = $c1.Cn
    }
    $body = switch ($Meta.Database) {
        'postgresql' { $script:ReadmePostgres }
        { $_ -in 'mysql', 'mariadb' } { $script:ReadmeMysql }
        'mongodb' { $script:ReadmeMongo }
        'redis' { $script:ReadmeRedis }
        'sqlserver' { $script:ReadmeSqlServer }
        'oracle' { $script:ReadmeOracle }
        default { $script:ReadmeGeneric }
    }
    $text = (Expand-Template -Text $script:ReadmeCommon -Map $map) + (Expand-Template -Text $body -Map $map)
    if ($nodes.Count -gt 0) {
        $text += "`nCLUSTER NODES`n  serverclient-* certificates carry serverAuth AND clientAuth (the node acts as server and as client). CN = the replication user;`n  the node's host name is in the SAN. Install one per node as its server certificate and use it as its client certificate for replication.`n"
    }
    $text += "`nREMOVE / RENEW`n  Certificates are not revoked by deleting files. Generate a new package with the same command; the old serials stay in the PKI's issued list.`n"
    return ($text -replace "`r`n", "`n")
}

function New-ManifestText {
    param($Meta, $Certs, [string]$Root)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine("MANIFEST   GenerateDatabaseCertificate.ps1 $($script:ScriptVersion)   $($Meta.Date)")
    [void]$sb.AppendLine("Database $($Meta.Tag)   $($Meta.Level.ToUpperInvariant())   RSA $($Meta.KeySize)   $($Meta.Hash)   issuer $($Meta.IssuerCn)")
    [void]$sb.AppendLine('SHA-256 of every file in the zip (except this one and README.txt):')
    [void]$sb.AppendLine('')
    foreach ($f in Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName) {
        if ($f.Name -in 'MANIFEST.txt', 'README.txt') { continue }
        $rel = $f.FullName.Substring($Root.Length).TrimStart('\', '/') -replace '/', '\'
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        [void]$sb.AppendLine(('{0}  {1}' -f $h, $rel))
    }
    return $sb.ToString()
}

# ============================================================
# ZIP
# ============================================================

function Invoke-SevenZip {
    param([string]$Exe, [string[]]$Arguments, [string]$WorkDir, [string]$Secret)
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add($a) }
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::new(); $p.StartInfo = $psi
    try {
        [void]$p.Start()
        $err = $p.StandardError.ReadToEndAsync()
        $out = $p.StandardOutput.ReadToEnd(); $p.WaitForExit()
        $e = $err.GetAwaiter().GetResult()
        $code = $p.ExitCode
    }
    finally { $p.Dispose() }
    $text = ($out + "`n" + $e)
    if ($Secret) { $text = $text.Replace($Secret, '[password]') }
    return [pscustomobject]@{ ExitCode = $code; Text = $text }
}

function New-ZipPassword {
    # -ZipPassword > -ZipPasswordEnv > prompt (empty answer = a random one)
    $generated = $false; $plain = ''
    if ($null -ne $ZipPassword) { $plain = ConvertTo-PlainText -Secure $ZipPassword }
    elseif (-not [string]::IsNullOrWhiteSpace($ZipPasswordEnv)) {
        $plain = [Environment]::GetEnvironmentVariable($ZipPasswordEnv)
        if ([string]::IsNullOrEmpty($plain)) { Fail "The environment variable '$ZipPasswordEnv' (-ZipPasswordEnv) is empty or does not exist." }
    }
    else {
        try { $sec = Read-Host -Prompt 'Zip password (at least 12 characters; just press Enter for a random one)' -AsSecureString; $plain = ConvertTo-PlainText -Secure $sec }
        catch { Fail 'No zip password: give -ZipPassword or -ZipPasswordEnv (this run cannot ask).' }
        if ([string]::IsNullOrEmpty($plain)) { $plain = New-Secret -Length 24; $generated = $true }
    }
    if ($plain.Length -lt 12) { Fail 'The zip password must have at least 12 characters.' }
    return [pscustomobject]@{ Value = $plain; Generated = $generated }
}

function Get-ZipName {
    param([string]$Folder, [string]$Base, [bool]$Replace)
    $name = "$Base.zip"; $n = 1
    while ((Test-Path -LiteralPath (Join-Path $Folder $name)) -and -not $Replace) { $n++; $name = "$Base-n$n.zip" }
    return $name
}

function Update-DbIndex {
    param([string]$Folder, $Entry)
    $path = Join-Path $Folder 'database-index.json'
    $list = @()
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try { $list = @(Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable) } catch { Say WARN "database-index.json could not be read and is started again: $($_.Exception.Message.Split("`n")[0])"; $list = @() }
    }
    $list = @($list | Where-Object { $_['zip'] -ne $Entry['zip'] }) + @($Entry)
    $tmp = "$path.tmp"
    Write-Utf8NoBom -Path $tmp -Content ((ConvertTo-Json -InputObject @($list) -Depth 8) + "`n")
    Move-Item -LiteralPath $tmp -Destination $path -Force
    return $path
}

# ============================================================
# MAIN
# ============================================================

function Test-UserName {
    param([string]$Name, [int]$Max, [string]$What)
    if ($Name -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]*$') { Fail "$What '$Name' is not valid: use letters, digits, _ . - (no spaces, no @)." }
    if ($Name.Length -gt $Max) { Fail "$What '$Name' is longer than $Max characters (the limit of this database)." }
}

function Split-List {
    param([string[]]$Values)
    $out = @()
    foreach ($v in @($Values)) { if ($null -eq $v) { continue }; foreach ($p in ($v -split ',')) { $t = $p.Trim(); if ($t -ne '') { $out += $t } } }
    return $out
}

function Get-SafeName { param([string]$Text) return ($Text -replace '[^A-Za-z0-9._-]', '_') }

function Invoke-DbCertMain {
    # ---------------- help ----------------
    $helpWords = @($Rest | Where-Object { $_ -match '^(--help|-h|/\?|-\?|/h|--h)$' })
    if ($Help -or $helpWords.Count -gt 0) { Show-DbHelp; return 0 }
    if ($Version -or @($Rest | Where-Object { $_ -match '^(--version|-v)$' }).Count -gt 0) { Show-ToolVersion -ScriptName 'GenerateDatabaseCertificate.ps1' -Purpose 'Database TLS certificates (server / client / cluster) in one password-protected zip' -NeedSevenZip $true; return 0 }
    if (@($Rest).Count -gt 0) { Fail "Unexpected word(s): $($Rest -join ' ').`nA value with spaces needs quotes, for example  -Organization 'PT Makan Murah Bersama'  (several values: -User a,b,c).`nRun  .\GenerateDatabaseCertificate.ps1 -Help  for the parameters." }

    Write-Banner

    # ---------------- what is asked ----------------
    $dbKey = $Database.Trim().ToLowerInvariant()
    if (-not $script:Databases.Contains($dbKey)) {
        Fail "The database '$Database' is not supported. Supported: $(($script:Databases.Keys) -join ', ').`nFor another product use  -Database generic -Label <name>."
    }
    $db = $script:Databases[$dbKey]
    $tag = $dbKey
    if ($Label -ne '') {
        if ($dbKey -ne 'generic') { Fail '-Label is only for -Database generic.' }
        $tag = $Label.Trim().ToLowerInvariant()
        if ($tag -notmatch '^[a-z][a-z0-9-]{0,30}$') { Fail "-Label must be lowercase letters, digits and '-' (at most 31 characters, starting with a letter): '$Label'" }
        if ($script:Databases.Contains($tag)) { Fail "-Label '$tag' is a supported database: use -Database $tag instead." }
    }
    $level = $Type.Trim().ToLowerInvariant()
    if ($level -notin 'ov', 'ev') { Fail "-Type must be ov or ev (got '$Type')." }

    if ($Algorithm.Trim().ToUpperInvariant() -ne 'RSA') { Fail "Only RSA is accepted ('$Algorithm' is rejected): ECDSA, EdDSA and post-quantum keys are not issued by this script." }
    if ($Curve.Trim() -ne '') { Fail '-Curve is for elliptic-curve keys. This script issues RSA only.' }
    if ($script:KeySizes -notcontains $KeySize) { Fail "-KeySize $KeySize is not allowed. RSA at least 3072 bits: $($script:KeySizes -join ', ')." }
    $hash = $Hash.Trim().ToLowerInvariant() -replace '^sha-', 'sha'
    if ($script:Hashes -notcontains $hash) { Fail "-Hash '$Hash' is not allowed. At least SHA-256: $($script:Hashes -join ', ')." }
    if ($KeySize -eq 8192) { Say WARN 'RSA 8192 is very slow for every TLS handshake. 3072 or 4096 is the usual choice.' }

    if ($level -eq 'ov') {
        if ($Days -eq 0) { $now = [DateTime]::UtcNow; $Days = [int][Math]::Floor(($now.AddYears(5) - $now).TotalDays) }
        if ($Days -lt $script:OvMinDays) { Fail "-Days $Days is too short: an OV certificate here is valid at least $($script:OvMinDays) days (5 years)." }
        if ($Days -gt 3650) { Say WARN "-Days $Days is more than 10 years." }
    }
    else {
        if ($Days -eq 0) { $Days = $script:EvMaxDays }
        if ($Days -lt 1 -or $Days -gt $script:EvMaxDays) { Fail "-Days $Days is not allowed: an EV certificate is valid at most $($script:EvMaxDays) days." }
    }

    $hosts = @(Split-List $Hostname)
    if ($hosts.Count -eq 0) { $hosts = @('localhost') }
    foreach ($h in $hosts) {
        $t = $null
        if ($h.Contains('*')) { Fail "-Hostname '$h': a wildcard is not a host name to connect to. Put wildcard names in -Dns." }
        if (-not [System.Net.IPAddress]::TryParse($h, [ref]$t) -and -not (Test-DnsName -Name $h)) { Fail "-Hostname '$h' is not a valid host name or IP address." }
        if ($h.Length -gt 64) { Fail "-Hostname '$h' is longer than 64 characters (the limit of a common name)." }
    }
    $hosts = @($hosts | Select-Object -Unique)

    $users = @(Split-List $User)
    if ($users.Count -eq 0 -or $IncludeDefaultUser) { $users = @($db.DefaultUser) + $users }
    $users = @($users | Select-Object -Unique)
    foreach ($u in $users) { Test-UserName -Name $u -Max $db.MaxUser -What 'User' }

    $nodes = @()
    foreach ($n in (Split-List $ClusterNode)) {
        $m = [regex]::Match($n, '^(?<h>[^:=]+)[:=](?<u>.+)$')
        if (-not $m.Success) { Fail "-ClusterNode '$n': write it as host:user (for example db1:replicator)." }
        $nh = $m.Groups['h'].Value.Trim(); $nu = $m.Groups['u'].Value.Trim()
        if (-not (Test-DnsName -Name $nh) -or $nh.Contains('*')) { Fail "-ClusterNode '$n': '$nh' is not a valid host name." }
        Test-UserName -Name $nu -Max $db.MaxUser -What 'Cluster user'
        $nodes += [pscustomobject]@{ Host = $nh; User = $nu }
    }

    foreach ($e in (Split-List $Dns)) { if (-not (Test-DnsName -Name $e)) { Fail "-Dns '$e' is not a valid DNS name." } }

    # ---------------- tools ----------------
    $script:Work = Join-Path ([System.IO.Path]::GetTempPath()) ("agantra-dbcert-" + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $script:Work -Force)
    Set-PrivateFile -Path $script:Work
    $sslInfo = Find-OpenSsl -Explicit $OpenSslPath -FromTools (Get-ToolSetting -Section 'openssl' -Key 'Path' -Default '')
    $script:SslExe = $sslInfo.Exe
    $sevenZip = Find-SevenZip -Explicit $SevenZipPath

    # ---------------- the PKI ----------------
    $prof = Resolve-Profile -Name $Pki
    $ini = Read-Ini -Path $prof.ConfigPath
    $folder = Select-PkiFolder -Profile $prof.Name -ExplicitRoot $PkiRoot -Release $Release -NoCr ([bool]$NoCaRevocationInfo)
    $pkiInfo = Resolve-PkiChain -Folder $folder -Level $level
    $cas = $pkiInfo.Cas
    Test-ChainWithOpenSsl -Cas $cas

    $endUtc = [DateTime]::UtcNow.AddDays($Days)
    foreach ($k in 'Issuer', 'Quad', 'Track', 'Root') {
        if ($cas[$k].NotAfter -lt $endUtc) { Fail "$($cas[$k].CommonName) expires $($cas[$k].NotAfter.ToString('yyyy-MM-dd')), before the certificates would ($($endUtc.ToString('yyyy-MM-dd')), $Days days). Use a smaller -Days." }
    }

    $subject = Resolve-Subject -Ini $ini -Level $level -Cas $cas
    $policies = Get-PolicyList -Ini $ini -Level $level
    $dev = Get-DevSan -Ini $ini

    # ---------------- what will be made ----------------
    $pfxPassword = New-Secret -Length 20
    $script:Ctx = @{
        Cas = $cas; Ini = $ini; Subject = $subject; Level = $level; KeySize = $KeySize; Hash = $hash; Days = $Days
        Policies = $policies; PfxPassword = $pfxPassword; Database = $dbKey; LegacyPfx = [bool]$LegacyPfx
    }
    $extraDns = @(Split-List $Dns); $extraIp = @(Split-List $IPAddress); $extraMail = @(Split-List $Email)
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($h in $hosts) { [void]$items.Add(@{ Role = 'server'; Cn = $h; Stem = "server-$tag-$(Get-SafeName $h)"; Dir = 'server'; NodeHost = $h; User = '' }) }
    foreach ($u in $users) { [void]$items.Add(@{ Role = 'client'; Cn = $u; Stem = "client-$tag-$(Get-SafeName $u)"; Dir = 'client'; NodeHost = ''; User = $u }) }
    foreach ($n in $nodes) { [void]$items.Add(@{ Role = 'serverclient'; Cn = $n.User; Stem = "serverclient-$tag-$(Get-SafeName $n.Host)-$(Get-SafeName $n.User)"; Dir = 'cluster'; NodeHost = $n.Host; User = $n.User }) }
    $stems = @($items | ForEach-Object { $_.Stem })
    if (($stems | Select-Object -Unique).Count -ne $stems.Count) { Fail 'Two certificates would get the same file name. Check -Hostname, -User and -ClusterNode for duplicates.' }

    $today = (Get-Date).ToString('yyyy-MM-dd')
    $outRoot = if ($OutputFolder) { if ([System.IO.Path]::IsPathRooted($OutputFolder)) { $OutputFolder } else { Join-Path (Get-Location).Path $OutputFolder } } else { Join-Path $script:ScriptRoot 'leafcerts' }
    $outDir = Join-Path $outRoot 'database'
    $zipBase = "leafcert-dbonly-$tag-rsa-$KeySize-$hash-$level-$today"
    $zipName = Get-ZipName -Folder $outDir -Base $zipBase -Replace ([bool]$Force)

    Say INFO "Database      : $($db.Display)$(if ($tag -ne $dbKey) { " ($tag)" })   -  $($db.Note)"
    Say INFO "Validation    : $($level.ToUpperInvariant())   RSA $KeySize / $hash   $Days days (until $($endUtc.ToString('yyyy-MM-dd')))"
    Say INFO "PKI           : profile '$($prof.Name)', folder $($folder.Name) ($(if ($folder.NoCr) { 'NoCR family' } else { 'normal family' }), release $($folder.Release))"
    Say INFO "Chain         : $($cas.Root.CommonName)  >  $($cas.Track.CommonName)  >  $($cas.Quad.CommonName)  >  $($cas.Issuer.CommonName)"
    Say INFO "Issuer        : $($cas.Issuer.CommonName)  (expires $($cas.Issuer.NotAfter.ToString('yyyy-MM-dd')))   slug $($cas.Issuer.Slug)"
    $sslVer = ($sslInfo.Text -split '\(')[0].Trim()
    Say INFO "OpenSSL       : $sslVer  at $($sslInfo.Exe)"
    Say INFO "7-Zip         : $sevenZip"
    Say INFO "Subject (O/C/L/ST...) : $((($subject.Values.GetEnumerator() | Where-Object { $_.Value } | ForEach-Object { $s = $subject.Sources[$_.Key]; if ($s) { "$($_.Key)=$($_.Value) [$s]" } else { "$($_.Key)=$($_.Value)" } }) -join '; '))"
    if ($subject.Values.OU -eq '') { Say INFO 'OU is empty: the OU of a CA names the CA''s role and is not copied. Give -OrganizationalUnit or set OU in [ subject_ov ] of the profile cnf.' }
    Say INFO "Development SAN: $($dev.Dns.Count) DNS, $($dev.Ip.Count) IP in every certificate ($($dev.Source))"
    Say INFO "Certificates ($($items.Count)):"
    foreach ($p in $items) { Say INFO ("    {0,-12} CN={1,-24} {2}" -f $p.Role, $p.Cn, $p.Stem) }
    Say INFO "Zip           : $(Join-Path $outDir $zipName)"
    if ($Plan) { Say OK 'Plan only: no key, no certificate and no file was made.'; return 0 }

    # ---------------- the zip password (asked before any key is made) ----------------
    $zipSecret = New-ZipPassword

    # ---------------- issue ----------------
    $stage = Join-Path $script:Work 'package'
    foreach ($d in 'ca', 'server', 'client', 'cluster') { [void](New-Item -ItemType Directory -Path (Join-Path $stage $d) -Force) }
    $certs = @()
    foreach ($p in $items) {
        $first = if ($p.Role -eq 'client') { @() } else { @($p.NodeHost) }
        $san = New-San -First $first -Dev $dev -ExtraDns $extraDns -ExtraIp $extraIp -ExtraEmail $extraMail
        $r = New-DbCertificate -Role $p.Role -Cn $p.Cn -Stem $p.Stem -Dir (Join-Path $stage $p.Dir) -San $san -NodeHost $p.NodeHost -UserName $p.User
        $certs += $r
        Say OK "$($p.Role) certificate $($p.Stem)  (serial $($r.Serial))"
    }
    foreach ($d in 'client', 'cluster') { $dp = Join-Path $stage $d; if (-not (Get-ChildItem -LiteralPath $dp -Force)) { Remove-Item -LiteralPath $dp -Force } }

    # ---------------- CA files ----------------
    $caDir = Join-Path $stage 'ca'
    Write-Utf8NoBom -Path (Join-Path $caDir 'ca-chain.pem') -Content ((Read-Pem $cas.Root.Crt) + (Read-Pem $cas.Track.Crt) + (Read-Pem $cas.Quad.Crt) + (Read-Pem $cas.Issuer.Crt))
    Copy-Item -LiteralPath $cas.Root.Crt -Destination (Join-Path $caDir 'root.crt')
    Copy-Item -LiteralPath $cas.Track.Crt -Destination (Join-Path $caDir 'classic-root.crt')
    Copy-Item -LiteralPath $cas.Quad.Crt -Destination (Join-Path $caDir 'q1-root.crt')
    Copy-Item -LiteralPath $cas.Issuer.Crt -Destination (Join-Path $caDir "$($cas.Issuer.Id).crt")

    # ---------------- README and MANIFEST ----------------
    $notBefore = ($certs | ForEach-Object { $_.NotBefore } | Sort-Object | Select-Object -First 1)
    $notAfter = ($certs | ForEach-Object { $_.NotAfter } | Sort-Object | Select-Object -First 1)
    $meta = @{
        Database = $dbKey; Tag = $tag; Label = $Label; Level = $level; KeySize = $KeySize; Hash = $hash; Date = $today; Days = $Days
        NotBefore = $notBefore; NotAfter = $notAfter; IssuerCn = $cas.Issuer.CommonName; IssuerId = $cas.Issuer.Id
        Profile = $prof.Name; PkiFolder = $folder.Name; PfxPassword = $pfxPassword
    }
    Write-Utf8NoBom -Path (Join-Path $stage 'README.txt') -Content (New-ReadmeText -Meta $meta -Certs $certs)
    Write-Utf8NoBom -Path (Join-Path $stage 'MANIFEST.txt') -Content (New-ManifestText -Meta $meta -Certs $certs -Root $stage)

    # ---------------- zip (7-Zip, AES-256) ----------------
    [void](New-Item -ItemType Directory -Path $outDir -Force)
    $zipPath = Join-Path $outDir $zipName
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    $z = Invoke-SevenZip -Exe $sevenZip -WorkDir $stage -Secret $zipSecret.Value -Arguments @('a', '-tzip', '-mem=AES256', "-p$($zipSecret.Value)", '-mx=5', '-bso0', '-bsp0', $zipPath, '*')
    if ($z.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $zipPath -PathType Leaf)) { Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue; Fail "7-Zip failed (exit $($z.ExitCode)):`n$($z.Text.Trim())" }
    $t1 = Invoke-SevenZip -Exe $sevenZip -WorkDir $script:Work -Secret $zipSecret.Value -Arguments @('t', "-p$($zipSecret.Value)", $zipPath)
    if ($t1.ExitCode -ne 0) { Fail "The zip does not open with its password:`n$($t1.Text.Trim())" }
    $t2 = Invoke-SevenZip -Exe $sevenZip -WorkDir $script:Work -Secret $zipSecret.Value -Arguments @('t', '-pWrong-Password-0000', $zipPath)
    if ($t2.ExitCode -eq 0) { Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue; Fail 'The zip opens with a wrong password: it is NOT encrypted. It was deleted.' }
    $zipSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Say OK "zip written and tested (opens with the password, refuses a wrong one): $zipPath"

    if ($PasswordFile) {
        $pf = if ([System.IO.Path]::IsPathRooted($PasswordFile)) { $PasswordFile } else { Join-Path (Get-Location).Path $PasswordFile }
        Write-Utf8NoBom -Path $pf -Content ($zipSecret.Value + "`n"); Set-PrivateFile -Path $pf
        Say WARN "The zip password was written to $pf. Keep it apart from the zip."
    }

    # ---------------- index for other projects (no keys, no passwords) ----------------
    $entry = [ordered]@{
        zip = $zipName; sha256 = $zipSha; bytes = (Get-Item -LiteralPath $zipPath).Length; created = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
        generator = "GenerateDatabaseCertificate.ps1 $($script:ScriptVersion)"
        database = $dbKey; label = $(if ($Label) { $tag } else { $null }); validation = $level; algorithm = 'RSA'; keySize = $KeySize; hash = $hash; days = $Days
        profile = $prof.Name; pkiFolder = $folder.Name; issuer = $cas.Issuer.CommonName; issuerSha256 = $cas.Issuer.Thumbprint.ToLowerInvariant(); rootSha256 = $cas.Root.Thumbprint.ToLowerInvariant()
        passwordProtected = $true
        certificates = @($certs | ForEach-Object { [ordered]@{ role = $_.Role; cn = $_.Cn; file = $_.Stem; host = $_.NodeHost; user = $_.User; serial = $_.Serial; sha256 = $_.Sha256.ToLowerInvariant(); notBefore = $_.NotBefore.ToString('yyyy-MM-ddTHH:mm:ssZ'); notAfter = $_.NotAfter.ToString('yyyy-MM-ddTHH:mm:ssZ') } })
    }
    $indexPath = Update-DbIndex -Folder $outDir -Entry $entry

    # ---------------- result ----------------
    Write-Host ''
    Say OK "Done: $($certs.Count) certificate(s) for $($db.Display) in $zipPath"
    Say INFO "SHA-256 of the zip: $zipSha"
    Say INFO "Index: $indexPath"
    if ($zipSecret.Generated) {
        Write-Host ''
        Write-Host '  ZIP PASSWORD (shown once, not saved anywhere):' -ForegroundColor Yellow
        Write-Host "  $($zipSecret.Value)" -ForegroundColor Yellow
        Write-Host ''
    }
    Say INFO 'Open README.txt inside the zip for the install and login steps of this database.'
    $zipSecret = $null
    return 0
}

$exitCode = 1
try { $exitCode = Invoke-DbCertMain }
catch {
    Write-Host ''
    Say FAIL ($_.Exception.Message)
    if ($VerbosePreference -eq 'Continue') { Write-Host $_.ScriptStackTrace -ForegroundColor DarkRed }
    $exitCode = 1
}
finally {
    if ($script:Work) { Remove-WorkFolder -Path $script:Work }
    Remove-Item Env:\AGANTRA_DBCERT_PFX -ErrorAction SilentlyContinue
}
exit $exitCode

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAPN/mjWSQqkUr1
# YiBEYfX04iCkMptccQTJe2buLXdtAqCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwgga0MIIEnKADAgECAhANx6xXBf8hmS5AQyIMOkmGMA0GCSqG
# SIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMx
# GTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRy
# dXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBaFw0zODAxMTQyMzU5NTlaMGkx
# CzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4
# RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYg
# MjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC0eDHTCphB
# cr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1DahGPNRcybEKq+RuwOnPhof6p
# vF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn5B1IpYzTqpyFQ/4Bt0mAxAHe
# HYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLuxBG5AvftBdsOECS1UkxBvMgEd
# gkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3IfDReb6e3mmdglTcaarps0wjU
# jsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cVFBURJg6zMUjZa/zbCclF83bR
# VFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQT/aofEnS5xLrfxnGpTXiUOeS
# LsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gbylsXQskBBBnGy3tW/AMOMCZIV
# NSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rKWDEJlIqLXvJWnY0v5ydPpOjL
# 6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6z1ev+7psNOdgJMoiwOrUG2Zd
# SoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9VnePs6BaaeEWvjJSjNm2qA+sdFU
# eEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQABo4IBXTCCAVkwEgYDVR0TAQH/
# BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6yuKQVvYv1Ensy04wHwYDVR0j
# BBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0PAQH/BAQDAgGGMBMGA1Ud
# JQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGswaTAkBggrBgEFBQcwAYYYaHR0
# cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0
# cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNydDBDBgNVHR8E
# PDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVz
# dGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEw
# DQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2cTC9vgvItTSmf83Qh8WIGjB/
# T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe36zwbSI/mS83afsl3YTj+IQhQ
# E7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMDPjTLxLgXf9r5nWMQwr8Myb9r
# EVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2AIMD8liyrukZ2iA/wdG2th9y
# 1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410ANVko43+Cdmu4y81hjajV/gx
# dEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47OvgRaPs+2ykgcGV00TYr2Lr3t
# y9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39OlV8cipDoq7+qNNjqFzeGxcy
# tL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9vODRzW6AxnJll38F0cuJG7uEB
# YTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3s6KCLPAlZ66RzIg9sC+NJpud
# /v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5TPau1j/1MIDpMPx0LckTetiS
# uEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXKUjPSxyZsq8WhbaM2tszWkPZP
# ubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTANBgkqhkiG9w0BAQsF
# ADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNV
# BAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hB
# MjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEwNDIzNTk1OVowYzEL
# MAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJE
# aWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3RhbXAgUmVzcG9uZGVyIDIwMjYg
# MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7pvLJ/s1K+NSbTGWz
# /TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRiky4WAawDfU3YP0BMx
# t9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5uFIS80sZsDwO3BSkU
# xDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZE
# eoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtklTJXeIg283hw7TmmsZXR+SMbjbrEO
# vZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/whITPAo9b75Zr4Ta6Mj3URm26QZYMn
# /FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QTFg33otX+bFRsIolv
# ykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrLl5ya0m5doH/ScpaZ
# CZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/2nXpQNMu1PT5prW8
# 3vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjd
# zi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvfpklkZQvw3+kv3vUPItdwroczk9ic
# flf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0G
# A1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNVHSMEGDAWgBTvb1NK6eQG
# fHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYB
# BQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2Nz
# cC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2lj
# ZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEy
# NTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hB
# MjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcB
# MA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0oQLFr0mLywSLaDXQI
# ENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35RBCg2UMeApEtrfGh
# z45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfH
# hHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA
# 02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy0PxpawPtGRyaBVGzq+UiTfM8pD7K
# VyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JETjajHug2AL+v5jht
# KVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ9lOCLLYcsQeSWmvK
# qzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D73FLje1O5b3HR5eHs
# 0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94lbUveOiJBI+xZEbGR
# sMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H5Mh7QfieAIjWagkJ
# Nt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATlWJdYeeDRGCyatf8R1hSjzSvdN8yW
# QPT9gzCCCFEwggY5oAMCAQICEDC+rVhO7O1QAJ/4rgkZXskwDQYJKoZIhvcNAQEL
# BQAwggEHMRMwEQYLKwYBBAGCNzwCAQMTAkVFMRowGAYDVQQFExFFRUFSSVJFRy4x
# NzM0NDEzMTELMAkGA1UEBhMCRUUxEDAOBgNVBAcMB1RhbGxpbm4xHDAaBgNVBAoM
# E0FnYW50cmEgSW5vdmF0aWYgT1UxGDAWBgNVBAsMD0ludGVybWVkaWF0ZS1DQTEi
# MCAGA1UEAwwZQWdhbnRyYSBFViBSU0EtNDA5NiBHMSBDQTEbMBkGA1UEKQwSTmlj
# a28gU2F0cmlhIFV0YW1hMSMwIQYJKoZIhvcNAQkBFhRuaWNrb0BuZXh0bWFudHJh
# LmNvbTEXMBUGA1UEFAwOKCszNzIpNTMxOTQwMTkwHhcNMjYxMTExMTI1MjE4WhcN
# MjcxMjExMTI1MjE4WjCBzjEdMBsGA1UEDwwUUHJpdmF0ZSBPcmdhbml6YXRpb24x
# EzARBgsrBgEEAYI3PAIBAxMCSUQxGDAWBgsrBgEEAYI3PAIBAgwHVGFsbGlubjER
# MA8GA1UEBRMIMTczNDQxMzExCzAJBgNVBAYTAkVFMRAwDgYDVQQIDAdUYWxsaW5u
# MRAwDgYDVQQHDAdUYWxsaW5uMRwwGgYDVQQKDBNBZ2FudHJhIElub3ZhdGlmIE9V
# MRwwGgYDVQQDDBNBZ2FudHJhIElub3ZhdGlmIE9VMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEAnE8Uxs2SRMoPlMzLQfouz/xCs/tauFe/5eARagKMwn/t
# ymidvwxBUowv9svmAtAuG8vAQeDA+4W0SwjZ/qtwoGLgGR10m2+IxEFxuf6HcOkH
# DQlmopdjrgnXEtnuBMHUCXrOuhL6bbc6hOkrkixeiTd4yrkHqAzS/ws+50moyf7c
# ojuTZWc45pJ/SzM5N0F7xlY4zMEcBB3Sf5ARQd0CcUPVunuSwc94FMHWnjyD0KZJ
# xDqPpJvq404ZAD4m8Bg3UKskBZyPWiYF0Y2xwunLMkgXWVz1UqVDybJuHCg3+Pti
# GEi/YzAFb9v9FMDjRN5ysASfWzExeCFOpzIyGJzs+PHbJAkf4uTN1LOp47aV+GBi
# +oiOOo5B/kTEAEbBw8/pG6R8klO8RhXqDWTtRGL+w/CGlrqk+hSUxQ03Ibp+7Kfn
# K8P1iGQkOAVrMsmNl6tg/Ad3iKMr4xEexB4sXrjl1DMWNO79Tq+d0jURuBHEJnoH
# M/Kpsp0cVdtmrf7gdgXya2EeNZz/Jo/qfqBuKloNQ7fNdEXRa/iLLjTiv7PUQ7tT
# fGULjV8jMweMrtsrt36k/9mJ0lV72yRE7O41tKeqpVq1AUi8edZsf4KoKgkWjmxo
# MkJdmcgI2lhtFMUu46umF89WWj1Yusg7EFEpeCTep49BJc8155D+OSTOp4Q4qwEC
# AwEAAaOCAe0wggHpMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1Ud
# JQQMMAoGCCsGAQUFBwMDMB0GA1UdDgQWBBRS0syUGQFoU3d+BcSztogonuuiODAf
# BgNVHSMEGDAWgBS7XhtjedSjX1QqQpZ+nVG9eNIRTDCBrwYDVR0gBIGnMIGkMEsG
# CSsGAQQBhIwYATA+MDwGCCsGAQUFBwIBFjBodHRwczovL25leHRtYW50cmEuY29t
# L3NlY3VyaXR5L2NlcnRzL2V2LWNwcy5wZGYwTAYKKwYBBAGEjBgBATA+MDwGCCsG
# AQUFBwIBFjBodHRwczovL25leHRtYW50cmEuY29tL3NlY3VyaXR5L2NlcnRzL2V2
# LWNwcy5wZGYwBwYFZ4EMAQMwRAYDVR0fBD0wOzA5oDegNYYzaHR0cDovL2NybC5u
# ZXh0bWFudHJhLmludGVybmFsL2FnYW50cmEtcTEtZXYtZzEuY3JsMHwGCCsGAQUF
# BwEBBHAwbjArBggrBgEFBQcwAYYfaHR0cDovL29jc3AubmV4dG1hbnRyYS5pbnRl
# cm5hbDA/BggrBgEFBQcwAoYzaHR0cDovL2NydC5uZXh0bWFudHJhLmludGVybmFs
# L2FnYW50cmEtcTEtZXYtZzEuY3J0MA0GCSqGSIb3DQEBCwUAA4ICAQA6yygwfvga
# YHQn2Wiv90I8ckuMe78ndnVmhdlf6+020kdbwL9iCXnHqgd7110BgUmxkHjdAJWY
# OPOmg751c7JJEe+wTe8hW8RWhi5vGe/kraxvgLnSFrKQiPx+8t7YPEB8DhnpHzkt
# itrzGmVrdvccQfG6ASG3NURD1qNK5OYY9W6BnrPDQQE3X6UdjMfGvDM0cxhFiXTF
# ZcfN9ZJelco0TDi2oBPvrB1++J/+b70YcEw9wq2Qy5TB3ldQWNiGPakh42lhc/sp
# DQpCZr9UH/DqN8StXjQBa5iS1Aqn8aqFwWmykia+VWB97IhMN6RVgaBiVe8tgL+s
# l1YcsoNECSh5n5Q85YrOMJElhwcKp707NGsO+I3eaoP4ZM8z5ZoIngTaTVnENrkE
# bTppnuzQQp4xYsgg6wqb1I4Xo1ULOJXNvoLWOtUy5pogXCSZi6cHfYtKEhOg3NiZ
# 3jli/xZ6NO1c36M3TW9CGPcv6Fs+VyDIYaj6M7J6EpqTXD9kW3aFa0FukNg5/DSl
# UkdrYWWWCQFU24klaJTA+HDDtg54iX09vVSKv67hrMOUj6q8A+5oMCj5VqyP1F6i
# 3fL/s4nZgUVwheJN51BlmXGJjCYOjhEJ4YxSN+NiKxL151fggUxQvZwz1t9xlKkX
# jNN9CF6om4NpiJ5sEmqNxS/mZ+LOYHnzejCCCMUwggatoAMCAQICEHZimyX5IwmB
# Zyo8wC5dFrIwDQYJKoZIhvcNAQEMBQAwggEKMRMwEQYLKwYBBAGCNzwCAQMTAkVF
# MRowGAYDVQQFExFFRUFSSVJFRy4xNzM0NDEzMTELMAkGA1UEBhMCRUUxEDAOBgNV
# BAcMB1RhbGxpbm4xHDAaBgNVBAoME0FnYW50cmEgSW5vdmF0aWYgT1UxFzAVBgNV
# BAsMDlF1YWRyYW50LVJvb3RzMSYwJAYDVQQDDB1BZ2FudHJhIENsYXNzaWMgUTEg
# Um9vdCBDQSBHMTEbMBkGA1UEKQwSTmlja28gU2F0cmlhIFV0YW1hMSMwIQYJKoZI
# hvcNAQkBFhRuaWNrb0BuZXh0bWFudHJhLmNvbTEXMBUGA1UEFAwOKCszNzIpNTMx
# OTQwMTkwIBcNMjYxMTEwMTI0NDQyWhgPMjI3NjExMTAxMjQ0NDJaMIIBBzETMBEG
# CysGAQQBgjc8AgEDEwJFRTEaMBgGA1UEBRMRRUVBUklSRUcuMTczNDQxMzExCzAJ
# BgNVBAYTAkVFMRAwDgYDVQQHDAdUYWxsaW5uMRwwGgYDVQQKDBNBZ2FudHJhIElu
# b3ZhdGlmIE9VMRgwFgYDVQQLDA9JbnRlcm1lZGlhdGUtQ0ExIjAgBgNVBAMMGUFn
# YW50cmEgRVYgUlNBLTQwOTYgRzEgQ0ExGzAZBgNVBCkMEk5pY2tvIFNhdHJpYSBV
# dGFtYTEjMCEGCSqGSIb3DQEJARYUbmlja29AbmV4dG1hbnRyYS5jb20xFzAVBgNV
# BBQMDigrMzcyKTUzMTk0MDE5MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKC
# AgEA0LWE8ceQhWdJJNBbr2Yn/LpfI0quOINctaKCmqGUBypAAzT9LK5WlvittZbJ
# Vg0tlOhhD5gP7F7mRxJCsslPVZG87L+VGEoGPG0SF28PAZsCksA/aQvUiFWbfMFb
# 9AY6cKCrcFTbBC0Uul/EC9CnnCrT8CPX3+0CIEFg7Ya5qW+h57BBQmvnRy3TfBrE
# RAhThHXc0sgF1LRs2pvfRJ5Abnmjwhz/McCHN10zwQVrGIiSPa+X1ugU/brMi1q6
# tBQjAKD41cTdIWPbBL8o4WMEP+0QDwOFVM3Sbac9Ci7oufmrAwu8FgOCGnifx7Mr
# BhJUjl3CIU0FFzYry4HUEbd8E+shujKYNvmV/moqchNODCdhY4EUJN0az8s3SD0v
# WJ90Zb0d+PJK+spqVxb6dY4ezx9v0pZV19hfGR9rif1YjsOV5SITzj+Vt1YdhZG8
# urJbZeES/47ZVDTMoUMHWpw3NtJdZVUBgwuvyhiWHgOnLTAYsbUa3WOa7/2O+n5d
# ov7Gzd6p3gIiWTwXlFtwliWtrxY6gAdQ1b9SYdefM3lOBGTatUhm7rIEg175qGmd
# NvCt2PM6wdtshTgFNRBjob4VYqmJUeexQaWefnicDPvqqVCbezbvTJX/QimZCiqT
# cOlyHI/Vx1+CdOAooswYBhxsqCZKLtxC1qbAJKybtayjH7UCAwEAAaOCAiIwggIe
# MBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBS7
# XhtjedSjX1QqQpZ+nVG9eNIRTDAfBgNVHSMEGDAWgBRzZ3r0UiTfRpDHfoRIWmvD
# 2LgKhjCB7wYDVR0gBIHnMIHkMEcGBWeBDAEBMD4wPAYIKwYBBQUHAgEWMGh0dHBz
# Oi8vbmV4dG1hbnRyYS5jb20vc2VjdXJpdHkvY2VydHMvZXYtY3BzLnBkZjBLBgkr
# BgEEAYSMGAEwPjA8BggrBgEFBQcCARYwaHR0cHM6Ly9uZXh0bWFudHJhLmNvbS9z
# ZWN1cml0eS9jZXJ0cy9ldi1jcHMucGRmMEwGCisGAQQBhIwYAQEwPjA8BggrBgEF
# BQcCARYwaHR0cHM6Ly9uZXh0bWFudHJhLmNvbS9zZWN1cml0eS9jZXJ0cy9ldi1j
# cHMucGRmMEYGA1UdHwQ/MD0wO6A5oDeGNWh0dHA6Ly9jcmwubmV4dG1hbnRyYS5p
# bnRlcm5hbC9hZ2FudHJhLXExLXJvb3QtZzEuY3JsMH4GCCsGAQUFBwEBBHIwcDAr
# BggrBgEFBQcwAYYfaHR0cDovL29jc3AubmV4dG1hbnRyYS5pbnRlcm5hbDBBBggr
# BgEFBQcwAoY1aHR0cDovL2NydC5uZXh0bWFudHJhLmludGVybmFsL2FnYW50cmEt
# cTEtcm9vdC1nMS5jcnQwDQYJKoZIhvcNAQEMBQADggIBALvIqYtQTbtFzFhTVUpo
# FbQrcUfDO1baQSgxNXIqjUle5ELB3giyrBxbWwh8HHwkkZuvVOE9bJ91ImcOfdFZ
# D5jqvkuAVUBcuGqE+dEM09tY3jWQlTNb52ZbVOcC9sSZx7cTuh93NhsH/muyY8qj
# 58Oy+WwGxazbOo4uQeMp5rr6NRnv2nIVTbVeL8CmU9Or9ESTpgzIjVx65sNZCLOp
# F4PaR0psc2paqWYkBLLXLo6GjHgGT+vUoWncD6b4vA3a9RVz6fAqZoUrDB53z9Q2
# egQjkBFzlGf4zqWnJswnykd8QnwJhR/Dd4HMLTQiQBSPdpxV2bBSkwmuHfdQeV9K
# h0MoILMKUoGz0nhgjbWBD62YXBDGcD8E1tIjqY8j9W9E157Y+oMTiKzqjwtBxw5N
# soUApa0oelPCyalQ8xVFyJvT+RdoPdDzO4FKS8LubXmkYwyvseI2vHFTI4tjSSUU
# 8iGj2UW+mWjcx6McI+A4vJm0D6kUMfmPUjT9spn+ulJvqBb7Drj1m8Tla2+aj61g
# dul8sWTPbZOMOUGm0fZcQEobAFaWrbYvhcLYMDUrNN9t1JdOsTNBu3YLOdJSSj3R
# CWmbHmfHhj5dhwPWUrhys7Doo/btMaAsNyor83UjmW0q0hWLdQ/R2a4P+WX3ZdMw
# RpuPp8jvrm5Bt2fCxua3tJ0yMIIMDDCCB/SgAwIBAgIQYNJyHEujv8+hmUk4ZqRU
# lzANBgkqhkiG9w0BAQ0FADCCAQQxEzARBgsrBgEEAYI3PAIBAxMCRUUxGjAYBgNV
# BAUTEUVFQVJJUkVHLjE3MzQ0MTMxMQswCQYDVQQGEwJFRTEQMA4GA1UEBwwHVGFs
# bGlubjEcMBoGA1UECgwTQWdhbnRyYSBJbm92YXRpZiBPVTEUMBIGA1UECwwLVHJh
# Y2stUm9vdHMxIzAhBgNVBAMMGkFnYW50cmEgQ2xhc3NpYyBSb290IENBIEcxMRsw
# GQYDVQQpDBJOaWNrbyBTYXRyaWEgVXRhbWExIzAhBgkqhkiG9w0BCQEWFG5pY2tv
# QG5leHRtYW50cmEuY29tMRcwFQYDVQQUDA4oKzM3Mik1MzE5NDAxOTAgFw0yNjEx
# MTAxMjQ0MzhaGA8yNDI2MTExMDEyNDQzOFowggEKMRMwEQYLKwYBBAGCNzwCAQMT
# AkVFMRowGAYDVQQFExFFRUFSSVJFRy4xNzM0NDEzMTELMAkGA1UEBhMCRUUxEDAO
# BgNVBAcMB1RhbGxpbm4xHDAaBgNVBAoME0FnYW50cmEgSW5vdmF0aWYgT1UxFzAV
# BgNVBAsMDlF1YWRyYW50LVJvb3RzMSYwJAYDVQQDDB1BZ2FudHJhIENsYXNzaWMg
# UTEgUm9vdCBDQSBHMTEbMBkGA1UEKQwSTmlja28gU2F0cmlhIFV0YW1hMSMwIQYJ
# KoZIhvcNAQkBFhRuaWNrb0BuZXh0bWFudHJhLmNvbTEXMBUGA1UEFAwOKCszNzIp
# NTMxOTQwMTkwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDdLri07O62
# CiFnt8EPJRSgEu+r3v+hTgSAxWltLcpcRxo9vh/OusTMWv57f56rDRW5ciPAVAPf
# pOHmeQBA52PU4s8OLMSD+0V07NyPlqbh5ny3FGtm7cYqJAoOB4l4ArlOM9jGiwIS
# v6HhKTCyqqd0R8efbfSR9Szk1yfLhVUSEO1sYsD5GIZ9LCkHcPT+EZOuyOo4dOKF
# uhldgtnkt8Sqr8BM1IzQuaAnZg06YFSgFtmMZNCNLc+bWmqr67P6FIwu71BGnib3
# 8dKKrhfIKi9LEK73ryIF99GnseDtDjCvXG8Ld7D61vj9ZzVmA9mY3K5GJOJepSJ1
# hOgy4W57rD1BLPcS2wVx9eNeqrvt77w40GJ6NhwuRNigXhuvaCSZ/uwfy8OnW/Ra
# IRogBQkVSAGLhI314s63KkK0UyVikTifv2HNf0RDPm+Sj7u5g+J+O/rpCK0lB1Ay
# ZFp+6Lcz6hwaXCiLB40SthJeQcnjA6vpenpGP294lT5ZBZHE1LWfF5tzxOu1WFR8
# X8HaN7yStistsQk0UbWqUU9yN4gWzzUjT7TH99B36Hm3VYR4ZK22gUsu4NDpwWSI
# bP4eYPWALOUhCLjq0KKfRzP7YnyvIcYQCh+dK/wPKAsT6CQQI/MAX2nmvpBVJ/9F
# C7j6e9Dk5jylrZychbsqsODVUi0Yqr3ABQIDAQABo4IDbDCCA2gwEgYDVR0TAQH/
# BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFHNnevRSJN9GkMd+
# hEhaa8PYuAqGMB8GA1UdIwQYMBaAFOZgQnEy/gO3Db/I7zf2rAiud3SxMIICLQYD
# VR0gBIICJDCCAiAwRwYFZ4EMAQEwPjA8BggrBgEFBQcCARYwaHR0cHM6Ly9uZXh0
# bWFudHJhLmNvbS9zZWN1cml0eS9jZXJ0cy9ldi1jcHMucGRmMD0GBmeBDAECAjAz
# MDEGCCsGAQUFBwIBFiVodHRwczovL25leHRtYW50cmEuY29tL3NlY3VyaXR5L2Nl
# cnRzMD0GBmeBDAECATAzMDEGCCsGAQUFBwIBFiVodHRwczovL25leHRtYW50cmEu
# Y29tL3NlY3VyaXR5L2NlcnRzMEAGCSsGAQQBhIwYATAzMDEGCCsGAQUFBwIBFiVo
# dHRwczovL25leHRtYW50cmEuY29tL3NlY3VyaXR5L2NlcnRzMEwGCisGAQQBhIwY
# AQEwPjA8BggrBgEFBQcCARYwaHR0cHM6Ly9uZXh0bWFudHJhLmNvbS9zZWN1cml0
# eS9jZXJ0cy9ldi1jcHMucGRmMEEGCisGAQQBhIwYAQIwMzAxBggrBgEFBQcCARYl
# aHR0cHM6Ly9uZXh0bWFudHJhLmNvbS9zZWN1cml0eS9jZXJ0czBBBgorBgEEAYSM
# GAEDMDMwMQYIKwYBBQUHAgEWJWh0dHBzOi8vbmV4dG1hbnRyYS5jb20vc2VjdXJp
# dHkvY2VydHMwQQYKKwYBBAGEjBgBBTAzMDEGCCsGAQUFBwIBFiVodHRwczovL25l
# eHRtYW50cmEuY29tL3NlY3VyaXR5L2NlcnRzMEsGA1UdHwREMEIwQKA+oDyGOmh0
# dHA6Ly9jcmwubmV4dG1hbnRyYS5pbnRlcm5hbC9hZ2FudHJhLWNsYXNzaWMtcm9v
# dC1nMS5jcmwwgYMGCCsGAQUFBwEBBHcwdTArBggrBgEFBQcwAYYfaHR0cDovL29j
# c3AubmV4dG1hbnRyYS5pbnRlcm5hbDBGBggrBgEFBQcwAoY6aHR0cDovL2NydC5u
# ZXh0bWFudHJhLmludGVybmFsL2FnYW50cmEtY2xhc3NpYy1yb290LWcxLmNydDAN
# BgkqhkiG9w0BAQ0FAAOCBAEAMHgU5rdeN9ASSLLAyJPxtMM5v3s0hpdBqqknms6N
# zJgRgTHrVJ8gpwrNc0wrSYKOKt3tKpjO9Fiq3GbrIykaTz+XlRwckZ0jWc5C43Y7
# Vzl71b02ppzWMmMYlvEKlP43n45n61o/IQZzaxMcDl/RlLhJCs+EWb/saB9Dq2DT
# uRwQ+vGKuOkEM+SqnMDDK0TPRGBK08Qfcf2iyIEUJIc8oJmpwK7gRUQ8MfnuFyWM
# oInX6R5OXvfTs07YxQfXk8x4S6FYU3YZqZatFD5ZfdBFUvZfGDawjZLIK0JUDq5n
# hcOQrtvbY4Aa18YdtZPDikKEeztxvhABFWuHbc/2YBibudZC7ZmNJ6H9os2jN8u/
# oB7N4H+I6h8J3sFaDOnoSbu1obn7280OKbTHCQJw4eGhXQj4n+DOc6OTBgWjIIY8
# v5ggH8p4NgkHDS2RhLnJCKSP4xgDjKK+ceisRNU1u8iN6SfFV94gGDqN04oVHJJm
# I+936fJ0qCGOfo4UdMUCq1RPoQXtUQ5O3+zXuqU4ft1y1/betbCNbp1pLz/vVWQ6
# FeWaD7tzhqIt9ddMZEaERZr9SkM8XNdYJcs53ZsqRFqcBRvlNBgCCQaW5ssG6kbL
# 38ITe7JYniAAXlkYnKq//L2cxel2+6g7yE5vgwT510xY6z4f5/K9l8+WADWkOfvj
# XqxYoGZrDX/21AWKYcOkZBlUMJvaXuQNNth+f+Oq5kCL3bmMtUY6tHxfFhnObxsC
# T+OrrZ01hfH8QLlfw4xLQj+AUInCV++Th2gia18lQGPtjTfIwmVyQtAMXO9fQsX6
# /PP3s65U1SQOKpEpyBMDaECzAgntIYICeNpsy7uFOSxgMbXKb36ejHQfBZJCtxKi
# M1x6FK/qC5p1Rc50okvmEsuWIgVa2X8o+o7yPv51mxG/RRF9uObkaW5o+F68UPcJ
# wDsfkMwZ2jkQYuW3gD1ycHR3NdMRKcY6qlwrLOxHRMjaFce2Xr+uScg6aLaSrHJ7
# mx7reaKZi8IrU6lpEuVCDdhgbvRobSqf6eDieubH6gVA/b003MYrjpLzgSWIZfCI
# NdTvoBfHTx+TUATiDkT8p5W3mZldAhoPxdSwXc8OhzEKjrxt1dwcGE5QgkS8/JG6
# kaQRuD6M8aMnzMyaz211SQxhCslUFKkHyrNSf0cKeHH6Q83TWKJ9sSNY2YEL6zAW
# zVoG+OGsyHwYpVF/7kV/jel/XmeLfhinwHlzq9U38zlzY+hXIb1QrkU3cfT2wvVD
# qzkUv+OPAKgtS3XvC+dQup1EE9aYYOCsmqvktEAn1YsTHzkb1Zqh99+L9Lv0glyH
# fhTo3e69McqfSZb48R3QmUpqXAXhEdEAQNxXV8uMFZ/K/zCCDBYwggf+oAMCAQIC
# EBtgCP/Kbm8A12oQovKK3nMwDQYJKoZIhvcNAQENBQAwgfsxEzARBgsrBgEEAYI3
# PAIBAxMCRUUxGjAYBgNVBAUTEUVFQVJJUkVHLjE3MzQ0MTMxMQswCQYDVQQGEwJF
# RTEQMA4GA1UEBwwHVGFsbGlubjEcMBoGA1UECgwTQWdhbnRyYSBJbm92YXRpZiBP
# VTETMBEGA1UECwwKUm9vdC1DZXJ0czEbMBkGA1UEAwwSQWdhbnRyYSBSb290IENB
# IEcxMRswGQYDVQQpDBJOaWNrbyBTYXRyaWEgVXRhbWExIzAhBgkqhkiG9w0BCQEW
# FG5pY2tvQG5leHRtYW50cmEuY29tMRcwFQYDVQQUDA4oKzM3Mik1MzE5NDAxOTAg
# Fw0yNjExMTAxMjQ0MzdaGA8yNTI2MTExMDEyNDQzN1owggEEMRMwEQYLKwYBBAGC
# NzwCAQMTAkVFMRowGAYDVQQFExFFRUFSSVJFRy4xNzM0NDEzMTELMAkGA1UEBhMC
# RUUxEDAOBgNVBAcMB1RhbGxpbm4xHDAaBgNVBAoME0FnYW50cmEgSW5vdmF0aWYg
# T1UxFDASBgNVBAsMC1RyYWNrLVJvb3RzMSMwIQYDVQQDDBpBZ2FudHJhIENsYXNz
# aWMgUm9vdCBDQSBHMTEbMBkGA1UEKQwSTmlja28gU2F0cmlhIFV0YW1hMSMwIQYJ
# KoZIhvcNAQkBFhRuaWNrb0BuZXh0bWFudHJhLmNvbTEXMBUGA1UEFAwOKCszNzIp
# NTMxOTQwMTkwggQiMA0GCSqGSIb3DQEBAQUAA4IEDwAwggQKAoIEAQCl6FIemmC0
# 6Oio87GeihhWXgga3temk6QE3682h8tgKNDWK/tk40k4wVJDNVi+47fMwV5KZqSv
# fB7SFjpePtpdVlkYz5as1CEl0cINE28go7Ma1uLsw8X+eDUsba3r/6tjC11CnMIi
# dXEAa5PfWQ+3V2yd/BOXwHo0bmO9wMus+51h5gnIdjOHlI+y2u9q8VgHHen7wXzt
# c2zZq2zDwO4oVuhg5iqbRlLy0LWk7Alj0oSG+0FBlyT8SbzV2tx8i4AbnS6BRyqB
# IqJzEzPxXLE+iHAWkB5iZ/4Z+hQCLtKIaaHrXVMQbTdGoejeqOWTnoQ+e8N8SM+g
# 8uyKPdzjOmbYYtFJJ8j84iZdsw697mg6Z3DETpW0LpYMa0T1knObG/bGYcXvXo73
# w6SNdg+PnnzYY6yO6cOiw1gzvHOtF/vqTNZKLkOOHKKbukag5zzksYnvz8E0I9lv
# kfRbHhGCnoyXYoXLlnTkjMlSDDa97NMUN2L2aHD4nWa+wX9OzcEXAGsVbCr7padz
# Wu6Acj3aeTQlhkNMq1DBDKZuy7gxs4PSaw4krFAXtaKpY/Oa0kXnwjkwkithLrGD
# OGeY3CNHppmIpvV/xu1FSeYfvuNQ3mBuIuuL3LkwVgdlMDvn6AhqYsi/wd28sI1W
# TAKjz9LAAyUIejMjckC4X7+9DX3V1Ag5bwd9DuRiVvySzTQ+ptx06+ZM2BwSgt/2
# Z6d7lezgoNg2PhFrP6GqtCN2ZSrlhjvmCmfk+AijqZpBmK9K3XkEJzSiifHEWa8S
# S/tHRP821x6YK7xsWzLjGzNdE0KiZ/qEJ+kBQ6LMQlMPKx7iVaogIyVbXW2DdLSk
# OGhXGoRExRM11yNvd8ZsMY4WJcy0OcRht2smMmPsMPnXscVxSCxvGT6wnFTxbdMN
# 6HEMo86gOFxJ93dAX62lckjpGmJi92BQPOnERXws2iA+AobxkMWYFYQmBPdGwmIU
# dFIyNAAhjJFT5EYqfXiRyIqHkS3RLMjd6hrrqq8RBtAjRNoS3SXSmrX4A2qySOnF
# hBkVoQGKBmcUzkiYXD7FojmnSA8yODegsDgf8jjgwZdIG/L1X+rreESepxYq4q9U
# 6lIy7TvO5pgXNWnpcvweZf5n4y2AmGfzZVeRjxKgTST776V/AiV0X2jetUCRfQL+
# QrT7A0oz+QWF5zk1oaFtG2z9NlGKbVqezhvMmgCTWwBSxUIOJdz1TOzqCOlaDQSm
# kR4PM1Gz3N++/oq3+HlfT2r5NjwR791Y9LTMZC+mjSLyk5AdoJW8WQ1EuZGeY9Nc
# zqYAAfYegNeWimoZKZ0ynt7/J1nGLrGHuWuw0BtqNpxeHjgudfiAACX2SvWgTYNQ
# JaTZx7qj6C6PAgMBAAGjggGGMIIBgjASBgNVHRMBAf8ECDAGAQH/AgECMA4GA1Ud
# DwEB/wQEAwIBBjAdBgNVHQ4EFgQU5mBCcTL+A7cNv8jvN/asCK53dLEwHwYDVR0j
# BBgwFoAUQBVqU/qpoI6JzR/XDIrFyFps0XAwWgYDVR0gBFMwUTAGBgRVHSAAMEcG
# BWeBDAEBMD4wPAYIKwYBBQUHAgEWMGh0dHBzOi8vbmV4dG1hbnRyYS5jb20vc2Vj
# dXJpdHkvY2VydHMvZXYtY3BzLnBkZjBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8v
# Y3JsLm5leHRtYW50cmEuaW50ZXJuYWwvYWdhbnRyYS1yb290LWcxLmNybDB7Bggr
# BgEFBQcBAQRvMG0wKwYIKwYBBQUHMAGGH2h0dHA6Ly9vY3NwLm5leHRtYW50cmEu
# aW50ZXJuYWwwPgYIKwYBBQUHMAKGMmh0dHA6Ly9jcnQubmV4dG1hbnRyYS5pbnRl
# cm5hbC9hZ2FudHJhLXJvb3QtZzEuY3J0MA0GCSqGSIb3DQEBDQUAA4IEAQACyf2J
# GugvORSsiwf8WU3SV3wby6d547UZYdRGqIcHolLU7A5HihzuqVx2Kuy3D/IzGUtP
# o8h+CwCtkavQvQgoBrAk66A/f6sbogNrM3eRUsq5h7L35t9y5JdkwQFj/+aGrUpq
# 7C7gPAxJgg4ZO+qDzKI/EUjNKVvGksG9C4nnuKCqvRfqRI7MjJNcmMwEmBbgGhYC
# EtSXwSuOqnYNBBmBpR1/+lZz5XI6SzJNlTjU1GDiMlAIGLyj8E8npviG7pa1tdMJ
# agPubJxRCoZMju5ZUhV2FCDoNMpcVbZtBQht5/JENCi7fy5OkHQ4cOHR0uCK6mz8
# bb92o3ItxBd9uVY5t5ZQtVqrXx1Ta+6mML8RogxtRw9Xs8rFOxYyZBGxMnnjjl8c
# AbJOGg0QZWu6IHPnVubo8TUKND477LFkhKbMLs1YR7bMcD/M4yHWkOuC9Ff7sP9Z
# HEJV3NihA4UczhC5j+uGrGF0nVh9qgStqU121Q6HkKWP5sW66m94S8AuMEum13+9
# KbT4haRIlU3ndKHIpWBBfl3GVdRRGTRizr5rHxMev3CwCJMrCFWZ0c2fGsjzXbqI
# WvqgtusiizEJwAFmhMM//nHk2HlcBDaYRm0ayMpfZVVcirtQpXXuvfZDdxnv2Ud1
# kwYsP9hHvmOUwoehBB1tago6Xysn4a5LXe2o+pn4EuRGSQAJ3l8s9FjJF2gZFxk+
# aUrpn3lzr5EAQ3h0/Tb55BcWImuO8tR+RngQQ1Tb6dAUGndsDo78ezlhurHiDN86
# vu4dFzXReOOM8oHq+yE7mMBeAQozT0J1xKtyqIzlL7TybRI3PH7PxQ4fYdZ0wuJH
# BWQ4ZrQ0yGkxV7blw6rlNzIA82HA+qLKc5h32jkF6eZrbvrWwVilsJfH+WdFHBYJ
# HomLnb5oVH5B9CRuCNGhoS5rRZ7SJO9J6K9mFd0GvID9n3AAbEhnd0a2yIOV4t71
# DUkgRQsECxUY+9/apFuszCNbYY00Ecpij7ajWNHK0bCDnTu1gTHVSlQCqTBBEPtN
# 5934xhWs3FOLco4SWUp9Pho6otg9uxor0jSwIyXl5aZXl7Na+ywokgDGFA4xlQy5
# /N8i4PjmnqaItjS3PDDyNFh0vmWoePBv7I98g0Po4XNs8nOv4zc8r/wVCO7+969+
# ///I9L30mjJry7WxvdgYjJeb9Jhb7UderM8NqdHbhXIgufXIEPyzFdctnWRqhNU2
# lTQ5zdoFrs6Cc+pwkbbCPLVrIG2vXaPULn7eAtBUlf8Kk72VFESRIhuzFELfrSSH
# wbRm8oMR5aEEb7AnfHRF2107KeIqfLh5dH1FnnszjgBKaQKBaR3JHHgwFGpzs3mZ
# U4dJ1cvXH6hD/mTWMYIG+zCCBvcCAQEwggEdMIIBBzETMBEGCysGAQQBgjc8AgED
# EwJFRTEaMBgGA1UEBRMRRUVBUklSRUcuMTczNDQxMzExCzAJBgNVBAYTAkVFMRAw
# DgYDVQQHDAdUYWxsaW5uMRwwGgYDVQQKDBNBZ2FudHJhIElub3ZhdGlmIE9VMRgw
# FgYDVQQLDA9JbnRlcm1lZGlhdGUtQ0ExIjAgBgNVBAMMGUFnYW50cmEgRVYgUlNB
# LTQwOTYgRzEgQ0ExGzAZBgNVBCkMEk5pY2tvIFNhdHJpYSBVdGFtYTEjMCEGCSqG
# SIb3DQEJARYUbmlja29AbmV4dG1hbnRyYS5jb20xFzAVBgNVBBQMDigrMzcyKTUz
# MTk0MDE5AhAwvq1YTuztUACf+K4JGV7JMA0GCWCGSAFlAwQCAQUAoIGEMBgGCisG
# AQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQw
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIIoC
# ZZ/iAc5lSai2MY/mFrhpeAtTlFZfJ7JtpizuTtLmMA0GCSqGSIb3DQEBAQUABIIC
# AC9K54gEcbiOBFQQCXrMicSfPVRDeOixLZgaimoOb2hZWGn2DzuLPAawBx65wMd8
# 3nRKzFIj5cs94LNdnsSDGeahtME85MEY3lXkJPvDbAxkpHLxlC9hh74ixyINIMpg
# Mp4daPd9/x7RKF+ZjE8OXal/cErZz7nnylvqPvLkwI4oDP8ZEpXecOYeu0FUdIlB
# lHlcPRJ5dq2lR0In7SaOZIYFUeSpr1WBQxvc74e943MI+kAcoOD/0nCnh14vQKD8
# JLgK9ldjPyCHF3H2DLDKXMug+zgGWpt1aBvonlBqTmiKN30nw2Ad1mRFYYfaEVgG
# yvUf/8nQg+RppduBnIOMD41nRHagYGMfrrwGkCfsvGx7xxqzahbr6mwkgxs2LEI4
# lgAaB3TLCOjaMG5SyKDjCUae5Uz0WQBHvDsWn3QdI5P1aThsDFM6CHv9LGMbF5t7
# UgWiawZIEAUSrE/Ghyece/qARfjfXPAZIlQla2O1vD5d7nZaZNJfy1SMxUzvhIVP
# 1PzB2WvNJ+AgSzMuOq3m3XAPva+2SH3cHxYKm5NlmfgvQoBEVZsREh9q3HtPh0bM
# eQR/wQyU0kKDvuyxJTY7oBmUWiB1vpz6FPIBpwykzStY8EHqYaeb/a/cKYRYDDC1
# 0xSypq0iGD/+8kdCQoXO90PTRS/f30YFdzGvoVbhjVPjoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIxNDEyMTEyMFowLwYJKoZIhvcNAQkEMSIEIH6gH1mPnKxE
# xPoGT/+KKNcRvuefo74/l9Jn9kD1wxKcMA0GCSqGSIb3DQEBAQUABIICAAbqNzv0
# DDp1TaJMqQ+jApU5/GhoC83R90qe9ZTEfWMVuLoECmWoPxYWiNP9EuLo3rDj8hm5
# M4MbsNOc07StiZQ046cwV24bvwv/XhgiaplYDurMJ+D0nrzzkzcQADeAWpVeI0DP
# +1HHb7PkbzfGZEtry8dwd07wvA9UqFpurQv2yPeg9zXt2ZTU9U4QeeSeGbCBkHBi
# QeIgcYHk0v4KBZgbC1P/niY843gcFHnKR+F08G2B3Qid5eD/kEUMJfdPXbCoJL+b
# tYPYSY6de0HXfUDg6DwiYx0JFCzMJFa4jifMYF1qyGDAUWQC6l1s7a5jFQEXeRH2
# sQu/kdC7y1sg6nD7xgxc6KnHBmgRewwlkRt6qmakQ1Kgtd4/IX8rWhTLs2VNdyX/
# ziE2AVupDqlrhto2qY6eF5v59vuOpaIADQ3S5oUcpTJq7PG2s9fHdDGzGPazRAhP
# DCLEhbBDN4OpM4GeqTVpVOTULAVd0Nzwk3iHSjXNNlIbZYnaM9LqU3dNUiZSj7CU
# wpszI9Whes8U3neCIR13j56nPIhLQDvTMjR6NJQxfesiDOP2kgXoa50fx1O9j4GN
# Tvt7AfTq25rNq910SIYDadMSkHQZVIkOyYSg6hXQh6RTBGlUN0+nxMPMIuLT/Cvz
# 28PHmIAK2GbAi6h8qcW/Lacq5sx92/n4MKHK
# SIG # End signature block
