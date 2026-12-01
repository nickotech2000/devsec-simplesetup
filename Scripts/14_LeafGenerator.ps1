# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 14_LeafGenerator.ps1  -  the leaf certificate generator
#
# ONE generator for every leaf certificate:
#     GenerateLeafCertificate.ps1   any level, any quadrant, any key, any format (Phase B)
#     pki_setup.ps1                 the default EV leaves (05_LeafCertificates.ps1 calls it)
#
#   Level      DV | OV | EV             -> intermediate q<N>-dv | -ov | -ev
#   Quadrant   Classic / Quantum, FIPS / non-FIPS   -> quadrant 1 2 3 4 (named Q1 Q2 in each track)
#   Subject    DV: CN only.  OV: CN, O, OU, L, ST, C, postalCode, street + contact.
#              EV: OV + serialNumber, businessCategory, jurisdiction*, optional D-U-N-S.
#   Key rules  RSA >= 2048, ECDSA >= P-256, hash >= SHA-256 (anything lower is REJECTED).
#              Code signing is forced to RSA >= 4096 / ECDSA >= P-384 / ML-DSA >= 65.
#   Validity   EV 397 days (the maximum, also for time stamping and OCSP), OV 3 years, DV 5 years, or -Days; never beyond the issuer.
#   Formats    PEM, DER, CER, CERT, P7B, RFC 7468, PFX (always .crt .key -fullchain.crt -chain.crt)
#   Purposes   ServerAuth, ClientAuth, ServerClientAuth (both EKUs in ONE certificate), CodeSigning, EmailProtection,
#              TimeStamping, OcspSigning. A SET makes one certificate per purpose in one go (Invoke-PkiLeafSet), each in
#              every format: TLS therefore comes in THREE variants (server only, client only, server + client).
#   Dev SAN    -AddDevelopmentSAN merges the [ development_san ] list (or the built-in copy) into the SAN of TLS certificates.
#   Output     a folder per leaf; if it exists a NEW folder with date and time is created.
#
# Provides : Get-PkiCodeSigningDn, Get-PkiDevelopmentSan, Add-PkiDevelopmentSan, Expand-PkiIpRange, Resolve-PkiPurposeEku, New-PkiLeafSpec, New-PkiLeafSetSpecs, Invoke-PkiLeafSet, New-PkiLeafCertificate, Resolve-PkiLeafKey, Get-PkiLeafSan, Get-PkiLeafDn,
#            Get-PkiLeafPolicies, Write-PkiLeafFormats, ConvertTo-PkiRfc7468, Test-PkiLeafResult,
#            Add-PkiLeafIndex, Show-PkiLeafIndex, Get-PkiOpenSslReadiness, Assert-PkiLeafOpenSslReady
# Requires : 00-04, 06 (Get-PkiCertText, Assert-PkiSignatureDigest), 11 (Add-PkiCheck, Invoke-PkiPqcSelfTest),
#            12_ExistingPki when working on an existing PKI
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PkiEkuMap = [ordered]@{
    ServerAuth      = 'serverAuth'
    ClientAuth      = 'clientAuth'
    CodeSigning     = 'codeSigning'
    EmailProtection = 'emailProtection'
    TimeStamping    = 'timeStamping'
    OcspSigning     = 'OCSPSigning'
    # Microsoft Office / document purposes (GenerateOffice365LeafCertificate.ps1; not in the purpose sets of GenerateLeafCertificate.ps1)
    DocumentSigning    = '1.3.6.1.4.1.311.10.3.12'     # szOID_KP_DOCUMENT_SIGNING (Microsoft Office document signature)
    DocumentEncryption = '1.3.6.1.4.1.311.80.1'        # szOID_KP_DOCUMENT_ENCRYPTION
    DocumentSigningAdobe = '1.2.840.113583.1.1.5'      # Adobe Authentic Documents Trust (Acrobat / Reader: certified and approval PDF signatures)
}
# a custom purpose is a dotted OID (5.3.7): -Purpose 1.3.6.1.4.1.99999.1
$script:PkiOidPattern = '^[0-2](\.(0|[1-9][0-9]*)){2,}$'
function Test-PkiPurposeName {
    param([string]$Name)
    return ($script:PkiPurposeProfiles.Contains($Name) -or $script:PkiEkuMap.Contains($Name) -or ($Name -match $script:PkiOidPattern))
}
# The purposes of a SET (one certificate each). Order = order of generation.
$script:PkiPurposeProfiles = [ordered]@{
    ServerAuth      = @{ Token = 'server';    Label = 'TLS server';    Web = $true }
    ClientAuth      = @{ Token = 'client';    Label = 'TLS client';    Web = $true }
    ServerClientAuth = @{ Token = 'server-client'; Label = 'TLS server + client'; Web = $true; Eku = @('ServerAuth', 'ClientAuth') }
    CodeSigning     = @{ Token = 'codesign';  Label = 'Code signing';  Web = $false; CnRole = 'Code Signing' }
    EmailProtection = @{ Token = 'email';     Label = 'S/MIME + TLS client'; Web = $false; Eku = @('EmailProtection', 'ClientAuth') }
    TimeStamping    = @{ Token = 'timestamp'; Label = 'Time stamping'; Web = $false; CnRole = 'Time Stamping' }
    OcspSigning     = @{ Token = 'ocsp';      Label = 'OCSP signing';  Web = $false; CnRole = 'OCSP Responder' }
    # Document signing (5.3.7): chosen with -Purpose, NOT part of the default set (one certificate per purpose)
    DocumentSigning      = @{ Token = 'docsign';       Label = 'Document signing (Microsoft Office 365 / Office, LibreOffice)'; Web = $false; NotInSet = $true }
    DocumentSigningAdobe = @{ Token = 'docsign-adobe'; Label = 'Document signing (Adobe Acrobat / Reader PDF)'; Web = $false; NotInSet = $true }
}
# the digests a leaf signature may use (7.5.2: SHA-3 for the code signing generator; SHA-2 stays the default everywhere)
$script:PkiLeafHashes = @('sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512')
# hashes below SHA-256 are rejected
$script:PkiRejectedHashes = @('md2', 'md4', 'md5', 'sha1', 'sha-1', 'sha224', 'sha-224', 'ripemd160', 'whirlpool', 'mdc2')

function Test-PkiDnsName {
    param([string]$Name)
    $n = $Name
    if ($n.StartsWith('*.')) { $n = $n.Substring(2) }
    return ($n -match '^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
}

# ------------------------------------------------------------
# Subject alternative names
#   Given on the command line (any of the three) -> exactly these.
#   Nothing given -> [ leaf_san ] of agantra_pki.cnf (and -Domain of pki_setup.ps1).
# ------------------------------------------------------------
function Get-PkiLeafSan {
    param([string[]]$Dns = @(), [string[]]$Ip = @(), [string[]]$Email = @())
    $given = (@($Dns).Count + @($Ip).Count + @($Email).Count) -gt 0
    $dnsL = [System.Collections.Generic.List[string]]::new()
    $ipL = [System.Collections.Generic.List[string]]::new()
    $mailL = [System.Collections.Generic.List[string]]::new()

    if ($given) {
        foreach ($d in @($Dns)) { $t = $d.Trim(); if ($t -and -not ($dnsL | Where-Object { $_ -ieq $t })) { [void]$dnsL.Add($t) } }
        foreach ($a in @($Ip)) { $t = $a.Trim(); if ($t -and $ipL -notcontains $t) { [void]$ipL.Add($t) } }
        foreach ($m in @($Email)) { $t = $m.Trim(); if ($t -and -not ($mailL | Where-Object { $_ -ieq $t })) { [void]$mailL.Add($t) } }
    }
    else {
        $ini = $script:Pki.Ini
        foreach ($e in (Get-PkiIniEntries -Ini $ini -Section 'leaf_san')) {
            if ($e.Value -eq '') { continue }
            if ($e.Key -match '^(?i)DNS(\.\d+)?$') { [void]$dnsL.Add($e.Value) }
            elseif ($e.Key -match '^(?i)IP(\.\d+)?$') { [void]$ipL.Add($e.Value) }
            elseif ($e.Key -match '^(?i)email(\.\d+)?$') { [void]$mailL.Add($e.Value) }
        }
        $domain = $script:Pki.Domain
        if (-not [string]::IsNullOrWhiteSpace($domain)) {
            $old = @($dnsL)
            $dnsL.Clear()
            [void]$dnsL.Add($domain)
            if (-not $domain.StartsWith('*.') -and -not $domain.StartsWith('www.')) { [void]$dnsL.Add("www.$domain") }
            foreach ($d in $old) { if ($dnsL -notcontains $d -and $d -in @('localhost')) { [void]$dnsL.Add($d) } }
        }
    }
    foreach ($d in $dnsL) {
        if (-not (Test-PkiDnsName -Name $d)) { throw "Invalid DNS name in the SAN: '$d'" }
        if ($d.StartsWith('*.')) { Write-PkiLog "Wildcard SAN '$d' is allowed in this private PKI (a public certificate may not contain it)." 'WARN' }
    }
    foreach ($a in $ipL) {
        $tmp = $null
        if (-not [System.Net.IPAddress]::TryParse($a, [ref]$tmp)) { throw "Invalid IP address in the SAN: '$a'" }
    }
    foreach ($m in $mailL) { if ($m -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw "Invalid e-mail address in the SAN: '$m'" } }
    return [ordered]@{ Dns = @($dnsL); Ip = @($ipL); Email = @($mailL); Given = $given }
}

# ------------------------------------------------------------
# Purposes: a profile name can stand for several EKUs (ServerClientAuth = ServerAuth + ClientAuth)
# ------------------------------------------------------------
function Resolve-PkiPurposeEku {
    param([Parameter(Mandatory)][string[]]$Purpose)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $Purpose) {
        $names = if ($script:PkiPurposeProfiles.Contains($p) -and $script:PkiPurposeProfiles[$p].Contains('Eku')) { @($script:PkiPurposeProfiles[$p]['Eku']) } else { @($p) }
        foreach ($n in $names) { if ($out -notcontains $n) { [void]$out.Add($n) } }
    }
    return @($out)
}

# ------------------------------------------------------------
# Development SAN (-AddDevelopmentSAN)
#   The list is [ development_san ] of agantra_pki.cnf (DNS.n, IP.n, IPRange.n = first-last, email.n); when that section
#   is missing or empty the built-in copy below is used. It is for DEVELOPMENT: wildcards, IP addresses, internal names
#   and e-mail addresses in one certificate are not allowed by the EV rules of a public CA, and they are deliberately
#   NOT checked here, also for an EV leaf.
# ------------------------------------------------------------
$script:PkiDevelopmentSanDefault = [ordered]@{
    Dns = @(
        'nextmantra.com', 'www.nextmantra.com', '*.nextmantra.com', 'localhost', 'local.dev',
        '*.nextmantra.internal', '*.nextmantra.developer', 'nextmantra.internal', 'nextmantra.developer', 'nextmantra.api', '*.nextmantra.api',
        'agantra.internal', '*.agantra.internal', 'agantra.developer', '*.agantra.developer', 'agantra.api', '*.agantra.api',
        'nextmantra.ldap', '*.nextmantra.ldap', 'agantra.ldap', '*.agantra.ldap')
    Ip = @('127.0.0.1', '::1', '10.10.2.2', '192.168.0.1-192.168.0.200', '172.16.0.1-172.16.0.200', '192.168.1.1-192.168.1.100', '192.168.2.1-192.168.2.100')    # a "first-last" entry is a range
    Email = @('nicko@nextmantra.com', 'robby@nextmantra.com', 'info@nextmantra.com', 'airlangga@nextmantra.com')
}
$script:PkiDevelopmentSanCache = $null

function Expand-PkiIpRange {
    # "192.168.0.1-192.168.0.200" -> 200 addresses. IPv4 only, at most 1024 addresses.
    param([Parameter(Mandatory)][string]$Range)
    $parts = @($Range -split '\s*-\s*')
    if ($parts.Count -ne 2) { throw "Invalid IP range '$Range': write first-last, for example 192.168.0.1-192.168.0.200." }
    $a = $null; $b = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0].Trim(), [ref]$a) -or -not [System.Net.IPAddress]::TryParse($parts[1].Trim(), [ref]$b) -or
        $a.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or $b.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Invalid IP range '$Range': both ends must be IPv4 addresses."
    }
    $toInt = { param($ip) $x = $ip.GetAddressBytes(); ([long]$x[0] * 16777216) + ([long]$x[1] * 65536) + ([long]$x[2] * 256) + [long]$x[3] }
    $first = & $toInt $a; $last = & $toInt $b
    if ($last -lt $first) { throw "Invalid IP range '$Range': the last address is below the first." }
    if (($last - $first) -ge 1024) { throw "IP range '$Range' has more than 1024 addresses: make it smaller (a certificate with thousands of addresses is not useful)." }
    for ($n = $first; $n -le $last; $n++) { '{0}.{1}.{2}.{3}' -f (($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255) }
}

function Get-PkiDevelopmentSan {
    # -> [ordered]@{ Dns; Ip; Email; Source }   (cached for the run)
    if ($null -ne $script:PkiDevelopmentSanCache) { return $script:PkiDevelopmentSanCache }
    $dnsL = [System.Collections.Generic.List[string]]::new(); $ipL = [System.Collections.Generic.List[string]]::new(); $mailL = [System.Collections.Generic.List[string]]::new()
    $entries = @()
    try { if ($null -ne $script:Pki -and $null -ne $script:Pki.Ini) { $entries = @(Get-PkiIniEntries -Ini $script:Pki.Ini -Section 'development_san') } } catch { $entries = @() }
    $source = 'agantra_pki.cnf [ development_san ]'
    $addIp = { param($v) foreach ($x in $(if ($v -match '^\s*[0-9.]+\s*-\s*[0-9.]+\s*$') { Expand-PkiIpRange -Range $v } else { @($v.Trim()) })) { if ($ipL -notcontains $x) { [void]$ipL.Add($x) } } }
    $used = 0
    foreach ($e in $entries) {
        if ($null -eq $e -or [string]::IsNullOrWhiteSpace([string]$e.Value)) { continue }
        $used++
        if ($e.Key -match '^(?i)DNS(\.\d+)?$') { [void]$dnsL.Add($e.Value.Trim()) }
        elseif ($e.Key -match '^(?i)(IP|IPRange)(\.\d+)?$') { & $addIp $e.Value }
        elseif ($e.Key -match '^(?i)email(\.\d+)?$') { [void]$mailL.Add($e.Value.Trim()) }
        else { throw "[ development_san ] in the configuration: unknown key '$($e.Key)'. Use DNS.n, IP.n, IPRange.n or email.n." }
    }
    if ($used -eq 0) {
        $source = 'built-in list'
        $d = $script:PkiDevelopmentSanDefault
        foreach ($x in $d.Dns) { [void]$dnsL.Add($x) }
        foreach ($x in $d.Ip) { & $addIp $x }
        foreach ($x in $d.Email) { [void]$mailL.Add($x) }
    }
    $script:PkiDevelopmentSanCache = [ordered]@{ Dns = @($dnsL); Ip = @($ipL); Email = @($mailL); Source = $source }
    return $script:PkiDevelopmentSanCache
}

function Add-PkiDevelopmentSan {
    # Merges the development list into a SAN (duplicates removed, the names already there stay first). -EmailOnly: only the e-mail addresses.
    param([Parameter(Mandatory)]$San, [switch]$EmailOnly)
    $dev = Get-PkiDevelopmentSan
    $dnsL = [System.Collections.Generic.List[string]]::new(); $ipL = [System.Collections.Generic.List[string]]::new(); $mailL = [System.Collections.Generic.List[string]]::new()
    foreach ($x in $San.Dns) { [void]$dnsL.Add($x) }
    foreach ($x in $San.Ip) { [void]$ipL.Add($x) }
    foreach ($x in $San.Email) { [void]$mailL.Add($x) }
    $before = @($dnsL.Count, $ipL.Count, $mailL.Count)
    if (-not $EmailOnly) {
        foreach ($d in $dev.Dns) {
            if (-not (Test-PkiDnsName -Name $d)) { throw "Invalid DNS name in the development SAN: '$d'" }
            if (-not ($dnsL | Where-Object { $_ -ieq $d })) { [void]$dnsL.Add($d) }
        }
        $have = @{}; foreach ($x in $ipL) { $t = $null; if ([System.Net.IPAddress]::TryParse($x, [ref]$t)) { $have[$t.ToString()] = $true } }
        foreach ($a in $dev.Ip) {
            $t = $null
            if (-not [System.Net.IPAddress]::TryParse($a, [ref]$t)) { throw "Invalid IP address in the development SAN: '$a'" }
            $k = $t.ToString(); if (-not $have.ContainsKey($k)) { $have[$k] = $true; [void]$ipL.Add($a) }
        }
    }
    foreach ($m in $dev.Email) {
        if ($m -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw "Invalid e-mail address in the development SAN: '$m'" }
        if (-not ($mailL | Where-Object { $_ -ieq $m })) { [void]$mailL.Add($m) }
    }
    return [ordered]@{ Dns = @($dnsL); Ip = @($ipL); Email = @($mailL); Given = $San.Given
                       Added = [ordered]@{ Dns = $dnsL.Count - $before[0]; Ip = $ipL.Count - $before[1]; Email = $mailL.Count - $before[2] } }
}

# ------------------------------------------------------------
# Subject
# ------------------------------------------------------------
function Get-PkiLeafSubjectValue {
    # command line (only when passed) > [ subject_ev ] (EV only) > [ subject_ov ] > default
    param([string]$ParamName, [string]$IniKey, [string]$Default = '', [string]$Level = 'EV')
    $c = $script:Pki
    if (-not [string]::IsNullOrWhiteSpace($ParamName) -and $c.Bound.Contains($ParamName)) { return [string]$c.Bound[$ParamName] }
    $v = ''
    if ($IniKey -ne '') {
        if ($Level -eq 'EV') { $v = Get-PkiIniValue -Ini $c.Ini -Section 'subject_ev' -Key $IniKey -Default '' }
        if ($v -eq '') { $v = Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key $IniKey -Default '' }
    }
    if ($v -eq '') { return $Default }
    return $v
}

function Get-PkiLeafDn {
    <#
    .SYNOPSIS
        Subject of a leaf, by level.
          DV  CN only
          OV  C ST L street postalCode O OU CN name emailAddress telephoneNumber
          EV  OV + businessCategory jurisdictionC/ST/L serialNumber (+ organizationIdentifier = DUNS+<number>)
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('DV', 'OV', 'EV')][string]$Level,
        [Parameter(Mandatory)]$San, [string[]]$Eku = @('ServerAuth', 'ClientAuth'), [string]$CommonName = ''
    )
    $c = $script:Pki
    $org = ConvertTo-PkiAscii (Get-PkiLeafSubjectValue 'Organization' 'O' 'Agantra Inovatif OU' $Level)
    $hasMail = (@($Eku) -contains 'EmailProtection')
    # an S/MIME certificate also carries clientAuth (mail clients, VPN and 802.1X use it) but it is not a web certificate: no DNS names
    $hasWeb = (@($Eku) -contains 'ServerAuth') -or ((@($Eku) -contains 'ClientAuth') -and -not $hasMail)
    $namesGiven = $San.Given -or $c.Bound.Contains('Domain')

    # common name
    $cn = $CommonName
    if ([string]::IsNullOrWhiteSpace($cn)) {
        if ($Level -eq 'DV') {
            if ($hasWeb -and $San.Dns.Count -gt 0) { $cn = $San.Dns[0] }
            elseif ($hasWeb -and $San.Ip.Count -gt 0) { $cn = $San.Ip[0] }
            elseif ($hasMail -and $San.Email.Count -gt 0) { $cn = $San.Email[0] }
            else { $cn = $org }
        }
        else {
            $cnIni = Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key 'CN' -Default ''
            $first = if ($San.Dns.Count -gt 0) { $San.Dns[0] } elseif ($San.Ip.Count -gt 0) { $San.Ip[0] } elseif ($hasMail -and $San.Email.Count -gt 0) { $San.Email[0] } else { $org }
            $cn = if ($namesGiven) { $first } elseif ($cnIni -ne '') { $cnIni } else { $first }
        }
    }
    $pairs = [System.Collections.Generic.List[object]]::new()
    $add = { param($k, $v) if (-not [string]::IsNullOrWhiteSpace($v)) { [void]$pairs.Add(@($k, (ConvertTo-PkiAscii $v))) } }

    if ($Level -eq 'DV') { & $add 'CN' $cn; return ,$pairs }      # the comma: a one-pair list must not be unrolled

    if ($Level -eq 'EV') {
        & $add 'businessCategory' (Get-PkiLeafSubjectValue 'BusinessCategory' 'businessCategory' 'Private Organization' $Level)
        & $add 'jurisdictionCountryName' (Get-PkiLeafSubjectValue 'JurisdictionCountry' 'jurisdictionCountryName' 'EE' $Level)
        & $add 'jurisdictionStateOrProvinceName' (Get-PkiLeafSubjectValue 'JurisdictionState' 'jurisdictionStateOrProvinceName' 'Tallinn' $Level)
        & $add 'jurisdictionLocalityName' (Get-PkiLeafSubjectValue 'JurisdictionLocality' 'jurisdictionLocalityName' '' $Level)
        & $add 'serialNumber' (Get-PkiLeafSubjectValue 'Serial' 'serialNumber' '17344131' $Level)
    }
    & $add 'C' (Get-PkiLeafSubjectValue 'Country' 'C' 'EE' $Level)
    & $add 'ST' (Get-PkiLeafSubjectValue 'State' 'ST' 'Tallinn' $Level)
    & $add 'L' (Get-PkiLeafSubjectValue 'Locality' 'L' 'Tallinn' $Level)
    & $add 'street' (Get-PkiLeafSubjectValue 'Street' 'street' '' $Level)
    & $add 'postalCode' (Get-PkiLeafSubjectValue 'PostalCode' 'postalCode' '15199' $Level)
    & $add 'O' $org
    if ($Level -eq 'EV') {
        $duns = Get-PkiLeafSubjectValue 'Duns' 'DUNS' '' $Level
        if (-not [string]::IsNullOrWhiteSpace($duns)) { & $add 'organizationIdentifier' ("DUNS+" + ($duns -replace '[^0-9]', '')) }
    }
    & $add 'OU' (Get-PkiLeafSubjectValue 'OrganizationalUnit' 'OU' '' $Level)
    & $add 'CN' $cn
    # contact fields: the leaf has its own defaults, not the CA's contact
    $cName = if ($c.Bound.Contains('ContactName')) { [string]$c.Bound['ContactName'] } else { Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key 'ContactName' -Default 'BizDevSecOps Administrator' }
    $cMail = if ($c.Bound.Contains('ContactEmail')) { [string]$c.Bound['ContactEmail'] } else { Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key 'ContactEmail' -Default 'info@nextmantra.com' }
    $cTel  = if ($c.Bound.Contains('ContactPhone')) { [string]$c.Bound['ContactPhone'] } else { Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key 'ContactPhone' -Default '(+372)53194019' }
    & $add 'name' $cName
    & $add 'emailAddress' $cMail
    & $add 'telephoneNumber' $cTel
    return ,$pairs
}

# ------------------------------------------------------------
# Subject of a CODE SIGNING certificate:  C, ST, L, O, CN   with CN = O = the company
#   -CodeSigningCompany "Name"   CN = O = Name
#   empty                        CN = O = the Organization (-Organization / cnf, default Agantra Inovatif OU)
#   C, ST, L                     -Country / -State / -Locality, else the cnf, else EE / Tallinn / Tallinn
#   Nothing else (no OU, street, contact fields, no EV-only fields): the subject of a code signing certificate stays short.
# ------------------------------------------------------------
function Get-PkiCodeSigningDn {
    param([string]$Company = '', [Parameter(Mandatory)][ValidateSet('DV', 'OV', 'EV')][string]$Level)
    $org = ConvertTo-PkiAscii (Get-PkiLeafSubjectValue 'Organization' 'O' 'Agantra Inovatif OU' $Level)
    $name = if ([string]::IsNullOrWhiteSpace($Company)) { $org } else { ConvertTo-PkiAscii $Company.Trim() }
    if ($name.Length -gt 64) { throw "The code signing company name is longer than 64 characters (CN and O may not be): '$name'" }
    $pairs = [System.Collections.Generic.List[object]]::new()
    $add = { param($k, $v) if (-not [string]::IsNullOrWhiteSpace($v)) { [void]$pairs.Add(@($k, (ConvertTo-PkiAscii $v))) } }
    & $add 'C'  (Get-PkiLeafSubjectValue 'Country' 'C' 'EE' $Level)
    & $add 'ST' (Get-PkiLeafSubjectValue 'State' 'ST' 'Tallinn' $Level)
    & $add 'L'  (Get-PkiLeafSubjectValue 'Locality' 'L' 'Tallinn' $Level)
    & $add 'O'  $name
    & $add 'CN' $name
    return ,$pairs
}

# ------------------------------------------------------------
# Policies: the level OID, the cnf / PEN policies of that level, and -Policy "OID|CPS" given for this leaf
# ------------------------------------------------------------
function Get-PkiLeafPolicies {
    param([Parameter(Mandatory)][ValidateSet('DV', 'OV', 'EV')][string]$Level, [string[]]$PolicyText = @())
    $c = $script:Pki
    $list = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $levelPolicy = [ordered]@{ Label = $Level; Oid = $script:PkiPolicyOid[$Level]; Cps = (Get-PkiCpsUrl -Level $Level) }
    [void]$seen.Add($levelPolicy.Oid); [void]$list.Add($levelPolicy)
    foreach ($p in (Get-PkiExtraPolicies -Level $Level)) { if ($seen.Add($p.Oid)) { [void]$list.Add($p) } }
    $i = 0
    foreach ($t in @($PolicyText)) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        $i++
        $p = ConvertTo-PkiPolicy -Text $t -Label "leaf-$i"
        if ($seen.Add($p.Oid)) { [void]$list.Add($p) }
    }
    return $list
}

# ------------------------------------------------------------
# Key policy.  Rejected: RSA < 2048, ECC < P-256, hash < SHA-256.
# Code signing is FORCED up: RSA >= 4096, ECDSA >= P-384, ML-DSA >= 65, hash >= SHA-256.
# ------------------------------------------------------------
function Resolve-PkiLeafKey {
    param(
        [Parameter(Mandatory)][int]$Quadrant, [string]$KeyType, [int]$KeyBits = 0, [string]$Curve, [string]$PqcAlgorithm,
        [string[]]$Eku = @('ServerAuth', 'ClientAuth')
    )
    $codeSigning = @($Eku) -contains 'CodeSigning'
    $quantum = $Quadrant -in 3, 4
    $notes = [System.Collections.Generic.List[string]]::new()

    if ([string]::IsNullOrWhiteSpace($KeyType)) {
        $KeyType = if ($quantum) { 'MLDSA' } elseif ($Quadrant -eq 2) { 'ECDSA' } else { 'RSA' }
    }
    $KeyType = $KeyType.ToUpperInvariant()
    if ($quantum -and $KeyType -ne 'MLDSA') { throw "Quadrants 3 and 4 (Quantum) issue ML-DSA leaves only; -KeyType $KeyType needs the Classic track (drop -Quantum)." }
    if (-not $quantum -and $KeyType -eq 'MLDSA') { throw '-KeyType MLDSA needs the Quantum track: add -Quantum.' }

    switch ($KeyType) {
        'RSA' {
            $bits = if ($KeyBits -gt 0) { $KeyBits } else { 2048 }
            if ($bits -lt 2048) { throw "RSA key size $bits is rejected: the minimum for a leaf is 2048." }
            if ($bits -notin 2048, 3072, 4096, 6144, 7680, 8192) { throw "RSA key size must be 2048, 3072, 4096, 6144, 7680 or 8192 (got $bits)." }
            if ($codeSigning -and $bits -lt 4096) { [void]$notes.Add("code signing: RSA $bits raised to 4096"); $bits = 4096 }
            return [ordered]@{ Family = 'rsa'; Bits = $bits; Curve = $null; PqcAlg = $null; Algorithm = "RSA-$bits"; Tag = "rsa$bits"; Notes = $notes }
        }
        'ECDSA' {
            $cv = if ($Curve) { $Curve.ToUpperInvariant() } else { 'P-256' }
            if ($cv -notin 'P-256', 'P-384', 'P-521') { throw "ECDSA curve must be P-256, P-384 or P-521 (got $cv); smaller curves are rejected." }
            if ($KeyBits -gt 0) { [void]$notes.Add("-KeyBits is for RSA; the ECDSA curve is $cv") }
            if ($codeSigning -and $cv -eq 'P-256') { [void]$notes.Add('code signing: ECDSA P-256 raised to P-384'); $cv = 'P-384' }
            return [ordered]@{ Family = 'ecdsa'; Bits = 0; Curve = $cv; PqcAlg = $null; Algorithm = "ECDSA-$($cv -replace '-','')"; Tag = "ecdsa-$($cv.ToLowerInvariant() -replace '-','')"; Notes = $notes }
        }
        'MLDSA' {
            $alg = if ($PqcAlgorithm) { $PqcAlgorithm } else { $script:Pki.PqcLeafAlgorithm }
            if ($alg -notmatch '^(?i)ml-?dsa-?(44|65|87)$') { throw "ML-DSA parameter set must be mldsa44, mldsa65 or mldsa87 (got $alg)." }
            $n = [int]$Matches[1]
            if ($codeSigning -and $n -lt 65) { [void]$notes.Add('code signing: ML-DSA-44 raised to ML-DSA-65'); $n = 65 }
            return [ordered]@{ Family = 'pqc'; Bits = 0; Curve = $null; PqcAlg = "mldsa$n"; Algorithm = "ML-DSA-$n"; Tag = "mldsa$n"; Notes = $notes }
        }
        default { throw "Unknown key type '$KeyType' (RSA, ECDSA or MLDSA)." }
    }
}

function Resolve-PkiLeafHash {
    # Digest of the leaf signature. The ISSUER decides (SHA-256 RSA, SHA-384 EC, none for ML-DSA); -Hash may raise it.
    param([Parameter(Mandatory)][hashtable]$Ca, [string]$Hash)
    $issuerMd = Get-PkiIssueMd -Kind 'intermediate' -Family $Ca.Actual.Family
    $notes = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrWhiteSpace($Hash)) { return [ordered]@{ Md = $issuerMd; Notes = $notes } }
    $h = $Hash.Trim().ToLowerInvariant()
    if ($h -in $script:PkiRejectedHashes) { throw "Hash '$Hash' is rejected: a leaf signature needs SHA-256 or stronger." }
    if ($h -notin $script:PkiLeafHashes) { throw "Hash must be $($script:PkiLeafHashes -join ', ') (got '$Hash')." }
    if ($Ca.Actual.Family -eq 'pqc') { [void]$notes.Add("-Hash $h ignored: the issuer is ML-DSA and signs without a digest"); return [ordered]@{ Md = 'default'; Notes = $notes } }
    return [ordered]@{ Md = $h; Notes = $notes }
}

function Get-PkiLeafEkuInfo {
    # EKU names -> openssl names, key usage, extra extensions
    param([Parameter(Mandatory)][string[]]$Eku, [Parameter(Mandatory)][string]$Family)
    $names = foreach ($e in $Eku) {
        if ($script:PkiEkuMap.Contains($e)) { $script:PkiEkuMap[$e] }
        elseif ($e -match $script:PkiOidPattern) { $e }
        else { throw "Unknown purpose '$e'. Use: $($script:PkiEkuMap.Keys -join ', ') or a dotted OID such as 1.3.6.1.4.1.99999.1." }
    }
    $critical = $false
    $extra = [System.Collections.Generic.List[string]]::new()
    if ($Eku -contains 'TimeStamping') {
        if (@($Eku).Count -gt 1) { throw 'TimeStamping must be the ONLY purpose of its certificate (RFC 3161: the extended key usage is critical and alone).' }
        $critical = $true
    }
    if ($Eku -contains 'OcspSigning') {
        if (@($Eku).Count -gt 1) { throw 'OcspSigning must be the only purpose of its certificate.' }
        [void]$extra.Add('1.3.6.1.5.5.7.48.1.5 = ASN1:NULL')      # id-pkix-ocsp-nocheck: clients do not check the responder certificate
    }
    $ku = [System.Collections.Generic.List[string]]::new()
    [void]$ku.Add('digitalSignature')
    if ($Eku -contains 'EmailProtection' -or $Eku -contains 'DocumentSigning' -or $Eku -contains 'DocumentSigningAdobe') { [void]$ku.Add('nonRepudiation') }     # a signature that binds the signer (contentCommitment)
    if ($Family -eq 'ecdsa' -and $Eku -contains 'EmailProtection') { [void]$ku.Add('keyAgreement') }     # S/MIME encryption with ECDH
    if ($Family -eq 'rsa' -and ($Eku -contains 'ServerAuth' -or $Eku -contains 'EmailProtection')) { [void]$ku.Add('keyEncipherment') }
    $ekus = ($names -join ',')
    if ($critical) { $ekus = 'critical,' + $ekus }
    return [ordered]@{ Ekus = $ekus; KeyUsage = 'critical,' + ($ku -join ','); Extra = @($extra) }
}

# ------------------------------------------------------------
# Spec: everything decided BEFORE a file is written
# ------------------------------------------------------------
function New-PkiLeafSpec {
    <#
    .PARAMETER Options
        Level (DV|OV|EV), Quadrant (1-4), DnsName, IpAddress, EmailAddress, CommonName, Eku, KeyType, KeyBits,
        Curve, PqcAlgorithm, Hash, Days, Policy, Format, StemOverride
    #>
    param([Parameter(Mandatory)][hashtable]$Options)
    $c = $script:Pki
    $get = { param($k, $d) if ($Options.ContainsKey($k) -and $null -ne $Options[$k] -and "$($Options[$k])" -ne '') { $Options[$k] } else { $d } }

    $level = ([string](& $get 'Level' 'EV')).ToUpperInvariant()
    $q = [int](& $get 'Quadrant' 1)
    # TIME STAMPING is Classic non-FIPS (Quadrant 1) unless -TimestampQuadrant / [ timestamp ] Quadrant says otherwise (a quantum or FIPS TSA is prepared, not default)
    $tsaSet = $null
    if (@(& $get 'Eku' @()) -contains 'TimeStamping') {
        $tsaSet = Get-PkiTimestampSettings
        $baseQ = $q; $q = [int]$tsaSet.Quadrant
        $sameTrack = (($q -in 3, 4) -eq ($baseQ -in 3, 4))
        if ($q -ne $baseQ) { Write-PkiLog "Time stamping: Quadrant $q ($(if ($q -in 3, 4) { 'Quantum' } else { 'Classic' })$(if ($q -in 2, 4) { ' FIPS' } else { ' non-FIPS' })) instead of the Quadrant $baseQ of the other purposes (-TimestampQuadrant changes it)." }
        if (-not $sameTrack) { foreach ($k in 'KeyType', 'KeyBits', 'Curve', 'PqcAlgorithm', 'Hash') { if ($Options.ContainsKey($k)) { $Options = $Options.Clone(); $Options.Remove($k) } } }
    }
    if ([bool]$c.ClassicOnly -and $q -ge 3) { throw "Quadrant $q is the Quantum track (ML-DSA): this computer is Windows Server 2022, which can issue the CLASSIC track only (Quadrant 1 and 2; FIPS and non-FIPS; DV / OV / EV). Leave out -Quantum." }
    $ca = Get-PkiCa -Id ("q$q-" + $level.ToLowerInvariant())
    if ($null -eq $ca.Actual) { throw "CA '$($ca.Id)' is not loaded (Import-PkiExisting first).$(if ($null -ne $tsaSet) { " The time stamping certificate needs Quadrant $q (Classic non-FIPS is the default): build it, or choose another with -TimestampQuadrant." })" }
    $fips = [bool]$ca.Fips
    $track = if ($q -in 3, 4) { 'Quantum' } else { 'Classic' }
    $eku = @(& $get 'Eku' @('ServerAuth', 'ClientAuth'))
    $notes = [System.Collections.Generic.List[string]]::new()

    # names
    $dnsIn = @(& $get 'DnsName' @()); $ipIn = @(& $get 'IpAddress' @()); $mailIn = @(& $get 'EmailAddress' @())
    $webPurpose = ($eku -contains 'ServerAuth') -or (($eku -contains 'ClientAuth') -and ($eku -notcontains 'EmailProtection'))
    if (($dnsIn.Count + $ipIn.Count + $mailIn.Count) -eq 0 -and -not $webPurpose) {
        # code signing / S/MIME only: the default web names of [ leaf_san ] do not belong in such a certificate
        $san = [ordered]@{ Dns = @(); Ip = @(); Email = @(); Given = $false }
    }
    else { $san = Get-PkiLeafSan -Dns $dnsIn -Ip $ipIn -Email $mailIn }
    $devSan = $false
    if ($Options.ContainsKey('AddDevelopmentSan') -and [bool]$Options['AddDevelopmentSan']) {
        if ($webPurpose) { $san = Add-PkiDevelopmentSan -San $san; $devSan = $true }
        elseif ($eku -contains 'EmailProtection') { $san = Add-PkiDevelopmentSan -San $san -EmailOnly; $devSan = $true }
    }
    $evSanOverride = ($devSan -and $level -eq 'EV' -and $webPurpose)
    if ($eku -contains 'ServerAuth' -and ($san.Dns.Count + $san.Ip.Count) -eq 0) { throw 'ServerAuth needs at least one DNS name or IP address (-DnsName / -IpAddress).' }
    if ($eku -contains 'EmailProtection' -and $san.Email.Count -eq 0) { throw 'EmailProtection needs at least one e-mail address (-EmailAddress).' }
    if ($eku -contains 'CodeSigning' -and $level -eq 'DV') { Write-PkiLog 'A code signing certificate is normally OV or EV; DV carries no organization in its subject.' 'WARN' }
    if ($eku -contains 'CodeSigning' -and ($eku -contains 'ServerAuth' -or $eku -contains 'ClientAuth' -or $eku -contains 'EmailProtection')) { Write-PkiLog 'Code signing is combined with another purpose in ONE certificate: separate certificates are the usual practice (use the set: no -Purpose).' 'WARN' }

    # key and hash.  -AddDevelopmentSAN + e-mail (S/MIME): the algorithm of the person certificates (ECDSA P-384, SHA-512) unless the caller chose one
    $kt0 = [string](& $get 'KeyType' ''); $cv0 = [string](& $get 'Curve' ''); $hs0 = [string](& $get 'Hash' '')
    if ($Options.ContainsKey('AddDevelopmentSan') -and [bool]$Options['AddDevelopmentSan'] -and $eku -contains 'EmailProtection' -and $q -in 1, 2) {
        $dflt = [System.Collections.Generic.List[string]]::new()
        if ($kt0 -eq '') { $kt0 = 'ECDSA'; [void]$dflt.Add('ECDSA') }
        if ($kt0.ToUpperInvariant() -eq 'ECDSA' -and $cv0 -eq '') { $cv0 = 'P-384'; [void]$dflt.Add('P-384') }
        if ($hs0 -eq '') { $hs0 = 'sha512'; [void]$dflt.Add('SHA-512') }
        if ($dflt.Count -gt 0) { [void]$notes.Add("development e-mail certificate: default algorithm of the person certificates ($($dflt -join ', '))") }
    }
    $key = Resolve-PkiLeafKey -Quadrant $q -KeyType $kt0 -KeyBits ([int](& $get 'KeyBits' 0)) -Curve $cv0 -PqcAlgorithm (& $get 'PqcAlgorithm' '') -Eku $eku
    foreach ($n in $key.Notes) { [void]$notes.Add($n) }
    $h = Resolve-PkiLeafHash -Ca $ca -Hash $hs0
    foreach ($n in $h.Notes) { [void]$notes.Add($n) }
    $ekuInfo = Get-PkiLeafEkuInfo -Eku $eku -Family $key.Family
    # a person certificate (GeneratePersonLeafCertificate.ps1) fixes its own key usage, subject, extra extensions and config sections
    $kuFixed = $false
    if ($Options.ContainsKey('KeyUsage') -and $Options['KeyUsage']) { $ekuInfo = [ordered]@{ Ekus = $ekuInfo.Ekus; KeyUsage = [string]$Options['KeyUsage']; Extra = @($ekuInfo.Extra) }; $kuFixed = $true }

    # subject, policies
    $dn = if ($Options.ContainsKey('PersonDn') -and $Options['PersonDn']) { $Options['PersonDn'] }
          elseif ($eku -contains 'CodeSigning') { Get-PkiCodeSigningDn -Company ([string](& $get 'CodeSigningCompany' '')) -Level $level }
          else { Get-PkiLeafDn -Level $level -San $san -Eku $eku -CommonName ([string](& $get 'CommonName' '')) }
    $policies = Get-PkiLeafPolicies -Level $level -PolicyText @(& $get 'Policy' @())
    $tsaOid = ''
    if ($null -ne $tsaSet) {
        $tsaOid = [string]$tsaSet.PolicyOid
        if ($tsaOid -eq '') { [void]$notes.Add('no time stamp policy OID: set -TimestampPolicyOid (or [ timestamp ] PolicyOid, or the IANA PEN) - the time stamp server needs one') }
        elseif (-not ($policies | Where-Object { $_.Oid -eq $tsaOid })) { $policies = @($policies) + @([ordered]@{ Label = 'TSA'; Oid = $tsaOid; Cps = '' }) }
    }

    # validity
    $days = [int](& $get 'Days' 0)
    # a time stamp must stay verifiable long after it was made: the TSA certificate lives longer than a TLS certificate (private PKI); an EV certificate is capped at 397 days below
    if ($days -le 0 -and $null -ne $tsaSet) { $days = [int]$tsaSet.Days }
    if ($days -le 0 -and ($eku -contains 'OcspSigning')) { $days = [int]$c.OcspDays }
    if ($days -le 0) { $days = Get-PkiLeafDays -Level $level }
    if ($level -eq 'EV' -and $days -gt 397) {
        if ($null -ne $tsaSet -or ($eku -contains 'OcspSigning')) {
            if ([int](& $get 'Days' 0) -gt 0) { [void]$notes.Add("EV: validity limited to 397 days (asked $days)") }     # a default is capped silently
            $days = 397
        }
        else { throw "An EV certificate may not be valid longer than 397 days (asked $days)." }
    }
    $room = Get-PkiIssuerRemainingDays -IssuerId $ca.Id
    if ($null -ne $room -and $days -gt $room) { [void]$notes.Add("validity limited by the issuer: $days -> $room days"); $days = $room }
    if ($days -lt 1) { throw "The issuer $($ca.Id) has expired or ends within a day: no leaf can be issued." }

    # formats
    $fm = @(& $get 'Format' @('PFX')) | ForEach-Object { $_.ToUpperInvariant() } | Select-Object -Unique
    if ($fm -contains 'ALL') { $fm = @('PEM', 'DER', 'CER', 'CERT', 'P7B', 'RFC7468', 'PFX') }

    # names of folder and files
    $cnValue = @($dn | Where-Object { $_[0] -eq 'CN' } | ForEach-Object { $_[1] }) | Select-Object -First 1
    $primary = if ($san.Dns.Count -gt 0) { $san.Dns[0] } elseif ($san.Ip.Count -gt 0) { $san.Ip[0] } elseif ($san.Email.Count -gt 0) { $san.Email[0] } elseif ($cnValue) { $cnValue } else { 'leaf' }
    $nq = [int](Get-PkiNamingQuadrant -Ca $ca)      # the number in NAMES: 1 = non-FIPS, 2 = FIPS, in both tracks (file names of the leaf)
    $purposeAbbr = ($eku | ForEach-Object { if ($script:PkiPurposeProfiles.Contains($_)) { $script:PkiPurposeProfiles[$_].Token } elseif ($_ -match $script:PkiOidPattern) { 'oid-' + ($_ -replace '\.', '-') } else { $_.ToLowerInvariant() } }) -join '-'
    $purposeLong = ($eku | ForEach-Object { if ($_ -match $script:PkiOidPattern) { 'oid-' + ($_ -replace '\.', '-') } else { $_.ToLowerInvariant() } }) -join '-'
    if ($eku -contains 'EmailProtection') { $purposeAbbr = 'email'; $purposeLong = 'emailprotection' }     # S/MIME (+ clientAuth): the short names stay
    # Friendly name of the PFX (shown in certlm.msc / the Windows import): "<Primary EKU> for <CN> Sign by : <Intermediate CA CN>"
    $ekuLabels = @{ ServerAuth = 'Server Authentication'; ClientAuth = 'Client Authentication'; CodeSigning = 'Code Signing'; EmailProtection = 'Secure Email'; TimeStamping = 'Time Stamping'; OcspSigning = 'OCSP Signing'; DocumentSigning = 'Document Signing'; DocumentSigningAdobe = 'Document Signing (Adobe)' }
    $firstEku = [string](@($eku) | Select-Object -First 1)
    $ekuText = if ($ekuLabels.ContainsKey($firstEku)) { $ekuLabels[$firstEku] } elseif ($firstEku -match $script:PkiOidPattern) { "Custom EKU $firstEku" } elseif ($firstEku) { $firstEku } else { 'Certificate' }
    $friendly = "$ekuText for $(if ($cnValue) { $cnValue } else { $primary }) Sign by : $(Get-PkiCaCommonName -Ca $ca)"
    $now = Get-Date
    $tokens = @{
        Name = (ConvertTo-PkiSafeName $(if ($Options.ContainsKey('NameOverride') -and $Options['NameOverride']) { [string]$Options['NameOverride'] } else { $primary })); Level = $level.ToLowerInvariant(); Quadrant = "q$nq"; Tag = "q$nq-$($key.Tag)"
        Algorithm = $key.Algorithm; Track = $track.ToLowerInvariant(); Fips = $(if ($fips) { 'fips' } else { 'nonfips' })
        Purpose = $purposeAbbr; PurposeName = $purposeLong; Date = $now.ToString('yyyyMMdd'); Time = $now.ToString('HHmmss')
    }
    $names = Get-PkiLeafNames -Tokens $tokens
    $setMode = ($Options.ContainsKey('SetMode') -and [bool]$Options['SetMode'])
    $stem = if ($Options.ContainsKey('StemOverride') -and $Options['StemOverride']) { [string]$Options['StemOverride'] } elseif ($setMode) { $names.PurposeStem } else { $names.Stem }

    return @{
        Level = $level; Quadrant = $q; Track = $track; Fips = $fips; Ca = $ca
        Family = $key.Family; Bits = $key.Bits; Curve = $key.Curve; PqcAlg = $key.PqcAlg; KeyAlgorithm = $key.Algorithm; Tag = $tokens.Tag
        Md = $h.Md; Eku = $eku; EkuOpenSsl = $ekuInfo.Ekus; KeyUsage = $ekuInfo.KeyUsage; KeyUsageFixed = $kuFixed
        ExtraExt = (@($ekuInfo.Extra) + @(& $get 'ExtraExt' @())); ExtraConfig = @(& $get 'ExtraConfig' @())
        San = $san; DnPairs = $dn; Policies = $policies; Days = $days
        Primary = $primary; FriendlyName = $friendly; Folder = $names.Folder; PurposeFolder = $names.PurposeFolder; SetMode = $setMode; Stem = $stem; OutputFolder = $names.OutputFolder; UniqueSuffix = $names.UniqueSuffix
        Formats = @($fm); Notes = $notes; Tokens = $tokens
        NoCrl = [bool](& $get 'NoCrl' $false); NoOcsp = [bool](& $get 'NoOcsp' $false)
        DevSan = $devSan; EvSanOverride = $evSanOverride; TimestampPolicyOid = $tsaOid
        OutDir = $null; Extras = $true
    }
}

# ------------------------------------------------------------
# RFC 7468 textual encoding (strict: only the BEGIN/END lines and 64-character base64 lines, LF)
# ------------------------------------------------------------
function ConvertTo-PkiRfc7468 {
    param([Parameter(Mandatory)][byte[]]$Der, [string]$Label = 'CERTIFICATE')
    $b64 = [Convert]::ToBase64String($Der)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("-----BEGIN $Label-----`n")
    for ($i = 0; $i -lt $b64.Length; $i += 64) { [void]$sb.Append($b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) + "`n") }
    [void]$sb.Append("-----END $Label-----`n")
    return $sb.ToString()
}

# ------------------------------------------------------------
# Output formats (default provider: certificates carry no secret)
# ------------------------------------------------------------
function Write-PkiLeafFormats {
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R)
    $dir = $Spec.OutDir; $stem = $Spec.Stem
    $cnf = Get-PkiProviderConfigPath -Fips $false
    $prov = Get-PkiProviderArgs -Fips $false
    $fm = $Spec.Formats
    $made = [System.Collections.Generic.List[string]]::new()
    $der = Join-Path $dir "$stem.der"

    if ($fm -contains 'PEM') { Copy-Item -LiteralPath $R.Crt -Destination (Join-Path $dir "$stem.pem") -Force; [void]$made.Add("$stem.pem") }
    if ($fm -contains 'CERT') { Copy-Item -LiteralPath $R.Crt -Destination (Join-Path $dir "$stem.cert") -Force; [void]$made.Add("$stem.cert") }
    if ($fm -contains 'DER' -or $fm -contains 'CER') {
        [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('x509', '-in', $R.Crt, '-outform', 'DER', '-out', $der) + $prov))
        if ($fm -contains 'DER') { [void]$made.Add("$stem.der") }
        if ($fm -contains 'CER') { Copy-Item -LiteralPath $der -Destination (Join-Path $dir "$stem.cer") -Force; [void]$made.Add("$stem.cer") }
        if ($fm -notcontains 'DER') { Remove-Item -LiteralPath $der -Force }
    }
    if ($fm -contains 'P7B') {
        [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('crl2pkcs7', '-nocrl', '-certfile', $R.Full, '-out', (Join-Path $dir "$stem.p7b")) + $prov))
        [void]$made.Add("$stem.p7b")
    }
    if ($fm -contains 'RFC7468') {
        $bytes = [byte[]](ConvertFrom-PkiPemToDer -Path $R.Crt)
        Write-Utf8NoBom -Path (Join-Path $dir "$stem.rfc7468.pem") -Content (ConvertTo-PkiRfc7468 -Der $bytes -Label 'CERTIFICATE')
        [void]$made.Add("$stem.rfc7468.pem")
    }
    return $made
}

# ------------------------------------------------------------
# The generator
# ------------------------------------------------------------
function New-PkiLeafCertificate {
    param([Parameter(Mandatory)][hashtable]$Spec)

    $c = $script:Pki
    $ca = $Spec.Ca
    $cp = Get-PkiCaPaths -Ca $ca
    $fips = [bool]$Spec.Fips
    $dir = $Spec.OutDir
    $stem = $Spec.Stem
    if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path -LiteralPath $dir -PathType Container)) { throw "Leaf output folder does not exist: $dir" }

    $key = Join-Path $dir "$stem.key"; $csr = Join-Path $dir "$stem.csr"; $crt = Join-Path $dir "$stem.crt"
    $cnf = Join-Path $dir "$stem.cnf"; $full = Join-Path $dir "$stem-fullchain.crt"; $chainF = Join-Path $dir "$stem-chain.crt"
    $pfx = Join-Path $dir "$stem.pfx"; $pfxFips = Join-Path $dir "$stem-fips.pfx"
    $issuerCnf = Join-Path $dir "$stem.issuer.tmp.cnf"

    Write-PkiLog "Leaf $stem  ($($Spec.Level), quadrant $($Spec.Quadrant) $($Spec.Track)$(if ($fips) { ' FIPS' }), issuer $($ca.Id))"
    foreach ($n in $Spec.Notes) { Write-PkiLog "  note       : $n" 'WARN' }

    # ---- key ----
    $actual = New-PkiPrivateKey -KeyPath $key -Family $Spec.Family -Bits $Spec.Bits -Curve $Spec.Curve -Fips $fips -Label $stem -PqcAlgorithm $Spec.PqcAlg -FallbackBits $c.FallbackRsaBits
    Write-PkiLog "  key        : $($actual.Algorithm)$(if ($actual.Fallback) { '  (FALLBACK, not quantum-safe)' })"
    [void](ConvertTo-PkiLfFile -Path $key)
    # key pair: the public key next to the private key (PEM = SubjectPublicKeyInfo, and DER)
    $pubPem = Join-Path $dir "$stem.pub"; $pubDer = Join-Path $dir "$stem.pub.der"
    $kProv = Get-PkiProviderArgs -Fips $fips; $kCnf = Get-PkiProviderConfigPath -Fips $fips
    $pubText = (Invoke-OpenSSL -ConfigPath $kCnf -Arguments (@('pkey', '-in', $key, '-pubout') + $kProv)).StdOut
    Write-Utf8NoBom -Path $pubPem -Content (($pubText -replace "`r", '').TrimEnd() + "`n")
    [void](Invoke-OpenSSL -ConfigPath $kCnf -Arguments (@('pkey', '-in', $key, '-pubout', '-outform', 'DER', '-out', $pubDer) + $kProv))

    # ---- configuration: [ req ] [ dn ] [ ext ] ----
    $san = $Spec.San
    $L = [System.Collections.Generic.List[string]]::new()
    foreach ($h in (Get-PkiProviderConfigHeader -Fips $fips)) { [void]$L.Add($h) }
    [void]$L.Add('[ req ]'); [void]$L.Add('prompt = no'); [void]$L.Add('utf8 = yes')
    [void]$L.Add('string_mask = utf8only'); [void]$L.Add('distinguished_name = dn'); [void]$L.Add('')
    [void]$L.Add('[ dn ]')
    foreach ($pair in $Spec.DnPairs) { [void]$L.Add("$($pair[0]) = $(ConvertTo-PkiConfValue $pair[1])") }
    [void]$L.Add('')
    $policyRefs = Add-PkiPolicySections -Lines $L -Policies $Spec.Policies -Prefix 'lp'
    $loc = Add-PkiLocationSections -Lines $L -IssuerSlug $ca.Slug -Prefix 'll' -NoCrl:([bool]$Spec['NoCrl']) -NoOcsp:([bool]$Spec['NoOcsp'])
    [void]$L.Add('[ san ]')
    $i = 0; foreach ($d in $san.Dns)   { $i++; [void]$L.Add("DNS.$i = $(ConvertTo-PkiConfValue $d)") }
    $i = 0; foreach ($a in $san.Ip)    { $i++; [void]$L.Add("IP.$i = $a") }
    $i = 0; foreach ($m in $san.Email) { $i++; [void]$L.Add("email.$i = $(ConvertTo-PkiConfValue $m)") }
    [void]$L.Add('')
    $ku = $Spec.KeyUsage
    if ($actual.Family -ne $Spec.Family -and -not [bool]$Spec['KeyUsageFixed']) {
        # PQC fallback produced RSA: key usage for RSA
        $ku = Get-PkiLeafEkuInfo -Eku $Spec.Eku -Family $actual.Family | ForEach-Object { $_.KeyUsage }
    }
    if ($Spec.ContainsKey('ExtraConfig')) { foreach ($x in @($Spec.ExtraConfig)) { [void]$L.Add([string]$x) } }
    [void]$L.Add('[ ext ]')
    [void]$L.Add('basicConstraints = critical,CA:false')
    [void]$L.Add("keyUsage = $ku")
    [void]$L.Add("extendedKeyUsage = $($Spec.EkuOpenSsl)")
    foreach ($x in @($Spec.ExtraExt)) { if ($x) { [void]$L.Add($x) } }
    [void]$L.Add('subjectKeyIdentifier = hash')
    [void]$L.Add('authorityKeyIdentifier = keyid,issuer')
    if ($san.Dns.Count + $san.Ip.Count + $san.Email.Count -gt 0) { [void]$L.Add('subjectAltName = @san') }
    [void]$L.Add("certificatePolicies = $policyRefs")
    if ($loc.Crl) { [void]$L.Add('crlDistributionPoints = @ll_crl') }
    if ($loc.Aia) { [void]$L.Add('authorityInfoAccess = @ll_aia') }
    Write-Utf8NoBom -Path $cnf -Content (($L -join "`n") + "`n")

    # ---- CSR (own key / own provider) ----
    $csrMd = switch ($actual.Family) { 'rsa' { 'sha256' } 'ecdsa' { 'sha384' } default { 'default' } }
    $csrArgs = @('req', '-new', '-key', $key, '-config', $cnf, '-out', $csr)
    $csrArgs += (Get-PkiMdArgs -Md $csrMd)
    $csrArgs += (Get-PkiProviderArgs -Fips $fips)
    [void](Invoke-OpenSSL -Arguments $csrArgs -ConfigPath $cnf)

    # ---- issuer configuration: the issuer's own file plus the DN fields a leaf may carry ----
    $issuerText = [System.IO.File]::ReadAllText($cp.Cnf)
    if ($issuerText -match '(?m)^\[ policy_any \]\s*$' -and $issuerText -notmatch '(?m)^organizationIdentifier\s*=') {
        $issuerText = $issuerText -replace '(?m)^(\[ policy_any \]\s*)$', "`$1`norganizationIdentifier = optional"
    }
    Write-Utf8NoBom -Path $issuerCnf -Content $issuerText

    # ---- issue (issuer's key / provider / digest) ----
    $md = $Spec.Md
    $caArgs = @('ca', '-batch', '-notext', '-utf8', '-preserveDN', '-config', $issuerCnf, '-in', $csr, '-out', $crt,
                '-extfile', $cnf, '-extensions', 'ext', '-days', [string]$Spec.Days, '-md', $md)
    $caArgs += (Get-PkiSigOpts -Family $ca.Actual.Family -Md $md)
    $caArgs += (Get-PkiProviderArgs -Fips $fips)
    [void](Invoke-OpenSSL -Arguments $caArgs -ConfigPath $issuerCnf)
    Assert-PkiFile -Path $crt
    [void](ConvertTo-PkiLfFile -Path $crt)

    # ---- chains: full = leaf + CAs; chain = CAs only (the self-signed Enterprise Root is installed on clients) ----
    $sb = [System.Text.StringBuilder]::new()
    $chainOnly = [System.Text.StringBuilder]::new()
    [void]$sb.Append((([System.IO.File]::ReadAllText($crt)) -replace "`r", '').TrimEnd() + "`n")
    foreach ($anc in @($ca) + @(Get-PkiCaAncestors -Ca $ca)) {
        if ($anc.Kind -eq 'root' -and $null -eq $c.ExternalRoot) { continue }
        $t = (([System.IO.File]::ReadAllText((Get-PkiCaPaths -Ca $anc).Crt)) -replace "`r", '').TrimEnd() + "`n"
        [void]$sb.Append($t); [void]$chainOnly.Append($t)
    }
    if ($null -ne $c.ExternalRoot) {
        foreach ($pem in (Get-PkiExternalChainIntermediates)) { $pl = ($pem -replace "`r", '').TrimEnd() + "`n"; [void]$sb.Append($pl); [void]$chainOnly.Append($pl) }
    }
    Write-Utf8NoBom -Path $full -Content $sb.ToString()
    Write-Utf8NoBom -Path $chainF -Content $chainOnly.ToString()
    # a cross-certificate was imported (-ImportCrossCert): also the chain for clients that only know the public root
    $cross = Get-PkiLatestCrossCertificate
    if ($null -ne $cross) { [void](New-PkiCrossFullchainFile -FullChain $full -Cross $cross) }

    # ---- PFX (normal container; FIPS leaves also get a FIPS-conformant one) ----
    $pfxOk = $false; $pfxFipsOk = $false
    if ($Spec.Formats -contains 'PFX') {
        try { [void](New-PkiPfxFile -KeyPath $key -CertPath $crt -PfxPath $pfx -ChainPath $chainF -Name $Spec.FriendlyName -Legacy:$c.LegacyPfx); $pfxOk = $true }
        catch { Write-PkiLog "PFX for $stem was not created: $($_.Exception.Message.Split("`n")[0])" 'WARN' }
        if ($fips) {
            try { [void](New-PkiPfxFile -KeyPath $key -CertPath $crt -PfxPath $pfxFips -ChainPath $chainF -Name $Spec.FriendlyName -FipsContainer); $pfxFipsOk = $true }
            catch { Write-PkiLog "FIPS-conformant PFX for $stem was not created: $($_.Exception.Message.Split("`n")[0])" 'WARN' }
        }
    }
    Remove-Item -LiteralPath $csr, $issuerCnf -Force -ErrorAction SilentlyContinue

    $fp = Get-PkiCertificateFingerprint -Path $crt
    $notAfter = ''
    try {
        $endText = (Invoke-OpenSSL -ConfigPath (Get-PkiProviderConfigPath -Fips $false) -Arguments (@('x509', '-in', $crt, '-noout', '-enddate') + (Get-PkiProviderArgs -Fips $false))).StdOut.Trim() -replace '^notAfter=', ''
        $notAfter = ([DateTime]::ParseExact(($endText -replace ' GMT', '' -replace '\s+', ' ').Trim(), 'MMM d HH:mm:ss yyyy', [Globalization.CultureInfo]::InvariantCulture)).ToString('yyyy-MM-dd')
    }
    catch { }

    $R = @{
        Stem = $stem; Dir = $dir; Crt = $crt; Key = $key; Full = $full; Chain = $chainF; Cnf = $cnf
        Pfx = $(if ($pfxOk) { $pfx } else { $null }); PfxFips = $(if ($pfxFipsOk) { $pfxFips } else { $null })
        Sha1 = $fp.Sha1; Sha256 = $fp.Sha256; Actual = $actual; Md = $md; Days = $Spec.Days; NotAfter = $notAfter; Files = @()
    }
    $extra = Write-PkiLeafFormats -Spec $Spec -R $R
    foreach ($f in @($full, $chainF, (Join-Path $dir "$stem.pem"), (Join-Path $dir "$stem.cert"))) { [void](ConvertTo-PkiLfFile -Path $f) }
    $R.PubPem = $pubPem; $R.PubDer = $pubDer
    # <stem>.sha256 / <stem>.sha512 ... : the hashes of the certificate files of this stem (-HashFile; default sha256 + sha512)
    $hashAlgs = if (Test-Path variable:script:PkiHashFileAlgs) { @($script:PkiHashFileAlgs) } else { @('sha256', 'sha512') }
    [void](Write-PkiHashFiles -Directory $dir -Stem $stem -Algorithm $hashAlgs)
    $R.Files = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -notlike '*.tmp.*' } | ForEach-Object { $_.Name } | Sort-Object)
    Write-PkiLog "  thumbprint : $($fp.Sha1)" 'OK'
    return $R
}

# ------------------------------------------------------------
# Validation of what was written
# ------------------------------------------------------------
function Test-PkiLeafResult {
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R)
    $ca = $Spec.Ca
    $fips = [bool]$Spec.Fips
    $id = $R.Stem
    $t = Get-PkiCertText -Path $R.Crt -Fips $fips
    $problems = [System.Collections.Generic.List[string]]::new()

    if ($t -notmatch 'CA:FALSE') { [void]$problems.Add('basicConstraints CA:FALSE is missing') }
    foreach ($e in $Spec.Eku) {
        $label = switch ($e) { 'ServerAuth' { 'TLS Web Server Authentication' } 'ClientAuth' { 'TLS Web Client Authentication' } 'EmailProtection' { 'E-mail Protection' } 'CodeSigning' { 'Code Signing' } 'TimeStamping' { 'Time Stamping' } 'OcspSigning' { 'OCSP Signing' } 'DocumentSigning' { '1.3.6.1.4.1.311.10.3.12|Document Signing' } 'DocumentEncryption' { '1.3.6.1.4.1.311.80.1|Document Encryption' } 'DocumentSigningAdobe' { '1.2.840.113583.1.1.5|Adobe' } default { [regex]::Escape($e) } }
        if ($label -like '*|*') { $rx = $label } elseif ($e -match $script:PkiOidPattern) { $rx = $label } else { $rx = [regex]::Escape($label) }
        $found = ($t -match $rx)
        # a custom OID that OpenSSL knows by name is printed with the name: then count the entries of the extension
        if (-not $found -and $e -match $script:PkiOidPattern -and $t -match '(?m)X509v3 Extended Key Usage:[^\r\n]*\r?\n\s*([^\r\n]+)') { $found = (@($Matches[1] -split ',\s*').Count -ge @($Spec.Eku).Count) }
        if (-not $found) { [void]$problems.Add("extended key usage '$label' is missing") }
    }
    if ($Spec.Eku -contains 'OcspSigning' -and $t -notmatch 'OCSP No Check') { [void]$problems.Add('the OCSP no-check extension is missing') }
    if ($Spec.Eku -contains 'TimeStamping' -and $t -notmatch '(?s)Extended Key Usage:\s*critical') { [void]$problems.Add('the time stamping extended key usage is not critical') }
    if ([bool]$Spec['NoCrl'] -and $t -match 'CRL Distribution Points') { [void]$problems.Add('-NoCrl: the certificate still has a CRL distribution point') }
    if ([bool]$Spec['NoOcsp'] -and $t -match 'OCSP - URI') { [void]$problems.Add('-NoOcsp: the certificate still has an OCSP URL') }
    foreach ($p in $Spec.Policies) { if ($t -notmatch [regex]::Escape($p.Oid)) { [void]$problems.Add("policy $($p.Oid) ($($p.Label)) is missing") } }
    foreach ($d in $Spec.San.Dns) { if ($t -notmatch [regex]::Escape("DNS:$d")) { [void]$problems.Add("SAN DNS:$d is missing") } }
    foreach ($m in $Spec.San.Email) { if ($t -notmatch [regex]::Escape("email:$m")) { [void]$problems.Add("SAN email:$m is missing") } }
    $ipWanted = @($Spec.San.Ip).Count; $ipFound = ([regex]::Matches($t, 'IP Address:')).Count
    if ($ipFound -ne $ipWanted) { [void]$problems.Add("SAN has $ipFound IP address(es), expected $ipWanted") }
    foreach ($pair in $Spec.DnPairs) {
        if ($pair[0] -eq 'organizationIdentifier' -and $t -notmatch 'organizationIdentifier|2\.5\.4\.97') { [void]$problems.Add('the D-U-N-S (organizationIdentifier) was dropped by the issuing CA') }
    }
    try { [void](Assert-PkiSignatureDigest -Text $t -Kind 'leaf' -Id $id -ExpectPqc ($ca.Actual.Family -eq 'pqc')) } catch { [void]$problems.Add($_.Exception.Message) }
    if ($R.Actual.Family -eq 'rsa' -and $R.Actual.Bits -lt 2048) { [void]$problems.Add("RSA key below 2048 bits") }

    foreach ($tf in @($R.Key, $R.Crt, $R.Full, $R.Chain, $R.PubPem)) {
        if ($tf -and (Test-Path -LiteralPath $tf)) {
            $raw = [System.IO.File]::ReadAllBytes($tf)
            if ($raw -contains 13) { [void]$problems.Add("$([System.IO.Path]::GetFileName($tf)) has CRLF line endings (nginx / OpenSSL 3.5+ on Linux reject them)") }
            if ($raw.Length -ge 3 -and $raw[0] -eq 0xEF -and $raw[1] -eq 0xBB) { [void]$problems.Add("$([System.IO.Path]::GetFileName($tf)) starts with a BOM") }
        }
    }
    $kHead = [System.IO.File]::ReadAllText($R.Key)
    if ($kHead -notmatch '^-----BEGIN PRIVATE KEY-----\n') { [void]$problems.Add('the private key is not an unencrypted PKCS#8 PEM (-----BEGIN PRIVATE KEY-----)') }
    $kc = Invoke-OpenSSL -AllowFailure -ConfigPath (Get-PkiProviderConfigPath -Fips $fips) -Arguments (@('pkey', '-in', $R.Key, '-noout', '-check') + (Get-PkiProviderArgs -Fips $fips))
    if ($kc.ExitCode -ne 0) { [void]$problems.Add('openssl pkey -check cannot read / verify the private key') }
    if ($R.PubPem -and (Get-PkiPublicKeyPem -Path $R.PubPem -Kind pub -Fips $fips) -ne (Get-PkiPublicKeyPem -Path $R.Crt -Kind cert -Fips $fips)) { [void]$problems.Add('the .pub public key does not match the certificate') }
    if ((Get-PkiPublicKeyPem -Path $R.Crt -Kind cert -Fips $fips) -ne (Get-PkiPublicKeyPem -Path $R.Key -Kind key -Fips $fips)) { [void]$problems.Add('the private key does not match the certificate') }

    # chain
    $anchor = Get-PkiTrustAnchor
    $args = @('verify'); if ($anchor.RootIsAnchor) { $args += '-x509_strict' }
    $purpose = if ($Spec.Eku -contains 'EmailProtection') { 'smimesign' } elseif ($Spec.Eku -contains 'ServerAuth') { 'sslserver' } elseif ($Spec.Eku -contains 'ClientAuth') { 'sslclient' } elseif ($Spec.Eku -contains 'EmailProtection') { 'smimesign' } elseif ($Spec.Eku -contains 'TimeStamping') { 'timestampsign' } elseif ($Spec.Eku -contains 'OcspSigning') { 'ocsphelper' } else { $null }
    if ($purpose) { $args += @('-purpose', $purpose) }
    $args += @('-CAfile', $anchor.Anchor)
    $tmp = Join-Path $R.Dir "$($R.Stem).untrusted.tmp.pem"
    $sb = [System.Text.StringBuilder]::new()
    foreach ($anc in (@($ca) + @(Get-PkiCaAncestors -Ca $ca))) {
        if ($anc.Kind -eq 'root' -and $anchor.RootIsAnchor) { continue }
        [void]$sb.Append(([System.IO.File]::ReadAllText((Get-PkiCaPaths -Ca $anc).Crt)).TrimEnd() + "`n")
    }
    Write-Utf8NoBom -Path $tmp -Content $sb.ToString()
    try {
        $v = Invoke-OpenSSL -AllowFailure -ConfigPath (Get-PkiProviderConfigPath -Fips $fips) -Arguments ($args + @('-untrusted', $tmp) + (Get-PkiProviderArgs -Fips $fips) + @($R.Crt))
        if ($v.ExitCode -ne 0) { [void]$problems.Add("the chain does not verify: $(($v.StdErr + $v.StdOut -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' | ')") }
    }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }

    # the files themselves
    $cnf0 = Get-PkiProviderConfigPath -Fips $false; $prov0 = Get-PkiProviderArgs -Fips $false
    $check = [ordered]@{
        '.der'          = @('x509', '-inform', 'DER', '-noout')
        '.cer'          = @('x509', '-inform', 'DER', '-noout')
        '.pem'          = @('x509', '-noout')
        '.cert'         = @('x509', '-noout')
        '.rfc7468.pem'  = @('x509', '-noout')
        '.p7b'          = @('pkcs7', '-noout')
    }
    foreach ($ext in $check.Keys) {
        $f = Join-Path $R.Dir ($R.Stem + $ext)
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $res = Invoke-OpenSSL -AllowFailure -ConfigPath $cnf0 -Arguments (@($check[$ext][0]) + @('-in', $f) + @($check[$ext] | Select-Object -Skip 1) + $prov0)
        if ($res.ExitCode -ne 0) { [void]$problems.Add("$($R.Stem + $ext) cannot be read back by OpenSSL") }
    }
    if ($R.Pfx) {
        $res = Invoke-OpenSSL -AllowFailure -ConfigPath $cnf0 -Arguments (@('pkcs12', '-in', $R.Pfx, '-noout', '-passin', 'env:PKI_PFX_PASSWORD') + $prov0)
        if ($res.ExitCode -ne 0) { [void]$problems.Add('the PFX cannot be opened with the configured password') }
    }
    $rf = Join-Path $R.Dir "$($R.Stem).rfc7468.pem"
    if (Test-Path -LiteralPath $rf) {
        $txt = [System.IO.File]::ReadAllText($rf)
        if ($txt -notmatch '^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=]{64}\n)*[A-Za-z0-9+/=]{1,64}\n-----END CERTIFICATE-----\n$') { [void]$problems.Add('the RFC 7468 file is not in strict form') }
    }

    # policies the leaf asserts but the issuing CA does not carry
    $issuerText = Get-PkiCertText -Path (Get-PkiCaPaths -Ca $ca).Crt -Fips ([bool]$ca.Fips)
    $unsupported = @($Spec.Policies | Where-Object { $_.Label -ne 'TSA' -and $issuerText -notmatch [regex]::Escape($_.Oid) })
    if ($problems.Count -gt 0) { throw ("The leaf certificate failed validation [$id]:`n  - " + ($problems -join "`n  - ")) }
    return [ordered]@{ UnsupportedPolicies = @($unsupported | ForEach-Object { $_.Oid }) }
}

# ------------------------------------------------------------
# A SET: one certificate for EACH purpose, in one go, each in every format
# ------------------------------------------------------------
function Get-PkiLeafContactEmail {
    $c = $script:Pki
    if ($c.Bound.Contains('ContactEmail')) { return [string]$c.Bound['ContactEmail'] }
    return (Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key 'ContactEmail' -Default 'info@nextmantra.com')
}

function New-PkiLeafSetSpecs {
    <#
    .SYNOPSIS
        Builds (and so validates) the specs of every purpose BEFORE anything is written.
    .PARAMETER Base
        Level, Quadrant, DnsName, IpAddress, EmailAddress, CommonName, KeyType, KeyBits, Curve, PqcAlgorithm, Hash, Days,
        Policy, Format
    .PARAMETER Purposes
        Names from $script:PkiPurposeProfiles.
    #>
    param([Parameter(Mandatory)][hashtable]$Base, [Parameter(Mandatory)][string[]]$Purposes)
    $level = ([string]$Base.Level).ToUpperInvariant()
    $org = ConvertTo-PkiAscii (Get-PkiLeafSubjectValue 'Organization' 'O' 'Agantra Inovatif OU' $level)
    $baseCn = if ($Base.ContainsKey('CommonName') -and $Base.CommonName) { [string]$Base.CommonName } else { $org }
    $webSan = Get-PkiLeafSan -Dns @($Base.DnsName | Where-Object { $_ }) -Ip @($Base.IpAddress | Where-Object { $_ }) -Email @($Base.EmailAddress | Where-Object { $_ })
    $setName = if ($webSan.Dns.Count -gt 0) { $webSan.Dns[0] } elseif ($webSan.Ip.Count -gt 0) { $webSan.Ip[0] } else { $baseCn }

    $specs = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($p in $Purposes) {
        $prof = $script:PkiPurposeProfiles[$p]
        $o = @{}
        foreach ($k in 'Level', 'Quadrant', 'KeyType', 'KeyBits', 'Curve', 'PqcAlgorithm', 'Hash', 'Days', 'Policy', 'Format', 'AddDevelopmentSan', 'CodeSigningCompany', 'NoCrl', 'NoOcsp') { if ($Base.ContainsKey($k)) { $o[$k] = $Base[$k] } }
        $o.Eku = $(if ($prof.Contains('Eku')) { @($prof['Eku']) } else { @($p) }); $o.SetMode = $true; $o.NameOverride = $setName
        if ($prof.Web) {
            $o.DnsName = @($Base.DnsName); $o.IpAddress = @($Base.IpAddress); $o.EmailAddress = @($Base.EmailAddress)
            if ($Base.ContainsKey('CommonName') -and $Base.CommonName) { $o.CommonName = [string]$Base.CommonName }
        }
        elseif ($p -eq 'EmailProtection') {
            $mail = @($Base.EmailAddress | Where-Object { $_ })
            if ($mail.Count -eq 0) { $mail = @(Get-PkiLeafContactEmail) }
            $o.EmailAddress = $mail; $o.CommonName = $mail[0]
        }
        else { $o.CommonName = "$baseCn $($prof.CnRole)" }
        [void]$specs.Add((New-PkiLeafSpec -Options $o))
    }
    return $specs
}

function Invoke-PkiLeafSet {
    <#
    .SYNOPSIS
        Creates ONE set folder (a NEW folder with date and time when it exists) with one sub-folder per purpose,
        issues, validates and documents every certificate. All or nothing: a failure removes the new set folder.
    .OUTPUTS
        @{ Folder; Items = @(@{ Spec; Result; Validation; Relative }) }
    #>
    param([Parameter(Mandatory)]$Specs, [Parameter(Mandatory)][string]$LeafRoot, [bool]$Guidance = $true)
    $tok = @{}; foreach ($k in $Specs[0].Tokens.Keys) { $tok[$k] = $Specs[0].Tokens[$k] }
    $tok.Purpose = 'all'; $tok.PurposeName = 'all'
    $setName = (Get-PkiLeafNames -Tokens $tok).Folder
    $folder = New-PkiUniqueFolder -Root $LeafRoot -Name $setName -SuffixTemplate $Specs[0].UniqueSuffix
    if ($folder.Renamed) { Write-PkiLog "The folder '$setName' exists already: a NEW folder was created: $($folder.Name)" 'WARN' }
    $items = [System.Collections.Generic.List[hashtable]]::new()
    try {
        foreach ($spec in $Specs) {
            $sub = Join-Path $folder.Path $spec.PurposeFolder
            [void][System.IO.Directory]::CreateDirectory($sub)
            $spec.OutDir = $sub
            $r = New-PkiLeafCertificate -Spec $spec
            $v = Test-PkiLeafResult -Spec $spec -R $r
            Write-PkiLog "  validated  : $($spec.PurposeFolder)" 'OK'
            foreach ($oid in $v.UnsupportedPolicies) { Write-PkiLog "  policy $oid is in the leaf but the issuing CA does not carry it" 'WARN' }
            if ($Guidance) { [void](Write-PkiLeafGuidance -Spec $spec -R $r -NoTls:(-not [bool]$script:PkiPurposeProfiles[$spec.Eku[0]].Web)) }
            $r.Files = @(@(Get-ChildItem -LiteralPath $r.Dir -File | Where-Object { $_.Name -notlike '*.tmp.*' } | ForEach-Object { $_.Name }) + @('leaf-info.json') | Sort-Object -Unique)
            [void]$items.Add(@{ Spec = $spec; Result = $r; Validation = $v; Relative = (Join-Path $folder.Name $spec.PurposeFolder) })
        }
    }
    catch {
        $err = $_
        if (Test-Path -LiteralPath $folder.Path) { [void](Unlock-PkiTree -Path @($folder.Path)); Remove-Item -LiteralPath $folder.Path -Recurse -Force -ErrorAction SilentlyContinue }
        throw $err
    }
    return @{ Folder = $folder; Items = @($items) }
}

# ------------------------------------------------------------
# Index of every leaf generated by GenerateLeafCertificate.ps1
# ------------------------------------------------------------
function Get-PkiLeafIndexPath { param([string]$Root) return (Join-Path $Root 'leaf-index.json') }

function Add-PkiLeafIndex {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [Parameter(Mandatory)][string]$FolderName, [string]$Set = '')
    $path = Get-PkiLeafIndexPath -Root $Root
    $list = @()
    if (Test-Path -LiteralPath $path) {
        try { $list = @(Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable) } catch { $list = @() }
    }
    $entry = [ordered]@{
        folder = $FolderName; set = $Set; path = $R.Dir; stem = $R.Stem; level = $Spec.Level; quadrant = $Spec.Quadrant; track = $Spec.Track; fips = $Spec.Fips
        issuer = $Spec.Ca.Id; issuerCommonName = (Get-PkiCaCommonName -Ca $Spec.Ca); pkiRelease = [int]$script:Pki.Release; pkiVariant = $(if ($script:Pki.NoCaRevocationInfo) { 'NoCR' } else { 'normal' }); keyAlgorithm = $R.Actual.Algorithm; signatureDigest = $R.Md; purposes = @($Spec.Eku)
        dns = @($Spec.San.Dns); ip = @($Spec.San.Ip); email = @($Spec.San.Email); developmentSan = [bool]$Spec.DevSan; revocationInfo = [ordered]@{ crlDistributionPoints = (-not [bool]$Spec['NoCrl']); ocsp = (-not [bool]$Spec['NoOcsp']) }; evSanOverride = [bool]$Spec.EvSanOverride
        days = $R.Days; notAfter = $R.NotAfter; timestampPolicyOid = [string]$Spec.TimestampPolicyOid
        sha1 = $R.Sha1; sha256 = $R.Sha256; formats = @($Spec.Formats); files = @($R.Files)
        createdUtc = [DateTime]::UtcNow.ToString('o'); generator = "GenerateLeafCertificate.ps1 $($script:PkiGeneratorVersion)"
        openssl = $script:Pki.OpenSslVersion
    }
    $list += $entry
    Write-Utf8NoBom -Path $path -Content (ConvertTo-Json -InputObject @($list) -Depth 6)
    return $entry
}

function Show-PkiLeafIndex {
    param([Parameter(Mandatory)][string]$Root)
    $path = Get-PkiLeafIndexPath -Root $Root
    if (-not (Test-Path -LiteralPath $path)) { Write-PkiLog "No leaf certificate has been generated yet ($path does not exist)."; return }
    $list = @(Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable)
    Write-Host ''
    Write-Host ('{0,-46} {1,-3} {2,-3} {3,-11} {4,-11} {5,-15} {6}' -f 'FOLDER', 'LVL', 'Q', 'KEY', 'EXPIRES', 'PURPOSE', 'NAMES') -ForegroundColor Cyan
    $gone = 0
    foreach ($e in $list) {
        $names = (@($e['dns']) + @($e['ip']) + @($e['email']) | Select-Object -First 3) -join ', '
        $present = Test-Path -LiteralPath (Join-Path $Root $e['folder']) -PathType Container
        $mark = if ($present) { '' } else { '   [folder no longer exists]'; $gone++ }
        if (-not $present) { $mark = '   [folder no longer exists]' }
        Write-Host ('{0,-46} {1,-3} {2,-3} {3,-11} {4,-11} {5,-15} {6}{7}' -f $e['folder'], $e['level'], "Q$($e['quadrant'])", $e['keyAlgorithm'], $e['notAfter'], ((@($e['purposes']) -join '+') -replace 'Auth', ''), $names, $mark) -ForegroundColor $(if ($present) { 'Gray' } else { 'DarkYellow' })
    }
    Write-Host ''
    Write-PkiLog "$($list.Count - $gone) leaf certificate(s) in $Root$(if ($gone -gt 0) { "  ($gone listed in the index but deleted from disk)" })" 'OK'
}

# ------------------------------------------------------------
# OpenSSL readiness: 4.x WITH the FIPS module and ML-DSA, checked BEFORE anything is generated
# ------------------------------------------------------------
function Get-PkiOpenSslReadiness {
    # Probes; never throws. Initialize-OpenSSL must have succeeded.
    $c = $script:Pki
    $r = [ordered]@{ Version = $c.OpenSslVersion; Exe = $c.OpenSslExe; MlDsa = $false; MlDsaError = ''; FipsConfig = $null; Fips = $false; FipsError = ''; MlDsaFips = $false; MlDsaFipsError = '' }
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "agantra-pki-ready-$([guid]::NewGuid().ToString('N'))"
    try {
        Ensure-PkiDirectory -Path $c.PkiRoot
        Write-Utf8NoBom -Path (Get-PkiProviderConfigPath -Fips $false) -Content (((Get-PkiProviderConfigHeader -Fips $false) -join "`n") + "`n")

        $pq = Invoke-PkiPqcSelfTest -Dir (Join-Path $tmp 'pq') -Fips $false
        $r.MlDsa = [bool]$pq.Ok; if (-not $pq.Ok) { $r.MlDsaError = "step '$($pq.Step)'" }

        $cfg = $null
        try { $cfg = Find-PkiFipsModuleConfig } catch { $r.FipsError = $_.Exception.Message.Split("`n")[0] }
        if ($null -eq $cfg) { if (-not $r.FipsError) { $r.FipsError = 'fipsmodule.cnf not found' } }
        else {
            $r.FipsConfig = $cfg
            $c.FipsConfigResolved = $cfg
            Write-Utf8NoBom -Path (Get-PkiProviderConfigPath -Fips $true) -Content (((Get-PkiProviderConfigHeader -Fips $true) -join "`n") + "`n")
            $lp = Invoke-OpenSSL -AllowFailure -ConfigPath (Get-PkiProviderConfigPath -Fips $true) -Arguments (@('list', '-providers') + (Get-PkiProviderArgs -Fips $true))
            if ($lp.ExitCode -eq 0) {
                $r.Fips = $true
                $pf = Invoke-PkiPqcSelfTest -Dir (Join-Path $tmp 'pqfips') -Fips $true
                $r.MlDsaFips = [bool]$pf.Ok; if (-not $pf.Ok) { $r.MlDsaFipsError = "step '$($pf.Step)'" }
            }
            else { $r.FipsError = ($lp.StdErr -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 1) }
        }
    }
    finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    return $r
}

function Assert-PkiLeafOpenSslReady {
    <#
    .SYNOPSIS
        Prints the OpenSSL readiness and stops when this leaf needs something that is missing.
        What is missing but not needed is a warning plus the suggestion to run Install-DevEnvironment.ps1.
    #>
    param([bool]$NeedFips = $false, [bool]$NeedPqc = $false)
    $script:PkiChecks.Clear()
    $r = Get-PkiOpenSslReadiness
    Write-Host ''
    Write-Host 'OPENSSL READINESS  (4.x with FIPS and quantum-safe support)' -ForegroundColor Cyan
    Add-PkiCheck 'OpenSSL 4.x' 'PASS' "$($r.Version.Split([char]40)[0].Trim())  [$($r.Exe)]"
    $missing = [System.Collections.Generic.List[string]]::new()
    $why = [System.Collections.Generic.List[string]]::new()
    if ($r.MlDsa) { Add-PkiCheck 'ML-DSA (default provider)' 'PASS' 'native post-quantum signatures work (Quantum quadrants 3 and 4)' }
    else { Add-PkiCheck 'ML-DSA (default provider)' $(if ($NeedPqc) { 'FAIL' } else { 'WARN' }) $r.MlDsaError; [void]$missing.Add('ML-DSA'); [void]$why.Add("ML-DSA: $($r.MlDsaError)") }
    if ($r.Fips) { Add-PkiCheck 'FIPS provider' 'PASS' "loads with $($r.FipsConfig)" }
    else { Add-PkiCheck 'FIPS provider' $(if ($NeedFips) { 'FAIL' } else { 'WARN' }) $r.FipsError; [void]$missing.Add('FIPS provider'); [void]$why.Add("FIPS provider: $($r.FipsError)") }
    if ($r.Fips) {
        if ($r.MlDsaFips) { Add-PkiCheck 'ML-DSA (FIPS provider)' 'PASS' 'ML-DSA works inside the FIPS provider (Quadrant 4)' }
        else { Add-PkiCheck 'ML-DSA (FIPS provider)' $(if ($NeedFips -and $NeedPqc) { 'FAIL' } else { 'WARN' }) $r.MlDsaFipsError; [void]$missing.Add('ML-DSA in the FIPS provider'); [void]$why.Add("ML-DSA in FIPS: $($r.MlDsaFipsError)") }
    }
    if ($missing.Count -eq 0) { return $r }

    $needed = ($NeedFips -and -not $r.Fips) -or ($NeedPqc -and -not $r.MlDsa) -or ($NeedFips -and $NeedPqc -and $r.Fips -and -not $r.MlDsaFips)
    $advice = Get-PkiOpenSslCapabilityAdvice -Missing @($missing)
    if ($needed) { throw ("This leaf certificate needs " + $(if ($NeedFips -and $NeedPqc) { 'FIPS and ML-DSA' } elseif ($NeedFips) { 'the FIPS provider' } else { 'ML-DSA' }) + " but this OpenSSL cannot provide it.`n" + ($why -join "`n") + "`n`n" + $advice) }
    Write-Host ''
    Write-PkiLog 'This certificate does not need it, but your OpenSSL is not fully equipped. Run the bootstrap to install OpenSSL with FIPS and quantum-safe support:' 'WARN'
    Write-PkiLog "  $(Get-PkiBootstrapCommand)" 'WARN'
    Write-Host ''
    return $r
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC4y2jN/KUqmCFT
# 03c2sZ1h0t/yP/rTS9QNaqXztHUjLKCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIPzv
# X8fxY10WpeTi8+t8ornMzC2zETpGorcZvmgEuU4xMA0GCSqGSIb3DQEBAQUABIIC
# ABmMGsoPLam9GTysTWkkPTW/XzCJSJp1PmsBq4BthVv4K3UQZE2iIbPMcVv7jrO1
# fUmJhKFAIpbWEni2AR3t2VDspdCuWY5+fQHQTiC1+AY5GCnwOkw25wCFA8PiSQCY
# wZIjze0L11W4K0ULly66wSyJdQ1d5lEsMH8u84LMm3ysARDcKY0JuAhmC0hVV0B1
# xr3fLiSlOrn8gVozBShZisH3uBM/nzVAwE/hkdIeuMb5dVXXIjqmb8LDsk1E6onO
# x5OPHBRr71iXckqKoDAJ1YmmOXxHNboJOmfAZ8IeM/y7xarTvmhRUX0U4s9uj5IS
# cuTbJrVyHErb97f1GIM7BuQkWkJTMg+t2BaOWdYroEWZ1fVerckiqJZlER1TkNoD
# Yl3ODgt83aXHBAKZ9+Cbq4LozNTxeAuGQ3Xkn/jLO1nNVDQMkBmWdajCSBxgYYXV
# R/8MSFwRwo2lNKjI1ebI0JPKd/bv1QGJEiMmDSy3fBH/VUlRVvb781oO3zMaawfr
# 5NMHtIJB1AXYjO2o/seppCrZlBVPJoaIGbC8tEACGbj3GPpijEFKkuD0cxzmb/3b
# Oj4y16c6a9d/Efyfeia+BM9+pu1g/cXbiUC6qbnTTex0MJicz4qKsQmZU93o586r
# 5SofNQEPjwteHvLeNUeE1ndAcdUuQnu3u+6v9OvVFoh4oYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM0N1owLwYJKoZIhvcNAQkEMSIEIMid1YL85OWx
# t5goKPTlnv6iTuqSqN5G0unmBaHd/ZoDMA0GCSqGSIb3DQEBAQUABIICAKE9VBnT
# h+x2GgAF4WkmxuS5hT+rCnEipGsbigtemH78tdhQR4Wp6PX7JWs45DuLv2xYXnsA
# 0Ln0gydMOdxm7y8Odp5+CrfmyX5yfwe059JSQ9IOsh7DUn3Oa7Nla7sIj+voXDp2
# 6vqdZcbPHPA2YNtGuj7Micut3qzdCwJe0b8PxX6SbW9c+8tEFRhTtuqOjs9CTHbb
# T5yXPYx7HfxAaWoRRJXEGHI8EvxygH0BERKELO8Uo95Pf+zlv4MB3KazaBawK+mk
# IOhhpocfz18+2IN6eLLPTNQL0kcqHgQG0i6A4OLr75nfNM+MetLF1zWObckV0R01
# GOqpH9zazJT2isHAgXzI6vNZbac9OYSNdbKpB5TPX/57MdZKDqANB/2qsuR4rzk7
# llq71jRvf/3MS/TW+13oSSwIjFJK0SLL8dsclvW4HwdKsI3cxiOh9Dv9DmFjH74S
# 7vanbVJPFR/PgsbZtO9yshlKUkz0HTdQxnBaqSASq6+AHlUl4BpByNXHIQuc+CO2
# HmgjjZqfWplMi2nr8vUgPbWXdEpBqLO3ct06MI2wpowbbOPzeMxD9vJWbSEFKsau
# +Skb5Kb4HjQKFrWqjWNLV0qfP05H5Qh9fsdilJ9AvxFeORTg20A4CfjqVsI1dEs2
# ipC1AE8DXdV7YrZpeAtT7BRbt3eZmEiuxZcD
# SIG # End signature block
