# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 23_CaExport.ps1  -  take CA certificates out of the PKI (or out of the chain of a leaf certificate) and
#                     write them in many formats, ready for a CDN, a proxy, a load balancer or a cloud
#
# Used by Export-PkiCa.ps1. Version 7.9.13.
#
# Provides : Get-PkiCertInfo, Read-PkiCertificatesFromFile, Resolve-PkiChain, Get-PkiExportTargets,
#            Get-PkiExportCaList, Select-PkiExportCa, Write-PkiCaFiles, Write-PkiTargetFiles,
#            New-PkiExportFolderName, Test-PkiCaForTarget, Get-PkiHashChoice
# Requires : 00_Common (Write-PkiLog, Write-PkiHashFiles), 02_OpenSSL (Invoke-OpenSSL)
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------
# The targets (-Target). Tag = the word in the file name:  <name>.<tag>.pem   <name>.<tag>.crt
# ------------------------------------------------------------
$script:PkiExportTargetTable = [ordered]@{
    Cloudflare = @{ Tag = 'cloudflare'; Name = 'Cloudflare';                               Extra = @();      Where = 'Dashboard > SSL/TLS > Origin Server (custom origin trust store / Authenticated Origin Pulls with your own CA). One certificate per PEM file.' }
    AzureCdn   = @{ Tag = 'azure';      Name = 'Azure CDN / Front Door / Application Gateway'; Extra = @('cer'); Where = 'Trusted root certificate (Application Gateway, Front Door custom CA). Azure accepts Base-64 .cer (PEM text) or the .pem/.crt.' }
    CloudFront = @{ Tag = 'cloudfront'; Name = 'AWS CloudFront (and AWS load balancers)';  Extra = @();      Where = 'CloudFront mutual TLS: a trust store (a PEM bundle in an S3 bucket). Use the ca-bundle file of this export for several CAs.' }
    AlibabaCdn = @{ Tag = 'alibaba';    Name = 'Alibaba Cloud CDN / SLB';                  Extra = @();      Where = 'Alibaba Cloud console: CDN / Server Load Balancer > certificates > CA certificate (PEM text).' }
    GoogleCdn  = @{ Tag = 'google';     Name = 'Google Cloud CDN / Cloud Load Balancing';  Extra = @();      Where = 'Certificate Manager > TrustConfig (trust anchor / intermediate CA, PEM).' }
    Akamai     = @{ Tag = 'akamai';     Name = 'Akamai CDN';                               Extra = @();      Where = 'Property Manager / Edge: custom CA set (PEM) for origin or client certificate checks.' }
}

function Get-PkiExportTargets {
    # -Target list -> target objects (Cloudflare, AzureCdn, CloudFront, AlibabaCdn, GoogleCdn, Akamai, All, None)
    param([string[]]$Name = @('Cloudflare'))
    $names = @($Name | Where-Object { $_ })
    if ($names.Count -eq 0 -or $names -contains 'None') { return @() }
    if ($names -contains 'All') { $names = @($script:PkiExportTargetTable.Keys) }
    foreach ($n in ($names | Select-Object -Unique)) {
        $k = @($script:PkiExportTargetTable.Keys | Where-Object { $_ -ieq $n }) | Select-Object -First 1
        if (-not $k) { throw "Unknown -Target '$n'. Use: $($script:PkiExportTargetTable.Keys -join ', '), All, None." }
        $t = $script:PkiExportTargetTable[$k]
        [pscustomobject]@{ Key = $k; Tag = $t.Tag; Name = $t.Name; Extra = @($t.Extra); Where = $t.Where }
    }
}

# ------------------------------------------------------------
# Reading certificates
# ------------------------------------------------------------
function ConvertTo-PkiPemFromDerBytes {
    param([Parameter(Mandatory)][byte[]]$Der)
    $b64 = [Convert]::ToBase64String($Der)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    return "-----BEGIN CERTIFICATE-----`n" + ($lines -join "`n") + "`n-----END CERTIFICATE-----`n"
}

function Get-PkiCertInfo {
    <#
    .SYNOPSIS
        One PEM certificate -> its facts (read with OpenSSL, so ML-DSA works too).
    .OUTPUTS
        Pem, Der, Subject, Issuer, Cn, SelfSigned, IsCa, Ski, Aki, NotAfter, Expired, KeyLabel, Sha256, AiaUrls
    #>
    param([Parameter(Mandatory)][string]$Pem)
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('pkicert-' + [Guid]::NewGuid().ToString('N') + '.pem')
    try {
        [System.IO.File]::WriteAllText($tmp, $Pem, [System.Text.UTF8Encoding]::new($false))
        $t = (Invoke-OpenSSL -Arguments @('x509', '-in', $tmp, '-noout', '-text', '-nameopt', 'RFC2253')).StdOut
    }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    $m = [regex]::Match($Pem, '-----BEGIN CERTIFICATE-----(?<b>[^-]+)-----END CERTIFICATE-----')
    $der = [byte[]][Convert]::FromBase64String(($m.Groups['b'].Value -replace '\s', ''))
    $get = { param($rx) $x = [regex]::Match($t, $rx); if ($x.Success) { $x.Groups[1].Value.Trim() } else { '' } }
    $subject = & $get '(?m)^\s*Subject:\s*(.*)$'
    $issuer = & $get '(?m)^\s*Issuer:\s*(.*)$'
    $cn = ''
    $cm = [regex]::Match($subject, '(?:^|,)CN=((?:\\,|[^,])+)')
    if ($cm.Success) { $cn = ($cm.Groups[1].Value -replace '\\,', ',') } else { $cn = $subject }
    $ski = (& $get '(?s)X509v3 Subject Key Identifier:[^\n]*\n\s*([0-9A-Fa-f:]+)') -replace ':', ''
    $aki = (& $get '(?s)X509v3 Authority Key Identifier:[^\n]*\n\s*(?:keyid:)?([0-9A-Fa-f:]+)') -replace ':', ''
    $na = & $get '(?m)Not After\s*:\s*(.*)$'
    $notAfter = [DateTime]::MaxValue
    try { $notAfter = [DateTime]::ParseExact(($na -replace ' GMT', '' -replace '\s+', ' ').Trim(), 'MMM d HH:mm:ss yyyy', [Globalization.CultureInfo]::InvariantCulture) } catch { }
    $alg = & $get '(?m)Public Key Algorithm:\s*(.*)$'
    $bits = & $get '(?m)Public-Key:\s*\((\d+) bit\)'
    $curve = & $get '(?m)ASN1 OID:\s*(\S+)'
    $label = if ($alg -match 'rsa') { "RSA-$bits" } elseif ($alg -match 'ML-DSA|mldsa') { ($alg.ToUpperInvariant() -replace 'MLDSA', 'ML-DSA') } elseif ($alg -match 'ecPublicKey|EC') { 'ECDSA-' + ($curve -replace 'secp(\d+)r1', 'P$1' -replace 'prime256v1', 'P256') } else { $alg }
    $aia = @([regex]::Matches($t, 'CA Issuers - URI:(\S+)') | ForEach-Object { $_.Groups[1].Value })
    return [pscustomobject]@{
        Pem = ($Pem -replace '\r', '').Trim() + "`n"; Der = $der; Subject = $subject; Issuer = $issuer; Cn = $cn
        SelfSigned = ($subject -ceq $issuer); IsCa = ($t -match 'CA:TRUE'); Ski = $ski; Aki = $aki
        NotAfter = $notAfter; Expired = ($notAfter -lt [DateTime]::UtcNow); KeyLabel = $label
        Sha256 = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($der)) -replace '-', '')
        AiaUrls = $aia
    }
}

function Read-PkiCertificatesFromFile {
    <#
    .SYNOPSIS
        Every certificate of a file: PEM (one or many), DER (.cer .der .crt), PKCS#12 (.pfx .p12, needs -Password), PKCS#7 (.p7b).
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$Password = '')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    $pems = [System.Collections.Generic.List[string]]::new()
    if ($ext -in '.pfx', '.p12') {
        $done = $false; $lastErr = ''
        $Path = (Resolve-Path -LiteralPath $Path).ProviderPath      # full path: never depends on the process directory
        foreach ($legacy in @($false, $true)) {
            $a = @('pkcs12', '-in', $Path, '-nokeys', '-passin', "pass:$Password")
            if ($legacy) { $a += '-legacy' }
            $r = Invoke-OpenSSL -Arguments $a -AllowFailure
            if ($r.ExitCode -eq 0) { foreach ($x in [regex]::Matches($r.StdOut, '-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----')) { [void]$pems.Add($x.Value) }; $done = $true; break }
            if (-not $legacy) { $lastErr = (($r.StdErr -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' | ') }
        }
        if (-not $done) { throw "The PFX could not be opened: $Path`n  OpenSSL says: $lastErr`n  'Mac verify error' = wrong password (-LeafPassword; the default of GenerateLeafCertificate is Abc12345!). 'No such file' = wrong path." }
    }
    elseif ($ext -in '.p7b', '.p7c') {
        $r = Invoke-OpenSSL -Arguments @('pkcs7', '-in', $Path, '-print_certs') -AllowFailure
        if ($r.ExitCode -ne 0) { $r = Invoke-OpenSSL -Arguments @('pkcs7', '-inform', 'DER', '-in', $Path, '-print_certs') }
        foreach ($x in [regex]::Matches($r.StdOut, '-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----')) { [void]$pems.Add($x.Value) }
    }
    else {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        $text = [System.Text.Encoding]::ASCII.GetString($bytes)
        if ($text -match '-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----') {
            foreach ($x in [regex]::Matches($text, '-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----')) { [void]$pems.Add($x.Value) }
        }
        else { [void]$pems.Add((ConvertTo-PkiPemFromDerBytes -Der $bytes)) }
    }
    return @($pems | ForEach-Object { Get-PkiCertInfo -Pem $_ })
}

# ------------------------------------------------------------
# Chain of a leaf: issuer = subject (and AKI = SKI when both exist)
# ------------------------------------------------------------
function Resolve-PkiChain {
    <#
    .OUTPUTS
        @{ Chain = the issuers in order (intermediates first, root last); Complete = $true when it ends with a self-signed root; Missing = the issuer DN that was not found }
    #>
    param([Parameter(Mandatory)]$Leaf, [object[]]$Pool = @(), [switch]$FetchAia, [int]$MaxDepth = 8)
    $chain = [System.Collections.Generic.List[object]]::new()
    $known = [System.Collections.Generic.List[object]]::new(); foreach ($p in $Pool) { [void]$known.Add($p) }
    $cur = $Leaf; $missing = ''
    for ($i = 0; $i -lt $MaxDepth; $i++) {
        if ($cur.SelfSigned) { return @{ Chain = @($chain); Complete = $true; Missing = '' } }
        $cands = @($known | Where-Object { $_.Subject -ceq $cur.Issuer -and $_.Sha256 -ne $cur.Sha256 })
        $hit = $null
        if ($cur.Aki) { $hit = @($cands | Where-Object { $_.Ski -and $_.Ski -ieq $cur.Aki }) | Select-Object -First 1 }
        if (-not $hit) { $hit = $cands | Select-Object -First 1 }
        if (-not $hit -and $FetchAia) {
            foreach ($u in @($cur.AiaUrls)) {
                if ($u -notmatch '^https?://') { continue }
                try {
                    Write-PkiLog "Downloading the issuer certificate: $u" 'INFO'
                    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('aia-' + [Guid]::NewGuid().ToString('N'))
                    Invoke-WebRequest -Uri $u -OutFile $tmp -TimeoutSec 20 -UseBasicParsing | Out-Null
                    foreach ($n in (Read-PkiCertificatesFromFile -Path $tmp)) { [void]$known.Add($n) }
                    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                    $cands = @($known | Where-Object { $_.Subject -ceq $cur.Issuer }); $hit = $cands | Select-Object -First 1
                    if ($hit) { break }
                }
                catch { Write-PkiLog "  could not download: $($_.Exception.Message)" 'WARN' }
            }
        }
        if (-not $hit) { $missing = $cur.Issuer; break }
        [void]$chain.Add($hit); $cur = $hit
    }
    return @{ Chain = @($chain); Complete = ($chain.Count -gt 0 -and $chain[$chain.Count - 1].SelfSigned); Missing = $missing }
}

# ------------------------------------------------------------
# The CAs of a PKI folder (from pki-manifest.json) and the selection (-Ca)
# ------------------------------------------------------------
function Get-PkiExportCaList {
    param([Parameter(Mandatory)][string]$PkiRoot)
    $mp = Join-Path $PkiRoot 'pki-manifest.json'
    if (-not (Test-Path -LiteralPath $mp)) { throw "No pki-manifest.json in $PkiRoot (no PKI there)." }
    $m = Get-Content -LiteralPath $mp -Raw | ConvertFrom-Json -AsHashtable
    $list = foreach ($e in @($m['certificateAuthorities'])) {
        $id = [string]$e['id']
        # the path inside the manifest may belong to another computer: find <id>.crt below the PKI folder
        $crt = @(Get-ChildItem -LiteralPath $PkiRoot -Recurse -File -Filter "$id.crt" -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '[\\/]issued[\\/]' }) | Select-Object -First 1
        if (-not $crt) { continue }
        $key = Join-Path $crt.DirectoryName "$id.key"
        [pscustomobject]@{
            Id = $id; Kind = [string]$e['kind']; CommonName = [string]$e['commonName']; Slug = [string]$e['slug']; Parent = [string]$e['parent']
            Track = [string]$e['track']; Quadrant = [int]$e['quadrant']; Fips = [bool]$e['fips']; Validation = [string]$e['validation']
            KeyAlgorithm = [string]$e['keyAlgorithm']; Certificate = $crt.FullName; KeyFile = $(if (Test-Path -LiteralPath $key) { $key } else { '' })
        }
    }
    return @($list)
}

function Select-PkiExportCa {
    <#
    .SYNOPSIS
        -Ca words -> CAs. Words: Roots (default: every root: Enterprise, Track, Quadrant), EnterpriseRoot, TrackRoots, QuadrantRoots, Intermediates,
        Classic, Quantum, All, Q1 Q2 Q3 Q4 (the quadrant: its root and its three intermediates), DV OV EV (those intermediates), or an id / slug / common name.
        -WithPath adds every parent up to the Enterprise Root.
    #>
    param([Parameter(Mandatory)][object[]]$All, [string[]]$Ca = @('Roots'), [switch]$WithPath)
    $sel = [System.Collections.Generic.List[object]]::new()
    $add = { param($x) foreach ($i in @($x)) { if ($i -and -not ($sel | Where-Object { $_.Id -eq $i.Id })) { [void]$sel.Add($i) } } }
    foreach ($w in @($Ca | Where-Object { $_ })) {
        $word = $w.Trim()
        switch -Regex ($word) {
            '^(?i)roots$'          { & $add @($All | Where-Object { $_.Kind -in 'root', 'track', 'quadrant' }); continue }
            '^(?i)enterpriseroot$' { & $add @($All | Where-Object { $_.Kind -eq 'root' }); continue }
            '^(?i)trackroots$'     { & $add @($All | Where-Object { $_.Kind -eq 'track' }); continue }
            '^(?i)quadrantroots$'  { & $add @($All | Where-Object { $_.Kind -eq 'quadrant' }); continue }
            '^(?i)intermediates$'  { & $add @($All | Where-Object { $_.Kind -eq 'intermediate' }); continue }
            '^(?i)classic$'        { & $add @($All | Where-Object { $_.Track -eq 'Classic' }); continue }
            '^(?i)quantum$'        { & $add @($All | Where-Object { $_.Track -eq 'Quantum' }); continue }
            '^(?i)all$'            { & $add $All; continue }
            '^(?i)q([1-4])$'       { $q = [int]$Matches[1]; & $add @($All | Where-Object { $_.Quadrant -eq $q }); continue }
            '^(?i)(dv|ov|ev)$'     { $v = $Matches[1].ToUpperInvariant(); & $add @($All | Where-Object { $_.Validation -eq $v }); continue }
            default {
                $hit = @($All | Where-Object { $_.Id -ieq $word -or $_.Slug -ieq $word -or $_.CommonName -ieq $word })
                if ($hit.Count -eq 0) { throw "-Ca '$word' is not a known CA. Words: Roots EnterpriseRoot TrackRoots QuadrantRoots Intermediates Classic Quantum All Q1..Q4 DV OV EV, or an id: $((@($All | ForEach-Object { $_.Id }) -join ', '))." }
                & $add $hit
            }
        }
    }
    if ($WithPath) {
        $i = 0
        while ($i -lt $sel.Count) {
            $p = $sel[$i].Parent
            if ($p) { & $add @($All | Where-Object { $_.Id -eq $p }) }
            $i++
        }
    }
    # order: Enterprise Root, Track Roots, Quadrant Roots, Intermediates
    $rank = @{ root = 0; track = 1; quadrant = 2; intermediate = 3 }
    return @($sel | Sort-Object @{ Expression = { $rank[$_.Kind] } }, Quadrant, Id)
}

# ------------------------------------------------------------
# Checks for CDNs / clouds. They accept classic RSA / ECDSA CA certificates; most of them limit the size.
# ------------------------------------------------------------
function Test-PkiCaForTarget {
    param([Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$TargetName)
    $w = [System.Collections.Generic.List[string]]::new()
    if ($Info.KeyLabel -like 'ML-DSA*') { [void]$w.Add("$($Info.Cn): key $($Info.KeyLabel) is post-quantum. $TargetName (like every public CDN / cloud today) accepts RSA and ECDSA CA certificates only. Use a CLASSIC CA for it.") }
    elseif ($Info.KeyLabel -match '^RSA-(\d+)$' -and [int]$Matches[1] -gt 4096) { [void]$w.Add("$($Info.Cn): key $($Info.KeyLabel). Many services limit RSA to 4096 bits. If $TargetName does not accept it, use the Quadrant Root or an intermediate (RSA-4096).") }
    if ($Info.Expired) { [void]$w.Add("$($Info.Cn): the certificate is EXPIRED ($($Info.NotAfter.ToString('yyyy-MM-dd'))).") }
    if (-not $Info.IsCa) { [void]$w.Add("$($Info.Cn): this is not a CA certificate (CA:TRUE is missing).") }
    return @($w)
}

# ------------------------------------------------------------
# Hash choice. Auto = one hash that matches the key strength (RSA-8192, P-521, ML-DSA-87 -> sha512; RSA-4096, P-384, ML-DSA-65 -> sha384; else sha256)
# ------------------------------------------------------------
function Get-PkiHashChoice {
    param([string[]]$Hash = @('All'), [string]$KeyLabel = '')
    $h = @($Hash | Where-Object { $_ })
    if ($h.Count -eq 0 -or $h -contains 'None') { return @() }
    if ($h -contains 'All') { return @('sha256', 'sha384', 'sha512') }
    if ($h -contains 'Auto') {
        if ($KeyLabel -match 'RSA-(\d+)' -and [int]$Matches[1] -ge 7680) { return @('sha512') }
        if ($KeyLabel -match 'ECDSA-P521|ML-DSA-87') { return @('sha512') }
        if ($KeyLabel -match 'RSA-(\d+)' -and [int]$Matches[1] -ge 3072) { return @('sha384') }
        if ($KeyLabel -match 'ECDSA-P384|ML-DSA-65') { return @('sha384') }
        return @('sha256')
    }
    return @($h | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
}

# ------------------------------------------------------------
# Names
# ------------------------------------------------------------
function ConvertTo-PkiExportName {
    param([Parameter(Mandatory)][string]$Text, [int]$Max = 48)
    $t = (ConvertTo-PkiAscii $Text) -replace '[^A-Za-z0-9]+', '-'
    $t = $t.Trim('-').ToLowerInvariant()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max).Trim('-') }
    if (-not $t) { $t = 'ca' }
    return $t
}

function New-PkiExportFolderName {
    # ca-export_<where>_<what>_<key|nokey>_<targets>_<yyyyMMdd-HHmmss>   (the folder name tells what is inside)
    param([string]$Where, [string]$What, [bool]$WithKey, [string[]]$TargetTags)
    $tg = if (@($TargetTags).Count -eq 0) { 'notarget' } elseif (@($TargetTags).Count -gt 2) { 'targets-' + @($TargetTags).Count } else { (@($TargetTags) -join '-') }
    $parts = @('ca-export', (ConvertTo-PkiExportName $Where 40), (ConvertTo-PkiExportName $What 30), $(if ($WithKey) { 'withkey' } else { 'nokey' }), $tg, (Get-Date).ToString('yyyyMMdd-HHmmss'))
    return ($parts -join '_')
}

# ------------------------------------------------------------
# Writing files
# ------------------------------------------------------------
function Write-PkiPemFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Pem)
    [System.IO.File]::WriteAllText($Path, (($Pem -replace '\r', '').TrimEnd() + "`n"), [System.Text.UTF8Encoding]::new($false))
}

function Write-PkiCaFiles {
    <#
    .SYNOPSIS
        One CA certificate in many formats: <name>.pem .crt (PEM) .cer .der (DER) .p7b (PKCS#7) .txt (readable text), and the hash files.
    .PARAMETER Format  PEM CRT CER DER P7B TXT or ALL.
    .OUTPUTS
        the names of the files written.
    #>
    param(
        [Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$Name,
        [string[]]$Format = @('ALL'), [string[]]$HashAlgorithm = @('sha256', 'sha384', 'sha512')
    )
    $f = @($Format | ForEach-Object { $_.ToUpperInvariant() })
    if ($f -contains 'ALL') { $f = @('PEM', 'CRT', 'CER', 'DER', 'P7B', 'TXT') }
    $made = [System.Collections.Generic.List[string]]::new()
    $pem = Join-Path $Directory "$Name.pem"
    $tmp = $null
    if ($f -contains 'PEM') { Write-PkiPemFile -Path $pem -Pem $Info.Pem; [void]$made.Add("$Name.pem") }
    if ($f -contains 'CRT') { Write-PkiPemFile -Path (Join-Path $Directory "$Name.crt") -Pem $Info.Pem; [void]$made.Add("$Name.crt") }
    if ($f -contains 'CER') { [System.IO.File]::WriteAllBytes((Join-Path $Directory "$Name.cer"), $Info.Der); [void]$made.Add("$Name.cer") }
    if ($f -contains 'DER') { [System.IO.File]::WriteAllBytes((Join-Path $Directory "$Name.der"), $Info.Der); [void]$made.Add("$Name.der") }
    if ($f -contains 'P7B' -or $f -contains 'TXT') {
        $tmp = Join-Path $Directory ".$Name.tmp.pem"
        Write-PkiPemFile -Path $tmp -Pem $Info.Pem
        try {
            if ($f -contains 'P7B') {
                [void](Invoke-OpenSSL -Arguments @('crl2pkcs7', '-nocrl', '-certfile', $tmp, '-out', (Join-Path $Directory "$Name.p7b")))
                [void]$made.Add("$Name.p7b")
            }
            if ($f -contains 'TXT') {
                $t = (Invoke-OpenSSL -Arguments @('x509', '-in', $tmp, '-noout', '-text', '-fingerprint', '-sha256')).StdOut
                [System.IO.File]::WriteAllText((Join-Path $Directory "$Name.txt"), (($t -replace '\r', '').TrimEnd() + "`n"), [System.Text.UTF8Encoding]::new($false))
                [void]$made.Add("$Name.txt")
            }
        }
        finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
    foreach ($h in (Write-PkiHashFiles -Directory $Directory -Stem $Name -Algorithm $HashAlgorithm -Extension @('pem', 'crt', 'cer', 'der', 'p7b', 'txt'))) { [void]$made.Add($h) }
    return @($made)
}

function Write-PkiTargetFiles {
    <#
    .SYNOPSIS
        <name>.<tag>.pem and <name>.<tag>.crt (one certificate, PEM, LF, no text before it) for each target; some targets also get .cer (DER).
    #>
    param(
        [Parameter(Mandatory)]$Info, [Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][object[]]$Target, [string[]]$HashAlgorithm = @('sha256', 'sha384', 'sha512')
    )
    $made = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $Target) {
        $stem = "$Name.$($t.Tag)"
        Write-PkiPemFile -Path (Join-Path $Directory "$stem.pem") -Pem $Info.Pem; [void]$made.Add("$stem.pem")
        Write-PkiPemFile -Path (Join-Path $Directory "$stem.crt") -Pem $Info.Pem; [void]$made.Add("$stem.crt")
        if ($t.Extra -contains 'cer') { [System.IO.File]::WriteAllBytes((Join-Path $Directory "$stem.cer"), $Info.Der); [void]$made.Add("$stem.cer") }
        foreach ($h in (Write-PkiHashFiles -Directory $Directory -Stem $stem -Algorithm $HashAlgorithm -Extension @('pem', 'crt', 'cer'))) { [void]$made.Add($h) }
    }
    return @($made)
}

function Write-PkiProtectedKey {
    <#
    .SYNOPSIS
        A private key as an ENCRYPTED PKCS#8 file (<name>.key.pem, AES-256) and, with the certificate and its chain, a .pfx. Never written without a password.
    #>
    param(
        [Parameter(Mandatory)][string]$KeyFile, [Parameter(Mandatory)][string]$CertPem, [string]$ChainPem = '',
        [Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Password,
        [string]$KeyPassword = ''
    )
    $made = [System.Collections.Generic.List[string]]::new()
    $env:PKI_EXPORT_PW = $Password; $env:PKI_EXPORT_KEYPW = $KeyPassword
    $crtTmp = Join-Path $Directory ".$Name.cert.tmp.pem"; $chTmp = Join-Path $Directory ".$Name.chain.tmp.pem"
    try {
        Write-PkiPemFile -Path $crtTmp -Pem $CertPem
        $kin = @('-passin', 'env:PKI_EXPORT_KEYPW')
        [void](Invoke-OpenSSL -Arguments (@('pkcs8', '-topk8', '-v2', 'aes-256-cbc', '-in', $KeyFile, '-out', (Join-Path $Directory "$Name.key.pem"), '-passout', 'env:PKI_EXPORT_PW') + $kin))
        [void]$made.Add("$Name.key.pem")
        $pa = @('pkcs12', '-export', '-inkey', $KeyFile, '-in', $crtTmp, '-out', (Join-Path $Directory "$Name.pfx"), '-name', $Name, '-passout', 'env:PKI_EXPORT_PW') + $kin
        if ($ChainPem) { Write-PkiPemFile -Path $chTmp -Pem $ChainPem; $pa += @('-certfile', $chTmp) }
        [void](Invoke-OpenSSL -Arguments $pa)
        [void]$made.Add("$Name.pfx")
    }
    finally {
        Remove-Item -LiteralPath $crtTmp, $chTmp -Force -ErrorAction SilentlyContinue
        Remove-Item Env:PKI_EXPORT_PW, Env:PKI_EXPORT_KEYPW -ErrorAction SilentlyContinue
    }
    return @($made)
}

function Test-PkiKeyMatchesCertificate {
    # $true when the private key belongs to the certificate (same public key)
    param([Parameter(Mandatory)][string]$KeyFile, [Parameter(Mandatory)][string]$CertPem, [string]$KeyPassword = '')
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimatch-' + [Guid]::NewGuid().ToString('N') + '.pem')
    $env:PKI_EXPORT_KEYPW = $KeyPassword
    try {
        Write-PkiPemFile -Path $tmp -Pem $CertPem
        $a = (Invoke-OpenSSL -Arguments @('x509', '-in', $tmp, '-noout', '-pubkey')).StdOut.Trim()
        $b = (Invoke-OpenSSL -Arguments @('pkey', '-in', $KeyFile, '-pubout', '-passin', 'env:PKI_EXPORT_KEYPW')).StdOut.Trim()
        return (($a -replace '\s', '') -ceq ($b -replace '\s', ''))
    }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; Remove-Item Env:PKI_EXPORT_KEYPW -ErrorAction SilentlyContinue }
}

function New-PkiRandomPassword {
    param([int]$Length = 20)
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_#@%'
    $bytes = [byte[]]::new($Length)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $s = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    return ('Aa1-' + $s)
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC0w1ja2LWnKnAR
# X0rr0ZeeAQ6ZaPRToTS10pDCwLb6+KCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIFa1
# CDh/wDlIw7D9fPSZkPHmWgV9a7ahajy2RMlGwVU5MA0GCSqGSIb3DQEBAQUABIIC
# AD27MSJMJTMmF4doWKzZOmH2qDD/LUfRlWMufxDLxJck4LGA86PV+1KfiMoBmx1t
# bxQ2ktdULaG+9gQaAOZPFNS2mWi+AH6fbHbFhr71Wv3CHhWooJrNmNzwZfx524Pm
# vF2f5JjA/b8TPje4tMbYjUApQy4apgM5kUlbfGzlYtjTpfpiB5TKXIRSz8RUv9z4
# W5lj14VwzRS4oOnng7597A0M0oE0rxr5Jomd70ZxfATt+svwNNqfS9vsCbGswSW3
# xcUrn3I2zWH49wU8oK0GoUo1fF58yzvKyJM275tYFApdp2EYQb8bMO43gjQUgV9X
# aI5FvUsUqfDwtQ2hp29BCn/25p6IzLPQxxSMlDDwXh7JlQWCp6CjozCY6XMCB91z
# 0fMxP1swzVnL21VitlmVh6wN15mXHC8ybpqM6NmvlTYpOGl0GDhKO+YIiatxx+h3
# nREbja6pe4lMmK6O80qLCBtOTIkcrJsmBHDn4zY+Z2L99dw/iC5PDm8Td6/F5F+w
# 6esG5y5/QQiwUOFFvYI/Aksns/D9GWBrkOSMLVzgqy7lcuaUUk6AgBnG+H9XfRKf
# Qq/RQfpuqrzbItVFIn8SrY8e3yB60kIpz9dPDuPp9OrA1t+2yRDzVq4wLU8jN3RC
# QsbnFVQizOOvJfj+hKqMN62Wdk/zRPTXbqEKYyQ00FyRoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM1NFowLwYJKoZIhvcNAQkEMSIEIFTjopyqbmlH
# Qt5DQss8pArpBlauIAWmfO38X9zpjnMPMA0GCSqGSIb3DQEBAQUABIICAJ0QKl/d
# MXsHGWDYcpfM/dD2L02C1q/S08VPYogtq/RqhCkZTwGRLycrC44nRSFJL5+9pPdT
# 60RdYZSqNqp4YTfnReYr/QVn7gEf0l7gNVQ/5qJlaza9RdiM2uAxt4Ie5ExMXUhM
# FEkEpMogPSJ1yeH84oJmcZ6Ik4e5PiNCjrPD2L/HTKaI/E+YXj0hmRpt68t1fWwI
# zSYITBPJ6593anQgL8bRGKvLbEBJdxvdv4fFCMfKA7dpd0dkAz2zd23cYV9yWcIw
# zWOW8WJp+qUH13eqln4hVqrmj48sGtEQuJeKsotHVXYTkt6yOqCVuRZrFe78jsQB
# ZsBeK29GrIOjU7Tnwn35ZG0NlkwCA8KZUqUS+EptghKK+5/dppNmX6KDD4vrBUGC
# s4geHX+Dz6QFNHVD8QRnukwz7XpNupLi2mnetkGZiL4j98+7bDyGSu918ne2of6d
# rp9Xpm0ifxIEhL0vgJHqAqQBP1xZ2EbIgEJ3iXVsLOteiz0LX9uYK7ytECo/n2Xx
# 2NjfBCTIyKAE3Ecg8nlVWdCyjHF6tEP9G+D8yW9ksgxIU0VeqzIQr6Y6XtkgBubz
# 2obPos4tAxBFKCU28SC0PQN4dXPLtvXNxego5R4z9pwfeUl/8F/p8N/CWk488Ahm
# gWecTl+IGjogqBEufChXGVvlVAFmSQCdbAP2
# SIG # End signature block
