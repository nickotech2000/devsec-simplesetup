# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 18_Revocation.ps1  -  CRLs, revocation, OCSP responder and time stamp certificates, revocation information
#
# Used by pki_setup.ps1 (generates them with the PKI) and by PkiRevocation.ps1 (shows, edits, renews).
# Provides : Get-PkiRevocationCas, Update-PkiCrl, Revoke-PkiCertificate, New-PkiServiceCertificate (OCSP responder / time
#            stamp), New-PkiRevocationServiceSet, Invoke-PkiSignServiceCsr, Get-PkiRevocationStatus, Write-PkiRevocationInfo, Write-PkiServerInfo
# Layout   : pki\ocsp\<ca id>\<ca id>-ocsp.crt / .key / .pub / -fullchain.crt / ocsp-info.json    (one responder per issuing CA)
#            pki\tsa\<ca id>\<ca id>-tsa.crt  ...                                                  (time stamping)
#            pki\revocation-info.json + REVOCATION-INFO.txt                                         (URLs, CRL dates, responders)
# Requires : 00-04, 06, 12, 14
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PkiRevocationReasons = @('unspecified', 'keyCompromise', 'CACompromise', 'affiliationChanged', 'superseded', 'cessationOfOperation', 'certificateHold')

function Get-PkiOcspRoot { return (Join-Path $script:Pki.PkiRoot 'ocsp') }
function Get-PkiTsaRoot { return (Join-Path $script:Pki.PkiRoot 'tsa') }

function ConvertFrom-PkiOpenSslDate {
    param([string]$Text)
    try { return ([DateTime]::ParseExact(($Text -replace ' GMT', '' -replace '\s+', ' ').Trim(), 'MMM d HH:mm:ss yyyy', [Globalization.CultureInfo]::InvariantCulture)).ToUniversalTime() }
    catch { return $null }
}

function Get-PkiRevocationCas {
    <#
    .SYNOPSIS
        Resolves -Ca: ids (q1-ev), "all", or nothing (= every loaded CA). -IssuingOnly keeps the intermediates (they issue the leaves).
    #>
    param([string[]]$Id = @(), [switch]$IssuingOnly, [switch]$ClassicOnly)
    $all = @($script:Pki.Catalog | Where-Object { $null -ne $_.Actual })
    $want = @($Id | Where-Object { $_ -and $_ -ne 'all' })
    $sel = if ($want.Count -gt 0) {
        foreach ($w in $want) { if (-not ($all | Where-Object { $_.Id -eq $w })) { throw "Unknown or not built CA '$w'. Built: $((@($all | ForEach-Object { $_.Id }) -join ', '))." } }
        @($all | Where-Object { $want -contains $_.Id })
    } else { $all }
    if ($IssuingOnly) { $sel = @($sel | Where-Object { $_.Kind -eq 'intermediate' }) }
    if ($ClassicOnly -and $want.Count -eq 0) { $sel = @($sel | Where-Object { $_.Track -eq 'Classic' }) }
    return @($sel)
}

# ------------------------------------------------------------
# CRL
# ------------------------------------------------------------
function Update-PkiCrl {
    <#
    .SYNOPSIS
        New CRL of one CA: pki\<dir>\<id>.crl.pem and, in pki\publish, <slug>.crl (DER) and <slug>.crl.pem. -Days = its validity.
    #>
    param([Parameter(Mandatory)][hashtable]$Ca, [int]$Days = 0)
    if ($Days -le 0) { $Days = [int]$script:Pki.CrlDays }
    $p = Get-PkiCaPaths -Ca $Ca
    $prov = Get-PkiProviderArgs -Fips ([bool]$Ca.Fips)
    $md = Get-PkiIssueMd -Kind $Ca.Kind -Family $Ca.Actual.Family
    $crlArgs = @('ca', '-gencrl', '-config', $p.Cnf, '-out', $p.CrlPem, '-md', $md, '-crldays', [string]$Days)
    $crlArgs += (Get-PkiSigOpts -Family $Ca.Actual.Family -Md $md)
    $crlArgs += $prov
    [void](Invoke-OpenSSL -ConfigPath $p.Cnf -Arguments $crlArgs)
    $pub = $script:Pki.PublishDir
    Ensure-PkiDirectory -Path $pub
    [void](Invoke-OpenSSL -ConfigPath $p.Cnf -Arguments (@('crl', '-in', $p.CrlPem, '-outform', 'DER', '-out', (Join-Path $pub "$($Ca.Slug).crl")) + $prov))
    Copy-Item -LiteralPath $p.CrlPem -Destination (Join-Path $pub "$($Ca.Slug).crl.pem") -Force
    foreach ($f in @($p.CrlPem, (Join-Path $pub "$($Ca.Slug).crl.pem"))) { [void](ConvertTo-PkiLfFile -Path $f) }
    Write-PkiLog "CRL $($Ca.Id): valid $Days days  ->  $(Join-Path $pub "$($Ca.Slug).crl")" 'OK'
}

function Get-PkiCaIndexEntries {
    param([Parameter(Mandatory)][hashtable]$Ca)
    $p = Get-PkiCaPaths -Ca $Ca
    if (-not (Test-Path -LiteralPath $p.Index)) { return @() }
    return @(Get-Content -LiteralPath $p.Index | Where-Object { $_.Trim() } | ForEach-Object {
        $f = $_ -split "`t"
        [pscustomobject]@{ Status = $f[0]; Expiry = $f[1]; Revoked = $f[2]; Serial = $f[3]; Subject = $(if ($f.Count -gt 5) { $f[5] } else { '' }) }
    })
}

function Revoke-PkiCertificate {
    <#
    .SYNOPSIS
        Revokes an issued certificate (by file, or by serial + CA) and makes the new CRL of its issuer, unless -NoCrl.
    #>
    param([string]$CertificateFile, [string]$Serial, [string]$CaId, [string]$Reason = 'unspecified', [switch]$NoCrl, [int]$CrlDays = 0)
    if ($script:PkiRevocationReasons -notcontains $Reason) { throw "Reason '$Reason' is not valid. Use: $($script:PkiRevocationReasons -join ', ')." }
    $ca = $null; $file = $null
    if ($CertificateFile) {
        if (-not (Test-Path -LiteralPath $CertificateFile -PathType Leaf)) { throw "Certificate file not found: $CertificateFile" }
        $file = (Resolve-Path -LiteralPath $CertificateFile).Path
        $cfg0 = Get-PkiProviderConfigPath -Fips $false; $prov0 = Get-PkiProviderArgs -Fips $false
        $ih = (Invoke-OpenSSL -ConfigPath $cfg0 -Arguments (@('x509', '-in', $file, '-noout', '-issuer_hash') + $prov0)).StdOut.Trim()
        foreach ($c in (Get-PkiRevocationCas)) {
            $sh = (Invoke-OpenSSL -ConfigPath $cfg0 -Arguments (@('x509', '-in', (Get-PkiCaPaths -Ca $c).Crt, '-noout', '-subject_hash') + $prov0)).StdOut.Trim()
            if ($sh -eq $ih -and $c.Kind -ne 'root') { $ca = $c; break }
            if ($sh -eq $ih -and $null -eq $ca) { $ca = $c }
        }
        if ($null -eq $ca) { throw 'The certificate was not issued by a CA of this PKI.' }
        if ($CaId -and $CaId -ne $ca.Id) { throw "The certificate was issued by $($ca.Id), not by $CaId." }
    }
    elseif ($Serial) {
        if (-not $CaId) { throw '-Serial needs -Ca <issuing CA id> (for example q1-ev).' }
        $ca = @(Get-PkiRevocationCas -Id @($CaId))[0]
        $hex = ($Serial -replace '^0[xX]', '').ToUpperInvariant()
        $file = Join-Path (Get-PkiCaPaths -Ca $ca).Issued "$hex.pem"
        if (-not (Test-Path -LiteralPath $file)) { throw "No issued certificate with serial $hex in $($ca.Id) ($file). Give the certificate file with -Certificate." }
    }
    else { throw 'Give -Certificate <file> or -Serial <hex> with -Ca <id>.' }

    $p = Get-PkiCaPaths -Ca $ca
    $r = Invoke-OpenSSL -AllowFailure -ConfigPath $p.Cnf -Arguments (@('ca', '-config', $p.Cnf, '-revoke', $file, '-crl_reason', $Reason) + (Get-PkiProviderArgs -Fips ([bool]$ca.Fips)))
    if ($r.ExitCode -ne 0) {
        if (($r.StdErr + $r.StdOut) -match 'already revoked') { Write-PkiLog "Already revoked in $($ca.Id): $file" 'WARN' }
        else { throw "Revocation failed: $((($r.StdErr + $r.StdOut) -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' | ')" }
    }
    else { Write-PkiLog "Revoked ($Reason) in $($ca.Id): $file" 'OK' }
    if (-not $NoCrl) { Update-PkiCrl -Ca $ca -Days $CrlDays }
    return $ca
}

# ------------------------------------------------------------
# OCSP responder and time stamp certificates (made with the leaf generator, in their own folder)
# ------------------------------------------------------------
function New-PkiServiceCertificate {
    <#
    .SYNOPSIS
        Kind Ocsp: one OCSP responder certificate for the CA $Ca, in pki\ocsp\<ca id>\.
        Kind Tsa : the time stamping certificate (Classic non-FIPS Quadrant 1 by default, see [ timestamp ]), in pki\tsa\<ca id>\.
        The certificate is a normal leaf (same generator, same checks); key PKCS#8, LF line endings, .pub public key.
    .PARAMETER Replace
        An existing certificate is archived to old-<date>\ and a new one is made (this is how a responder certificate is "edited":
        change -Days, -KeyBits, -CommonName ... and run again with -Replace).
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('Ocsp', 'Tsa')][string]$Kind,
        [hashtable]$Ca, [string]$Level = 'EV',
        [int]$Days = 0, [int]$KeyBits = 0, [string]$KeyType = '', [string]$CommonName = '',
        [switch]$Replace, [switch]$RevokeOld
    )
    $c = $script:Pki
    $eku = if ($Kind -eq 'Ocsp') { 'OcspSigning' } else { 'TimeStamping' }
    $o = @{ Eku = @($eku); Format = @('PEM'); SetMode = $false }
    if ($Kind -eq 'Ocsp') {
        if ($null -eq $Ca -or $Ca.Kind -ne 'intermediate') { throw 'An OCSP responder certificate is made for an intermediate CA (q1-ev, q1-ov, q1-dv, q2-...).' }
        $o.Level = $Ca.Validation; $o.Quadrant = [int]$Ca.Quadrant
        if ($KeyBits -gt 0) { $o.KeyBits = $KeyBits }
        elseif ([int]$Ca.Quadrant -eq 1 -and -not $KeyType) { $o.KeyBits = [int]$c.OcspKeyBits }     # RSA only: ECDSA (Q2) and ML-DSA (Q3 / Q4) have no key size
    }
    else {
        $o.Level = $Level.ToUpperInvariant(); $o.Quadrant = 1      # the quadrant of a time stamping certificate comes from [ timestamp ] / -TimestampQuadrant
        if ($KeyBits -gt 0) { $o.KeyBits = $KeyBits }
    }
    if ($KeyType) { $o.KeyType = $KeyType }
    if ($Days -gt 0) { $o.Days = $Days }
    # names follow the CA names: "<CA common name> OCSP Responder" and "<Prefix> Time Stamping Authority", both with the release / NoCR suffix
    # of this PKI (" (NoCR) R2"), so the services of two releases can be told apart in a certificate store.
    $pre = [string]$c.Naming.Prefix; $suf = Get-PkiNameSuffix
    if ($CommonName) { $o.CommonName = $CommonName }
    elseif ($Kind -eq 'Ocsp') {
        $cn = "$($c.Built[$Ca.Id].commonName) OCSP Responder"
        if ($cn.Length -gt 64) { $cn = "$pre OCSP Responder $($Ca.Id)$suf" }
        $o.CommonName = $cn
    }
    else { $o.CommonName = "$pre Time Stamping Authority$suf" }

    $spec = New-PkiLeafSpec -Options $o
    $root = if ($Kind -eq 'Ocsp') { Get-PkiOcspRoot } else { Get-PkiTsaRoot }
    $caId = $spec.Ca.Id
    $dir = Join-Path $root $caId
    $stem = "$caId-$(if ($Kind -eq 'Ocsp') { 'ocsp' } else { 'tsa' })"
    $spec.Stem = $stem
    $crt = Join-Path $dir "$stem.crt"
    $oldSerial = $null
    if (Test-Path -LiteralPath $crt) {
        if (-not $Replace) { Write-PkiLog "$Kind certificate of $caId exists already ($crt). -Replace makes a new one (the old one is archived)." 'INFO'; return @{ Status = 'exists'; Dir = $dir; Stem = $stem; Spec = $spec } }
        $cfg0 = Get-PkiProviderConfigPath -Fips $false
        try { $oldSerial = ((Invoke-OpenSSL -ConfigPath $cfg0 -Arguments (@('x509', '-in', $crt, '-noout', '-serial') + (Get-PkiProviderArgs -Fips $false))).StdOut.Trim() -replace '^serial=', '') } catch { }
        $arch = Join-Path $dir ('old-' + (Get-Date).ToString('yyyyMMdd-HHmmss'))
        [void][System.IO.Directory]::CreateDirectory($arch)
        foreach ($f in (Get-ChildItem -LiteralPath $dir -File)) { Move-Item -LiteralPath $f.FullName -Destination $arch -Force }
        Write-PkiLog "The previous $Kind certificate of $caId was archived: $arch"
    }
    [void][System.IO.Directory]::CreateDirectory($dir)
    $spec.OutDir = $dir
    foreach ($n in $spec.Notes) { Write-PkiLog "  note: $n" 'WARN' }
    $r = New-PkiLeafCertificate -Spec $spec
    [void](Test-PkiLeafResult -Spec $spec -R $r)
    foreach ($x in "$stem.cnf") { Remove-Item -LiteralPath (Join-Path $dir $x) -Force -ErrorAction SilentlyContinue }

    $cfg0 = Get-PkiProviderConfigPath -Fips $false; $prov0 = Get-PkiProviderArgs -Fips $false
    $txt = (Invoke-OpenSSL -ConfigPath $cfg0 -Arguments (@('x509', '-in', $r.Crt, '-noout', '-serial', '-subject', '-startdate', '-enddate') + $prov0)).StdOut
    $serial = if ($txt -match '(?m)^serial=(\S+)') { $Matches[1] } else { '' }
    $info = [ordered]@{
        kind = $Kind.ToLowerInvariant(); ca = $caId; stem = $stem; serial = $serial; notAfter = $r.NotAfter; days = $r.Days
        commonName = $o.CommonName; keyAlgorithm = $r.Actual.Algorithm; signatureDigest = $r.Md; sha1 = $r.Sha1; sha256 = $r.Sha256
        quadrant = $spec.Quadrant; track = $spec.Track; fips = [bool]$spec.Fips
        timestampPolicyOid = [string]$spec.TimestampPolicyOid
        files = @(Get-ChildItem -LiteralPath $dir -File | ForEach-Object { $_.Name } | Sort-Object)
        createdUtc = [DateTime]::UtcNow.ToString('o'); generator = "PkiRevocation / pki_setup $($script:PkiGeneratorVersion)"
    }
    Write-Utf8NoBom -Path (Join-Path $dir "$Kind-info.json".ToLowerInvariant()) -Content (($info | ConvertTo-Json -Depth 5) + "`n")
    if ($Kind -eq 'Ocsp') { Write-PkiLog "OCSP responder certificate $caId : $($r.Actual.Algorithm), $($r.Days) days, until $($r.NotAfter)  ->  $dir" 'OK' }
    else { Write-PkiLog "Time stamping certificate $caId : $($r.Actual.Algorithm), $($r.Days) days, until $($r.NotAfter), policy $($spec.TimestampPolicyOid)  ->  $dir" 'OK' }
    if ($RevokeOld -and $oldSerial) {
        $ser = $oldSerial
        [void](Revoke-PkiCertificate -Serial $ser -CaId $caId -Reason 'superseded')
    }
    return @{ Status = 'created'; Dir = $dir; Stem = $stem; Spec = $spec; Result = $r }
}

function New-PkiRevocationServiceSet {
    <#
    .SYNOPSIS
        What pki_setup.ps1 makes after the CAs: an OCSP responder certificate for every Classic intermediate (or the ones in -CaId)
        and ONE time stamping certificate. -Replace renews them.
    #>
    param([string[]]$CaId = @(), [switch]$Replace, [switch]$SkipOcsp, [switch]$SkipTsa, [int]$OcspDays = 0, [int]$OcspKeyBits = 0, [string]$TsaLevel = 'EV')
    $made = [System.Collections.Generic.List[string]]::new()
    if (-not $SkipOcsp) {
        $cas = @(Get-PkiRevocationCas -Id $CaId -IssuingOnly -ClassicOnly)
        if ($cas.Count -eq 0) { Write-PkiLog 'No Classic intermediate CA: no OCSP responder certificate made (the OCSP server kit serves Classic CAs).' 'WARN' }
        foreach ($ca in $cas) {
            $r = New-PkiServiceCertificate -Kind Ocsp -Ca $ca -Days $OcspDays -KeyBits $OcspKeyBits -Replace:$Replace
            if ($r.Status -eq 'created') { [void]$made.Add("ocsp:$($ca.Id)") }
        }
    }
    if (-not $SkipTsa) {
        $ts = Get-PkiTimestampSettings
        $tsId = "q$($ts.Quadrant)-$($TsaLevel.ToLowerInvariant())"
        $have = @($script:Pki.Catalog | Where-Object { $_.Id -eq $tsId -and $null -ne $_.Actual })
        if ($have.Count -eq 0) { Write-PkiLog "No time stamping certificate: the CA $tsId (Quadrant $($ts.Quadrant)) is not in this PKI. Build it, or choose another with -TimestampQuadrant." 'WARN' }
        else {
            $r = New-PkiServiceCertificate -Kind Tsa -Level $TsaLevel -Replace:$Replace
            if ($r.Status -eq 'created') { [void]$made.Add("tsa:$($r.Spec.Ca.Id)") }
        }
    }
    return @($made)
}

# ------------------------------------------------------------
# Sign a CSR made on the server (the key never leaves the server)
# ------------------------------------------------------------
function Invoke-PkiSignServiceCsr {
    <#
    .SYNOPSIS
        Signs the CSR of an OCSP responder or a time stamp server with the CA, as a leaf with the right purpose, policies and
        CRL / OCSP locations. Output: <OutFolder>\<csr name>.crt and -fullchain.crt (LF).
    #>
    param(
        [Parameter(Mandatory)][string]$Csr, [Parameter(Mandatory)][ValidateSet('Ocsp', 'Tsa')][string]$Kind,
        [Parameter(Mandatory)][hashtable]$Ca, [int]$Days = 0, [string]$OutFolder
    )
    $c = $script:Pki
    if ($Ca.Kind -ne 'intermediate') { throw 'The CSR is signed by an intermediate CA (q1-ev ...).' }
    if (-not (Test-Path -LiteralPath $Csr -PathType Leaf)) { throw "CSR not found: $Csr" }
    $csrFull = (Resolve-Path -LiteralPath $Csr).Path
    $cfg0 = Get-PkiProviderConfigPath -Fips $false; $prov0 = Get-PkiProviderArgs -Fips $false
    $ver = Invoke-OpenSSL -AllowFailure -ConfigPath $cfg0 -Arguments (@('req', '-in', $csrFull, '-noout', '-verify') + $prov0)
    if ($ver.ExitCode -ne 0) { throw 'The signature of the CSR is not valid (it was changed, or it is not a CSR).' }
    $txt = (Invoke-OpenSSL -ConfigPath $cfg0 -Arguments (@('req', '-in', $csrFull, '-noout', '-text') + $prov0)).StdOut
    $family = if ($txt -match 'rsaEncryption') { 'rsa' } elseif ($txt -match 'id-ecPublicKey') { 'ecdsa' } else { throw 'Only RSA or ECDSA keys are signed here (the OCSP / time stamp services of the server kit use RSA or ECDSA).' }
    if ($family -eq 'rsa' -and $txt -match 'Public-Key: \((\d+) bit\)' -and [int]$Matches[1] -lt 2048) { throw "RSA key below 2048 bits ($($Matches[1]))." }

    $eku = if ($Kind -eq 'Ocsp') { 'OcspSigning' } else { 'TimeStamping' }
    $info = Get-PkiLeafEkuInfo -Eku @($eku) -Family $family
    $level = $Ca.Validation
    $policies = Get-PkiLeafPolicies -Level $level
    if ($Kind -eq 'Tsa') {
        $oid = [string](Get-PkiTimestampSettings).PolicyOid
        if ($oid -and -not ($policies | Where-Object { $_.Oid -eq $oid })) { $policies = @($policies) + @([ordered]@{ Label = 'TSA'; Oid = $oid; Cps = '' }) }
    }
    if ($Days -le 0) { $Days = if ($Kind -eq 'Tsa') { [int](Get-PkiTimestampSettings).Days } else { [int]$c.OcspDays } }
    $room = Get-PkiIssuerRemainingDays -IssuerId $Ca.Id
    if ($null -ne $room -and $Days -gt $room) { $Days = $room }

    $name = [System.IO.Path]::GetFileNameWithoutExtension($csrFull)
    if (-not $OutFolder) { $OutFolder = Join-Path (Split-Path -Parent $csrFull) 'signed' }
    [void][System.IO.Directory]::CreateDirectory($OutFolder)
    $ext = Join-Path $OutFolder "$name.ext.tmp.cnf"; $issuerCnf = Join-Path $OutFolder "$name.issuer.tmp.cnf"
    $crt = Join-Path $OutFolder "$name.crt"
    $L = [System.Collections.Generic.List[string]]::new()
    foreach ($h in (Get-PkiProviderConfigHeader -Fips ([bool]$Ca.Fips))) { [void]$L.Add($h) }
    $refs = Add-PkiPolicySections -Lines $L -Policies $policies -Prefix 'lp'
    $loc = Add-PkiLocationSections -Lines $L -IssuerSlug $Ca.Slug -Prefix 'll'
    [void]$L.Add('[ ext ]'); [void]$L.Add('basicConstraints = critical,CA:false'); [void]$L.Add("keyUsage = $($info.KeyUsage)")
    [void]$L.Add("extendedKeyUsage = $($info.Ekus)")
    foreach ($x in @($info.Extra)) { if ($x) { [void]$L.Add($x) } }
    [void]$L.Add('subjectKeyIdentifier = hash'); [void]$L.Add('authorityKeyIdentifier = keyid,issuer'); [void]$L.Add("certificatePolicies = $refs")
    if ($loc.Crl) { [void]$L.Add('crlDistributionPoints = @ll_crl') }
    if ($loc.Aia) { [void]$L.Add('authorityInfoAccess = @ll_aia') }
    Write-Utf8NoBom -Path $ext -Content (($L -join "`n") + "`n")
    $cp = Get-PkiCaPaths -Ca $Ca
    $issuerText = [System.IO.File]::ReadAllText($cp.Cnf)
    if ($issuerText -match '(?m)^\[ policy_any \]\s*$' -and $issuerText -notmatch '(?m)^organizationIdentifier\s*=') { $issuerText = $issuerText -replace '(?m)^(\[ policy_any \]\s*)$', "`$1`norganizationIdentifier = optional" }
    Write-Utf8NoBom -Path $issuerCnf -Content $issuerText
    $md = Resolve-PkiLeafHash -Ca $Ca -Hash ''
    try {
        $caArgs = @('ca', '-batch', '-notext', '-utf8', '-preserveDN', '-config', $issuerCnf, '-in', $csrFull, '-out', $crt, '-extfile', $ext, '-extensions', 'ext', '-days', [string]$Days, '-md', $md.Md)
        $caArgs += (Get-PkiSigOpts -Family $Ca.Actual.Family -Md $md.Md)
        $caArgs += (Get-PkiProviderArgs -Fips ([bool]$Ca.Fips))
        [void](Invoke-OpenSSL -Arguments $caArgs -ConfigPath $issuerCnf)
    }
    finally { Remove-Item -LiteralPath $ext, $issuerCnf -Force -ErrorAction SilentlyContinue }
    [void](ConvertTo-PkiLfFile -Path $crt)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append(([System.IO.File]::ReadAllText($crt)).TrimEnd() + "`n")
    foreach ($anc in @($Ca) + @(Get-PkiCaAncestors -Ca $Ca)) {
        if ($anc.Kind -eq 'root' -and $null -eq $c.ExternalRoot) { continue }
        [void]$sb.Append((([System.IO.File]::ReadAllText((Get-PkiCaPaths -Ca $anc).Crt)) -replace "`r", '').TrimEnd() + "`n")
    }
    Write-Utf8NoBom -Path (Join-Path $OutFolder "$name-fullchain.crt") -Content $sb.ToString()
    Write-PkiLog "Signed $Kind CSR by $($Ca.Id): $crt  ($Days days)" 'OK'
    return $crt
}

# ------------------------------------------------------------
# Information
# ------------------------------------------------------------
function Get-PkiCrlInfo {
    param([Parameter(Mandatory)][hashtable]$Ca)
    $p = Get-PkiCaPaths -Ca $Ca
    $r = [ordered]@{ ca = $Ca.Id; slug = $Ca.Slug; exists = $false; number = ''; lastUpdate = $null; nextUpdate = $null; daysLeft = $null; revoked = 0; issued = 0 }
    $idx = @(Get-PkiCaIndexEntries -Ca $Ca)
    $r.issued = $idx.Count; $r.revoked = @($idx | Where-Object { $_.Status -eq 'R' }).Count
    $file = if (Test-Path -LiteralPath $p.CrlPem) { $p.CrlPem } else { $null }
    if ($null -eq $file) { return $r }
    $r.exists = $true
    $cfg = Get-PkiProviderConfigPath -Fips ([bool]$Ca.Fips)
    $o = (Invoke-OpenSSL -ConfigPath $cfg -Arguments (@('crl', '-in', $file, '-noout', '-lastupdate', '-nextupdate', '-crlnumber') + (Get-PkiProviderArgs -Fips ([bool]$Ca.Fips)))).StdOut
    if ($o -match '(?m)^lastUpdate=(.+)$') { $d = ConvertFrom-PkiOpenSslDate $Matches[1]; if ($d) { $r.lastUpdate = $d.ToString('yyyy-MM-dd HH:mm') + 'Z' } }
    if ($o -match '(?m)^nextUpdate=(.+)$') { $d = ConvertFrom-PkiOpenSslDate $Matches[1]; if ($d) { $r.nextUpdate = $d.ToString('yyyy-MM-dd HH:mm') + 'Z'; $r.daysLeft = [int][Math]::Floor(($d - [DateTime]::UtcNow).TotalDays) } }
    if ($o -match '(?m)^(?:crl_number|crlNumber)=(\S+)') { $r.number = $Matches[1] }
    return $r
}

function Get-PkiRevocationUrls {
    param([Parameter(Mandatory)][hashtable]$Ca)
    $c = $script:Pki
    $f = { param($u) $u -replace '\{ca\}', $Ca.Slug }
    return [ordered]@{
        crl = @($c.CrlUrls | ForEach-Object { & $f $_ }); ocsp = @($c.OcspUrls | ForEach-Object { & $f $_ }); caIssuers = @($c.CaIssuerUrls | ForEach-Object { & $f $_ })
    }
}

function Get-PkiServiceCertInfo {
    param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$Stem)
    $crt = Join-Path $Dir "$Stem.crt"
    if (-not (Test-Path -LiteralPath $crt)) { return $null }
    $cfg0 = Get-PkiProviderConfigPath -Fips $false
    $t = (Invoke-OpenSSL -ConfigPath $cfg0 -Arguments (@('x509', '-in', $crt, '-noout', '-serial', '-subject', '-enddate') + (Get-PkiProviderArgs -Fips $false))).StdOut
    $end = if ($t -match '(?m)^notAfter=(.+)$') { ConvertFrom-PkiOpenSslDate $Matches[1] } else { $null }
    return [ordered]@{
        file = $crt; key = (Test-Path -LiteralPath (Join-Path $Dir "$Stem.key")); serial = $(if ($t -match '(?m)^serial=(\S+)') { $Matches[1] } else { '' })
        subject = $(if ($t -match '(?m)^subject=(.+)$') { $Matches[1].Trim() } else { '' })
        notAfter = $(if ($end) { $end.ToString('yyyy-MM-dd') } else { '' }); daysLeft = $(if ($end) { [int][Math]::Floor(($end - [DateTime]::UtcNow).TotalDays) } else { $null })
    }
}

function Get-PkiRevocationStatus {
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($ca in (Get-PkiRevocationCas)) {
        $crl = Get-PkiCrlInfo -Ca $ca
        $oc = $null
        if ($ca.Kind -eq 'intermediate') { $oc = Get-PkiServiceCertInfo -Dir (Join-Path (Get-PkiOcspRoot) $ca.Id) -Stem "$($ca.Id)-ocsp" }
        [void]$rows.Add([ordered]@{ ca = $ca.Id; kind = $ca.Kind; slug = $ca.Slug; crl = $crl; ocspResponder = $oc; urls = (Get-PkiRevocationUrls -Ca $ca) })
    }
    $tsa = @()
    $tr = Get-PkiTsaRoot
    if (Test-Path -LiteralPath $tr) {
        foreach ($d in (Get-ChildItem -LiteralPath $tr -Directory)) { $i = Get-PkiServiceCertInfo -Dir $d.FullName -Stem "$($d.Name)-tsa"; if ($i) { $i['ca'] = $d.Name; $tsa += $i } }
    }
    $ts = Get-PkiTimestampSettings
    return [ordered]@{ generated = [DateTime]::UtcNow.ToString('o'); pki = $script:Pki.PkiRoot; crlDays = [int]$script:Pki.CrlDays; ocspDays = [int]$script:Pki.OcspDays
        timestamp = [ordered]@{ quadrant = $ts.Quadrant; policyOid = $ts.PolicyOid; days = $ts.Days; certificates = @($tsa) }; cas = @($rows) }
}

function Show-PkiRevocationStatus {
    param([Parameter(Mandatory)]$Status)
    Write-Host ''
    Write-Host ('{0,-13} {1,-12} {2,-17} {3,-9} {4,-8} {5}' -f 'CA', 'CRL NUMBER', 'NEXT UPDATE', 'DAYS', 'REVOKED', 'OCSP RESPONDER') -ForegroundColor Cyan
    foreach ($r in $Status.cas) {
        $crl = $r.crl
        $oc = if ($r.kind -ne 'intermediate') { '-' } elseif ($null -eq $r.ocspResponder) { 'none' } else { "until $($r.ocspResponder.notAfter) ($($r.ocspResponder.daysLeft) d)" }
        $left = if ($null -ne $crl.daysLeft) { $crl.daysLeft } else { '-' }
        $col = if ($null -ne $crl.daysLeft -and $crl.daysLeft -lt 14) { 'Yellow' } else { 'Gray' }
        Write-Host ('{0,-13} {1,-12} {2,-17} {3,-9} {4,-8} {5}' -f $r.ca, $crl.number, $crl.nextUpdate, $left, "$($crl.revoked)/$($crl.issued)", $oc) -ForegroundColor $col
    }
    foreach ($t in $Status.timestamp.certificates) { Write-Host ("Time stamping: {0}  until {1} ({2} d)  policy {3}" -f $t.ca, $t.notAfter, $t.daysLeft, $Status.timestamp.policyOid) -ForegroundColor Gray }
    if (@($Status.timestamp.certificates).Count -eq 0) { Write-Host 'Time stamping: no certificate yet (PkiRevocation.ps1 -Action NewTsa)' -ForegroundColor DarkYellow }
    Write-Host ''
}

function Write-PkiServerInfo {
    <#
    .SYNOPSIS
        pki\server\ : what a CRL / OCSP / CA-issuer server needs to know about THIS PKI (so the server does not guess):
          server-info.json    release, variant, hosts, and every CA (id, common name, parent, slug, files, URLs, OCSP yes/no, CRL dates)
          ca-list.tsv         the same CA list for shell scripts (tab separated, no JSON parser needed)
          server.env          KEY='value' lines for pki-server.sh (hosts, release, variant, CRL days)
          expected-urls.tsv   every URL the certificates of this PKI contain (type, host, url): the server test asks all of them
          DNS-RECORDS.txt     the host names to put in DNS (or in the hosts file) pointing at the server
        Written by pki_setup.ps1 and again by every PkiRevocation.ps1 action. No key is ever written here.
    #>
    param($Status)
    $c = $script:Pki
    $dir = Join-Path $c.PkiRoot 'server'
    [void][System.IO.Directory]::CreateDirectory($dir)
    $hostOf = { param($u) try { ([uri]$u).Host } catch { '' } }
    $hCrl = [System.Collections.Generic.SortedSet[string]]::new(); $hOcsp = [System.Collections.Generic.SortedSet[string]]::new(); $hAia = [System.Collections.Generic.SortedSet[string]]::new()
    $cas = [System.Collections.Generic.List[object]]::new()
    $exp = [System.Collections.Generic.List[string]]::new()
    $tsv = [System.Collections.Generic.List[string]]::new()
    [void]$tsv.Add("#id`tkind`tslug`tlevel`ttrack`tfips`tparent`tocsp`tcrl-file`tcrt-file`tcommon-name`tcrl-next-update")
    foreach ($r in $Status.cas) {
        $ca = $c.Catalog | Where-Object { $_.Id -eq $r.ca } | Select-Object -First 1
        $cn = if ($c.Built.Contains($r.ca)) { [string]$c.Built[$r.ca].commonName } else { '' }
        $ocsp = ($r.kind -eq 'intermediate' -and $null -ne $ca -and $ca.Track -eq 'Classic')
        $u = $r.urls
        foreach ($x in @($u.crl)) { $h = & $hostOf $x; if ($h) { [void]$hCrl.Add($h); [void]$exp.Add("crl`t$h`t$x") } }
        foreach ($x in @($u.caIssuers)) { $h = & $hostOf $x; if ($h) { [void]$hAia.Add($h); [void]$exp.Add("ca-issuer`t$h`t$x") } }
        if ($ocsp) { foreach ($x in @($u.ocsp)) { $h = & $hostOf $x; if ($h) { [void]$hOcsp.Add($h); [void]$exp.Add("ocsp`t$h`t$x") } } }
        $lvl = if ($null -ne $ca -and $ca.Validation) { [string]$ca.Validation } else { '' }
        $trk = if ($null -ne $ca) { [string]$ca.Track } else { '' }
        $fips = if ($null -ne $ca -and $ca.Fips) { 'fips' } else { 'non-fips' }
        $par = if ($null -ne $ca -and $ca.Parent) { [string]$ca.Parent } else { '' }
        [void]$cas.Add([ordered]@{
            id = $r.ca; kind = $r.kind; commonName = $cn; parent = $par; level = $lvl; track = $trk; fips = ($fips -eq 'fips'); slug = $r.slug
            crlFile = "$($r.slug).crl"; crlPem = "$($r.slug).crl.pem"; certFile = "$($r.slug).crt"; certPem = "$($r.slug).pem"
            crlNumber = [string]$r.crl.number; crlNextUpdate = $r.crl.nextUpdate; crlDaysLeft = $r.crl.daysLeft
            ocspResponder = $ocsp; ocspCertificateIssued = ($null -ne $r.ocspResponder); urls = $u
        })
        [void]$tsv.Add((@($r.ca, $r.kind, $r.slug, $lvl, $trk, $fips, $par, $(if ($ocsp) { 'yes' } else { 'no' }), "$($r.slug).crl", "$($r.slug).crt", $cn, [string]$r.crl.nextUpdate) -join "`t"))
    }
    $hAll = [System.Collections.Generic.SortedSet[string]]::new(); foreach ($x in @($hCrl) + @($hAia) + @($hOcsp)) { [void]$hAll.Add($x) }
    $info = [ordered]@{
        generated = [DateTime]::UtcNow.ToString('o'); generator = "pki_setup / PkiRevocation $($script:PkiGeneratorVersion)"
        release = [int]$c.Release; variant = $(if ($c.NoCaRevocationInfo) { 'NoCR' } else { 'normal' }); nameSuffix = (Get-PkiNameSuffix)
        caCertificatesCarryRevocationUrls = (-not [bool]$c.NoCaRevocationInfo)
        crlDays = [int]$c.CrlDays; ocspDays = [int]$c.OcspDays
        hosts = [ordered]@{ crl = @($hCrl); caIssuer = @($hAia); ocsp = @($hOcsp); all = @($hAll) }
        urlTemplates = [ordered]@{ crl = @($c.CrlUrls); caIssuer = @($c.CaIssuerUrls); ocsp = @($c.OcspUrls) }
        timestamp = $Status.timestamp
        cas = @($cas)
    }
    Write-Utf8NoBom -Path (Join-Path $dir 'server-info.json') -Content (($info | ConvertTo-Json -Depth 9) + "`n")
    Write-Utf8NoBom -Path (Join-Path $dir 'ca-list.tsv') -Content (($tsv -join "`n") + "`n")
    Write-Utf8NoBom -Path (Join-Path $dir 'expected-urls.tsv') -Content (((@("#type`thost`turl") + @($exp | Sort-Object -Unique)) -join "`n") + "`n")
    $q = { param($v) "'" + ([string]$v -replace "'", "'\''") + "'" }
    $envLines = @(
        '# written by pki_setup.ps1 / PkiRevocation.ps1 - read by pki-server.sh (sourced: KEY=value only)',
        "PKI_SRV_RELEASE=$([int]$c.Release)",
        "PKI_SRV_PROFILE=$($c.Profile)",
        "PKI_SRV_VARIANT=$(& $q $(if ($c.NoCaRevocationInfo) { 'NoCR' } else { 'normal' }))",
        "PKI_SRV_NAME_SUFFIX=$(& $q (Get-PkiNameSuffix))",
        "PKI_SRV_HOSTS_CRL=$(& $q ((@($hCrl) + @($hAia) | Sort-Object -Unique) -join ' '))",
        "PKI_SRV_HOSTS_OCSP=$(& $q (@($hOcsp) -join ' '))",
        "PKI_SRV_CRL_DAYS=$([int]$c.CrlDays)",
        "PKI_SRV_CA_COUNT=$($cas.Count)"
    )
    Write-Utf8NoBom -Path (Join-Path $dir 'server.env') -Content (($envLines -join "`n") + "`n")
    $d = [System.Text.StringBuilder]::new()
    [void]$d.Append("DNS RECORDS FOR THE CRL / OCSP / CA-ISSUER SERVER  -  PKI $($c.PkiRoot)`n")
    [void]$d.Append("Every host below appears in a certificate of this PKI. Point ALL of them at the machine that runs pki-server.sh (A record, or one line each in the hosts file).`n")
    [void]$d.Append(('=' * 100) + "`n")
    foreach ($h in $hAll) { $role = @(); if ($hCrl.Contains($h)) { $role += 'CRL' }; if ($hAia.Contains($h)) { $role += 'CA issuer (.crt)' }; if ($hOcsp.Contains($h)) { $role += 'OCSP' }; [void]$d.Append(('{0,-40} {1}' -f $h, ($role -join ', ')) + "`n") }
    [void]$d.Append("`nWINDOWS HOSTS FILE (Notepad as Administrator -> C:\Windows\System32\drivers\etc\hosts; replace <SERVER-IP> with the IP of the machine that runs nginx / pki-server.sh, then ipconfig /flushdns):`n")
    foreach ($h in $hAll) { [void]$d.Append(('  {0,-16} {1}' -f '<SERVER-IP>', $h) + "`n") }
    [void]$d.Append("`nWI-FI ROUTER / DNS SERVER: one local DNS record per name, type A, value <SERVER-IP> (the names above).`n")
    [void]$d.Append("On the Ubuntu server  ./pki-server.sh dns  prints the same lists with the real IP and writes hosts.txt, dns-records.csv and dnsmasq.conf.`n")
    [void]$d.Append("`nThe server keeps one file per CA: <slug>.crl, <slug>.crl.pem, <slug>.crt, <slug>.pem (slug = the {ca} of the URL, see ca-list.tsv).`n")
    if ($c.NoCaRevocationInfo) { [void]$d.Append("This PKI is a NoCR PKI: its CA certificates carry no CRL / OCSP / CA-issuer URL. The hosts above are used by the LEAF certificates only.`n") }
    Write-Utf8NoBom -Path (Join-Path $dir 'DNS-RECORDS.txt') -Content $d.ToString()
    Write-PkiLog "Server information: $dir  ($($cas.Count) CAs, $($hAll.Count) host name(s))" 'OK'
    return $info
}

function Write-PkiRevocationInfo {
    <#
    .SYNOPSIS
        pki\revocation-info.json and pki\REVOCATION-INFO.txt: CRL dates and numbers, URLs, OCSP responders, time stamping (LF).
    #>
    $st = Get-PkiRevocationStatus
    $c = $script:Pki
    $json = Join-Path $c.PkiRoot 'revocation-info.json'
    Write-Utf8NoBom -Path $json -Content (($st | ConvertTo-Json -Depth 8) + "`n")
    $buf = [System.Text.StringBuilder]::new()
    $w = { param($x) [void]$buf.Append($x + "`n") }
    & $w "REVOCATION INFORMATION  -  $($c.PkiRoot)"
    & $w "Written $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm'))Z by $($script:PkiGeneratorVersion)"
    & $w ('=' * 110)
    & $w 'URLs in the certificates ({ca} = the file name of the issuing CA):'
    foreach ($u in $c.CrlUrls) { & $w "  CRL        $u" }
    foreach ($u in $c.OcspUrls) { & $w "  OCSP       $u" }
    foreach ($u in $c.CaIssuerUrls) { & $w "  CA issuer  $u" }
    & $w ''
    & $w ('{0,-13} {1,-9} {2,-19} {3,-17} {4,-7} {5}' -f 'CA', 'CRL NO.', 'LAST UPDATE', 'NEXT UPDATE', 'DAYS', 'REVOKED/ISSUED')
    foreach ($r in $st.cas) { $k = $r.crl; & $w ('{0,-13} {1,-9} {2,-19} {3,-17} {4,-7} {5}' -f $r.ca, $k.number, $k.lastUpdate, $k.nextUpdate, $k.daysLeft, "$($k.revoked)/$($k.issued)") }
    & $w ''
    & $w "OCSP RESPONDER CERTIFICATES  (folder pki\ocsp\<ca>\ ; served by the PKI server kit, see docs\PKI-SERVER-MANUAL.txt)"
    foreach ($r in $st.cas) { if ($r.kind -eq 'intermediate') { $o = $r.ocspResponder; & $w $(if ($null -eq $o) { "  $($r.ca): none  (PkiRevocation.ps1 -Action NewOcsp -Ca $($r.ca))" } else { "  $($r.ca): serial $($o.serial)  until $($o.notAfter) ($($o.daysLeft) days)" }) } }
    & $w ''
    & $w "TIME STAMPING  (folder pki\tsa\<ca>\)   Quadrant $($st.timestamp.quadrant) (1 = Classic non-FIPS)   policy OID $($st.timestamp.policyOid)"
    foreach ($t in $st.timestamp.certificates) { & $w "  $($t.ca): serial $($t.serial)  until $($t.notAfter) ($($t.daysLeft) days)" }
    & $w ''
    & $w 'RENEW / EDIT'
    & $w '  New CRL         .\PkiRevocation.ps1 -Action NewCrl [-Ca q1-ev] [-CrlDays 90]'
    & $w '  Revoke          .\PkiRevocation.ps1 -Action Revoke -Certificate <file.crt> [-Reason keyCompromise]'
    & $w '  New OCSP cert   .\PkiRevocation.ps1 -Action NewOcsp [-Ca q1-ev] -Replace [-OcspDays 180] [-OcspKeyBits 3072] [-CommonName ...]'
    & $w '  New TSA cert    .\PkiRevocation.ps1 -Action NewTsa -Replace [-TimestampPolicyOid 1.3.6.1.4.1.67096.1.4] [-TimestampDays 3650]'
    & $w '  Then            .\New-PkiServerPackage.ps1  and  sudo ./pki-server.sh update   on the server'
    Write-Utf8NoBom -Path (Join-Path $c.PkiRoot 'REVOCATION-INFO.txt') -Content $buf.ToString()
    [void](Write-PkiServerInfo -Status $st)
    Write-PkiLog "Revocation information: $json" 'OK'
    return $st
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDvjOfnnoCvINN8
# 3HC311sdIRVUeeUGVuAMxtvuWqDDt6CCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIOor
# QrWv80JK4RZ2m/INgXAdqeObX9PL6N4DT+VKiTUwMA0GCSqGSIb3DQEBAQUABIIC
# AB5jaW9NLPu0fgT68nEKVXtLvJlR1DS8p8wk4PzDXArZO8B1q022HdqYceEdBSrv
# ADXs9qQqHjA7RQH2qNL+4DpImXQT6y553bV9dEaxMRAmlamlGJ61Vbkog0rM/fKf
# IpO++8n6k2GPCKW1r8L9oNQ80oryOU2jS049Mu5zdAS0k2Wd8RVeTZ7SHYmhF6WT
# EYcIpzQHMbaDGafZRpBrn7VIiVNpoThQBATnHg8rLOAWM0KgAvqKhTq0OjVfxqi5
# ZKWy8iTDt+GztDgvNtlfxNYSYQxO8P5Cc/1lLcyyohstocOAtWlR6w0qhhG0xIdJ
# guw0E17MLMDrDeYEdl1LAzvY356kXwSCasazSuk0oGtW4tWP5URdSg2/YjfEb9eF
# LXZIsp2qOAMJB+ONKIyykWRVSnu0xShqtshGvy9aEhzlaKmwg4/vawKTW1QSFda9
# lOstQCYeC73tCi8gkIH0A67gR4vdNos8liRcZ5Au8PjPHk2Df5lE36X79mdUFbam
# s92lOMBMKSjJlRFFGsMX+LiX5zhfxZqmxwz5NVnTzvZKJ6vJHMMzdLlu6xlwcY0R
# N3PchuhDwwMp9WfiIA8bJC3Q9sr5BGx4t4tVy2gHSXs6yOJB8AReovVP6ZxBlFGE
# KAYpq40yIxYSNbd7u6pc4jG+DsvUli4JpCv953oQLmE/oYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM1MFowLwYJKoZIhvcNAQkEMSIEIBpnEVqBSZjn
# 7rjAgtF0rzS7IbSw3ofNt8wMaNllqGHOMA0GCSqGSIb3DQEBAQUABIICACCA8PwX
# xGLvZkcrA7XDaeBDf+I9SRVGFmxKC3Ydho7wRfdOPsADxVlbxZZBosvDz5SKj1zY
# w1OG0d0zFTx+hwwcD63gTa2sYzEfuoZ1M+Bg/VcNLHy0G4g4fA9ocO6vXRNP17Hn
# 6dORiTyPB78Jj37bL+LgQHlUKK3ctj65TCDj2PWBFEu+YreBA3vg9nDH/5NMzAgE
# FHOHZHwJIk25LWTC52rHpd09PhIdGQIFNhl4cO3gq+W2S6qnNy0gMenN12Yx2Jsf
# KDKKmA9jCCK6j+f+i1W3XOHXe+HJJFr/C2hwyOeuTQk5mGR17x+HXunyZ/44TGWQ
# PiK7wmeC1/mwgxOlH87ZKNHevrXYGP03KGrTOXTzZdfZ77/NdGDzHMROeyaFSNgo
# pxmflQytYC/6xdnVhMXbUfe3Q7+uFIKQkkyD+O8Q+f6kdWEk/DDM86uacTxoblV5
# U+Ycnib7sJs5XgbFYkRHYYTbtScHgCK+nw+O6mxy4qLAexnOG6eJaMYVBq8dfFlY
# tTHtS4cyK89bjxtxKBeUw9OCmSPt53znu63JXD4vGPGjURjwPmwUhd0fbHCyL1wa
# i7DXYq4ulM1MhwT6/i/8IM+W3MdtjttzpuDdEl8hd+BwR6EHujUYMpW4ePlOxc1W
# 3YD1S7qVTmKC/h1ngNbBUYw/Ub9uLvhjM7vn
# SIG # End signature block
