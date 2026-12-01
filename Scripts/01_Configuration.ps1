# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 01_Configuration.ps1
#
# Reads agantra_pki.cnf, merges command-line overrides, validates
# every setting and builds the CA catalog (the PKI hierarchy).
#
# PKI hierarchy (selected quadrants only):
#
#   Enterprise Root  (root)                           RSA 8192 / SHA-512     1000 y
#   |- Classic Track Root (classic-root)              RSA 8192 / SHA-512      500 y
#   |   |- Q1 Root  Non-FIPS  RSA 4096 / SHA-384                              400 y -> q1-dv, q1-ov, q1-ev  250 y  RSA 4096
#   |   `- Q2 Root  FIPS      ECDSA P-384 / SHA-384                           400 y -> q2-dv, q2-ov, q2-ev  250 y  ECDSA P-384
#   `- Quantum Track Root (quantum-root)              ML-DSA-87               500 y
#       |- Quantum Q1 Root (quadrant 3, non-FIPS)  ML-DSA-87                                       400 y -> q3-dv, q3-ov, q3-ev  250 y  ML-DSA-87
#       `- Quantum Q2 Root (quadrant 4, FIPS)      ML-DSA-87                                       400 y -> q4-dv, q4-ov, q4-ev  250 y  ML-DSA-87
#
# The whole Quantum track (roots, intermediates, leaves; FIPS and non-FIPS) uses the post-quantum
# signature ML-DSA. Only the Enterprise Root, which anchors both tracks, is RSA 8192 / SHA-512.
# ML-DSA certificates are stored and validated by Windows 11 24H2+ / Server 2025 (CryptoAPI) and by
# OpenSSL 3.5+; Windows TLS (Schannel) and the browsers do not accept them for HTTPS yet.
#
# Command-line value > agantra_pki.cnf value > built-in default.
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PkiGeneratorVersion = '7.9.13'

# ROOT KEY POLICY (enforced, not configurable)
#   Every root-level CA (Enterprise Root, Track Roots, Quadrant Roots) is RSA 8192 with
#   SHA-512. Where the algorithm is not RSA, the strongest key and the largest digest the
#   algorithm offers are used:
#     RSA     8192 bit              SHA-512   (8192 is also the largest size BoringSSL / Chrome accepts)
#     ECDSA   P-521 (secp521r1)     SHA-512   (largest NIST curve; Classic FIPS quadrant)
#     ML-DSA  ML-DSA-87             none      (NIST level 5, the highest; a pure signature that hashes
#                                              internally with SHAKE256; Quantum track, FIPS and non-FIPS)
$script:PkiRootRsaBits = 8192
$script:PkiRootCurve   = 'P-521'
$script:PkiRootPqc     = 'mldsa87'
$script:PkiRootDigest  = 'sha512'
# QUADRANT ROOTS (Classic Q1 / Q2) have their own policy (4.9.4): equal strength (about 150-190 bits) with another algorithm, SHA-384.
#     Q1 (non-FIPS)  RSA 4096 / SHA-384          Q2 (FIPS)  ECDSA P-384 / SHA-384          (Quantum Q3 / Q4: ML-DSA-87, unchanged)
# The defaults are written here; agantra_pki.cnf [ pki_settings ] QuadrantRsaBits (4096 | 8192) and QuadrantCurve (P-384 | P-521) can raise them
# (-QuadrantRsaBits / -QuadrantCurve). The Enterprise Root and the Track Roots stay RSA 8192 / SHA-512.
$script:PkiQuadRsaBits = 4096
$script:PkiQuadCurve   = 'P-384'
$script:PkiQuadDigest  = 'sha384'

# Certificate policy OIDs. Defaults are the CA/Browser Forum OIDs; agantra_pki.cnf
# [ policy_oids ] (and -EvPolicyOid) can replace them. The EV OID is mandatory.
# All issuance policies (Windows: "All issuance policies", OpenSSL: "X509v3 Any Policy"): the policy of the Enterprise Root and the Track Roots.
$script:PkiAnyPolicyOid = '2.5.29.32.0'
$script:PkiPolicyOid = @{
    EV = '2.23.140.1.1'
    OV = '2.23.140.1.2.2'
    DV = '2.23.140.1.2.1'
}


# ------------------------------------------------------------
# Windows generation. Windows 11 = build 22000 or higher. Windows 10 has no hybrid
# ML-KEM key exchange in Schannel, so on Windows 10 the Quantum quadrants (3, 4) are not
# built by default (clients there fall back to classical TLS anyway).
# ------------------------------------------------------------
function Get-PkiWindowsBuild {
    if (-not $IsWindows) { return $null }
    return [int][System.Environment]::OSVersion.Version.Build
}

# ------------------------------------------------------------
# ASCII-safe text for OpenSSL subjects (Agantra Inovatif OÜ -> OU)
# ------------------------------------------------------------
function ConvertTo-PkiAscii {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    # Case-sensitive map (a plain hashtable would treat U and u as the same key).
    $map = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $pairs = @('Ü=U','ü=u','Ö=O','ö=o','Ä=A','ä=a','Õ=O','õ=o','Š=S','š=s','Ž=Z','ž=z',
               'É=E','é=e','è=e','à=a','ç=c','ñ=n','ß=ss','Å=A','å=a','Ø=O','ø=o','Æ=AE','æ=ae')
    foreach ($pair in $pairs) { $kv = $pair.Split('=', 2); $map[$kv[0]] = $kv[1] }
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $Text.ToCharArray()) {
        $s = [string]$ch
        if ([int]$ch -lt 128) { [void]$sb.Append($s) }
        elseif ($map.ContainsKey($s)) { [void]$sb.Append($map[$s]) }
    }
    return $sb.ToString()
}

# ------------------------------------------------------------
# Minimal OpenSSL-style INI reader.
# Returns: hashtable  section -> List[pscustomobject]{Key;Value}
# Section names and keys are case-insensitive.
# ------------------------------------------------------------
function Read-PkiIni {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Configuration file not found: $Path"
    }
    $ini = @{}
    $section = ''
    $ini[$section] = [System.Collections.Generic.List[object]]::new()
    foreach ($raw in [System.IO.File]::ReadAllLines($Path)) {
        $line = $raw.Trim()
        if ($line.Length -eq 0) { continue }
        if ($line.StartsWith('#') -or $line.StartsWith(';')) { continue }
        if ($line -match '^\[\s*(?<n>[^\]]+?)\s*\]$') {
            $section = $Matches['n']
            if (-not $ini.ContainsKey($section)) {
                $ini[$section] = [System.Collections.Generic.List[object]]::new()
            }
            continue
        }
        $eq = $line.IndexOf('=')
        if ($eq -lt 1) { continue }
        $key = $line.Substring(0, $eq).Trim()
        $val = $line.Substring($eq + 1).Trim()
        $val = ($val -replace '\s+#.*$', '').Trim()
        if ($val.Length -ge 2 -and $val.StartsWith('"') -and $val.EndsWith('"')) {
            $val = $val.Substring(1, $val.Length - 2)
        }
        [void]$ini[$section].Add([pscustomobject]@{ Key = $key; Value = $val })
    }
    return $ini
}

function Get-PkiIniEntries {
    param([hashtable]$Ini, [string]$Section)
    if ($Ini.ContainsKey($Section)) { return @($Ini[$Section]) }
    return @()
}

function Get-PkiIniValue {
    param([hashtable]$Ini, [string]$Section, [string]$Key, [string]$Default = '')
    $found = $null
    foreach ($e in (Get-PkiIniEntries -Ini $Ini -Section $Section)) {
        if ($e.Key -ieq $Key) { $found = $e.Value }
    }
    if ($null -eq $found -or $found -eq '') { return $Default }
    return $found
}

function Get-PkiIniList {
    # Values of keys such as URI.1, URI.2 ... in section order.
    param([hashtable]$Ini, [string]$Section)
    return @(Get-PkiIniEntries -Ini $Ini -Section $Section |
        Where-Object { $_.Value -ne '' } | ForEach-Object { $_.Value })
}

# ------------------------------------------------------------
# Custom policies: "label = OID [| CPS URL]"
# ------------------------------------------------------------
function ConvertTo-PkiPolicy {
    param([Parameter(Mandatory)][string]$Text, [string]$Label = 'custom')
    $parts = $Text -split '\|', 2
    $oid = $parts[0].Trim()
    $cps = ''
    if ($parts.Count -gt 1) { $cps = $parts[1].Trim() }
    if ($oid -notmatch '^[0-2](\.(0|[1-9]\d*))+$') {
        throw "Custom policy '$Label' has an invalid OID: '$oid'"
    }
    return [ordered]@{ Label = $Label; Oid = $oid; Cps = $cps }
}

function Get-PkiPqcDisplayName {
    param([string]$Algorithm)
    if ($Algorithm -match '^(?i)ml-?dsa-?(\d+)$') { return "ML-DSA-$($Matches[1])" }
    return $Algorithm.ToUpperInvariant()
}

# ------------------------------------------------------------
# CA catalog
# ------------------------------------------------------------
function New-PkiCatalog {
    $cfg = $script:Pki
    $list = [System.Collections.Generic.List[hashtable]]::new()
    $addCa = {
        param([hashtable]$d)
        $d['Actual'] = $null
        $d['Done'] = $false
        [void]$list.Add($d)
    }
    $nm = $cfg.Naming
    $gE = $nm.GenEnterprise; $gC = $nm.GenClassic; $gQ = $nm.GenQuantum
    $rsaRoot = @{ Family = 'rsa';   Bits = $script:PkiRootRsaBits; Curve = $null;                 PqcAlg = $null }
    $ecRoot  = @{ Family = 'ecdsa'; Bits = 0;                      Curve = $script:PkiRootCurve;  PqcAlg = $null }
    $q1Root  = @{ Family = 'rsa';   Bits = $cfg.QuadrantRsaBits;   Curve = $null;                 PqcAlg = $null }
    $q2Root  = @{ Family = 'ecdsa'; Bits = 0;                      Curve = $cfg.QuadrantCurve;    PqcAlg = $null }
    $pqRoot  = @{ Family = 'pqc';   Bits = 0;                      Curve = $null;                 PqcAlg = $script:PkiRootPqc }

    & $addCa @{
        Id = 'root'; Kind = 'root'; Parent = $null
        RelDir = 'root'; Track = 'Enterprise'; Quadrant = 0; Fips = $false
        Family = $rsaRoot.Family; Bits = $cfg.EnterpriseRootKeyBits; Curve = $null; PqcAlg = $null; FallbackBits = $script:PkiRootRsaBits
        Years = $cfg.RootYears; PathLen = 3; Validation = $null; Gen = $gE; Ou = $cfg.OuRoot
    }

    $wantClassic = ($cfg.Quadrants -contains 1) -or ($cfg.Quadrants -contains 2)
    $wantQuantum = ($cfg.Quadrants -contains 3) -or ($cfg.Quadrants -contains 4)

    if ($wantClassic) {
        & $addCa @{
            Id = 'classic-root'; Kind = 'track'; Parent = 'root'
            RelDir = 'classical\root'; Track = 'Classic'; Quadrant = 0; Fips = $false
            Family = $rsaRoot.Family; Bits = $rsaRoot.Bits; Curve = $null; PqcAlg = $null; FallbackBits = $script:PkiRootRsaBits
            Years = $cfg.TrackYears; PathLen = 2; Validation = $null; Gen = $gC; Ou = $cfg.OuTrack
        }
    }
    if ($wantQuantum) {
        & $addCa @{
            Id = 'quantum-root'; Kind = 'track'; Parent = 'root'
            RelDir = 'quantum\root'; Track = 'Quantum'; Quadrant = 0; Fips = $false
            Family = $pqRoot.Family; Bits = 0; Curve = $null; PqcAlg = $pqRoot.PqcAlg; FallbackBits = $script:PkiRootRsaBits
            Years = $cfg.TrackYears; PathLen = 2; Validation = $null; Gen = $gQ; Ou = $cfg.OuTrack
        }
    }

    # Quadrants 1 / 3 are non-FIPS, 2 / 4 are FIPS (named Q1 / Q2 in both tracks). Quantum quadrants (3, 4) are ML-DSA at every level.
    # Root level = enforced root policy. Intermediate level = configurable (below the roots).
    $quadDefs = @(
        @{ N = 1; Track = 'Classic'; Dir = 'classical'; Parent = 'classic-root'; Fips = $false; Gen = $gC
           Root = $q1Root; Int = @{ Family = 'rsa';   Bits = $cfg.IntermediateRsaBits; Curve = $null; PqcAlg = $null } }
        @{ N = 2; Track = 'Classic'; Dir = 'classical'; Parent = 'classic-root'; Fips = $true;  Gen = $gC
           Root = $q2Root;  Int = @{ Family = 'ecdsa'; Bits = 0; Curve = $cfg.IntermediateCurve; PqcAlg = $null } }
        @{ N = 3; Track = 'Quantum'; Dir = 'quantum';   Parent = 'quantum-root'; Fips = $false; Gen = $gQ
           Root = $pqRoot;  Int = @{ Family = 'pqc';   Bits = 0; Curve = $null; PqcAlg = $cfg.PqcAlgorithm } }
        @{ N = 4; Track = 'Quantum'; Dir = 'quantum';   Parent = 'quantum-root'; Fips = $true;  Gen = $gQ
           Root = $pqRoot;  Int = @{ Family = 'pqc';   Bits = 0; Curve = $null; PqcAlg = $cfg.PqcAlgorithm } }
    )
    foreach ($q in $quadDefs) {
        if ($cfg.Quadrants -notcontains $q.N) { continue }
        $qid = "q$($q.N)"
        $g = $q.Gen.ToLowerInvariant()
        & $addCa @{
            Id = "$qid-root"; Kind = 'quadrant'; Parent = $q.Parent
            RelDir = "$($q.Dir)\$qid\root"; Track = $q.Track; Quadrant = $q.N; Fips = $q.Fips
            Family = $q.Root.Family; Bits = $q.Root.Bits; Curve = $q.Root.Curve; PqcAlg = $q.Root.PqcAlg; FallbackBits = $script:PkiRootRsaBits
            Years = $cfg.QuadrantYears; PathLen = 1; Validation = $null; Gen = $q.Gen; Ou = $cfg.OuQuadrant
        }
        foreach ($v in @('DV', 'OV', 'EV')) {
            $vl = $v.ToLowerInvariant()
            & $addCa @{
                Id = "$qid-$vl"; Kind = 'intermediate'; Parent = "$qid-root"
                RelDir = "$($q.Dir)\$qid\$vl"; Track = $q.Track; Quadrant = $q.N; Fips = $q.Fips
                Family = $q.Int.Family; Bits = $q.Int.Bits; Curve = $q.Int.Curve; PqcAlg = $q.Int.PqcAlg; FallbackBits = $cfg.FallbackRsaBits
                Years = $cfg.IntYears; PathLen = $cfg.IntermediatePathLen; Validation = $v; Gen = $q.Gen; Ou = $cfg.OuIntermediate
            }
        }
    }
    foreach ($d in $list) { $d['Slug'] = Get-PkiCaSlug -Ca $d }
    return $list
}

# ------------------------------------------------------------
# Extra policies: the PEN policies derived from your IANA Private Enterprise Number.
#   arc    = 1.3.6.1.4.1.<PEN>.<PenPolicyArc>          general company policy
#   level  = <arc>.1 (EV)  <arc>.2 (OV)  <arc>.3 (DV)  level policy
# Nothing is added while IanaPen is blank.
# ------------------------------------------------------------
function Get-PkiCpsUrl {
    # CPS pointer of a policy: EV -> CpsUrlEv (ev-cps.pdf), every other level -> CpsUrl (https://nextmantra.com/security/certs)
    param([Parameter(Mandatory)][ValidateSet('EV', 'OV', 'DV', 'All')][string]$Level)
    if ($Level -eq 'EV') { return [string]$script:Pki.CpsUrlEv }
    return [string]$script:Pki.CpsUrl
}

function Get-PkiHighAssurancePolicy {
    # The High Assurance policy of OV certificates ($null when switched off or no OID can be derived).
    $v = [string]$script:PkiHighAssuranceOid
    if ($v -eq 'none') { return $null }
    if ($v -eq '') {
        $pen = [string]$script:Pki.IanaPen
        if ([string]::IsNullOrWhiteSpace($pen)) { return $null }
        $v = "1.3.6.1.4.1.$pen.$($script:Pki.PenArc).5"
    }
    return [ordered]@{ Label = 'HighAssurance'; Oid = $v; Cps = (Get-PkiCpsUrl -Level 'OV') }
}

function Get-PkiPenPolicies {
    param([Parameter(Mandatory)][ValidateSet('EV', 'OV', 'DV', 'All')][string]$Level)
    $list = [System.Collections.Generic.List[object]]::new()
    $pen = [string]$script:Pki.IanaPen
    if ([string]::IsNullOrWhiteSpace($pen)) { return $list }
    $arc = "1.3.6.1.4.1.$pen.$($script:Pki.PenArc)"
    [void]$list.Add([ordered]@{ Label = 'PEN'; Oid = $arc; Cps = (Get-PkiCpsUrl -Level $Level) })
    $n = @{ EV = 1; OV = 2; DV = 3 }
    foreach ($l in 'EV', 'OV', 'DV') {
        if ($Level -eq 'All' -or $Level -eq $l) { [void]$list.Add([ordered]@{ Label = "PEN-$l"; Oid = "$arc.$($n[$l])"; Cps = (Get-PkiCpsUrl -Level $l) }) }
    }
    return $list
}

function Get-PkiExtraPolicies {
    # custom policies of the cnf + PEN policies, without duplicates
    param([Parameter(Mandatory)][ValidateSet('EV', 'OV', 'DV', 'All')][string]$Level)
    $list = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $ha = @(); if ($Level -in 'OV', 'All') { $h = Get-PkiHighAssurancePolicy; if ($null -ne $h) { $ha = @($h) } }
    foreach ($p in (@($script:Pki.CustomPolicies) + @(Get-PkiPenPolicies -Level $Level) + $ha)) {
        if ($seen.Add($p.Oid)) { [void]$list.Add($p) }
    }
    return $list
}

function Get-PkiTimestampSettings {
    # Quadrant (default 1 = Classic non-FIPS), policy OID (-TimestampPolicyOid > [ timestamp ] PolicyOid > <PEN arc>.4), validity days.
    $c = $script:Pki
    $oid = [string]$c.TimestampPolicyOid
    $derived = $false
    if ([string]::IsNullOrWhiteSpace($oid) -and -not [string]::IsNullOrWhiteSpace([string]$c.IanaPen)) { $oid = "1.3.6.1.4.1.$($c.IanaPen).$($c.PenArc).4"; $derived = $true }
    return [ordered]@{ Quadrant = [int]$c.TimestampQuadrant; PolicyOid = $oid; Derived = $derived; Days = [int]$c.TimestampDays }
}

function Get-PkiLeafDays {
    # EV: LeafDays (397). OV: OvLeafYears (3 years). DV: DvLeafYears (5 years).
    param([Parameter(Mandatory)][ValidateSet('EV', 'OV', 'DV')][string]$Level)
    switch ($Level) {
        'EV' { return [int]$script:Pki.LeafDays }
        'OV' { return (Get-PkiValidityDays -Years ([int]$script:Pki.OvLeafYears)) }
        'DV' { return (Get-PkiValidityDays -Years ([int]$script:Pki.DvLeafYears)) }
    }
}

function Get-PkiCa {
    param([Parameter(Mandatory)][string]$Id)
    foreach ($c in $script:Pki.Catalog) { if ($c.Id -eq $Id) { return $c } }
    throw "CA '$Id' is not in the catalog."
}

# ------------------------------------------------------------
# Initialize-PkiConfiguration
# ------------------------------------------------------------
function Initialize-PkiConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScriptRoot,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
        [switch]$VerboseOutput,
        # which PKI folder (pki\R1, pki\R2, pki\NoCR-R1 ...): Use (default; signing, issuing, packing: the requested release, else the latest),
        # Exact / Strict (administration), Generate (pki_setup builds a new one). See scripts\01c_Releases.ps1.
        [ValidateSet('Use', 'Exact', 'Strict', 'Generate')][string]$RootMode = 'Use'
    )

    # PSBoundParametersDictionary has ContainsKey only; use a plain hashtable.
    $copy = @{}
    foreach ($k in $Bound.Keys) { $copy[$k] = $Bound[$k] }
    $Bound = $copy

    # ---- which company (profile)? -Pki <short> (default: pki_tools.cnf DefaultPki = agantra) -> <short>_pki.cnf; -ConfigFile <path> names the file directly ----
    $reqPki = if ($Bound.Contains('PkiProfile') -and -not [string]::IsNullOrWhiteSpace([string]$Bound['PkiProfile'])) { [string]$Bound['PkiProfile'] } else { '' }
    $configPath = ''
    if ($Bound.Contains('ConfigFile') -and -not [string]::IsNullOrWhiteSpace([string]$Bound['ConfigFile'])) {
        $configPath = [string]$Bound['ConfigFile']
        if (-not [System.IO.Path]::IsPathRooted($configPath)) { $configPath = Join-Path (Get-Location).Path $configPath }
        $leafCnf = [System.IO.Path]::GetFileName($configPath).ToLowerInvariant()
        $profileName = if ($reqPki) { $reqPki.ToLowerInvariant() } elseif ($leafCnf -match '^(?<n>[a-z][a-z0-9]*)_pki\.cnf$') { $Matches['n'] } else { Get-PkiDefaultProfileName }
    }
    else {
        $prof = Resolve-PkiProfile -ScriptRoot $ScriptRoot -Name $reqPki
        $configPath = $prof.ConfigPath; $profileName = $prof.Name
    }
    $ini = Read-PkiIni -Path $configPath
    if ($profileName -ne 'agantra' -and [string]::IsNullOrWhiteSpace((Get-PkiIniValue -Ini $ini -Section 'pki_settings' -Key 'Organization' -Default ''))) {
        throw "The configuration of the PKI '$profileName' ($configPath) has no Organization in [ pki_settings ]: make it with .\New-PkiConfig.ps1."
    }

    # policy OIDs: command line > [ policy_oids ] > CA/B Forum default
    $script:PkiPolicyOid.EV = Get-PkiIniValue -Ini $ini -Section 'policy_oids' -Key 'EV' -Default '2.23.140.1.1'
    $script:PkiPolicyOid.OV = Get-PkiIniValue -Ini $ini -Section 'policy_oids' -Key 'OV' -Default '2.23.140.1.2.2'
    $script:PkiPolicyOid.DV = Get-PkiIniValue -Ini $ini -Section 'policy_oids' -Key 'DV' -Default '2.23.140.1.2.1'
    if ($Bound.Contains('EvPolicyOid')) { $script:PkiPolicyOid.EV = ([string]$Bound['EvPolicyOid']).Trim() }
    # High Assurance policy of every OV certificate: '' = <PEN>.<arc>.5 when a PEN is set, an OID = that OID, 'none' = off
    $script:PkiHighAssuranceOid = (Get-PkiIniValue -Ini $ini -Section 'policy_oids' -Key 'HighAssurance' -Default '').Trim()

    # command line > cnf > default
    $opt = {
        param([string]$Name, [string]$IniKey, $Default)
        if ($Bound.Contains($Name)) { return $Bound[$Name] }
        $v = Get-PkiIniValue -Ini $ini -Section 'pki_settings' -Key $IniKey -Default ''
        if ($v -ne '') { return $v }
        return $Default
    }
    $flag = { param([string]$Name) return ($Bound.Contains($Name) -and [bool]$Bound[$Name]) }

    # ---- which PKI: -PkiRoot, else release / variant (pki\R1, pki\R2, pki\NoCR-R1 ...) ----
    $reqRelease = if ($Bound.Contains('Release') -and [int]$Bound['Release'] -gt 0) { [int]$Bound['Release'] } else { 0 }
    $reqNoCr = ($Bound.Contains('NoCaRevocationInfo') -and [bool]$Bound['NoCaRevocationInfo'])
    # A leaf without CRL / OCSP (-NoRevocationInfo on the leaf scripts and SignCsr) is signed by the NoCR family: CA certificates without revocation URLs, latest release (or -Release).
    $impliedNoCr = (-not $reqNoCr -and $RootMode -eq 'Use' -and $Bound.Contains('NoRevocationInfo') -and [bool]$Bound['NoRevocationInfo'] -and -not ($Bound.Contains('PkiRoot') -and -not [string]::IsNullOrWhiteSpace([string]$Bound['PkiRoot'])))
    if ($impliedNoCr) { $reqNoCr = $true }
    $newRelease = ($Bound.Contains('NewRelease') -and [bool]$Bound['NewRelease'])
    $noCr = $reqNoCr; $release = if ($reqRelease -gt 0) { $reqRelease } else { 1 }
    if ($Bound.Contains('PkiRoot') -and -not [string]::IsNullOrWhiteSpace([string]$Bound['PkiRoot'])) {
        $pkiRoot = [string]$Bound['PkiRoot']
        if (-not [System.IO.Path]::IsPathRooted($pkiRoot)) { $pkiRoot = Join-Path (Get-Location).Path $pkiRoot }
        $fi = Get-PkiFolderInfo -Path $pkiRoot
        if ($null -ne $fi -and $RootMode -ne 'Generate') { $noCr = $fi.NoCr; $release = $fi.Release }
        if ($null -ne $fi -and $RootMode -ne 'Generate' -and $reqPki -eq '' -and $fi.Profile -ne $profileName -and ($Bound.Contains('ConfigFile') -eq $false)) {
            # -PkiRoot points at another company's PKI: use that company's configuration
            try { $prof2 = Resolve-PkiProfile -ScriptRoot $ScriptRoot -Name $fi.Profile; $configPath = $prof2.ConfigPath; $profileName = $prof2.Name; $ini = Read-PkiIni -Path $configPath } catch { }
        }
    }
    else {
        # A plain build (also with -InstallTrust): no release asked = the next free release; -Release <n> that exists (folder or Windows store) = stop.
        $otherAction = @('Clean', 'Check', 'Unblock', 'ShowNames', 'EnterpriseRootCsr', 'ImportEnterpriseRoot', 'RemoveAllTrust', 'RemoveTrust', 'Verify', 'ReinstallTrust', 'CrossSignCsr', 'ImportCrossCert') | Where-Object { & $flag $_ }
        $plainBuild = ($RootMode -eq 'Generate' -and @($otherAction).Count -eq 0)
        $choice = Resolve-PkiRootChoice -ScriptRoot $ScriptRoot -NoCr $reqNoCr -NoCrExplicit $reqNoCr -Release $reqRelease -NewRelease $newRelease -Mode $RootMode -Profile $profileName `
            -AutoNew $plainBuild -CheckStore ($plainBuild -and $IsWindows)
        $pkiRoot = $choice.Path; $noCr = [bool]$choice.NoCr; $release = [int]$choice.Release
        if ($impliedNoCr) {
            if (-not $choice.Exists) { throw "-NoRevocationInfo signs with the NoCR PKI (CA certificates without CRL / OCSP URLs), and none exists here.`nBuild it first:  .\pki_setup.ps1 -NoCaRevocationInfo -InstallTrust     (or leave out -NoRevocationInfo to sign with the normal PKI)" }
            Write-PkiLog "-NoRevocationInfo: signing with the NoCR PKI, release R$($choice.Release) ($($choice.Name)), not the normal PKI." 'INFO'
        }
        if ($plainBuild -and $reqRelease -gt 0 -and -not $newRelease -and ([bool]$choice.FolderExists -or [bool]$choice.StoreExists)) {
            $where = @(); if ($choice.FolderExists) { $where += "the folder $($choice.Path)" }; if ($choice.StoreExists) { $where += 'the Windows certificate store (LocalMachine Root / CA)' }
            throw ("$(if ($noCr) { 'NoCR ' })R$release already exists: $($where -join ' and ').`nNothing was created. Use another number, leave out -Release (the next free release is taken), or replace it:  -Clean -Release $release   Remove it:  .\pki_remove.ps1 -Release $release$(if ($noCr) { ' -NoCaRevocationInfo' })")
        }
        if ($choice.PSObject.Properties['AutoNew'] -and $choice.AutoNew) { Write-PkiLog "A PKI of this variant already exists: building the next release, R$release (like -NewRelease). Replace one instead: -Clean -Release <n>." 'INFO' }
    }

    # Windows Server 2022 (5.0.0): the CLASSIC track only (quadrants 1 and 2). Windows 11 24H2+ / Server 2025 / Linux: all four.
    $plat = if ($null -ne (Get-Variable -Name PkiPlatform -Scope Global -ErrorAction SilentlyContinue)) { $global:PkiPlatform } else { Get-PkiPlatformInfo }
    $classicOnly = [bool]$plat.ClassicOnly
    $quadrants = if ($classicOnly) { @(1, 2) } else { @(1, 2, 3, 4) }
    if ($Bound.Contains('ClassicPKI') -and [bool]$Bound['ClassicPKI']) {
        if ($Bound.Contains('Quadrant')) { throw '-ClassicPKI builds Enterprise Root, Classic Track Root, Q1 Root and the DV / OV / EV intermediates only. It cannot be combined with -Quadrant.' }
        $quadrants = @(1)
    }
    elseif ($Bound.Contains('Quadrant')) { $quadrants = @($Bound['Quadrant'] | ForEach-Object { [int]$_ } | Sort-Object -Unique) }
    if ($classicOnly -and (@($quadrants | Where-Object { $_ -ge 3 }).Count -gt 0)) {
        throw "This computer ($($plat.Name)) is Windows Server 2022: only the CLASSIC track can be generated (Quadrant 1 and 2). The Quantum track (Quadrant 3 and 4, ML-DSA) needs Windows 11 24H2 or newer / Windows Server 2025."
    }

    $country = ([string](& $opt 'Country' 'Country' 'EE')).ToUpperInvariant()
    $jur = ([string](& $opt 'JurisdictionCountry' 'JurisdictionCountry' 'EE')).ToUpperInvariant()

    $leafSizes = @(2048)
    if ($Bound.Contains('LeafSizes')) { $leafSizes = @($Bound['LeafSizes'] | ForEach-Object { [int]$_ }) }

    $script:Pki = [ordered]@{
        ScriptRoot = $ScriptRoot
        Profile    = $profileName
        ProfileToken = (Get-PkiFolderToken -Profile $profileName)
        ClassicOnly = $classicOnly
        ConfigPath = $configPath
        Ini        = $ini
        PkiRoot    = $pkiRoot
        Release    = $release
        NoCaRevocationInfo = $noCr
        PkiContainer = (Get-PkiContainer -ScriptRoot $ScriptRoot)
        PublishDir = Join-Path $pkiRoot 'publish'
        LeafDir    = Join-Path $pkiRoot 'leaf'
        VerboseOutput = [bool]$VerboseOutput
        Bound = $Bound

        # algorithms
        IntermediateRsaBits = [int](& $opt 'IntermediateRsaBits' 'IntermediateRsaBits' 4096)
        IntermediatePathLen = [int](& $opt 'IntermediatePathLen' 'IntermediatePathLen' 0)
        QuadrantRsaBits     = [int](& $opt 'QuadrantRsaBits' 'QuadrantRsaBits' $script:PkiQuadRsaBits)
        QuadrantCurve       = [string](& $opt 'QuadrantCurve' 'QuadrantCurve' $script:PkiQuadCurve)
        PqcAlgorithm        = [string](& $opt 'PqcAlgorithm' 'PqcAlgorithm' 'mldsa87')
        PqcLeafAlgorithm    = [string](& $opt 'PqcLeafAlgorithm' 'PqcLeafAlgorithm' 'mldsa65')
        FallbackRsaBits     = [int](& $opt 'FallbackRsaBits' 'FallbackRsaBits' 8192)
        PqcFallback         = (& $flag 'PqcFallback')
        IntermediateCurve   = [string](& $opt 'IntermediateCurve' 'IntermediateCurve' 'P-384')
        RsaPss          = (& $flag 'RsaPss')

        # validity
        RootYears     = [int](& $opt 'RootYears' 'RootYears' 1000)
        TrackYears    = [int](& $opt 'TrackYears' 'TrackYears' 500)
        QuadrantYears = [int](& $opt 'QuadrantYears' 'QuadrantYears' 400)
        IntYears      = [int](& $opt 'IntYears' 'IntYears' 250)
        LeafDays      = [int](& $opt 'LeafDays' 'LeafDays' 397)
        OvLeafYears   = [int](& $opt 'OvLeafYears' 'OvLeafYears' 3)
        DvLeafYears   = [int](& $opt 'DvLeafYears' 'DvLeafYears' 5)
        IanaPen       = ([string]$(if ($Bound.Contains('IanaPen')) { $Bound['IanaPen'] } else { Get-PkiIniValue -Ini $ini -Section 'iana_pen' -Key 'PEN' -Default '' })).Trim()
        PenArc        = ([string](Get-PkiIniValue -Ini $ini -Section 'iana_pen' -Key 'PenPolicyArc' -Default '1')).Trim()
        # time stamping (RFC 3161): classic non-FIPS by default (Quadrant 1), the parameters allow another quadrant later
        TimestampQuadrant  = [int]$(if ($Bound.Contains('TimestampQuadrant')) { $Bound['TimestampQuadrant'] } else { Get-PkiIniValue -Ini $ini -Section 'timestamp' -Key 'Quadrant' -Default '1' })
        TimestampPolicyOid = ([string]$(if ($Bound.Contains('TimestampPolicyOid')) { $Bound['TimestampPolicyOid'] } else { Get-PkiIniValue -Ini $ini -Section 'timestamp' -Key 'PolicyOid' -Default '' })).Trim()
        TimestampDays      = [int]$(if ($Bound.Contains('TimestampDays')) { $Bound['TimestampDays'] } else { Get-PkiIniValue -Ini $ini -Section 'timestamp' -Key 'Days' -Default '1825' })
        # revocation: CRL validity and the OCSP responder certificates
        CrlDays            = [int]$(if ($Bound.Contains('CrlDays')) { $Bound['CrlDays'] } else { Get-PkiIniValue -Ini $ini -Section 'revocation' -Key 'CrlDays' -Default '365' })
        OcspDays           = [int]$(if ($Bound.Contains('OcspDays')) { $Bound['OcspDays'] } else { Get-PkiIniValue -Ini $ini -Section 'revocation' -Key 'OcspDays' -Default '365' })
        OcspKeyBits        = [int](Get-PkiIniValue -Ini $ini -Section 'revocation' -Key 'OcspKeyBits' -Default '2048')
        LeafSizes     = $leafSizes

        # layer names
        OuRoot         = ConvertTo-PkiAscii ([string](& $opt 'OuRoot' 'OU_Root' 'Root-Certs'))
        OuTrack        = ConvertTo-PkiAscii ([string](& $opt 'OuTrack' 'OU_Track' 'Track-Roots'))
        OuQuadrant     = ConvertTo-PkiAscii ([string](& $opt 'OuQuadrant' 'OU_Quadrant' 'Quadrant-Roots'))
        OuIntermediate = ConvertTo-PkiAscii ([string](& $opt 'OuIntermediate' 'OU_Intermediate' 'Intermediate-CA'))

        # CA subject
        Subject = [ordered]@{
            Organization = ConvertTo-PkiAscii ([string](& $opt 'Organization' 'Organization' 'Agantra Inovatif OU'))
            Country      = $country
            State        = ConvertTo-PkiAscii ([string](& $opt 'State' 'State' 'Tallinn'))
            Locality     = ConvertTo-PkiAscii ([string](& $opt 'Locality' 'Locality' 'Tallinn'))
            PostalCode   = ConvertTo-PkiAscii ([string](& $opt 'PostalCode' 'PostalCode' '15199'))
            Street       = ConvertTo-PkiAscii ([string](& $opt 'Street' 'Street' ''))
            Serial       = ConvertTo-PkiAscii ([string](& $opt 'Serial' 'CaSerialNumber' 'EEARIREG.17344131'))
            BusinessCategory    = ConvertTo-PkiAscii ([string](& $opt 'BusinessCategory' 'BusinessCategory' 'Private Organization'))
            JurisdictionCountry = $jur
            JurisdictionState   = ConvertTo-PkiAscii ([string](& $opt 'JurisdictionState' 'JurisdictionState' 'Tallinn'))
            JurisdictionLocality = ConvertTo-PkiAscii ([string](& $opt 'JurisdictionLocality' 'JurisdictionLocality' ''))
            ContactName  = ConvertTo-PkiAscii ([string](& $opt 'ContactName' 'CaContactName' 'Nicko Satria Utama'))
            ContactEmail = [string](& $opt 'ContactEmail' 'CaContactEmail' 'nicko@nextmantra.com')
            ContactPhone = [string](& $opt 'ContactPhone' 'CaContactPhone' '(+372)53194019')
        }
        Domain = [string]$(if ($Bound.Contains('Domain')) { $Bound['Domain'] } else { '' })
        CpsUrl = [string](& $opt 'CpsUrl' 'CpsUrl' 'https://nextmantra.com/security/certs')
        CpsUrlEv = [string](& $opt 'CpsUrlEv' 'CpsUrlEv' 'https://nextmantra.com/security/certs/ev-cps.pdf')

        # tooling
        OpenSslPath      = [string]$(if ($Bound.Contains('OpenSslPath')) { $Bound['OpenSslPath'] } else { Get-PkiToolSetting -Section 'openssl' -Key 'Path' -Default '' })
        FipsModuleConfig = [string]$(if ($Bound.Contains('FipsModuleConfig')) { $Bound['FipsModuleConfig'] } else { Get-PkiToolSetting -Section 'openssl' -Key 'FipsModuleConfig' -Default '' })
        OpenSslExe = $null
        OpenSslVersion = $null
        Quadrants = $quadrants
        WindowsBuild = $(if ($IsWindows) { Get-PkiWindowsBuild } else { $null })
        Windows10 = $false
        QuadrantWasChosen = $Bound.Contains('Quadrant')

        # actions
        Password      = [string]$(if ($Bound.Contains('Password')) { $Bound['Password'] } else { 'Abc12345!' })
        LegacyPfx     = (& $flag 'LegacyPfx')
        InstallTrust  = (& $flag 'InstallTrust')
        Clean         = (& $flag 'Clean')
        RemoveTrust   = (& $flag 'RemoveTrust')
        RemoveAllTrust = (& $flag 'RemoveAllTrust')
        SkipLeaf      = (& $flag 'SkipLeaf')
        SkipRevocation = (& $flag 'SkipRevocation')
        UnblockOnly   = (& $flag 'Unblock')
        ShowNamesOnly = (& $flag 'ShowNames')
        ReinstallTrust = (& $flag 'ReinstallTrust')
        ClassicPki    = (& $flag 'ClassicPKI')

        # Enterprise Root signed by a public CA (see docs\PUBLIC-CA-ENTERPRISE-ROOT.txt)
        ExternalCa           = [string]$(if ($Bound.Contains('ExternalCa')) { $Bound['ExternalCa'] } else { '' })
        EnterpriseRootCsr    = (& $flag 'EnterpriseRootCsr')
        ImportEnterpriseRoot = [string]$(if ($Bound.Contains('ImportEnterpriseRoot')) { $Bound['ImportEnterpriseRoot'] } else { '' })
        ExternalChain        = [string]$(if ($Bound.Contains('ExternalChain')) { $Bound['ExternalChain'] } else { '' })
        EnterpriseRootKeyBits = [int]$(if ($Bound.Contains('EnterpriseRootKeyBits')) { $Bound['EnterpriseRootKeyBits'] } else { 8192 })
        CrossSignCsr         = (& $flag 'CrossSignCsr')
        ImportCrossCert      = [string]$(if ($Bound.Contains('ImportCrossCert')) { $Bound['ImportCrossCert'] } else { '' })
        ExternalRoot         = $null
        CheckOnly     = (& $flag 'Check')
        VerifyOnly    = (& $flag 'Verify')

        # lists from the cnf
        CrlUrls    = @(Get-PkiIniList -Ini $ini -Section 'crl_urls')
        OcspUrls   = @(Get-PkiIniList -Ini $ini -Section 'ocsp_urls')
        CaIssuerUrls = @(Get-PkiIniList -Ini $ini -Section 'ca_issuer_urls')
        CustomPolicies = @()

        # runtime state
        Catalog = $null
        Built = [ordered]@{}
        Leaves = [System.Collections.Generic.List[object]]::new()
        PqcFallbacks = [System.Collections.Generic.List[object]]::new()
        FipsConfigResolved = $null
    }

    $policies = [System.Collections.Generic.List[object]]::new()
    foreach ($e in (Get-PkiIniEntries -Ini $ini -Section 'custom_policies')) {
        if ($e.Value -ne '') { [void]$policies.Add((ConvertTo-PkiPolicy -Text $e.Value -Label $e.Key)) }
    }
    $script:Pki.CustomPolicies = @($policies)

    Test-PkiConfiguration
    $script:Pki.Naming = Get-PkiNamingConfig
    $script:Pki.Catalog = New-PkiCatalog
    Test-PkiNaming
    Start-PkiTelemetry -OutputDirectory $script:Pki.PkiRoot
    Set-PkiSecretEnvironment -Password $script:Pki.Password
}

function Test-PkiConfiguration {
    $c = $script:Pki
    $errors = [System.Collections.Generic.List[string]]::new()

    # Root-level keys are fixed by policy ($script:PkiRootRsaBits / $script:PkiRootCurve), so only the levels below the roots are checked here (roots: RSA 8192 / ECDSA P-521 / ML-DSA-87).
    if ($c.IntermediatePathLen -notin 0, 1) { [void]$errors.Add("IntermediatePathLen must be 0 or 1 (got $($c.IntermediatePathLen)).") }
    if ($c.QuadrantRsaBits -notin 4096, 8192) { [void]$errors.Add("QuadrantRsaBits must be 4096 or 8192 (got $($c.QuadrantRsaBits)).") }
    if ($c.QuadrantCurve -notin 'P-384', 'P-521') { [void]$errors.Add("QuadrantCurve must be P-384 or P-521 (got $($c.QuadrantCurve)).") }
    if ($c.IntermediateRsaBits -notin 4096, 8192) { [void]$errors.Add("IntermediateRsaBits must be 4096 or 8192 (got $($c.IntermediateRsaBits)).") }
    if ($c.PqcAlgorithm -notmatch '^(?i)ml-?dsa-?(44|65|87)$') { [void]$errors.Add("PqcAlgorithm must be mldsa44, mldsa65 or mldsa87 (got $($c.PqcAlgorithm)).") }
    if ($c.PqcLeafAlgorithm -notmatch '^(?i)ml-?dsa-?(44|65|87)$') { [void]$errors.Add("PqcLeafAlgorithm must be mldsa44, mldsa65 or mldsa87 (got $($c.PqcLeafAlgorithm)).") }
    if ($c.FallbackRsaBits -notin 4096, 8192) { [void]$errors.Add("FallbackRsaBits must be 4096 or 8192 (got $($c.FallbackRsaBits)).") }
    if ($c.IntermediateCurve -notin 'P-256', 'P-384', 'P-521') { [void]$errors.Add("IntermediateCurve must be P-256, P-384 or P-521 (got $($c.IntermediateCurve)).") }

    if (-not ($c.RootYears -gt $c.TrackYears -and $c.TrackYears -gt $c.QuadrantYears -and $c.QuadrantYears -gt $c.IntYears -and $c.IntYears -ge 1)) {
        [void]$errors.Add("Validity must shrink at every level: RootYears ($($c.RootYears)) > TrackYears ($($c.TrackYears)) > QuadrantYears ($($c.QuadrantYears)) > IntYears ($($c.IntYears)) >= 1.")
    }
    if ($c.RootYears -gt 1000) { [void]$errors.Add('RootYears may not exceed 1000.') }
    if ($c.LeafDays -lt 1 -or $c.LeafDays -gt 397) { [void]$errors.Add("EV leaf validity (LeafDays) must be 1..397 days (got $($c.LeafDays)).") }
    if ($c.OvLeafYears -lt 1 -or $c.OvLeafYears -gt 100) { [void]$errors.Add("OvLeafYears must be 1..100 (got $($c.OvLeafYears)).") }
    if ($c.DvLeafYears -lt 1 -or $c.DvLeafYears -gt 100) { [void]$errors.Add("DvLeafYears must be 1..100 (got $($c.DvLeafYears)).") }
    foreach ($lvl in 'EV', 'OV', 'DV') {
        $oid = [string]$script:PkiPolicyOid[$lvl]
        if ([string]::IsNullOrWhiteSpace($oid)) { [void]$errors.Add("The $lvl policy OID is required (agantra_pki.cnf [ policy_oids ] $lvl, or -EvPolicyOid for EV).") }
        elseif ($oid -notmatch '^[0-2](\.(0|[1-9]\d*))+$') { [void]$errors.Add("The $lvl policy OID '$oid' is not a valid OID.") }
    }
    if ($script:PkiPolicyOid.EV -eq $script:PkiPolicyOid.OV -or $script:PkiPolicyOid.EV -eq $script:PkiPolicyOid.DV -or $script:PkiPolicyOid.OV -eq $script:PkiPolicyOid.DV) { [void]$errors.Add('The EV, OV and DV policy OIDs must be different from each other.') }
    if (-not [string]::IsNullOrWhiteSpace($c.IanaPen) -and $c.IanaPen -notmatch '^[1-9]\d{0,9}$') { [void]$errors.Add("IanaPen must be your IANA Private Enterprise Number (a positive integer), got '$($c.IanaPen)'.") }
    if ($c.PenArc -notmatch '^\d+$') { [void]$errors.Add("PenPolicyArc must be a number (got '$($c.PenArc)').") }
    if ($c.TimestampQuadrant -notin 1, 2, 3, 4) { [void]$errors.Add("TimestampQuadrant must be 1, 2, 3 or 4 (got '$($c.TimestampQuadrant)').") }
    if (-not [string]::IsNullOrWhiteSpace($c.TimestampPolicyOid) -and $c.TimestampPolicyOid -notmatch '^[0-2](\.(0|[1-9]\d*))+$') { [void]$errors.Add("TimestampPolicyOid '$($c.TimestampPolicyOid)' is not a valid OID.") }
    if ($c.TimestampDays -lt 1 -or $c.TimestampDays -gt 36500) { [void]$errors.Add("TimestampDays must be 1..36500 (got $($c.TimestampDays)).") }
    if ($c.CrlDays -lt 1 -or $c.CrlDays -gt 3650) { [void]$errors.Add("CrlDays must be 1..3650 (got $($c.CrlDays)).") }
    if ($c.OcspDays -lt 1 -or $c.OcspDays -gt 3650) { [void]$errors.Add("OcspDays must be 1..3650 (got $($c.OcspDays)).") }
    foreach ($s in $c.LeafSizes) {
        if ($s -lt 2048) { [void]$errors.Add("RSA leaf key size $s is rejected: minimum is 2048.") }
    }
    foreach ($q in $c.Quadrants) { if ($q -notin 1, 2, 3, 4) { [void]$errors.Add("Quadrant must be 1, 2, 3 or 4 (got $q).") } }
    if ($c.Quadrants.Count -eq 0) { [void]$errors.Add('At least one quadrant is required.') }
    if ($c.Subject.Country -notmatch '^[A-Z]{2}$') { [void]$errors.Add("Country must be an ISO 3166 alpha-2 code (got '$($c.Subject.Country)').") }
    if ($c.Password.Length -lt 8) { [void]$errors.Add('Password must have at least 8 characters (FIPS PBKDF2 minimum).') }

    # ---- Enterprise Root signed by a public CA ----
    $ext = @($c.EnterpriseRootCsr, [bool]$c.ImportEnterpriseRoot, $c.CrossSignCsr, [bool]$c.ImportCrossCert) | Where-Object { $_ }
    if (@($ext).Count -gt 1) { [void]$errors.Add('Use only one of -EnterpriseRootCsr, -ImportEnterpriseRoot, -CrossSignCsr and -ImportCrossCert at a time.') }
    if ($c.EnterpriseRootKeyBits -notin 4096, 8192) { [void]$errors.Add("EnterpriseRootKeyBits must be 4096 or 8192 (got $($c.EnterpriseRootKeyBits)).") }
    if ($c.EnterpriseRootKeyBits -eq 4096 -and -not ($c.EnterpriseRootCsr -or $c.ImportEnterpriseRoot)) {
        [void]$errors.Add('-EnterpriseRootKeyBits 4096 is only allowed with -EnterpriseRootCsr / -ImportEnterpriseRoot (public CAs rarely accept RSA 8192). A self-signed Enterprise Root is always RSA 8192.')
    }
    if ($c.ExternalChain -ne '' -and -not ($c.ImportEnterpriseRoot -or $c.ImportCrossCert)) { [void]$errors.Add('-ExternalChain is used together with -ImportEnterpriseRoot or -ImportCrossCert.') }
    foreach ($pth in @($c.ImportEnterpriseRoot, $c.ImportCrossCert, $c.ExternalChain)) {
        if ($pth -ne '' -and -not (Test-Path -LiteralPath $pth -PathType Leaf)) { [void]$errors.Add("File not found: $pth") }
    }

    if ($errors.Count -gt 0) {
        throw ("Invalid configuration:`n  - " + ($errors -join "`n  - "))
    }
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBkwDDGrC9zyZNo
# R+Ac+CZ3iKkCBvKnuEH2fICLuJUaZqCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEILPy
# OtxQD8LweyKASDG7yAkYpJxE1Ftz1QRZVp82HEDUMA0GCSqGSIb3DQEBAQUABIIC
# AAwnZ7AaclDlCm3Ac+V1XsBcmd2GDaoZiqnL4wcOlcAspWXxwsZcAsArbtxZLSJO
# 8c24nmNUBgzuaHj8Wupo22ENlOh2WYZjVQDxOZ9nmrtJGI7b6LXQVYsstURBdHP1
# UyZeX8NaxAxU9mQGtMBqv44FskyCMZhaL8izL9adn0LEPE4bteNjLTbclOHCLOrv
# BNN33pajvmCMSUpY54eFOolkbRkLYQD6361jL6qRuu5jf6HcqvjsJ/bJX6+9iNyw
# u1iAeyQpex++wl1MXHfsoMbTz5doRzdSwqS7iFPhJ9ru8zxssgj6sHe5JSRrSS0C
# YSmHrXluWQ6vqCiwyh+wcVQXmE14fa0gtUqT1A8mlG4hdclu6/8da7ch6uRX+9du
# HJcefv+wXV/lY6A1gAZrAoWooa5Oonu43Q0VgoOe0FOsQwDu1R7M5TJ4Pn+iDDDi
# waVGshSRrRU/+V1e8thZHffID9Cn6uIRGhGoEyH1IIblsDP59VWaduANfDBpvmYX
# aAMNRQoElVpRRwztCLu2GKnfjQ/fhOfaSXWvrOwwKljffzBvexnFeBX6ZoGdVMUk
# 4BXfQQFQuFSqrGEfspjYcStbII1D2qgxiSvpmZwOc2PcPyKb6/yEySKxbiYFgqK/
# qExbja40Lj2bsSaue04v97nnFwscCv6gxBc9WI6WUO6coYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjMzNVowLwYJKoZIhvcNAQkEMSIEIF+mTRbSHH5W
# SdlGpeTMVuR5Iap0NVJlBrG0Upfm1yvKMA0GCSqGSIb3DQEBAQUABIICAFv2Mr1g
# wlvpU9T+sQupr9n33EWXLk++3S98isTFajmxXyKQekXrh13bvb/4FII7Ne0AAIsY
# 9iWOrMLH0QFDscnTeqZRF7gCn7+HWLb5Jdz7q0XNfprsJFPD0BuQwD/VnYsGuWay
# ZYtYI2MUyLo8wQposUrIFokgeyB8jW22VxqwOjvWAh/tEbdYbh/AyHy+Jmc1dz1u
# f1yb7k68NvPhGII+sybsp5gSg9mZE1807uo9vNwGsGKIzGm79+FQFq+zGrYi+cCP
# 4+4fnxy+Y+uCYYe0k95IJCxa9UCAjpzol0aqBKkWm3FkEWQ259vxG+qTA3MfoVyA
# RV+V5p8h/kW+v59Mx0R7wk7UHPKwTq45oU67ndhS2AGWp0x4Z6bKfrqDSpMhyrcv
# ssWnfdUESbDoW/2Dtz3pKCD0mXBax8cO6qJCMDDGR+BYGOf5zq0Et0n4eMi+sNpn
# oZX1K1ZGlnrmwUFojAehkPkmCfu0JxZjygQTeJCdJxaDiJkM3QAi35RpxxMOvOIe
# qrPqpNM2YWfL5+yKPWEJiOxSOUqEo1wsIdVvA9GXTW34d84L0gF+fNVKjlQ/dPCe
# yiCirSWO2bZ4VWpY8usmpuC/DLVm93UNvF3enu4Ypn1Bl7R6mSSqugBeuJPWK1VS
# qIh9dR/gqQ8sMu62qiHPv0YIwZKUk1MkOsMA
# SIG # End signature block
