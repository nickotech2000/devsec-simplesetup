# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 13_ExternalRoot.ps1  -  Enterprise Root signed by a public CA (DigiCert, GlobalSign, Sectigo ...)
#
# Full explanation, requirements and cautions: docs\PUBLIC-CA-ENTERPRISE-ROOT.txt
#
# Two models, both prepared here:
#
#  A. SUBORDINATE (the Enterprise Root BECOMES a subordinate CA of the public CA)
#       1. .\pki_setup.ps1 -EnterpriseRootCsr [-ExternalCa DigiCert] [-ClassicPKI]
#            creates pki\root\root.key and pki\root\root.csr and a request sheet, then stops
#       2. send root.csr to the public CA, receive the signed certificate (+ chain)
#       3. .\pki_setup.ps1 -ImportEnterpriseRoot <signed.pem> -ExternalChain <chain.pem> [-InstallTrust]
#            checks the certificate (CA flag, path length, key, validity, constraints, chain), then
#            builds every other CA under it. Clients that trust the public root need nothing else.
#
#  B. CROSS-SIGN (the existing self-signed Enterprise Root keeps working; the public CA ADDS a
#     certificate for the same key, so clients that only know the public root can chain to it)
#       1. .\pki_setup.ps1 -CrossSignCsr         (needs an existing PKI)
#       2. send pki\root\cross-sign\root-cross.csr to the public CA
#       3. .\pki_setup.ps1 -ImportCrossCert <cross.pem> -ExternalChain <chain.pem>
#            stores it, publishes it, writes <leaf>-fullchain-cross.crt for every leaf
#
# Provides : Invoke-PkiEnterpriseRootCsr, Import-PkiEnterpriseRoot, Use-PkiExternalRoot, Get-PkiLatestCrossCertificate,
#            New-PkiCrossFullchainFile,
#            Invoke-PkiCrossSignCsr, Invoke-PkiImportCrossCert, Get-PkiTrustAnchor,
#            Get-PkiExternalChainIntermediates, Test-PkiPemSelfSigned, Get-PkiIssuerRemainingDays
# Requires : 00_Common, 01_Configuration, 01b_CaNaming, 02_OpenSSL, 03_RuntimeConfig,
#            04_CertificateAuthority, 12_ExistingPki
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The Enterprise Root signs Track Root -> Quadrant Root -> Intermediate: three CAs below it.
$script:PkiExternalRootMinPathLen = 3

function Get-PkiExternalPaths {
    $root = Join-Path $script:Pki.PkiRoot 'root'
    return [ordered]@{
        Dir = $root; Key = Join-Path $root 'root.key'; Csr = Join-Path $root 'root.csr'
        Crt = Join-Path $root 'root.crt'; Cnf = Join-Path $root 'root.cnf'
        State = Join-Path $root 'external-state.json'; Request = Join-Path $root 'external-request.txt'
        Chain = Join-Path $root 'external-chain.pem'
        CrossDir = Join-Path $root 'cross-sign'; CrossState = Join-Path (Join-Path $root 'cross-sign') 'cross-state.json'
    }
}

# ------------------------------------------------------------
# small OpenSSL helpers (default provider, no PKI configuration needed)
# ------------------------------------------------------------
function Get-PkiOpenSslCertText {
    param([Parameter(Mandatory)][string]$Path, [string]$InForm = 'PEM')
    $cnf = Get-PkiProviderConfigPath -Fips $false
    return (Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('x509', '-in', $Path, '-inform', $InForm, '-noout', '-text') + (Get-PkiProviderArgs -Fips $false))).StdOut
}

function ConvertTo-PkiPemFile {
    # Accepts PEM or DER; writes PEM to $Destination.
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    $head = [System.IO.File]::ReadAllText($Source)
    if ($head -match '-----BEGIN CERTIFICATE-----') {
        $blocks = Split-PkiPemBundle -Path $Source
        Write-Utf8NoBom -Path $Destination -Content ($blocks[0])
    }
    else {
        [void](Invoke-OpenSSL -ConfigPath (Get-PkiProviderConfigPath -Fips $false) -Arguments (@('x509', '-in', $Source, '-inform', 'DER', '-outform', 'PEM', '-out', $Destination) + (Get-PkiProviderArgs -Fips $false)))
    }
    Assert-PkiFile -Path $Destination
}

function Test-PkiPemSelfSigned {
    # $Pem = text of ONE certificate
    param([Parameter(Mandatory)][string]$Pem)
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "pki-ss-$([guid]::NewGuid().ToString('N')).pem"
    try {
        Write-Utf8NoBom -Path $tmp -Content $Pem
        $r = Invoke-OpenSSL -ConfigPath (Get-PkiProviderConfigPath -Fips $false) -Arguments (@('x509', '-in', $tmp, '-noout', '-subject', '-issuer', '-nameopt', 'RFC2253') + (Get-PkiProviderArgs -Fips $false))
        $subj = ($r.StdOut -split "`n" | Where-Object { $_ -like 'subject=*' } | Select-Object -First 1) -replace '^subject=\s*', ''
        $iss  = ($r.StdOut -split "`n" | Where-Object { $_ -like 'issuer=*' } | Select-Object -First 1) -replace '^issuer=\s*', ''
        return ($subj.Trim() -ceq $iss.Trim())
    }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

function Get-PkiExternalChainIntermediates {
    # The certificates of the public CA's chain that clients do NOT already have as a root:
    # everything except the self-signed public root. Servers send these after our certificates.
    $p = Get-PkiExternalPaths
    $out = [System.Collections.Generic.List[string]]::new()
    if (-not (Test-Path -LiteralPath $p.Chain -PathType Leaf)) { return ,$out }
    foreach ($pem in (Split-PkiPemBundle -Path $p.Chain)) {
        if (-not (Test-PkiPemSelfSigned -Pem $pem)) { [void]$out.Add($pem) }
    }
    return ,$out
}

function Get-PkiTrustAnchor {
    # What a chain must end in. Self-signed Enterprise Root: root.crt. Public-CA signed: the
    # public chain file (the root is then an intermediate and must be passed as untrusted).
    $c = $script:Pki
    if ($null -ne $c.ExternalRoot) {
        $chain = (Get-PkiExternalPaths).Chain
        if (-not (Test-Path -LiteralPath $chain -PathType Leaf)) {
            throw 'The Enterprise Root is signed by a public CA but pki\root\external-chain.pem is missing: chains cannot be verified without it (import it with -ImportEnterpriseRoot ... -ExternalChain).'
        }
        return [ordered]@{ Anchor = $chain; RootIsAnchor = $false }
    }
    return [ordered]@{ Anchor = (Get-PkiCaPaths -Ca (Get-PkiCa -Id 'root')).Crt; RootIsAnchor = $true }
}

function Get-PkiIssuerRemainingDays {
    # Days until a built CA expires (a child may not outlive its issuer). $null when unknown.
    param([Parameter(Mandatory)][string]$IssuerId)
    $b = $script:Pki.Built[$IssuerId]
    if ($null -eq $b -or [string]::IsNullOrWhiteSpace([string]$b['notAfter'])) { return $null }
    try {
        $na = [DateTime]::ParseExact([string]$b['notAfter'], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        return [int][Math]::Floor(($na - [DateTime]::UtcNow).TotalDays) - 1
    }
    catch { return $null }
}

# ------------------------------------------------------------
# A. step 1: key + CSR for the Enterprise Root
# ------------------------------------------------------------
function Invoke-PkiEnterpriseRootCsr {
    $c = $script:Pki
    $p = Get-PkiExternalPaths
    if (Test-Path -LiteralPath $p.Crt) { throw "A PKI already exists in $($c.PkiRoot) (root.crt). Use -Clean to remove it first." }
    if ((Test-Path -LiteralPath $p.Key) -or (Test-Path -LiteralPath $p.State)) {
        throw "An Enterprise Root request already exists in $($p.Dir).`nImport the signed certificate with -ImportEnterpriseRoot <file>, or start over with -Clean (this deletes the key)."
    }

    Initialize-OpenSSL
    $q = $c.Quadrants; $c.Quadrants = @(1)         # only the default provider is needed for the root
    try { Initialize-PkiProviderConfigs } finally { $c.Quadrants = $q }

    $root = Get-PkiCa -Id 'root'
    Ensure-PkiDirectory -Path $p.Dir
    Write-PkiFolderMarker -Folder $c.PkiRoot
    $root.Actual = New-PkiPrivateKey -KeyPath $p.Key -Family 'rsa' -Bits $c.EnterpriseRootKeyBits -Label 'root'
    [void](Write-PkiCaConfig -Ca $root)
    [void](Invoke-OpenSSL -ConfigPath $p.Cnf -Arguments (@('req', '-new', '-key', $p.Key, '-config', $p.Cnf, '-sha512', '-out', $p.Csr) + (Get-PkiProviderArgs -Fips $false)))
    Assert-PkiFile -Path $p.Csr

    $cn = Get-PkiCaCommonName -Ca $root
    $subject = (Invoke-OpenSSL -ConfigPath $p.Cnf -Arguments (@('req', '-in', $p.Csr, '-noout', '-subject', '-nameopt', 'multiline,utf8') + (Get-PkiProviderArgs -Fips $false))).StdOut.Trim()
    $caLabel = if ([string]::IsNullOrWhiteSpace($c.ExternalCa)) { 'the public CA' } else { $c.ExternalCa }
    $mode = if ($c.ClassicPki) { 'ClassicPKI (Enterprise Root, Classic Track Root, Q1 Root, DV / OV / EV intermediates)' } else { 'full PKI (all selected quadrants)' }

    $sheet = @"
ENTERPRISE ROOT REQUEST SHEET                       created $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC
=====================================================================================================
For            : $caLabel
Common name    : $cn
Key            : RSA-$($c.EnterpriseRootKeyBits)   (the private key stays in pki\root\root.key - never send it)
Request file   : root.csr  (PKCS#10, signed with SHA-512)
PKI to build   : $mode

WHAT YOU ARE ASKING FOR   a SUBORDINATE CA certificate (some CAs call it a "private SubCA", "dedicated
issuing CA", "managed PKI CA" or "cross-certificate") for the key in root.csr.

REQUIRED so that the rest of this PKI works below it
  basicConstraints   CA:TRUE, critical, pathlen >= $script:PkiExternalRootMinPathLen
                     (Enterprise Root -> Track Root -> Quadrant Root -> Intermediate = 3 CAs below it;
                      a CA that only allows pathlen 0 or 1 cannot be used at this level, see the
                      documentation, section "Which level to sign")
  keyUsage           keyCertSign, cRLSign (critical)
  extendedKeyUsage   if the CA adds one it must contain serverAuth AND clientAuth (every certificate
                     below inherits the restriction; code signing / e-mail leaves need more)
  validity           as long as the CA allows; every CA below is shortened to fit inside it
  name constraints   if the CA imposes permitted DNS names, every SAN of your leaves must be inside them

ASK THE CA
  1. Is this key size accepted (RSA-$($c.EnterpriseRootKeyBits))? Public CAs often accept 4096 at most.
  2. Which pathlen, EKU and name constraints will the certificate carry?
  3. Which maximum validity? Which leaf validity may this CA issue (public TLS: 398 days; this PKI: EV 397)?
  4. Is an audit (WebTrust / ETSI) or a technically-constrained profile required?
  5. Which chain file (intermediates + root) do they deliver, in PEM?

SUBJECT IN THE REQUEST
$subject

NEXT STEP when you have the certificate (PEM or DER) and the chain:
  .\pki_setup.ps1 -ImportEnterpriseRoot <signed-certificate> -ExternalChain <chain.pem>$(if ($c.ClassicPki) { ' -ClassicPKI' }) -InstallTrust
"@
    Write-Utf8NoBom -Path $p.Request -Content ($sheet + "`n")

    $state = [ordered]@{
        status = 'csr'; createdUtc = [DateTime]::UtcNow.ToString('o'); externalCa = $c.ExternalCa
        keyBits = $c.EnterpriseRootKeyBits; commonName = $cn; classicPki = [bool]$c.ClassicPki
        quadrants = @($c.Quadrants); generator = $script:PkiGeneratorVersion
    }
    Write-Utf8NoBom -Path $p.State -Content ($state | ConvertTo-Json -Depth 4)

    Write-PkiLog "Key     : $($p.Key)" 'OK'
    Write-PkiLog "Request : $($p.Csr)" 'OK'
    Write-PkiLog "Sheet   : $($p.Request)  (what to ask $caLabel)" 'OK'
    Write-PkiLog "Send root.csr to $caLabel. When the signed certificate arrives run:" 'INFO'
    Write-PkiLog "  .\pki_setup.ps1 -ImportEnterpriseRoot <signed-certificate> -ExternalChain <chain.pem>$(if ($c.ClassicPki) { ' -ClassicPKI' }) -InstallTrust" 'INFO'
}

# ------------------------------------------------------------
# A. step 2: validate and adopt the signed certificate
# ------------------------------------------------------------
function Import-PkiEnterpriseRoot {
    $c = $script:Pki
    $p = Get-PkiExternalPaths
    if (-not (Test-Path -LiteralPath $p.Key) -or -not (Test-Path -LiteralPath $p.State)) {
        throw "No Enterprise Root request found in $($p.Dir). Run .\pki_setup.ps1 -EnterpriseRootCsr first."
    }
    if (Test-Path -LiteralPath $p.Crt) { throw "$($p.Crt) exists already: the Enterprise Root was imported before. Use -Clean to start over." }
    $state = Get-Content -LiteralPath $p.State -Raw | ConvertFrom-Json -AsHashtable

    # the request decides the shape of the PKI
    if ($state['classicPki'] -and -not $c.ClassicPki) {
        Write-PkiLog 'The request was made with -ClassicPKI: building the Classic PKI (Enterprise Root, Classic Track Root, Q1 Root, DV / OV / EV).' 'INFO'
        $c.ClassicPki = $true; $c.Quadrants = @(1); $c.Catalog = New-PkiCatalog
        Test-PkiNaming
    }
    if ([string]::IsNullOrWhiteSpace($c.ExternalCa)) { $c.ExternalCa = [string]$state['externalCa'] }
    $c.EnterpriseRootKeyBits = [int]$state['keyBits']

    $work = Join-Path $p.Dir 'import.tmp.pem'
    ConvertTo-PkiPemFile -Source $c.ImportEnterpriseRoot -Destination $work
    try { $t = Get-PkiOpenSslCertText -Path $work } catch { Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue; throw }
    $problems = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()

    # 1. CA certificate with enough path length
    if ($t -notmatch 'CA:TRUE') { [void]$problems.Add('The certificate is not a CA certificate (basicConstraints CA:TRUE is missing).') }
    elseif ($t -match 'pathlen:(?<n>\d+)') {
        $pl = [int]$Matches['n']
        if ($pl -lt $script:PkiExternalRootMinPathLen) {
            [void]$problems.Add("Its path length is $pl, but this PKI needs at least $script:PkiExternalRootMinPathLen (three CA levels below the Enterprise Root). Ask the CA for pathlen >= $script:PkiExternalRootMinPathLen, or let it sign a lower level (see docs\PUBLIC-CA-ENTERPRISE-ROOT.txt, 'Which level to sign').")
        }
        else { [void]$notes.Add("pathlen $pl") }
    }
    else { [void]$notes.Add('no path length limit') }
    if ($t -notmatch 'Certificate Sign') { [void]$problems.Add('keyUsage keyCertSign is missing.') }

    # 2. the certificate is for OUR key
    $a = Get-PkiPublicKeyPem -Path $work -Kind cert -Fips $false
    $b = Get-PkiPublicKeyPem -Path $p.Key -Kind key -Fips $false
    if ($a -ne $b) { [void]$problems.Add('The public key of the certificate is not the key of pki\root\root.key (the CA signed a different request).') }

    # 3. validity
    $fmt = 'MMM d HH:mm:ss yyyy'
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $notAfter = $null
    if ($t -match 'Not After\s*:\s*(?<b>.+?)\r?\n') {
        $notAfter = [DateTime]::ParseExact((($Matches['b'] -replace ' GMT', '') -replace '\s+', ' ').Trim(), $fmt, $inv)
        if ($notAfter -le [DateTime]::UtcNow) { [void]$problems.Add("The certificate has expired ($($notAfter.ToString('yyyy-MM-dd'))).") }
        else {
            $years = [Math]::Round(($notAfter - [DateTime]::UtcNow).TotalDays / 365.25, 1)
            [void]$notes.Add("valid until $($notAfter.ToString('yyyy-MM-dd')) ($years years)")
            if ($years -lt $c.TrackYears) { [void]$notes.Add("every CA below is shortened to fit inside it (requested Track Root $($c.TrackYears) y, Quadrant $($c.QuadrantYears) y, Intermediate $($c.IntYears) y)") }
        }
    }

    # 4. restrictions that reach every certificate below
    if ($t -match 'X509v3 Extended Key Usage:\s*(?:critical)?\s*\r?\n\s*(?<e>[^\r\n]+)') {
        $eku = $Matches['e']
        [void]$notes.Add("EKU restriction: $eku")
        if ($eku -notmatch 'TLS Web Server Authentication' -or $eku -notmatch 'TLS Web Client Authentication') {
            [void]$problems.Add("The CA's extended key usage ($eku) lacks serverAuth and/or clientAuth: the EV leaves of this PKI (serverAuth + clientAuth) would not validate in Windows.")
        }
    }
    if ($t -match 'X509v3 Name Constraints') {
        $nc = ($t -split "`n" | Select-String -Pattern 'DNS:|IP:|email:' | ForEach-Object { $_.Line.Trim() }) -join ' '
        [void]$notes.Add("NAME CONSTRAINTS present: $nc")
        Write-PkiLog "The certificate carries name constraints: every DNS name of your leaves must be inside them ($nc)." 'WARN'
    }
    if ($t -match 'Signature Algorithm:\s*(?<s>\S+)') { [void]$notes.Add("signed with $($Matches['s'])") }
    $issuer = ''
    if ($t -match '(?m)^\s*Issuer:\s*(?<i>.+)$') { $issuer = $Matches['i'].Trim() }
    $subject = ''
    if ($t -match '(?m)^\s*Subject:\s*(?<s>.+)$') { $subject = $Matches['s'].Trim() }

    # 5. public chain
    if (-not [string]::IsNullOrWhiteSpace($c.ExternalChain)) {
        Copy-Item -LiteralPath $c.ExternalChain -Destination $p.Chain -Force
        $vf = Invoke-OpenSSL -ConfigPath (Get-PkiProviderConfigPath -Fips $false) -AllowFailure -Arguments (@('verify', '-CAfile', $p.Chain) + (Get-PkiProviderArgs -Fips $false) + @($work))
        if ($vf.ExitCode -ne 0) {
            $vf = Invoke-OpenSSL -ConfigPath (Get-PkiProviderConfigPath -Fips $false) -AllowFailure -Arguments (@('verify', '-partial_chain', '-CAfile', $p.Chain) + (Get-PkiProviderArgs -Fips $false) + @($work))
            if ($vf.ExitCode -eq 0) { [void]$notes.Add('the chain file has no self-signed public root: verified as a partial chain') }
            else { [void]$problems.Add("The certificate does not chain to the file given with -ExternalChain: $(($vf.StdErr -split "`n" | Select-Object -First 2) -join ' | ')") }
        }
    }
    else { Write-PkiLog 'No -ExternalChain given: servers cannot send the public CA intermediates, and the chain cannot be verified here. Add it with -ExternalChain <chain.pem>.' 'WARN' }

    if ($problems.Count -gt 0) {
        Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $p.Chain) { Remove-Item -LiteralPath $p.Chain -Force -ErrorAction SilentlyContinue }
        throw ("The signed Enterprise Root certificate cannot be used:`n  - " + ($problems -join "`n  - "))
    }

    Move-Item -LiteralPath $work -Destination $p.Crt -Force
    $c.ExternalRoot = [ordered]@{
        Signed = $true; CaName = $c.ExternalCa; Chain = $(if (Test-Path -LiteralPath $p.Chain) { $p.Chain } else { $null })
        NotAfter = $(if ($null -ne $notAfter) { $notAfter.ToString('yyyy-MM-dd') } else { '' }); Issuer = $issuer; Subject = $subject
    }
    $state['status'] = 'imported'; $state['importedUtc'] = [DateTime]::UtcNow.ToString('o'); $state['issuer'] = $issuer
    Write-Utf8NoBom -Path $p.State -Content ($state | ConvertTo-Json -Depth 4)
    Write-PkiLog "Enterprise Root accepted. Issuer: $issuer" 'OK'
    foreach ($n in $notes) { Write-PkiLog "  $n" 'INFO' }
}

# ------------------------------------------------------------
# A. build step: the Enterprise Root is the imported certificate (key + certificate exist)
# ------------------------------------------------------------
function Use-PkiExternalRoot {
    param([Parameter(Mandatory)][hashtable]$Ca)
    $p = Get-PkiCaPaths -Ca $Ca
    $x = Get-PkiExternalPaths
    Write-PkiLog "Using the Enterprise Root signed by $(if ($script:Pki.ExternalRoot.CaName) { $script:Pki.ExternalRoot.CaName } else { 'a public CA' }) [root, externally signed]"
    Initialize-PkiCaDatabase -Ca $Ca

    $t = Get-PkiOpenSslCertText -Path $p.Crt
    if ($t -notmatch 'Public-Key:\s*\((?<bits>\d+) bit\)') { throw 'Cannot read the key size of the imported Enterprise Root.' }
    $Ca.Actual = ConvertTo-PkiActualKey -Algorithm "RSA-$($Matches['bits'])"
    $cn = Get-PkiCaCommonName -Ca $Ca
    [void](Write-PkiCaConfig -Ca $Ca)                   # the database section is used to sign the Track Roots

    Write-PkiChainFile -Ca $Ca
    try { New-PkiPfxFile -KeyPath $p.Key -CertPath $p.Crt -PfxPath $p.Pfx -Name $cn -Legacy:$script:Pki.LegacyPfx }
    catch { Write-PkiLog "PFX for root was not created: $($_.Exception.Message.Split("`n")[0])" 'WARN' }

    $fp = Get-PkiCertificateFingerprint -Path $p.Crt
    $sig = ''
    if ($t -match 'Signature Algorithm:\s*(?<s>\S+)') { $sig = $Matches['s'] }
    if ($sig -match '(?i)^(sha\d+)with') { $sig = $Matches[1].ToLowerInvariant() } elseif ($sig -match '(?i)ecdsa-with-(sha\d+)') { $sig = $Matches[1].ToLowerInvariant() }
    $Ca.Done = $true
    $script:Pki.Built[$Ca.Id] = [ordered]@{
        id = $Ca.Id; kind = $Ca.Kind; commonName = $cn; track = $Ca.Track; quadrant = $Ca.Quadrant
        fips = $false; validation = $null; generation = $Ca.Gen; parent = $null
        requestedFamily = 'rsa'; keyAlgorithm = $Ca.Actual.Algorithm; pqcFallback = $false
        signatureDigest = $sig; validityYears = [Math]::Round((([DateTime]::ParseExact($script:Pki.ExternalRoot.NotAfter, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)) - [DateTime]::UtcNow).TotalDays / 365.25, 1)
        pathLen = $Ca.PathLen; slug = $Ca.Slug; notAfter = $script:Pki.ExternalRoot.NotAfter
        certificate = $p.Crt; sha1 = $fp.Sha1; sha256 = $fp.Sha256
        externallySigned = $true; store = 'CA'; issuer = $script:Pki.ExternalRoot.Issuer
    }
    Write-PkiLog "  Thumbprint : $($fp.Sha1)" 'OK'
}

# ------------------------------------------------------------
# B. cross-signing the existing (self-signed) Enterprise Root key
# ------------------------------------------------------------
function Get-PkiLatestCrossCertificate {
    # The newest cross-certificate imported with -ImportCrossCert, or $null.
    $p = Get-PkiExternalPaths
    if (-not (Test-Path -LiteralPath $p.CrossState)) { return $null }
    $state = @(Get-Content -LiteralPath $p.CrossState -Raw | ConvertFrom-Json -AsHashtable)
    if ($state.Count -eq 0) { return $null }
    return $state[$state.Count - 1]
}

function New-PkiCrossFullchainFile {
    # <leaf>-fullchain.crt -> <leaf>-fullchain-cross.crt = fullchain + cross-certificate + public CA intermediates.
    # Servers that must also serve clients which only know the public root send this file.
    param([Parameter(Mandatory)][string]$FullChain, [Parameter(Mandatory)]$Cross)
    $out = $FullChain -replace '-fullchain\.crt$', '-fullchain-cross.crt'
    if ($out -eq $FullChain -or -not (Test-Path -LiteralPath $Cross['certificate'])) { return $null }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append(([System.IO.File]::ReadAllText($FullChain)).TrimEnd() + "`n")
    [void]$sb.Append(([System.IO.File]::ReadAllText($Cross['certificate'])).TrimEnd() + "`n")
    if ($Cross['chain'] -and (Test-Path -LiteralPath $Cross['chain'])) {
        foreach ($pem in (Split-PkiPemBundle -Path $Cross['chain'])) { if (-not (Test-PkiPemSelfSigned -Pem $pem)) { [void]$sb.Append($pem.TrimEnd() + "`n") } }
    }
    Write-Utf8NoBom -Path $out -Content $sb.ToString()
    return $out
}

function Invoke-PkiCrossSignCsr {
    $c = $script:Pki
    $p = Get-PkiExternalPaths
    Initialize-OpenSSL
    $m = Import-PkiExisting
    if ($null -ne $c.ExternalRoot) { throw 'The Enterprise Root of this PKI is already signed by a public CA: cross-signing is for a self-signed Enterprise Root.' }
    Ensure-PkiDirectory -Path $p.CrossDir
    $csr = Join-Path $p.CrossDir 'root-cross.csr'
    $prov = Get-PkiProviderArgs -Fips $false
    # same key, same subject (root.cnf holds the subject the root certificate was issued with)
    [void](Invoke-OpenSSL -ConfigPath $p.Cnf -Arguments (@('req', '-new', '-key', $p.Key, '-config', $p.Cnf, '-sha512', '-out', $csr) + $prov))
    $cnf = Get-PkiProviderConfigPath -Fips $false
    $csrSubj = (Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('req', '-in', $csr, '-noout', '-subject', '-nameopt', 'RFC2253') + $prov)).StdOut.Trim() -replace '^subject=\s*', ''
    $crtSubj = (Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('x509', '-in', $p.Crt, '-noout', '-subject', '-nameopt', 'RFC2253') + $prov)).StdOut.Trim() -replace '^subject=\s*', ''
    if ($csrSubj -cne $crtSubj) { Write-PkiLog "The request subject differs from the Enterprise Root subject (names changed since generation?):`n  request: $csrSubj`n  root   : $crtSubj" 'WARN' }

    $caLabel = if ([string]::IsNullOrWhiteSpace($c.ExternalCa)) { 'the public CA' } else { $c.ExternalCa }
    $sheet = @"
CROSS-SIGN REQUEST SHEET                            created $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC
=====================================================================================================
For            : $caLabel
Subject        : $crtSubj
Key            : the key of the existing Enterprise Root ($($c.Built['root'].keyAlgorithm))
Request file   : root-cross.csr  (same key and same subject as the self-signed Enterprise Root)

You ask $caLabel for a CROSS-CERTIFICATE: a CA certificate for the SAME key and subject, issued by their
public root. The self-signed Enterprise Root keeps working; clients that only know the public root can
now also build a chain to your CAs.
REQUIRED: CA:TRUE, pathlen >= $script:PkiExternalRootMinPathLen, keyCertSign + cRLSign, EKU (if any) with serverAuth + clientAuth.

NEXT STEP:  .\pki_setup.ps1 -ImportCrossCert <cross-certificate> -ExternalChain <chain.pem>
"@
    Write-Utf8NoBom -Path (Join-Path $p.CrossDir 'cross-sign-request.txt') -Content ($sheet + "`n")
    Write-PkiLog "Request : $csr" 'OK'
    Write-PkiLog "Sheet   : $(Join-Path $p.CrossDir 'cross-sign-request.txt')" 'OK'
    Write-PkiLog "Send root-cross.csr to $caLabel, then: .\pki_setup.ps1 -ImportCrossCert <cross-certificate> -ExternalChain <chain.pem>" 'INFO'
}

function Invoke-PkiImportCrossCert {
    $c = $script:Pki
    $p = Get-PkiExternalPaths
    Initialize-OpenSSL
    $m = Import-PkiExisting
    if ($null -ne $c.ExternalRoot) { throw 'The Enterprise Root of this PKI is already signed by a public CA: cross-signing is for a self-signed Enterprise Root.' }
    Ensure-PkiDirectory -Path $p.CrossDir
    $work = Join-Path $p.CrossDir 'import.tmp.pem'
    ConvertTo-PkiPemFile -Source $c.ImportCrossCert -Destination $work
    $t = Get-PkiOpenSslCertText -Path $work
    $cnf = Get-PkiProviderConfigPath -Fips $false
    $prov = Get-PkiProviderArgs -Fips $false
    $problems = [System.Collections.Generic.List[string]]::new()

    if ($t -notmatch 'CA:TRUE') { [void]$problems.Add('Not a CA certificate (CA:TRUE missing).') }
    if ($t -match 'pathlen:(?<n>\d+)' -and [int]$Matches['n'] -lt $script:PkiExternalRootMinPathLen) { [void]$problems.Add("Path length $($Matches['n']) is below $script:PkiExternalRootMinPathLen.") }
    if ((Get-PkiPublicKeyPem -Path $work -Kind cert -Fips $false) -ne (Get-PkiPublicKeyPem -Path $p.Key -Kind key -Fips $false)) {
        [void]$problems.Add('The public key is not the key of the Enterprise Root: this is not a cross-certificate of your root.')
    }
    $crossSubj = (Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('x509', '-in', $work, '-noout', '-subject', '-nameopt', 'RFC2253') + $prov)).StdOut.Trim() -replace '^subject=\s*', ''
    $rootSubj  = (Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('x509', '-in', $p.Crt, '-noout', '-subject', '-nameopt', 'RFC2253') + $prov)).StdOut.Trim() -replace '^subject=\s*', ''
    if ($crossSubj -cne $rootSubj) { [void]$problems.Add("The subject differs from the Enterprise Root ($crossSubj): a cross-certificate must carry the same subject, or chains cannot be built.") }

    $chainFile = $null
    if (-not [string]::IsNullOrWhiteSpace($c.ExternalChain)) {
        $chainFile = $c.ExternalChain
        $vf = Invoke-OpenSSL -ConfigPath $cnf -AllowFailure -Arguments (@('verify', '-CAfile', $chainFile) + $prov + @($work))
        if ($vf.ExitCode -ne 0) {
            $vf = Invoke-OpenSSL -ConfigPath $cnf -AllowFailure -Arguments (@('verify', '-partial_chain', '-CAfile', $chainFile) + $prov + @($work))
            if ($vf.ExitCode -ne 0) { [void]$problems.Add("Does not chain to the file given with -ExternalChain: $(($vf.StdErr -split "`n" | Select-Object -First 2) -join ' | ')") }
        }
    }
    else { Write-PkiLog 'No -ExternalChain given: the cross-certificate is stored but cannot be verified.' 'WARN' }
    if ($problems.Count -gt 0) {
        Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
        throw ("The cross-certificate cannot be used:`n  - " + ($problems -join "`n  - "))
    }

    # keep it
    $state = @()
    if (Test-Path -LiteralPath $p.CrossState) { $state = @(Get-Content -LiteralPath $p.CrossState -Raw | ConvertFrom-Json -AsHashtable) }
    $n = $state.Count + 1
    $crossCrt = Join-Path $p.CrossDir "root-cross-$n.crt"
    Move-Item -LiteralPath $work -Destination $crossCrt -Force
    $chainOut = $null
    if ($chainFile) { $chainOut = Join-Path $p.CrossDir "root-cross-$n-chain.pem"; Copy-Item -LiteralPath $chainFile -Destination $chainOut -Force }
    $issuer = ''
    if ($t -match '(?m)^\s*Issuer:\s*(?<i>.+)$') { $issuer = $Matches['i'].Trim() }
    $fp = Get-PkiCertificateFingerprint -Path $crossCrt
    $state += [ordered]@{ number = $n; certificate = $crossCrt; chain = $chainOut; issuer = $issuer; sha1 = $fp.Sha1; externalCa = $c.ExternalCa; importedUtc = [DateTime]::UtcNow.ToString('o') }
    Write-Utf8NoBom -Path $p.CrossState -Content (ConvertTo-Json -InputObject @($state) -Depth 5)

    # publish and build the leaf chains that clients with only the public root need
    Ensure-PkiDirectory -Path $c.PublishDir
    $slug = (Get-PkiCa -Id 'root').Slug
    Copy-Item -LiteralPath $crossCrt -Destination (Join-Path $c.PublishDir "$slug-cross-$n.pem") -Force
    $cross = $state[$state.Count - 1]
    $made = 0
    foreach ($l in $c.Leaves) {
        $full = [string]$l['fullchain']
        if ($full -and (Test-Path -LiteralPath $full) -and (New-PkiCrossFullchainFile -FullChain $full -Cross $cross)) { $made++ }
    }
    # leaves made by GenerateLeafCertificate.ps1 (leafcerts\leaf-index.json, next to the scripts)
    $leafRoot = Get-PkiLeafRoot
    $idx = Join-Path $leafRoot 'leaf-index.json'
    if (Test-Path -LiteralPath $idx) {
        foreach ($e in @(Get-Content -LiteralPath $idx -Raw | ConvertFrom-Json -AsHashtable)) {
            $full = Join-Path (Join-Path $leafRoot $e['folder']) "$($e['stem'])-fullchain.crt"
            if (Test-Path -LiteralPath $full) { if (New-PkiCrossFullchainFile -FullChain $full -Cross $cross) { $made++ } }
        }
    }

    # record in the manifest
    $mp = Join-Path $c.PkiRoot 'pki-manifest.json'
    $man = Get-Content -LiteralPath $mp -Raw | ConvertFrom-Json -AsHashtable
    if (-not $man.ContainsKey('enterpriseRoot') -or $null -eq $man['enterpriseRoot']) { $man['enterpriseRoot'] = [ordered]@{ externallySigned = $false } }
    $man['enterpriseRoot']['crossCertificates'] = @($state)
    Write-Utf8NoBom -Path $mp -Content ($man | ConvertTo-Json -Depth 10)

    Write-PkiLog "Cross-certificate stored: $crossCrt" 'OK'
    Write-PkiLog "  issuer: $issuer" 'INFO'
    Write-PkiLog "  $made leaf chain file(s) written (<leaf>-fullchain-cross.crt, default leaves and leafcerts): servers that must serve clients without your Enterprise Root send these." 'OK'
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAxSlHlDtMlocGP
# lFSbNONkebqAD82MsZY62bzhUNoRTKCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEICLE
# uPhXV4s3dRsTACxd+0rjce43lU+wmhGBW5tdQEm4MA0GCSqGSIb3DQEBAQUABIIC
# AAkxAyxauYd5s9pBCa8kGiR/pnyZt/vk/s3VEybWAppvJbkN+yN8iBT/+aruzxVL
# 3tmC7sfb3CyRZib1AW9VAi7+O2xcjB0h/m0yF1FNnv6h4uwjz9VMwS265MFRo3uT
# 6NdqnK99FaOOxU0nIoAPooknlNy7qdit+B9OogiVRx8+GmR65DxgyioTWoyL4Wym
# jLMkYMjyEG3T95Cpn/5Xnvg3chOwKwOSfoBLFQsFghjwkh7ETik4heysCJnZOd1i
# W63dv0hFGyj6ZGlr8PZQaw/K6dSPLwD3ffgde2FqCLTgPJnBJzO6vxAfvo2qVC8Z
# XonpbiHQinljbqrDZUn+/mEpagUw1ROpzbpK3A4VsP5yWgl9hB53Jv7+/Vq7NOQX
# U2ANx3xcCEwJ4xcBajKzcHF3ynF00qe3yyllQdA6fzZepRFTvNEFjFB11q5Zn4Bb
# LZvxNz/iC8ICJs2DSEXqK6GuRjLLBF+I5mthVCqekZmHQG9XBQQBxiK83zJrB60S
# 01WllAUBWxMiG8dovq+ike7n5yhUDLmpcOI83ja4GQ8ca/6eReTUDNT5I9P2Q5wP
# v7waAGc3FSRMYx/tZu9gMhNPOh0S9GLg80m9SHE25rLGz1pH11HiWb0E9zTxBG1a
# mxEg+S/LPhLnN4QwPPXNBh+/hZgzzDd0PnNf7wdQWq70oYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM0NlowLwYJKoZIhvcNAQkEMSIEIAipOA+VjU0q
# XwQsf3BEx8rrYVdPiyxoc8aCyRtb4+NuMA0GCSqGSIb3DQEBAQUABIICAG3Zv9mt
# DCNLUXrQAuK/qn44rXVC4LNyKSNT+ss48qQGDWaWDR1VagAt2EmOO4Ii1gJl0HAm
# aCkwX6C73GaCDtL+Dd1MbbVPigfUTkzenDF38Q7G4CqXNWl9EBf4M65XIwxG93a1
# lQygTtEuy48wLyoCou/SosmzxcqDEFciRozTqLHGACKUC8IIi19OQCDzMxTQxbdc
# 15CNGmLGRGtUoiO+LdoNGjSRgZZf/BJzFc8xg8Z2LXjIpAMCi+0VARRDaaLuaw3i
# WyU7xCtYIpgHN6sBVj3Cok9W9sAI5OcYh0LcwLx8Bh8NWVlzEV5i4lotnWnQKWJu
# Ln0uRYGtRLdqG1yrZl7qijQ1n73OYG7l8+Xj5lCkCpfCljlX8tR+EEYeaw1R12Cb
# x20gmEnRcREtR3qLSNwr2MtLc7zjpSZzwgwHii9YylRmn+y0dkHFp8dCTPVThW5l
# yYWLoz3OC2V0jP223Ig8SRCBzoonAwjXVr+fJH+e3T932hXkAOO1zX5w17XC1EFn
# plknFsdMtHOBMpmxiF7AL3ObONCtjm54dDJOs3Qr9f+WGOGY6z/fkLkoUyyQZLch
# RaiK+bQd4ERmPEsYgWIe+jssdLNdUK6P83usOis5LUfCTvUPPQIwF4QAok4pb3dp
# YEZRok4+0OCHHOfbQ9Lh6+ys7GGdn3jccR4g
# SIG # End signature block
