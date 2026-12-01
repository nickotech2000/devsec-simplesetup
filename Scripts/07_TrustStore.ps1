# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 07_TrustStore.ps1
#
# Windows LocalMachine certificate stores for the new hierarchy.
#
#   Enterprise Root, Track Roots, Quadrant Roots  -> LocalMachine\Root    (Trusted Root Certification Authorities)
#   DV / OV / EV intermediates                    -> LocalMachine\CA      (Intermediate Certification Authorities)
#   Default leaf PFX files (every quadrant)       -> LocalMachine\My
#
# Track and Quadrant Roots are issued by the Enterprise Root (they are not self-signed). Windows treats a
# certificate in the Trusted Root store as a trust anchor whether or not it is self-signed, so each of
# them is a root here, as requested. Exception: an Enterprise Root that a PUBLIC CA signed is an
# intermediate of that public chain and goes to LocalMachine\CA.
# A certificate found in the other store (an earlier version put Track / Quadrant Roots in CA) is moved.
#
# ML-DSA (Quantum quadrants): Windows 11 24H2 or newer (late-2025 updates) and Windows Server 2025
# store ML-DSA certificates and validate ML-DSA chains in CryptoAPI. Each certificate is installed
# with .NET first and, if that fails, with certutil.exe; the result is checked by thumbprint.
# Windows 10 / Server 2022 cannot hold them. Windows TLS (Schannel) cannot bind an ML-DSA server
# certificate for HTTPS yet: the store holds it, Kestrel / IIS on Windows cannot serve it.
#
#   Install-PkiTrust        install everything described above
#   Remove-CurrentTrust     remove only the certificates of THIS PKI (by thumbprint)
#   Remove-AllTrust         remove EVERY certificate whose subject or issuer
#                           contains 'Agantra Inovatif' or 'NextMantra'
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-PkiWindows {
    if (-not $IsWindows) { throw 'Certificate store operations are only available on Windows.' }
}

function Open-PkiStore {
    # Returns $null when the store does not exist (nothing to remove there).
    param([Parameter(Mandatory)][ValidateSet('Root', 'CA', 'My')][string]$Name)
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($Name, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived)
        return $store
    }
    catch {
        Write-PkiLog "  LocalMachine\$Name could not be opened ($($_.Exception.Message.Split("`n")[0])); skipped." 'INFO'
        return $null
    }
}

function Get-PkiCurrentIdentityMarkers {
    # Words that identify the certificates of the CURRENT profile only (5.0.0): its organization and its CA prefix.
    # The default profile (agantra) also keeps the legacy markers. Other companies' certificates are NOT ours.
    $m = [System.Collections.Generic.List[string]]::new()
    $isDefault = $true
    if ($null -ne (Get-Variable -Name Pki -Scope Script -ErrorAction SilentlyContinue) -and $null -ne $script:Pki) {
        if ($script:Pki.Contains('Profile') -and $script:Pki.Profile -and $script:Pki.Profile -ne 'agantra') { $isDefault = $false }
        if ($script:Pki.Contains('Organization') -and $script:Pki.Organization) { [void]$m.Add([string]$script:Pki.Organization) }
        if ($null -ne $script:Pki.Naming -and $script:Pki.Naming.Prefix) { [void]$m.Add("$($script:Pki.Naming.Prefix) ") }
    }
    if ($isDefault) { foreach ($w in $script:PkiIdentityMarkers) { if ($m -notcontains $w) { [void]$m.Add($w) } } }
    return @($m)
}

function Test-PkiCertificateIdentity {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    $text = (Normalize-PkiIdentity "$($Certificate.Subject) | $($Certificate.Issuer)")
    foreach ($m in (Get-PkiCurrentIdentityMarkers)) {
        # a prefix marker ("Raksaka ") must start the common name, so "Raksaka" never matches "XRaksaka"
        $n = (Normalize-PkiIdentity $m)
        if ($m.EndsWith(' ')) { if ($text.Contains("cn=$n")) { return $true } }
        elseif ($text.Contains($n)) { return $true }
    }
    return $false
}

function Get-PkiThumbprintStoreName {
    # Where a CA certificate belongs: every root-level CA -> Root, DV / OV / EV intermediates -> CA.
    param([string]$Kind)
    if ($Kind -in 'root', 'track', 'quadrant') { return 'Root' }
    return 'CA'
}

function Get-PkiTrustStoreOf {
    # Decided by the kind of CA, NOT by a "store" value an older manifest may carry.
    param([Parameter(Mandatory)]$Entry)
    $kind = $null; $ext = $false
    if ($Entry -is [System.Collections.IDictionary]) {
        if ($Entry.Contains('kind')) { $kind = $Entry['kind'] }
        if ($Entry.Contains('externallySigned')) { $ext = [bool]$Entry['externallySigned'] }
    }
    else {
        if ($null -ne $Entry.PSObject.Properties['kind']) { $kind = $Entry.kind }
        if ($null -ne $Entry.PSObject.Properties['externallySigned']) { $ext = [bool]$Entry.externallySigned }
    }
    if ($ext) { return 'CA' }
    return (Get-PkiThumbprintStoreName -Kind ([string]$kind))
}

function Invoke-PkiCertutil {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $out = & certutil.exe @Arguments 2>&1
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = (($out | ForEach-Object { "$_" }) -join "`n") }
}

function Test-PkiCertificateInStore {
    # True when a certificate with this SHA-1 thumbprint is in LocalMachine\<Store>.
    param([Parameter(Mandatory)][string]$Thumbprint, [Parameter(Mandatory)][string]$Store)
    try {
        $s = [System.Security.Cryptography.X509Certificates.X509Store]::new($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        try { if ($s.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false).Count -gt 0) { return $true } }
        finally { $s.Close() }
    }
    catch { }
    # .NET could not read the store (or parse a certificate in it): ask CryptoAPI directly
    $r = Invoke-PkiCertutil -Arguments @('-store', $Store, $Thumbprint)
    return ($r.ExitCode -eq 0)      # certutil returns non-zero when the certificate is not in the store
}

function Remove-PkiCertificateFromStore {
    # Removes one certificate (by SHA-1 thumbprint) from LocalMachine\<Store>. True when it is gone afterwards.
    param([Parameter(Mandatory)][string]$Thumbprint, [Parameter(Mandatory)][string]$Store)
    try {
        $s = [System.Security.Cryptography.X509Certificates.X509Store]::new($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        try {
            foreach ($c in @($s.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false))) { $s.Remove($c) }
        }
        finally { $s.Close() }
    }
    catch { }
    if (-not (Test-PkiCertificateInStore -Thumbprint $Thumbprint -Store $Store)) { return $true }
    $r = Invoke-PkiCertutil -Arguments @('-delstore', $Store, $Thumbprint)
    return (-not (Test-PkiCertificateInStore -Thumbprint $Thumbprint -Store $Store))
}

function Add-PkiCertificateToStore {
    # Returns @{ Status = present | installed | failed; Method; Message }
    param([string]$CertificatePath, [string]$StoreName, [string]$Label)
    $thumb = (Get-PkiCertificateFingerprint -Path $CertificatePath).Sha1
    if (Test-PkiCertificateInStore -Thumbprint $thumb -Store $StoreName) {
        Write-PkiLog "  already in $StoreName : $Label" 'INFO'
        return [ordered]@{ Status = 'present'; Method = ''; Message = '' }
    }
    $err = ''
    try {
        $der = [byte[]](ConvertFrom-PkiPemToDer -Path $CertificatePath)
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der)
        $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        try { $store.Add($cert) } finally { $store.Close() }
        if (Test-PkiCertificateInStore -Thumbprint $thumb -Store $StoreName) {
            Write-PkiLog "  installed in $StoreName : $Label" 'OK'
            return [ordered]@{ Status = 'installed'; Method = '.NET'; Message = '' }
        }
        $err = '.NET reported success but the certificate is not in the store'
    }
    catch { $err = $_.Exception.Message.Split("`n")[0] }

    # Second route: CryptoAPI through certutil.exe (does not need .NET to parse the certificate)
    $r = Invoke-PkiCertutil -Arguments @('-f', '-addstore', $StoreName, $CertificatePath)
    if ($r.ExitCode -eq 0 -and (Test-PkiCertificateInStore -Thumbprint $thumb -Store $StoreName)) {
        Write-PkiLog "  installed in $StoreName : $Label   (certutil)" 'OK'
        return [ordered]@{ Status = 'installed'; Method = 'certutil'; Message = '' }
    }
    $msg = ".NET: $err | certutil: exit $($r.ExitCode) $(($r.Output -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 1))"
    Write-PkiLog "  FAILED $StoreName : $Label - $msg" 'ERROR'
    return [ordered]@{ Status = 'failed'; Method = ''; Message = $msg }
}

function Get-PkiLeafFromPfx {
    # Loads a PFX and returns ONLY its leaf: the certificate that has the private key.
    # Why: Windows files every OTHER certificate of a PFX (here: intermediate, Quadrant Root, Track Root) in the
    # Intermediate store when the PFX is imported with Import-PfxCertificate / certutil. That put our roots
    # back under Intermediate Certification Authorities. Loading the PFX ourselves avoids it.
    param(
        [Parameter(Mandatory)][string]$PfxPath, [Parameter(Mandatory)][string]$Password, [string]$Thumbprint,
        $Flags = ([System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet)
    )
    $loader = 'System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]      # .NET 9 and newer
    if ($null -ne $loader) { $col = $loader::LoadPkcs12CollectionFromFile($PfxPath, $Password, $Flags) }
    else {
        $col = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        $col.Import($PfxPath, $Password, $Flags)
    }
    $leaf = $null
    foreach ($c in $col) { if ($c.HasPrivateKey) { $leaf = $c; break } }
    if ($null -eq $leaf -and $Thumbprint) { foreach ($c in $col) { if ($c.Thumbprint -ieq $Thumbprint) { $leaf = $c; break } } }
    if ($null -eq $leaf) { throw 'The PFX contains no certificate with a private key.' }
    return $leaf
}

function Install-PkiLeafPfx {
    param([Parameter(Mandatory)]$Leaf)
    $thumb = $Leaf.sha1
    if (Test-PkiCertificateInStore -Thumbprint $thumb -Store 'My') {
        Write-PkiLog "  already in My : $($Leaf.name)" 'INFO'
        return [ordered]@{ Status = 'present'; Message = '' }
    }
    # route 1: only the leaf goes to My; the chain certificates of the PFX are NOT imported
    $err0 = ''
    try {
        $cert = Get-PkiLeafFromPfx -PfxPath $Leaf.pfx -Password $script:Pki.Password -Thumbprint $thumb
        $st = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        try { $st.Add($cert) } finally { $st.Close() }
        if (Test-PkiCertificateInStore -Thumbprint $thumb -Store 'My') {
            Write-PkiLog "  installed in My : $($Leaf.name)   (leaf only)" 'OK'
            return [ordered]@{ Status = 'installed'; Message = '' }
        }
        $err0 = 'the leaf is not in the store after Add'
    }
    catch { $err0 = $_.Exception.Message.Split("`n")[0] }
    Write-PkiLog "  leaf-only import of $($Leaf.name) failed ($err0); using the Windows PFX import" 'INFO'

    # route 2 / 3: the Windows PFX import. It also puts the chain certificates of the PFX in the Intermediate
    # store; Install-PkiTrust removes those copies afterwards.
    $err = ''
    try {
        $secure = ConvertTo-SecureString -String $script:Pki.Password -AsPlainText -Force
        Import-PfxCertificate -FilePath $Leaf.pfx -CertStoreLocation 'Cert:\LocalMachine\My' -Password $secure | Out-Null
        if (Test-PkiCertificateInStore -Thumbprint $thumb -Store 'My') {
            Write-PkiLog "  installed in My : $($Leaf.name)" 'OK'
            return [ordered]@{ Status = 'installed'; Message = '' }
        }
        $err = 'Import-PfxCertificate reported success but the certificate is not in the store'
    }
    catch { $err = $_.Exception.Message.Split("`n")[0] }
    # The PFX password is the lab password of this PKI.
    $r = Invoke-PkiCertutil -Arguments @('-f', '-p', $script:Pki.Password, '-importpfx', 'My', $Leaf.pfx)
    if ($r.ExitCode -eq 0 -and (Test-PkiCertificateInStore -Thumbprint $thumb -Store 'My')) {
        Write-PkiLog "  installed in My : $($Leaf.name)   (certutil)" 'OK'
        return [ordered]@{ Status = 'installed'; Message = '' }
    }
    $msg = "leaf-only: $err0 | Import-PfxCertificate: $err | certutil: exit $($r.ExitCode)"
    Write-PkiLog "  could not import $($Leaf.name) into My: $msg" 'WARN'
    return [ordered]@{ Status = 'failed'; Message = $msg }
}

# ------------------------------------------------------------
# Where do our certificates REALLY sit?  (read back after every install and in -Verify)
# ------------------------------------------------------------
function Get-PkiStorePlacement {
    <#
    .SYNOPSIS
        Pure classification (no store access). 
    .PARAMETER Current
        Our CA certificates: objects/hashtables with Id, Name, Sha1, Expected (Root | CA).
    .PARAMETER Stores
        Contents of the stores: @{ Root = @(@{Sha1; Subject}); CA = @(...) } (only certificates that carry
        this PKI's identity need to be listed).
    .OUTPUTS
        Ok, Missing, WrongStore (in the other store, or in BOTH), Stale (ours, but not in the current PKI).
    #>
    param([Parameter(Mandatory)]$Current, [Parameter(Mandatory)][hashtable]$Stores)
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { $o[$k] } else { $o.$k } }
    $has = { param($store, $sha) @($Stores[$store] | Where-Object { (& $get $_ 'Sha1') -ieq $sha }).Count -gt 0 }
    $r = [ordered]@{
        Ok = [System.Collections.Generic.List[object]]::new(); Missing = [System.Collections.Generic.List[object]]::new()
        WrongStore = [System.Collections.Generic.List[object]]::new(); Stale = [System.Collections.Generic.List[object]]::new()
        Other = [System.Collections.Generic.List[object]]::new()      # CAs of ANOTHER release / variant of this PKI (pki\R2, pki\NoCR-R1 ...): normal, not stale
    }
    $curRel = 1; $curNoCr = $false
    if ($null -ne (Get-Variable -Name Pki -Scope Script -ErrorAction SilentlyContinue) -and $script:Pki.Contains('Release')) { $curRel = [int]$script:Pki.Release; $curNoCr = [bool]$script:Pki.NoCaRevocationInfo }
    $known = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($c in @($Current)) {
        $id = & $get $c 'Id'; $name = & $get $c 'Name'; $sha = & $get $c 'Sha1'; $exp = & $get $c 'Expected'
        [void]$known.Add($sha)
        $other = if ($exp -eq 'Root') { 'CA' } else { 'Root' }
        $inExp = & $has $exp $sha
        $inOther = & $has $other $sha
        if ($inExp -and -not $inOther) { [void]$r.Ok.Add([ordered]@{ Id = $id; Name = $name; Store = $exp }) }
        elseif ($inOther) {
            $where = if ($inExp) { "in BOTH stores (also in $other)" } else { "in $other instead of $exp" }
            [void]$r.WrongStore.Add([ordered]@{ Id = $id; Name = $name; Expected = $exp; Actual = $other; Detail = $where })
        }
        else { [void]$r.Missing.Add([ordered]@{ Id = $id; Name = $name; Expected = $exp }) }
    }
    foreach ($st in 'Root', 'CA') {
        foreach ($e in @($Stores[$st])) {
            $sha = & $get $e 'Sha1'
            if ($known.Contains($sha)) { continue }
            $subj = [string](& $get $e 'Subject')
            $item = [ordered]@{ Store = $st; Subject = $subj; Sha1 = $sha }
            $isOther = $false
            if ($subj -match '(?:^|, )CN=(?<cn>[^,]+)') {
                $cn = $Matches['cn']
                $item['CommonName'] = $cn
                if ($cn -match '^(?<base>.+?)(?<nocr> \(NoCR\))?(?: R(?<rel>\d+))?$') {
                    # Copy the groups first: the next -match overwrites $Matches.
                    $gBase = [string]$Matches['base']; $gRel = [string]$Matches['rel']; $gNoCr = [string]$Matches['nocr']
                    if ($gBase -match '(CA G\d+|G\d+ CA)$') {
                        $rel = if ($gRel) { [int]$gRel } else { 1 }
                        $isOther = ($rel -ne $curRel -or ($gNoCr -ne '') -ne $curNoCr)
                    }
                }
            }
            if ($isOther) { [void]$r.Other.Add($item) } else { [void]$r.Stale.Add($item) }
        }
    }
    return $r
}

function Read-PkiStoreContents {
    # LocalMachine Root and CA: the certificates that carry this PKI's identity. $null for a store that cannot be read.
    $out = @{ Root = $null; CA = $null }
    foreach ($name in 'Root', 'CA') {
        try {
            $st = [System.Security.Cryptography.X509Certificates.X509Store]::new($name, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            try {
                $out[$name] = @($st.Certificates | Where-Object { Test-PkiCertificateIdentity -Certificate $_ } |
                    ForEach-Object { [ordered]@{ Sha1 = $_.Thumbprint; Subject = $_.Subject } })
            }
            finally { $st.Close() }
        }
        catch { Write-PkiLog "  LocalMachine\$name could not be read: $($_.Exception.Message.Split("`n")[0])" 'WARN' }
    }
    return $out
}

function Get-PkiTrustStoreReport {
    # Reads the real stores and classifies every CA certificate of $Entries.
    param([Parameter(Mandatory)]$Entries)
    Assert-PkiWindows
    $current = foreach ($e in @($Entries)) {
        $g = { param($k) if ($e -is [System.Collections.IDictionary]) { $e[$k] } else { $e.$k } }
        [ordered]@{ Id = (& $g 'id'); Name = (& $g 'commonName'); Sha1 = (& $g 'sha1'); Expected = (Get-PkiTrustStoreOf -Entry $e) }
    }
    $stores = Read-PkiStoreContents
    $readable = @{ Root = ($null -ne $stores.Root); CA = ($null -ne $stores.CA) }
    $stores = @{ Root = @($stores.Root); CA = @($stores.CA) }
    $rep = Get-PkiStorePlacement -Current @($current) -Stores $stores
    $rep['Readable'] = $readable
    $rep['Total'] = @($current).Count
    $rep['RootExpected'] = @($current | Where-Object { $_.Expected -eq 'Root' }).Count
    $rep['CaExpected'] = @($current | Where-Object { $_.Expected -eq 'CA' }).Count
    return $rep
}

function Write-PkiTrustStoreReport {
    # Prints the report; returns $true when every CA certificate is in the right store and in no other.
    param([Parameter(Mandatory)]$Report)
    $r = $Report
    $okRoot = @($r.Ok | Where-Object { $_.Store -eq 'Root' }).Count
    $okCa = @($r.Ok | Where-Object { $_.Store -eq 'CA' }).Count
    Write-PkiLog "Trusted Root Certification Authorities : $okRoot of $($r.RootExpected) roots in place (Enterprise Root, Track Roots, Quadrant Roots)" $(if ($okRoot -eq $r.RootExpected) { 'OK' } else { 'ERROR' })
    Write-PkiLog "Intermediate Certification Authorities : $okCa of $($r.CaExpected) intermediates in place (DV / OV / EV)" $(if ($okCa -eq $r.CaExpected) { 'OK' } else { 'ERROR' })
    foreach ($w in $r.WrongStore) { Write-PkiLog "  WRONG STORE : $($w.Name) is $($w.Detail)" 'ERROR' }
    foreach ($m in $r.Missing) { Write-PkiLog "  NOT INSTALLED: $($m.Name) (belongs in $($m.Expected))" 'ERROR' }
    if ($r.Stale.Count -gt 0) {
        Write-PkiLog "$($r.Stale.Count) certificate(s) with this PKI's name carry this PKI's identity (phone / e-mail) but are not a release of the current naming - leftovers of an earlier version (old 'Enterprise' / 'Inovatif' / 'PostQuantum' names) or certificates made by hand. They do no harm:" 'INFO'
        foreach ($t in $r.Stale) { Write-PkiLog "  LocalMachine\$($t.Store) : $(if ($t.CommonName) { $t.CommonName } else { $t.Subject })   [$($t.Sha1.Substring(0, 12))...]" 'INFO' }
        Write-PkiLog '  They are left alone. Remove them with  .\pki_remove.ps1 -All  (this also deletes the folder pki) or in certlm.msc.' 'INFO'
    }
    if ($r.Contains('Other') -and $r.Other.Count -gt 0) {
        Write-PkiLog "$($r.Other.Count) CA certificate(s) of OTHER releases / variants of this PKI are installed as well (normal). List and remove them: .\pki_remove.ps1 -List" 'INFO'
    }
    return ($r.WrongStore.Count -eq 0 -and $r.Missing.Count -eq 0)
}

function Install-PkiTrust {
    <#
    .SYNOPSIS
        Installs every CA certificate (Root / CA) and every default leaf PFX (My) in LocalMachine.
    .DESCRIPTION
        Each certificate is verified in the store by thumbprint afterwards. A CA certificate that
        cannot be installed stops the run with an error at the end (all the others are still
        installed). A leaf PFX that Windows cannot import is a warning: the files stay on disk.
    .PARAMETER Manifest
        Optional parsed pki-manifest.json. Defaults to the state of the current run.
    #>
    param($Manifest)
    Assert-PkiWindows
    Assert-Administrator

    $cas = if ($null -ne $Manifest) { @($Manifest.certificateAuthorities) } else { @($script:Pki.Built.Values) }
    $leaves = if ($null -ne $Manifest) { @($Manifest.leaves) } else { @($script:Pki.Leaves) }

    $failedCa = [System.Collections.Generic.List[string]]::new()
    $nNew = 0; $nPresent = 0; $nMoved = 0
    foreach ($ca in $cas) {
        $store = Get-PkiTrustStoreOf -Entry $ca
        $r = Add-PkiCertificateToStore -CertificatePath $ca.certificate -StoreName $store -Label $ca.commonName
        switch ($r.Status) { 'installed' { $nNew++ } 'present' { $nPresent++ } default { [void]$failedCa.Add("$($ca.commonName): $($r.Message)") } }
    }

    # Enterprise Root signed by a public CA: also install the public CA's intermediates (not the public
    # root, which is already trusted) so Windows can build the chain without downloading anything.
    if ($null -ne $script:Pki.ExternalRoot -and $script:Pki.ExternalRoot.Chain) {
        $k = 0
        foreach ($pem in (Get-PkiExternalChainIntermediates)) {
            $k++
            $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "pki-ext-$k-$([guid]::NewGuid().ToString('N')).pem"
            try {
                Write-Utf8NoBom -Path $tmp -Content $pem
                $r = Add-PkiCertificateToStore -CertificatePath $tmp -StoreName 'CA' -Label "public CA intermediate $k"
                if ($r.Status -eq 'failed') { Write-PkiLog "  public CA intermediate $k could not be installed (ignored): $($r.Message)" 'WARN' }
            }
            finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        }
    }

    $nLeaf = 0; $failedLeaf = [System.Collections.Generic.List[string]]::new()
    foreach ($leaf in $leaves) {
        if (-not $leaf.pfx) { continue }
        $r = Install-PkiLeafPfx -Leaf $leaf
        if ($r.Status -eq 'failed') { [void]$failedLeaf.Add("$($leaf.name): $($r.Message)") } else { $nLeaf++ }
    }

    # RECONCILE (after the leaf PFX import, which may have filed chain certificates in the Intermediate store):
    # no root may stay in Intermediate and no intermediate in Trusted Root. Copies in the other store are removed.
    foreach ($ca in $cas) {
        $store = Get-PkiTrustStoreOf -Entry $ca
        $other = if ($store -eq 'Root') { 'CA' } else { 'Root' }
        $thumb = if ($ca -is [System.Collections.IDictionary]) { [string]$ca['sha1'] } else { [string]$ca.sha1 }
        if (-not $thumb) { continue }
        if (Test-PkiCertificateInStore -Thumbprint $thumb -Store $store) {
            if (Test-PkiCertificateInStore -Thumbprint $thumb -Store $other) {
                if (Remove-PkiCertificateFromStore -Thumbprint $thumb -Store $other) { $nMoved++; Write-PkiLog "  removed the copy in $other (it belongs in $store) : $($ca.commonName)" 'OK' }
                else { Write-PkiLog "  could not remove the copy in $other : $($ca.commonName)" 'WARN' }
            }
        }
    }

    Write-PkiLog "Trust store: $($cas.Count - $failedCa.Count) of $($cas.Count) CA certificate(s) in place ($nNew installed now, $nPresent already there, $nMoved copies removed from the wrong store); $nLeaf leaf PFX file(s) in My." 'OK'
    if ($failedLeaf.Count -gt 0) {
        Write-PkiLog "$($failedLeaf.Count) leaf PFX file(s) could not be imported (the files stay in .\pki\leaf):" 'WARN'
        foreach ($f in $failedLeaf) { Write-PkiLog "  - $f" 'WARN' }
        Write-PkiLog '  ML-DSA private keys need a Windows build with post-quantum CNG support (Windows 11 24H2+ / Server 2025, updated).' 'WARN'
    }
    # Read the stores back: every root MUST be in Trusted Root, every intermediate in Intermediate, none in both.
    $placementOk = $true
    try {
        $rep = Get-PkiTrustStoreReport -Entries $cas
        $placementOk = Write-PkiTrustStoreReport -Report $rep
    }
    catch { Write-PkiLog "The stores could not be read back: $($_.Exception.Message.Split("`n")[0])" 'WARN' }
    if (-not $placementOk -and $failedCa.Count -eq 0) {
        throw "Some CA certificates are not in the required store (see the ERROR lines above). Run  .\pki_setup.ps1 -ReinstallTrust  from an elevated PowerShell; if it still fails, send me this output."
    }
    if ($failedCa.Count -gt 0) {
        throw ("These CA certificates could not be installed in the LocalMachine stores:`n  - " + ($failedCa -join "`n  - ") +
               "`nML-DSA certificates need Windows 11 24H2 or newer / Windows Server 2025 with the 2025-2026 updates. " +
               "Windows 10 and Server 2022 cannot hold them: use the Classic quadrants (-Quadrant 1,2) there.")
    }
}

function Remove-PkiCertificatesWhere {
    # Removes the matching certificates. Anything already gone is simply ignored:
    # a missing store, a certificate that is not there, or one that cannot be
    # removed produces at most a note, and the process continues.
    param([scriptblock]$Predicate, [string[]]$Stores = @('Root', 'CA', 'My'))
    Assert-PkiWindows
    Assert-Administrator
    $removed = 0
    foreach ($name in $Stores) {
        $store = Open-PkiStore -Name $name
        if ($null -eq $store) { continue }
        try {
            $hits = @()
            try { $hits = @($store.Certificates | Where-Object { & $Predicate $_ }) }
            catch { Write-PkiLog "  could not read LocalMachine\$name ($($_.Exception.Message.Split("`n")[0])); skipped." 'WARN' }
            foreach ($cert in $hits) {
                try {
                    $store.Remove($cert)
                    $removed++
                    Write-PkiLog "  removed from $name : $(Get-PkiCertDisplayName -Certificate $cert)   [$($cert.Thumbprint.Substring(0, 12))...]" 'OK'
                }
                catch { Write-PkiLog "  already gone or not removable from $name, ignored: $($cert.Subject) ($($_.Exception.Message.Split("`n")[0]))" 'INFO' }
            }
        }
        finally { $store.Close() }
    }
    return $removed
}

function Get-PkiFolderThumbprints {
    # SHA-1 thumbprints of every PEM certificate file below the PKI folder.
    # Works for ANY layout (also the old single-root layout), so a leftover PKI
    # from an earlier version can still be removed from Windows.
    param([Parameter(Mandatory)][string]$Folder)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return $set }
    foreach ($f in (Get-ChildItem -LiteralPath $Folder -Recurse -File -Include '*.crt', '*.pem', '*.cer' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'external-chain*' -and $_.Name -notlike '*-chain.pem' })) {   # never the public CA's certificates
        try {
            $der = ConvertFrom-PkiPemToDer -Path $f.FullName
            [void]$set.Add([BitConverter]::ToString([System.Security.Cryptography.SHA1]::HashData($der)).Replace('-', ''))
        }
        catch { }   # not a PEM certificate (private key, CRL, chain with no cert ...)
    }
    return $set
}

function Get-PkiCaNameInfo {
    # Release and variant of a CA certificate of this PKI, read from its common name:
    #   "... Root CA G1"                       -> release 1, normal
    #   "... DV RSA-4096 G1 CA (NoCR) R2"      -> release 2, NoCR
    # $null when the certificate is not one of our CAs (a leaf, another company's CA).
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate, [string]$Prefix)
    $cn = $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ([string]::IsNullOrWhiteSpace($cn)) { return $null }
    $prefix = 'Agantra'
    if ($null -ne (Get-Variable -Name Pki -Scope Script -ErrorAction SilentlyContinue) -and $script:Pki.Contains('Naming') -and $script:Pki.Naming) { $prefix = [string]$script:Pki.Naming.Prefix }
    if (-not [string]::IsNullOrWhiteSpace($Prefix)) { $prefix = $Prefix }     # a given profile prefix wins (5.0.0: one prefix per company)
    if (-not $cn.StartsWith("$prefix ", [StringComparison]::OrdinalIgnoreCase)) { return $null }     # prefix + space: 'Tecooli' never matches 'Tecooli002 Root CA'
    if ($cn.StartsWith("$prefix Inovatif", [StringComparison]::OrdinalIgnoreCase)) { return $null }   # names of the generation before 4.9.5: never a current release
    if ($cn -notmatch '^(?<base>.+?)(?<nocr> \(NoCR\))?(?: R(?<rel>\d+))?$') { return $null }
    $gBase = [string]$Matches['base']; $gRel = [string]$Matches['rel']; $gNoCr = [string]$Matches['nocr']
    if ($gBase -notmatch '(CA G\d+|G\d+ CA)$') { return $null }
    $rel = if ($gRel) { [int]$gRel } else { 1 }
    return [pscustomobject]@{ Release = $rel; NoCr = ($gNoCr -ne ''); CommonName = $cn }
}

function Get-PkiCertDisplayName {
    # The common name (the subject of a leaf is long: phone, e-mail, jurisdiction ...).
    param([Parameter(Mandatory)]$Certificate)
    $cn = $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ([string]::IsNullOrWhiteSpace($cn)) { return [string]$Certificate.Subject }
    return $cn
}

function Get-PkiStoreReleases {
    # Releases / variants of this PKI that have CA certificates in LocalMachine Root or CA (read from the common names). Empty off Windows or when a store cannot be read.
    # -Profile <short>: the PKI of that company (its CA name prefix); default: the active one.
    param([string]$Profile)
    $out = [System.Collections.Generic.List[object]]::new()
    if (-not $IsWindows) { return @() }
    $pfx = ''
    if (-not [string]::IsNullOrWhiteSpace($Profile)) { try { $pfx = (Resolve-PkiProfile -Name $Profile).Prefix } catch { $pfx = '' } }
    foreach ($name in 'Root', 'CA') {
        try {
            $st = [System.Security.Cryptography.X509Certificates.X509Store]::new($name, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            try {
                foreach ($c in $st.Certificates) {
                    $i = Get-PkiCaNameInfo -Certificate $c -Prefix $pfx
                    if ($null -ne $i) { $out.Add([pscustomobject]@{ Release = $i.Release; NoCr = $i.NoCr; Store = $name }) }
                }
            }
            finally { $st.Close() }
        }
        catch { }
    }
    return @($out)
}

function Remove-PkiTrustByRelease {
    # Removes the CA certificates of ONE release / variant from Root and CA (matched by common name), whether or not its folder still exists.
    # -Release 0 with -AllReleases = every release of the variant.
    param([int]$Release = 1, [bool]$NoCr = $false, [switch]$AllReleases)
    $n = Remove-PkiCertificatesWhere -Stores @('Root', 'CA') -Predicate {
        param($c)
        $i = Get-PkiCaNameInfo -Certificate $c
        return ($null -ne $i -and $i.NoCr -eq $NoCr -and ($AllReleases -or $i.Release -eq $Release))
    }
    return $n
}

function Remove-CurrentTrust {
    # Removes the certificates of the PKI in .\pki, matched by SHA-1 thumbprint.
    $thumbs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($b in $script:Pki.Built.Values) { [void]$thumbs.Add($b.sha1) }
    foreach ($l in $script:Pki.Leaves) { [void]$thumbs.Add($l.sha1) }

    # 1. manifest of this generator (older manifests have a different shape: tolerate it)
    $manifestPath = Join-Path $script:Pki.PkiRoot 'pki-manifest.json'
    if (Test-Path -LiteralPath $manifestPath) {
        try {
            $m = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            foreach ($section in 'certificateAuthorities', 'leaves') {
                $prop = $m.PSObject.Properties[$section]
                if ($null -eq $prop -or $null -eq $prop.Value) { continue }
                foreach ($entry in @($prop.Value)) {
                    $sha = $entry.PSObject.Properties['sha1']
                    if ($null -ne $sha -and $sha.Value) { [void]$thumbs.Add([string]$sha.Value) }
                }
            }
        }
        catch { Write-PkiLog "Manifest could not be read ($($_.Exception.Message.Split("`n")[0])); using the certificate files instead." 'WARN' }
    }

    # 2. every certificate file in the folder (any layout, any generator version)
    foreach ($t in (Get-PkiFolderThumbprints -Folder $script:Pki.PkiRoot)) { [void]$thumbs.Add($t) }

    if ($thumbs.Count -eq 0) {
        Write-PkiLog 'No certificates found in the PKI folder, so there is nothing to remove by thumbprint. Use -RemoveAllTrust to remove by identity.' 'WARN'
        return
    }
    Write-PkiLog "Looking for $($thumbs.Count) certificate thumbprint(s) in LocalMachine Root, CA and My ..."
    $n = Remove-PkiCertificatesWhere -Predicate { param($c) $thumbs.Contains($c.Thumbprint) }
    # and the CAs of the same release / variant by name (the folder may have lost files, or the CAs came from another copy of this PKI)
    $rel = [int]$script:Pki.Release; $noCr = [bool]$script:Pki.NoCaRevocationInfo
    $n += Remove-PkiTrustByRelease -Release $rel -NoCr $noCr
    if ($n -eq 0) { Write-PkiLog 'None of them is installed (already removed, or never installed). Use -RemoveAllTrust to remove by name instead.' 'INFO' }
    Write-PkiLog "Removed $n certificate(s) of the PKI $(if ($noCr) { 'NoCR ' })R$rel ($($script:Pki.PkiRoot))." 'OK'
}

function Remove-AllTrust {
    # Removes the trust of EVERY PKI of the project - the default profile (agantra) AND every other company's PKI (5.0.0):
    #   1. by thumbprint: every certificate file of every folder in .\pki\ (all profiles, all releases, NoCR too)
    #   2. by identity: any certificate whose subject or issuer carries a company name / CA prefix of any profile (agantra_pki.cnf, raksaka_pki.cnf ...)
    # from LocalMachine Root, CA and My.
    $root = $script:PkiProjectRoot
    $thumbs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $folders = @(Get-PkiInstalledPkis -ScriptRoot $root)
    foreach ($p in $folders) { foreach ($t in (Get-PkiFolderThumbprints -Folder $p.Path)) { [void]$thumbs.Add($t) } }
    Write-PkiLog "Removing the trust of ALL PKIs: $($folders.Count) PKI folder(s) ($(($folders | ForEach-Object { $_.Profile + ' ' + $_.Label } | Sort-Object -Unique) -join ', ')), $($thumbs.Count) certificate file(s)." 'INFO'
    $markers = @(Get-PkiAllIdentityMarkers -ScriptRoot $root | ForEach-Object { Normalize-PkiIdentity $_ })
    $n = Remove-PkiCertificatesWhere -Predicate {
        param($c)
        if ($thumbs.Contains($c.Thumbprint)) { return $true }
        $text = (Normalize-PkiIdentity "$($c.Subject) | $($c.Issuer)")
        foreach ($m in $markers) { if ($text.Contains($m)) { return $true } }
        return $false
    }
    Write-PkiLog "Removed $n certificate(s) of all PKIs (default and other companies)." 'OK'
}

function Remove-PkiProfileTrust {
    # Removes the trust of EVERY release and variant of ONE company's PKI (-Profile <short>): by thumbprint (all its folders in .\pki\) and by CA name (its prefix).
    # Other companies' PKIs are not touched.
    param([Parameter(Mandatory)][string]$Profile)
    $root = $script:PkiProjectRoot
    $prof = Resolve-PkiProfile -ScriptRoot $root -Name $Profile
    $thumbs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $folders = @(Get-PkiInstalledPkis -ScriptRoot $root -Profile $prof.Name)
    foreach ($p in $folders) { foreach ($t in (Get-PkiFolderThumbprints -Folder $p.Path)) { [void]$thumbs.Add($t) } }
    Write-PkiLog "Removing the trust of the PKI '$($prof.Name)' ($($prof.Organization)): $($folders.Count) folder(s), $($thumbs.Count) certificate file(s), every release and variant." 'INFO'
    $pfx = $prof.Prefix
    $n = Remove-PkiCertificatesWhere -Predicate {
        param($c)
        if ($thumbs.Contains($c.Thumbprint)) { return $true }
        return ($null -ne (Get-PkiCaNameInfo -Certificate $c -Prefix $pfx))
    }
    Write-PkiLog "Removed $n certificate(s) of the PKI '$($prof.Name)'." 'OK'
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAb2+QBLPHVo4hj
# PKos8n0uqkQlwJ2t+0cT2KuDl9QE1aCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIINY
# 7F9i4cK+PDlo8cHeAPW0dnJy8il6mEj7UptDoFfBMA0GCSqGSIb3DQEBAQUABIIC
# AC2NWFzlWmSqPddfFIGOYJqHpp6igEZUe2rpffoL8GL49n7ptxYlWDhMAkuLKbPR
# 2HczspFgDYe+ujYlaho3BLi89MbW0vVT5UomV5dJySWaX5i1qQeP3NcYsHHH3NFU
# 4p2FO9yDmmFwGnclYYpbTsFSBFho3/CD4dZcYisrzvR8PIlGsdoX2plXq2baJu/e
# Lj9jr8U/7mvEc55d3AsyXBF/PxnaS4OmtrOIHj7iobzyJo8dpWy6shapygPFiwd6
# jmMmhlbc3NL70/bWeB0SAvniVEGPBxcEo4N5PtggekQo50X4xs0ZNbKrLglJ5FP/
# oYpgiHFzOD6a/4Wz4v1Ij3TlMV//lTyugcoGWgmYCsbqdk1bwxXUSklJEvXo0qGa
# u7Ss5PYa6QQj+lDOXyc477G1DMHrHYVc73BAfxslfJGSMzrl6wz5X5w5r5XWCGsy
# QwIdKtZONJJpmI8moDaqO73Nb+jNUD8PuPd2FOaDedPoWx2omlzZYrNJwKVOBu5p
# Z5y93nXfnp4tONf3NpKNW4vOw/yV9JoM5AdqIhISnvgwr/HLDDUK53KCZ3rAE8tu
# mw2GlP+86XiFFPJmYGd8c4DPMBOaijB/qNmjnLfSUxgO0J6NtHF3hbRLnVhewBRg
# gOnUBPWvYMxFeWM3/NNCBXoqA7wUeG81FFQ1pnic4bssoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM0MVowLwYJKoZIhvcNAQkEMSIEILdauTXd27mR
# AX1jBAIKH6dWnp+HXGPtJjGzaUXmBAHwMA0GCSqGSIb3DQEBAQUABIICAKO3AjmL
# FfHgPcHYSYuzlK8qcd5CfUGRn4UnNnA/cJ/Dn4/amSq9Rym0j5kDLw+ahGwp3vf5
# 8NwyTGr0OyAqGpjYL+8ePKiKDAh360xiCdv6yuIwzO2BOIM2fjGw5REm8Wsqf1zi
# EdPhYkV5E1C2iiDO9burSxQ4cZg7FkC2yUpAItkeXzUTR3wPbSWIzro/XuCIm37s
# HUON7JW+hVVDwIuBsc36GtyOKs/PhE/M98mmk605rfP+amRDBtPuSHXqGd0i/lqz
# azIICtbRegPb91aHybZLnoMD6WuwVDEk9Dy/6gYzUMbcFdOtEKtVSjuhQgCyKyqL
# qKUcw6XEUzwyjCsp/MZwDX0voNzSIY0j67q8lbkoOMVpTbug5pG4KoAA+Fl/ZcWz
# XTiyTYtTXwaILtDNI/3GiZJ3+dgwc219rxBa7jayez+IYW9HMTZRXrenAnu3MZHK
# fiLK63PQPbKI8E9Bk6zWjKRRYvphI4kGQte0KLaQzua2j7PgcKyGdqPKTbiRAsTO
# HmqmYXtMoUe1pfUtLfL+qJLZRnMwWnc7C9KbIs/dD53RrDkKW9xgfQ3Qmf+5L1wE
# YXbMTbViSSJLwdpw0f8+dk3fSi6jZN9yAmb0zcJI36PUxpnSdjS+TlYZGPk83AT8
# qr5YImQqQG7ET1WRsgAX7yyBQhaFOf/3CDg4
# SIG # End signature block
