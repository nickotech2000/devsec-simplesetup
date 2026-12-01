# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 11_Preflight.ps1
#
#   .\pki_setup.ps1 -Check    Preflight: is this machine ready to generate the PKI?
#                             Tests PowerShell, OS, OpenSSL 4.x, the providers, the FIPS
#                             module (when quadrant 2 or 4 is selected), blocked scripts,
#                             rights, the output folder - and runs a real mini CA with
#                             the exact OpenSSL options the generator uses. Nothing is
#                             written to the PKI folder.
#
#   .\pki_setup.ps1 -Verify   Re-validates an EXISTING PKI folder against pki-manifest.json
#                             (keys, digests, pathlen, policies, chains, PFX) and, on
#                             Windows, shows what is installed in the certificate stores.
#                             It changes nothing.
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PkiChecks = [System.Collections.Generic.List[object]]::new()

function Add-PkiCheck {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')][string]$Status,
        [string]$Detail = ''
    )
    [void]$script:PkiChecks.Add([ordered]@{ Name = $Name; Status = $Status; Detail = $Detail })
    $color = switch ($Status) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } 'FAIL' { 'Red' } default { 'Gray' } }
    Write-Host ('[{0}] {1,-34} {2}' -f $Status, $Name, $Detail) -ForegroundColor $color
}

function Write-PkiCheckSummary {
    param([string]$ReadyText = 'READY: this machine can generate the PKI.', [string]$NotReadyText = 'NOT READY: fix the FAIL lines above and run -Check again.')
    $fail = @($script:PkiChecks | Where-Object { $_.Status -eq 'FAIL' }).Count
    $warn = @($script:PkiChecks | Where-Object { $_.Status -eq 'WARN' }).Count
    Write-Host ''
    if ($fail -eq 0) { Write-Host "$ReadyText  ($warn warning(s))" -ForegroundColor Green }
    else { Write-Host "$NotReadyText  ($fail failure(s), $warn warning(s))" -ForegroundColor Red }
    return ($fail -eq 0)
}

# ------------------------------------------------------------
# A real mini CA with the options the generator uses
# ------------------------------------------------------------
function Invoke-PkiSelfTest {
    param([Parameter(Mandatory)][string]$Dir)

    Ensure-PkiDirectory -Path $Dir
    $d = ConvertTo-PkiConfPath $Dir
    $L = [System.Collections.Generic.List[string]]::new()
    foreach ($h in (Get-PkiProviderConfigHeader -Fips $false)) { [void]$L.Add($h) }
    foreach ($line in @(
        '[ ca ]', 'default_ca = CA_default', '',
        '[ CA_default ]',
        "dir = $d", 'database = $dir/index.txt', 'new_certs_dir = $dir', 'certificate = $dir/ca.crt',
        'private_key = $dir/ca.key', 'serial = $dir/serial', 'crlnumber = $dir/crlnumber',
        'default_md = sha512', 'default_days = 1', 'default_crl_days = 1', 'policy = pol',
        'unique_subject = no', 'copy_extensions = none', 'preserve = yes', 'utf8 = yes', 'string_mask = utf8only', '',
        '[ pol ]', 'commonName = supplied', '',
        '[ req ]', 'prompt = no', 'utf8 = yes', 'string_mask = utf8only', 'distinguished_name = dn', '',
        '[ dn ]', 'CN = Preflight Root CA', '',
        '[ ext_ca ]', 'basicConstraints = critical,CA:true,pathlen:0', 'keyUsage = critical,keyCertSign,cRLSign',
        'subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid:always',
        "certificatePolicies = $($script:PkiPolicyOid.EV)", '',
        '[ ext_leaf ]', 'basicConstraints = critical,CA:false', 'keyUsage = critical,digitalSignature',
        'extendedKeyUsage = serverAuth,clientAuth', 'subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid,issuer',
        'subjectAltName = DNS:preflight.local', "certificatePolicies = $($script:PkiPolicyOid.EV)", ''
    )) { [void]$L.Add($line) }
    $cnf = Join-Path $Dir 'st.cnf'
    Write-Utf8NoBom -Path $cnf -Content (($L -join "`n") + "`n")
    Write-Utf8NoBom -Path (Join-Path $Dir 'index.txt') -Content ''
    Write-Utf8NoBom -Path (Join-Path $Dir 'index.txt.attr') -Content "unique_subject = no`n"
    Write-Utf8NoBom -Path (Join-Path $Dir 'serial') -Content ((New-PkiRandomSerialHex) + "`n")
    Write-Utf8NoBom -Path (Join-Path $Dir 'crlnumber') -Content "01`n"

    $prov = Get-PkiProviderArgs -Fips $false
    $p = { param($n) Join-Path $Dir $n }
    $steps = [ordered]@{
        'RSA 2048 key (genpkey)'            = @('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', (& $p 'ca.key'))
        'ECDSA P-521 key (root curve)'      = @('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-521', '-pkeyopt', 'ec_param_enc:named_curve', '-out', (& $p 'p521.key'))
        'Self-signed root, SHA-512'         = @('req', '-x509', '-new', '-key', (& $p 'ca.key'), '-config', $cnf, '-extensions', 'ext_ca', '-days', '2', '-set_serial', '0x1234567890ABCDEF', '-sha512', '-out', (& $p 'ca.crt'))
        'ECDSA P-256 key (leaf)'            = @('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-pkeyopt', 'ec_param_enc:named_curve', '-out', (& $p 'leaf.key'))
        'CSR (req -new)'                    = @('req', '-new', '-key', (& $p 'leaf.key'), '-config', $cnf, '-subj', '/CN=preflight.local', '-sha256', '-out', (& $p 'leaf.csr'))
        'CA issues a certificate (ca)'      = @('ca', '-batch', '-notext', '-utf8', '-preserveDN', '-config', $cnf, '-in', (& $p 'leaf.csr'), '-out', (& $p 'leaf.crt'), '-extfile', $cnf, '-extensions', 'ext_leaf', '-days', '1', '-md', 'sha512')
        'Chain verifies (-x509_strict)'     = @('verify', '-x509_strict', '-purpose', 'sslserver', '-CAfile', (& $p 'ca.crt'))
        'PFX export'                        = @('pkcs12', '-export', '-inkey', (& $p 'leaf.key'), '-in', (& $p 'leaf.crt'), '-out', (& $p 'leaf.pfx'), '-passout', 'env:PKI_PFX_PASSWORD')
        'CRL (ca -gencrl)'                  = @('ca', '-gencrl', '-config', $cnf, '-out', (& $p 'ca.crl.pem'), '-md', 'sha512')
    }
    foreach ($name in $steps.Keys) {
        $args = @($steps[$name])
        if ($name -like 'Chain verifies*') { $args += $prov; $args += (& $p 'leaf.crt') }
        else { $args += $prov }
        try { [void](Invoke-OpenSSL -Arguments $args -ConfigPath $cnf) }
        catch { return [ordered]@{ Ok = $false; Step = $name; Error = ($_.Exception.Message -split "`n" | Select-Object -First 3) -join ' | ' } }
    }
    return [ordered]@{ Ok = $true; Step = ''; Error = '' }
}

# ------------------------------------------------------------
# ML-DSA self-test (only when quadrant 3 or 4 is selected)
# ------------------------------------------------------------
function Invoke-PkiPqcSelfTest {
    param([Parameter(Mandatory)][string]$Dir, [bool]$Fips = $false)
    Ensure-PkiDirectory -Path $Dir
    $L = [System.Collections.Generic.List[string]]::new()
    foreach ($h in (Get-PkiProviderConfigHeader -Fips $Fips)) { [void]$L.Add($h) }
    foreach ($line in @('[ req ]', 'prompt = no', 'utf8 = yes', 'distinguished_name = dn', '', '[ dn ]', 'CN = PQ Preflight', '', '[ ext ]', 'basicConstraints = critical,CA:false', 'keyUsage = critical,digitalSignature', '', '[ ext_ca ]', 'basicConstraints = critical,CA:true', 'keyUsage = critical,keyCertSign,cRLSign', 'subjectKeyIdentifier = hash', '')) { [void]$L.Add($line) }
    $cnf = Join-Path $Dir 'pq.cnf'
    Write-Utf8NoBom -Path $cnf -Content (($L -join "`n") + "`n")
    $prov = Get-PkiProviderArgs -Fips $Fips
    $p = { param($n) Join-Path $Dir $n }
    $rootAlg = $script:PkiRootPqc
    $leafAlg = $script:Pki.PqcLeafAlgorithm
    $steps = [ordered]@{
        "$rootAlg key (CA)"            = @('genpkey', '-algorithm', $rootAlg, '-out', (& $p 'pq-ca.key'))
        'ML-DSA self-signed root'      = @('req', '-x509', '-new', '-key', (& $p 'pq-ca.key'), '-config', $cnf, '-subj', '/CN=PQ Preflight Root', '-extensions', 'ext_ca', '-days', '2', '-set_serial', '0x1234567890ABCDEF', '-out', (& $p 'pq-ca.crt'))
        "$leafAlg key (leaf)"          = @('genpkey', '-algorithm', $leafAlg, '-out', (& $p 'pq-leaf.key'))
        'ML-DSA CSR'                   = @('req', '-new', '-key', (& $p 'pq-leaf.key'), '-config', $cnf, '-subj', '/CN=pq-preflight.local', '-out', (& $p 'pq-leaf.csr'))
        'ML-DSA signs a certificate'   = @('x509', '-req', '-in', (& $p 'pq-leaf.csr'), '-CA', (& $p 'pq-ca.crt'), '-CAkey', (& $p 'pq-ca.key'), '-set_serial', '0x1234', '-days', '1', '-extfile', $cnf, '-extensions', 'ext', '-out', (& $p 'pq-leaf.crt'))
        'ML-DSA chain verifies'        = @('verify', '-CAfile', (& $p 'pq-ca.crt'))
    }
    foreach ($name in $steps.Keys) {
        $a = @($steps[$name]) + $prov
        if ($name -like '*verifies') { $a += (& $p 'pq-leaf.crt') }
        try { [void](Invoke-OpenSSL -Arguments $a -ConfigPath $cnf) }
        catch { return [ordered]@{ Ok = $false; Step = $name; Error = ($_.Exception.Message -split "`n" | Select-Object -First 3) -join ' | ' } }
    }
    return [ordered]@{ Ok = $true; Step = ''; Error = '' }
}

# ------------------------------------------------------------
# -Check
# ------------------------------------------------------------
function Invoke-PkiPreflight {
    $c = $script:Pki
    $script:PkiChecks.Clear()
    Write-Host ''
    Write-Host 'PREFLIGHT  (nothing is written to the PKI folder)' -ForegroundColor Cyan

    # PowerShell
    $psv = $PSVersionTable.PSVersion
    if ($psv.Major -ge 7) { Add-PkiCheck 'PowerShell' 'PASS' "$psv ($($PSVersionTable.PSEdition))" }
    else { Add-PkiCheck 'PowerShell' 'FAIL' "${psv}: PowerShell 7 or newer is required" }

    # Operating system
    $os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    if ($IsWindows) {
        if ($c.ClassicOnly) { Add-PkiCheck 'Operating system' 'WARN' "${os} (build $($c.WindowsBuild)): Windows Server 2022: CLASSIC track only (quadrants 1, 2); no Quantum / ML-DSA" }
        else { Add-PkiCheck 'Operating system' 'PASS' "${os} (build $($c.WindowsBuild)): ML-DSA certificates can be stored; hybrid ML-KEM in Schannel" }
    }
    else { Add-PkiCheck 'Operating system' 'INFO' "${os}: generation works; certificate stores are Windows only (see the manual, section 7)" }

    # Configuration
    Add-PkiCheck 'Configuration file' 'PASS' $c.ConfigPath
    Add-PkiCheck 'Quadrants' 'INFO' ("$($c.Quadrants -join ', ')   (1 Classic Non-FIPS, 2 Classic FIPS, 3 Quantum Non-FIPS, 4 Quantum FIPS)")
    Add-PkiCheck 'Policy OIDs' 'PASS' "EV $($script:PkiPolicyOid.EV) | OV $($script:PkiPolicyOid.OV) | DV $($script:PkiPolicyOid.DV)"
    if ([string]::IsNullOrWhiteSpace($c.IanaPen)) { Add-PkiCheck 'IANA PEN' 'INFO' 'not set yet (fine): add IanaPen to agantra_pki.cnf or use -IanaPen later' }
    else { Add-PkiCheck 'IANA PEN' 'PASS' "$($c.IanaPen) -> company policy 1.3.6.1.4.1.$($c.IanaPen).$($c.PenArc) (+ .1 EV, .2 OV, .3 DV)" }
    Add-PkiCheck 'Leaf validity' 'INFO' "EV $($c.LeafDays) days | OV $($c.OvLeafYears) years | DV $($c.DvLeafYears) years"
    if ($c.CustomPolicies.Count -gt 0) { Add-PkiCheck 'Custom policies' 'INFO' (($c.CustomPolicies | ForEach-Object { "$($_.Label)=$($_.Oid)" }) -join ', ') }

    # Rights
    $needsAdmin = $c.InstallTrust -or $c.RemoveTrust -or $c.RemoveAllTrust -or $c.Clean
    $isAdmin = Test-IsAdministrator
    if ($IsWindows) {
        if ($needsAdmin -and -not $isAdmin) { Add-PkiCheck 'Administrator' 'FAIL' 'a trust option is requested but PowerShell is not elevated' }
        elseif ($isAdmin) { Add-PkiCheck 'Administrator' 'PASS' 'elevated (needed only for -InstallTrust, -RemoveTrust, -RemoveAllTrust, -Clean)' }
        else { Add-PkiCheck 'Administrator' 'INFO' 'not elevated: fine for generation; start an elevated PowerShell for -InstallTrust' }
    }

    # Blocked scripts
    if ($IsWindows) {
        $blocked = 0
        foreach ($f in (Get-ChildItem -LiteralPath $c.ScriptRoot -Recurse -File -ErrorAction SilentlyContinue)) {
            if ($null -ne (Get-Item -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)) { $blocked++ }
        }
        if ($blocked -gt 0) { Add-PkiCheck 'Blocked files' 'WARN' "$blocked file(s) carry the Internet mark: run .\pki_setup.ps1 -Unblock" }
        else { Add-PkiCheck 'Blocked files' 'PASS' 'no blocked files' }
    }

    # Output folder
    $root = $c.PkiRoot
    if (Test-Path -LiteralPath (Join-Path $root 'root' 'root.crt')) { Add-PkiCheck 'Output folder' 'WARN' "a PKI already exists in ${root}: generation needs -Clean (or use -Verify)" }
    else { Add-PkiCheck 'Output folder' 'PASS' "$root is free" }
    # Write access: the nearest EXISTING parent of the output folder must be writable
    $parent = Split-Path -Parent $root
    while (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent -PathType Container)) { $parent = Split-Path -Parent $parent }
    try {
        if ([string]::IsNullOrWhiteSpace($parent)) { throw 'no existing parent folder' }
        $probe = Join-Path $parent ".pki-write-test-$([guid]::NewGuid().ToString('N'))"
        Write-Utf8NoBom -Path $probe -Content 'x'; Remove-Item -LiteralPath $probe -Force
        Add-PkiCheck 'Write access' 'PASS' $parent
    }
    catch { Add-PkiCheck 'Write access' 'FAIL' "cannot write below ${parent}: $($_.Exception.Message.Split("`n")[0])" }

    # OpenSSL
    $openSslOk = $false
    try {
        Initialize-OpenSSL
        Add-PkiCheck 'OpenSSL 4.x' 'PASS' "$($c.OpenSslVersion)  [$($c.OpenSslExe)]"
        $openSslOk = $true
    }
    catch {
        $lines = @($_.Exception.Message -split "`r?`n")
        Add-PkiCheck 'OpenSSL 4.x' 'FAIL' $lines[0]
        foreach ($l in ($lines | Select-Object -Skip 1)) { Write-Host ('      ' + $l) -ForegroundColor Yellow }
    }

    if ($openSslOk) {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "agantra-pki-check-$([guid]::NewGuid().ToString('N'))"
        $realRoot = $c.PkiRoot
        try {
            Ensure-PkiDirectory -Path $tmp
            $c.PkiRoot = $tmp                    # keep every test file out of the real PKI folder
            Add-PkiCheck 'Default provider' 'PASS' 'native provider "default" loads (no ENGINE API, no oqsprovider)'

            $st = Invoke-PkiSelfTest -Dir (Join-Path $tmp 'selftest')
            if ($st.Ok) { Add-PkiCheck 'OpenSSL self-test' 'PASS' 'mini CA: RSA/ECDSA P-521 keys, SHA-512 root, ca, CRL, PFX, strict chain verify' }
            else { Add-PkiCheck 'OpenSSL self-test' 'FAIL' "step '$($st.Step)' failed: $($st.Error)" }

            $needFips = @($c.Quadrants | Where-Object { $_ -in 2, 4 }).Count -gt 0
            if ($needFips) {
                try {
                    Initialize-PkiProviderConfigs
                    Add-PkiCheck 'FIPS provider' 'PASS' "loads with $($c.FipsConfigResolved)"
                }
                catch { Add-PkiCheck 'FIPS provider' 'FAIL' (($_.Exception.Message -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' ') }
            }
            else { Add-PkiCheck 'FIPS provider' 'INFO' 'not needed (quadrants 2 and 4 not selected)' }
            foreach ($mode in @(@{ Q = 3; Fips = $false; Name = 'ML-DSA (quadrant 3, Quantum non-FIPS)' }, @{ Q = 4; Fips = $true; Name = 'ML-DSA (quadrant 4, Quantum FIPS)' })) {
                if ($c.Quadrants -notcontains $mode.Q) { continue }
                if ($mode.Fips -and -not (Test-Path -LiteralPath (Get-PkiProviderConfigPath -Fips $true))) { Add-PkiCheck $mode.Name 'FAIL' 'the FIPS provider is not available, see above'; continue }
                $pq = Invoke-PkiPqcSelfTest -Dir (Join-Path $tmp "pqtest-q$($mode.Q)") -Fips $mode.Fips
                if ($pq.Ok) { Add-PkiCheck $mode.Name 'PASS' "$(Get-PkiPqcDisplayName $script:PkiRootPqc) CA + $(Get-PkiPqcDisplayName $c.PqcLeafAlgorithm) leaf: key, CSR, signature, chain verify" }
                elseif ($c.PqcFallback) { Add-PkiCheck $mode.Name 'WARN' "step '$($pq.Step)' failed: with -PqcFallback this quadrant would use RSA-$($c.FallbackRsaBits) (NOT quantum-safe). $($pq.Error)" }
                else { Add-PkiCheck $mode.Name 'FAIL' "step '$($pq.Step)' failed: this OpenSSL cannot do ML-DSA here. $($pq.Error)" }
            }
            if (@($c.Quadrants | Where-Object { $_ -in 3, 4 }).Count -eq 0) { Add-PkiCheck 'ML-DSA (Quantum quadrants)' 'INFO' 'not needed (quadrants 3 and 4 not selected)' }
        }
        finally {
            $c.PkiRoot = $realRoot
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $ready = Write-PkiCheckSummary
    if (-not $ready) { $global:LASTEXITCODE = 1 }
}

# ------------------------------------------------------------
# -Verify
# ------------------------------------------------------------
function Get-PkiStoreStatus {
    # Windows: is each certificate of the manifest in the right LocalMachine store?
    param([Parameter(Mandatory)][string]$Thumbprint, [Parameter(Mandatory)][string]$Store)
    try {
        $s = [System.Security.Cryptography.X509Certificates.X509Store]::new($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
        try { return ($s.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false).Count -gt 0) }
        finally { $s.Close() }
    }
    catch { return $false }
}

# ------------------------------------------------------------
# Windows: does CryptoAPI accept the chain of a leaf? (needs the CA certificates installed)
# ------------------------------------------------------------
function Test-PkiWindowsChain {
    param([Parameter(Mandatory)]$Leaf)
    try {
        $der = [byte[]](ConvertFrom-PkiPemToDer -Path $Leaf['certificate'])
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der)
    }
    catch { return @{ Status = 'WARN'; Detail = "this Windows cannot read the certificate: $($_.Exception.Message.Split("`n")[0])" } }
    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck   # CRL / OCSP URLs are yours to publish
    [void]$chain.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))      # serverAuth
    try { $ok = $chain.Build($cert) }
    catch { return @{ Status = 'WARN'; Detail = "chain build failed: $($_.Exception.Message.Split("`n")[0])" } }
    if ($ok) { return @{ Status = 'PASS'; Detail = "Windows builds and trusts the chain ($($chain.ChainElements.Count) certificates, $($Leaf['keyAlgorithm']))" } }
    $st = (@($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) | Select-Object -Unique) -join ', '
    return @{ Status = 'WARN'; Detail = "Windows does not accept the chain yet: $st. Install the CA certificates first (-InstallTrust); ML-DSA chains need Windows 11 24H2+ / Server 2025." }
}

function Invoke-PkiVerify {
    $c = $script:Pki
    $script:PkiChecks.Clear()
    Initialize-OpenSSL
    $m = Import-PkiExisting
    Write-Host ''
    Write-Host "VERIFY  $($c.PkiRoot)   (generator $($m['generator']))" -ForegroundColor Cyan

    try { Test-AllPkiArtifacts -NoManifest }
    catch {
        $why = (($_.Exception.Message -split "`n" | Select-Object -First 2) -join ' ')
        Add-PkiCheck 'PKI validation' 'FAIL' $why
        [void](Write-PkiCheckSummary -ReadyText 'PKI is valid.' -NotReadyText 'PKI is NOT valid.')
        $global:LASTEXITCODE = 1
        return
    }
    Add-PkiCheck 'PKI validation' 'PASS' "$($c.Built.Count) CA certificate(s) and $($c.Leaves.Count) leaf certificate(s) are valid"

    if ($IsWindows) {
        try {
            $rep = Get-PkiTrustStoreReport -Entries @($c.Built.Values)
            $ok = Write-PkiTrustStoreReport -Report $rep
            if ($rep.WrongStore.Count -gt 0) {
                Add-PkiCheck 'Windows certificate stores' 'FAIL' "$($rep.WrongStore.Count) CA certificate(s) in the wrong store (roots must be in Trusted Root, intermediates in Intermediate): run .\\pki_setup.ps1 -ReinstallTrust (elevated)"
            }
            elseif ($rep.Missing.Count -gt 0) {
                Add-PkiCheck 'Windows certificate stores' 'WARN' "$($rep.Missing.Count) CA certificate(s) not installed on this machine: run .\\pki_setup.ps1 -ReinstallTrust (elevated)"
            }
            else { Add-PkiCheck 'Windows certificate stores' 'PASS' "$($rep.RootExpected) roots in Trusted Root, $($rep.CaExpected) intermediates in Intermediate, none in the wrong store" }
            if ($rep.Stale.Count -gt 0) { Add-PkiCheck 'Older generations in the stores' 'WARN' "$($rep.Stale.Count) certificate(s) with this PKI's name are not part of the PKI in .\\pki (see above)" }
        }
        catch { Add-PkiCheck 'Windows certificate stores' 'WARN' "could not read the stores: $($_.Exception.Message.Split("`n")[0])" }
    }
    if ($IsWindows) {
        foreach ($l in $c.Leaves) {
            $r = Test-PkiWindowsChain -Leaf $l
            Add-PkiCheck "Windows chain: $($l['name'])" $r.Status $r.Detail
        }
    }
    [void](Write-PkiCheckSummary -ReadyText 'PKI is valid.' -NotReadyText 'PKI is NOT valid.')
}


# ------------------------------------------------------------
# Generation gate: before ANY key is made, prove that this OpenSSL can do what the selected quadrants need
# ------------------------------------------------------------
function Assert-PkiGenerationCapabilities {
    $c = $script:Pki
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "agantra-pki-cap-$([guid]::NewGuid().ToString('N'))"
    try {
        foreach ($mode in @(@{ Q = 3; Fips = $false; Name = 'Quadrant 3 (Quantum, non-FIPS)' }, @{ Q = 4; Fips = $true; Name = 'Quadrant 4 (Quantum, FIPS)' })) {
            if ($c.Quadrants -notcontains $mode.Q) { continue }
            $pq = Invoke-PkiPqcSelfTest -Dir (Join-Path $tmp "q$($mode.Q)") -Fips $mode.Fips
            if ($pq.Ok) { Write-PkiLog "$($mode.Name): ML-DSA works in this OpenSSL ($($c.OpenSslVersion.Split([char]40)[0].Trim()))" 'OK'; continue }
            if ($c.PqcFallback) {
                Write-PkiLog "$($mode.Name): ML-DSA does NOT work here (step '$($pq.Step)'). -PqcFallback is set: RSA-$($c.FallbackRsaBits) keys will be used (NOT quantum-safe)." 'WARN'
                continue
            }
            $advice = Get-PkiOpenSslAdvice -Found @($c.OpenSslVersion.Split([char]40)[0].Trim() + '   at ' + $c.OpenSslExe)
            throw ("$($mode.Name) needs ML-DSA, but this OpenSSL cannot create or use it (step '$($pq.Step)').`n$($pq.Error)`n`n" + $advice +
                   "`n`nOr build without the Quantum quadrants:  .\pki_setup.ps1 -ClassicPKI   (or -Quadrant 1,2)" +
                   "`nOr, knowingly, use RSA keys in their place (NOT quantum-safe):  -PqcFallback")
        }
    }
    finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBxNCwXN18C2sMG
# U4+wqM9rtzs58lQBciNT4YvXJDwa66CCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIBHD
# q4G50rminh4tZ5taWI7KDG2ZWJIHThRVCqJSZB8IMA0GCSqGSIb3DQEBAQUABIIC
# AIHlpwaiJ/2cp9DEtjvTiBfdhfzFFgUl3Ib9Xchm1+OyYoWrEsDRwnX9Y3K1X0xn
# noacHQ/3PZCFIB/m9+liAlHUJT2bIo808hky/uLSQpiA/NwQD42MxDpqsoCiNzRH
# v1YVTrAn+Eylmn63T3gjrs+EqX7nfLeOhF9tAzmhED156QUqn1mEKHyAyhVJS6bU
# gWtMnoPWpib/cqCUhESD2DRHOfoIXU1+JXC/2O8e5xNvwjIsvGcRn9KLOo70CDao
# n/ze5oyijkd7zneW6hK9uMCKfqttIXh8sV2OzqIPvPChIRxaPFelbe454A1buh/8
# DiUgsenmiKygdWjRgIpnrZdttbYn0CcDve48t5uXjwJ0ylOFiaHE/bn3e4h8lYHp
# nWvTWKimXDtUckzz0Qr5tnhEPIcK5L8VoawS0jXGU91MHyxFYkPPBfUqbOKC5veC
# XCchAcHUv1w+inV7ZCEP0AihaoN3juKrTnFaZ6dpKQR9pQQsXUYF3HgybcuwV8gE
# /XY1OE9Us3YJ4Pxz4oLV2Hr8r3BdR6ep+SK2ABBqN1PAfdZOREbszM8OtANVjrC/
# AffgfrXRDOU/FbID8u5VvQlXan/rTfA3BSzMPimG6Hz+OGlLzwfkTzpZGlDrSTNr
# VSNiGDWN4/fSBtUX5/oHYiPluIlBzMcFlAVXRjBqj5RwoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM0NVowLwYJKoZIhvcNAQkEMSIEIJKM0wPNcMfh
# m3lzNhSiJfYGitnL2bduH8BomD3WuFpWMA0GCSqGSIb3DQEBAQUABIICADYWfajM
# LG0Ph7kLm1xVPLeoiS6gNCbYC77PG28ba8NwasgmUUrIb7G+ULwJnldi17+G9hLL
# yzple6GMmXTqs+NTdIEnAibT26CDLtr76Y2YnCqhu54gDLCGk3vt5BTgm2l6w3+B
# IkXL9RexNM7P5cSS8v4wSXZUp3D4HLPyRak3t04Q1164Xdjaczrs2u1heVPFOVM1
# 1bWi86EpK01MUr2h55UmdINiCEqb72982wurcZI/93IghXayp8UJMKxNTQhlMFjH
# jSyANXbYDOhtL6KxP9jCxg73cADGG8L2yd74ldSyiqfvqT/k3FuBeimPk8ShQSNW
# 5XL2x9oFrH0M6QeqK5QQBB+jGFB83AdRXFh6b03qYsLVfC4Pyxc+FxYtoLqx0QEc
# 6WuqFpr6uPRmj4mAbfwIQo3FcE5OELutxvcKzck046fvQOdyN4PEObLlc0OOQ5aa
# rTb/f9hoDM2BTiiuQzySCStE7qL58XpwPIXnIkSfibWDaAOnmxmAKKb6SdtF5aOK
# 60NLlTVw5sGQOucENA3Ym8pFsW4vK72xSVC2rasO77S9psamHx8udK2nImQSifRl
# JPYOOg3eqiZb2pqqX/nIS/uxauwpG30PsIIsHqoZNDM7bXeGebLR7t+40glNbqsH
# khjzFPD2HOIS3ghdxC1h6UfYaPpmo89TP9MK
# SIG # End signature block
