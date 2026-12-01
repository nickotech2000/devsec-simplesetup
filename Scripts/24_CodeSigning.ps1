# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 24_CodeSigning.ps1  -  the CODE SIGNING profiles of GenerateCodeSigningCertificate.ps1 (7.5.2; formats and Visual Studio 7.6.4)
#
#   Platforms  Windows   Authenticode: exe dll sys msi msix appx cab cat ocx ps1 psm1 vbs js, Office VBA, NuGet, ClickOnce
#              Java      jarsigner: jar war ear aab
#              Android   apksigner: apk (v1 + v2 + v3 + v4 schemes) and aab (jarsigner)
#              Apple     rcodesign / codesign: Mach-O, .app, .dylib, .framework, .dmg (Application) and .pkg (Installer)
#   Level      OV or EV (default EV). EV adds businessCategory, jurisdiction and serialNumber to the subject.
#   Issuer     the intermediate of the level (default), the Quadrant Root, any CA of the catalog (-IssuerId), or a CA that
#              is on this computer: PEM files (-IssuerCert / -IssuerKey), a PFX (-IssuerPfx) or the Windows store (-IssuerThumbprint).
#   Key / hash RSA 4096 (default; 6144, 7680, 8192) or ECDSA P-384 / P-521; SHA-256 (default), SHA-384, SHA-512, SHA3-256/384/512.
#   Output     leafcerts\codesign\<company>\<platform>\  (one folder per platform; a run never overwrites: a new folder is made)
#
# Provides : Get-PkiCodeSignSettings, Get-PkiCodeSignPlatforms, Resolve-PkiCodeSignPlatformList, Get-PkiCodeSignSubject,
#            Resolve-PkiCodeSignIssuer, Get-PkiCodeSignPolicyOids, New-PkiCodeSignSpec, New-PkiCodeSignExternalCertificate,
#            Write-PkiCodeSignNotes, Add-PkiCodeSignIndex, Get-PkiCodeSignIndex, Show-PkiCodeSignIssuers,
#            Split-PkiCodeSignFormats, Get-PkiCodeSignAlias, Write-PkiCodeSignExtraFormats, Write-PkiCodeSignVisualStudio,
#            Install-PkiCodeSignVisualStudio (7.6.4: .keystore .jks .p12 .pvk .spc, Visual Studio 2026 MAUI / Xamarin)
# Requires : 00-04, 06, 13, 14 (New-PkiLeafSpec, New-PkiLeafCertificate, Test-PkiLeafResult, Write-PkiLeafFormats)
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# CA/Browser Forum Code Signing Baseline Requirements: the policy OIDs of an OV and an EV code signing certificate.
# Sign-Code.ps1 / .sh read them to tell OV from EV.
$script:PkiCodeSignCabfOid = @{ OV = '2.23.140.1.4.1'; EV = '2.23.140.1.3' }

# EKUs beyond codeSigning (1.3.6.1.5.5.7.3.3)
$script:PkiCodeSignEku = [ordered]@{
    LifetimeSigning = '1.3.6.1.4.1.311.10.3.13'      # Windows: the signature ends with the certificate (no timestamp extension of life)
    KernelMode      = '1.3.6.1.4.1.311.61.1.1'       # Windows kernel mode code signing (drivers in test mode / own policy)
    ApplePackage    = '1.2.840.113635.100.4.13'      # Apple: packageSign (the Installer certificate of a .pkg)
}

# 7.6.4: the code signing formats beyond those of GenerateLeafCertificate (PEM DER CER CERT P7B RFC7468 PFX)
#   P12       the PFX again as <name>.p12 (Apple Keychain, Xcode, MAUI docs, many tools ask for .p12)
#   KEYSTORE  <name>.keystore: a PKCS#12 key store with ONE simple alias (Java 9+, Android Studio, Visual Studio MAUI /
#             Xamarin, apksigner, jarsigner, Gradle); store and key password = -Password
#   JKS       <name>.jks: the classic Java KeyStore (keytool -importkeystore; needs a JDK on this computer)
#   PVK       <name>.pvk: the old Microsoft private key file (pvk2pfx, signcode, old build tools; RSA only)
#   SPC       <name>.spc: Software Publisher Certificate = PKCS#7 DER with the chain (pvk2pfx, signcode, old Authenticode tools)
#   VS        <name>.maui-signing.props + VISUALSTUDIO-MAUI.txt: Visual Studio 2026 / .NET MAUI / Xamarin signing settings
$script:PkiCodeSignExtraFormats = @('P12', 'KEYSTORE', 'JKS', 'PVK', 'SPC', 'VS')
$script:PkiCodeSignLeafFormats = @('PEM', 'DER', 'CER', 'CERT', 'P7B', 'RFC7468', 'PFX')

# The platforms. Token = folder and file name part. Files = what the certificate signs (shown in the notes).
$script:PkiCodeSignPlatforms = [ordered]@{
    Windows = @{ Token = 'windows'; Label = 'Windows (Authenticode)'; Tool = 'signtool (Windows), osslsigncode (Linux), Sign-Code.ps1 / .sh'
                 Files = 'exe dll sys ocx scr cpl efi drv winmd msi msp msix appx msixbundle appxbundle cab cat ps1 psm1 psd1 ps1xml vbs js wsf, Office VBA (docm xlsm ...), NuGet (nupkg), ClickOnce / VSTO manifests' }
    Java    = @{ Token = 'java'; Label = 'Java (jarsigner)'; Tool = 'jarsigner, Maven jarsigner plugin, Gradle signing, Sign-Code.ps1 / .sh'
                 Files = 'jar war ear, Java applets / Web Start, aab (Android App Bundle upload key)' }
    Android = @{ Token = 'android'; Label = 'Android (apksigner)'; Tool = 'apksigner (build-tools), Android Gradle Plugin signingConfigs, Sign-Code.ps1 / .sh'
                 Files = 'apk (signature schemes v1, v2, v3, v4), aab (upload key, jarsigner)' }
    Apple   = @{ Token = 'apple'; Label = 'Apple macOS / iOS (Application)'; Tool = 'rcodesign (Windows, Linux), codesign (macOS), Sign-Code.ps1 / .sh'
                 Files = 'Mach-O executables, .app bundles, .dylib, .framework, .bundle, .dmg' }
    AppleInstaller = @{ Token = 'apple-installer'; Label = 'Apple macOS Installer (.pkg)'; Tool = 'rcodesign (Windows, Linux), productsign (macOS), Sign-Code.ps1 / .sh'
                 Files = 'flat installer packages .pkg / .mpkg' }
}

function Get-PkiCodeSignSettings {
    # agantra_pki.cnf [ codesign ]; every value can be replaced on the command line
    $c = $script:Pki
    $g = { param($k, $d) Get-PkiIniValue -Ini $c.Ini -Section 'codesign' -Key $k -Default $d }
    $b = { param($k, $d) ([string](& $g $k $d)).Trim().ToLowerInvariant() -in 'true', 'yes', '1', 'on' }
    return [ordered]@{
        Level        = [string](& $g 'Level' 'EV')
        Platform     = @(([string](& $g 'Platform' 'Windows')) -split '[,; ]+' | Where-Object { $_ })
        KeyType      = [string](& $g 'KeyType' 'RSA')
        KeyBits      = [int](& $g 'KeyBits' '4096')
        Curve        = [string](& $g 'Curve' 'P-384')
        Hash         = [string](& $g 'Hash' 'sha256')
        DaysOV       = [int](& $g 'DaysOV' '1095')
        DaysAndroid  = [int](& $g 'DaysAndroid' '9125')
        Company      = [string](& $g 'Company' '')
        CabfPolicy   = (& $b 'CabfPolicy' 'true')
        Folder       = [string](& $g 'Folder' 'codesign')
    }
}

function Get-PkiCodeSignPlatforms { return $script:PkiCodeSignPlatforms }

function Resolve-PkiCodeSignPlatformList {
    # -Platform Windows,Java,Android,Apple,All  and -AppleType Application|Installer|Both  ->  the profile names, in order
    param([string[]]$Platform, [ValidateSet('Application', 'Installer', 'Both')][string]$AppleType = 'Application')
    $out = [System.Collections.Generic.List[string]]::new()
    $want = @($Platform | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ })
    if ($want -contains 'All') { $want = @('Windows', 'Java', 'Android', 'Apple') }
    foreach ($p in $want) {
        switch -Regex ($p) {
            '^(?i)(windows|win|authenticode|exe|dll|ps1|msi|powershell)$' { if (-not $out.Contains('Windows')) { [void]$out.Add('Windows') } }
            '^(?i)(java|jar)$'                                            { if (-not $out.Contains('Java')) { [void]$out.Add('Java') } }
            '^(?i)(android|apk|aab)$'                                     { if (-not $out.Contains('Android')) { [void]$out.Add('Android') } }
            '^(?i)(apple|macos|mac|ios|osx)$' {
                if ($AppleType -in 'Application', 'Both' -and -not $out.Contains('Apple')) { [void]$out.Add('Apple') }
                if ($AppleType -in 'Installer', 'Both' -and -not $out.Contains('AppleInstaller')) { [void]$out.Add('AppleInstaller') }
            }
            '^(?i)(appleinstaller|pkg)$' { if (-not $out.Contains('AppleInstaller')) { [void]$out.Add('AppleInstaller') } }
            default { throw "Unknown platform '$p'. Use Windows, Java, Android, Apple or All (several: -Platform Windows,Java)." }
        }
    }
    if ($out.Count -eq 0) { throw 'No platform: give -Platform Windows, Java, Android, Apple or All.' }
    return @($out)
}

function Get-PkiCodeSignSubject {
    <#
    .SYNOPSIS
        The subject of a code signing certificate.  OV: C, ST, L, O, CN (CN = O = the company).
        EV (CA/B Forum EV Code Signing): businessCategory, jurisdictionC / ST / L, serialNumber (the registration number) first, then C, ST, L, O, CN.
        Values: the command line (-Company, -Country, -State, -Locality, -Serial, -BusinessCategory, -Jurisdiction*), else [ subject_ev ] /
        [ subject_ov ] of the configuration, else EE / Tallinn.
    #>
    param([string]$Company = '', [Parameter(Mandatory)][ValidateSet('OV', 'EV')][string]$Level, [string]$OrganizationalUnit = '')
    $pairs = [System.Collections.Generic.List[object]]::new()
    $add = { param($k, $v) if (-not [string]::IsNullOrWhiteSpace($v)) { [void]$pairs.Add(@($k, (ConvertTo-PkiAscii ([string]$v).Trim()))) } }
    if ($Level -eq 'EV') {
        & $add 'businessCategory' (Get-PkiLeafSubjectValue 'BusinessCategory' 'businessCategory' 'Private Organization' 'EV')
        & $add 'jurisdictionCountryName' (Get-PkiLeafSubjectValue 'JurisdictionCountry' 'jurisdictionCountryName' (Get-PkiLeafSubjectValue 'Country' 'C' 'EE' 'EV') 'EV')
        & $add 'jurisdictionStateOrProvinceName' (Get-PkiLeafSubjectValue 'JurisdictionState' 'jurisdictionStateOrProvinceName' '' 'EV')
        & $add 'jurisdictionLocalityName' (Get-PkiLeafSubjectValue 'JurisdictionLocality' 'jurisdictionLocalityName' '' 'EV')
        $sn = Get-PkiLeafSubjectValue 'Serial' 'serialNumber' '' 'EV'
        if ([string]::IsNullOrWhiteSpace($sn)) { throw 'An EV code signing certificate needs the registration number of the company (-Serial <number>, or serialNumber in [ subject_ev ]).' }
        & $add 'serialNumber' $sn
    }
    foreach ($p in (Get-PkiCodeSigningDn -Company $Company -Level $Level)) {
        if ($p[0] -eq 'CN' -and -not [string]::IsNullOrWhiteSpace($OrganizationalUnit)) { & $add 'OU' $OrganizationalUnit }
        [void]$pairs.Add($p)
    }
    return ,$pairs
}

function Get-PkiCodeSignPolicyOids {
    # extra policies of a code signing certificate: the CA/B Forum code signing OID of the level (unless -NoCabfPolicy)
    param([Parameter(Mandatory)][ValidateSet('OV', 'EV')][string]$Level, [bool]$Cabf = $true)
    if (-not $Cabf) { return @() }
    return @($script:PkiCodeSignCabfOid[$Level])
}

function Show-PkiCodeSignIssuers {
    # -ListIssuers: the CAs of this PKI that can sign (key present), and on Windows the CA certificates with a private key in the stores
    $c = $script:Pki
    Write-Host ''
    Write-Host 'CAS OF THIS PKI   (-IssuerId <id>, or -Issuer Intermediate | QuadrantRoot)' -ForegroundColor Cyan
    Write-Host ('  {0,-14} {1,-12} {2,-6} {3,-11} {4}' -f 'ID', 'KIND', 'KEY', 'EXPIRES', 'COMMON NAME')
    foreach ($ca in $c.Catalog) {
        if ($ca.Kind -in 'root', 'track') { continue }
        if ($ca.Quadrant -notin 1, 2) { continue }
        if ($c.Quadrants -notcontains $ca.Quadrant) { continue }
        $p = Get-PkiCaPaths -Ca $ca
        if (-not (Test-Path -LiteralPath $p.Crt)) { continue }
        $b = $c.Built[$ca.Id]
        $na = if ($null -ne $b) { [string]$b['notAfter'] } else { '' }
        $cn = if ($null -ne $b) { [string]$b['commonName'] } else { '' }
        Write-Host ('  {0,-14} {1,-12} {2,-6} {3,-11} {4}' -f $ca.Id, $ca.Kind, $(if (Test-Path -LiteralPath $p.Key) { 'yes' } else { 'NO' }), $na, $cn)
    }
    Write-Host '  The Enterprise Root and the Track Roots never sign a leaf (offline anchors).' -ForegroundColor DarkGray
    if ($IsWindows) {
        Write-Host ''
        Write-Host 'CA CERTIFICATES WITH A PRIVATE KEY IN THE WINDOWS STORES   (-IssuerThumbprint <sha1> -IssuerStore ...)' -ForegroundColor Cyan
        $found = 0
        foreach ($loc in 'CurrentUser', 'LocalMachine') {
            foreach ($name in 'My', 'CA', 'Root') {
                try {
                    $st = [System.Security.Cryptography.X509Certificates.X509Store]::new($name, $loc); $st.Open('ReadOnly')
                    foreach ($x in $st.Certificates) {
                        if (-not $x.HasPrivateKey) { continue }
                        $bc = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } | Select-Object -First 1
                        if (-not $bc -or -not $bc.CertificateAuthority) { continue }
                        $found++
                        Write-Host ('  {0}\{1,-5} {2}  until {3}  {4}' -f $loc, $name, $x.Thumbprint, $x.NotAfter.ToString('yyyy-MM-dd'), $x.Subject)
                    }
                    $st.Close()
                } catch { }
            }
        }
        if ($found -eq 0) { Write-Host '  none (a CA key in the store must be exportable to be used here).' -ForegroundColor DarkGray }
    }
    Write-Host ''
    Write-Host 'A CA ON THIS COMPUTER AS FILES:   -IssuerCert ca.crt -IssuerKey ca.key [-IssuerChain chain.pem]   or   -IssuerPfx ca.pfx' -ForegroundColor Cyan
    Write-Host '  The key password comes from the variable named by -IssuerPasswordEnv (default PKI_ISSUER_PASSWORD).' -ForegroundColor DarkGray
}

function Resolve-PkiCodeSignIssuer {
    <#
    .SYNOPSIS
        Which CA signs.  Catalog = a CA of this PKI (Spec.Ca is replaced).  External = files / PFX / Windows store: a hashtable with Crt, Key,
        Chain (CA certificates above the issuer), Family and a temporary folder that the caller removes.
    #>
    param([string]$Issuer = 'Intermediate', [string]$IssuerId, [string]$IssuerCert, [string]$IssuerKey, [string]$IssuerChain, [string]$IssuerPfx,
          [string]$IssuerThumbprint, [string]$IssuerStore = 'CurrentUser\My', [string]$IssuerPasswordEnv = 'PKI_ISSUER_PASSWORD',
          [Parameter(Mandatory)][ValidateSet('OV', 'EV')][string]$Level, [Parameter(Mandatory)][int]$Quadrant)
    $c = $script:Pki
    if ($IssuerCert -or $IssuerPfx -or $IssuerThumbprint) {
        $n = @($IssuerCert, $IssuerPfx, $IssuerThumbprint | Where-Object { $_ }).Count
        if ($n -gt 1) { throw 'Give ONE external issuer: -IssuerCert/-IssuerKey, -IssuerPfx or -IssuerThumbprint.' }
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('codesign-issuer-' + [Guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($tmp)
        $crt = Join-Path $tmp 'issuer.crt'; $key = Join-Path $tmp 'issuer.key'; $chain = Join-Path $tmp 'issuer-chain.crt'
        $pw = [Environment]::GetEnvironmentVariable($IssuerPasswordEnv)
        $X = [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
        $label = ''
        if ($IssuerCert) {
            if (-not $IssuerKey) { throw '-IssuerCert needs -IssuerKey (the private key of that CA).' }
            foreach ($f in $IssuerCert, $IssuerKey) { if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Issuer file not found: $f" } }
            [void](Invoke-OpenSSL -Arguments @('x509', '-in', (Resolve-Path -LiteralPath $IssuerCert).Path, '-out', $crt))
            $kArgs = @('pkey', '-in', (Resolve-Path -LiteralPath $IssuerKey).Path, '-out', $key)
            if ($pw) { $env:PKI_CODESIGN_ISSUER_PW = $pw; $kArgs += @('-passin', 'env:PKI_CODESIGN_ISSUER_PW') } else { $kArgs += @('-passin', 'pass:') }
            try { [void](Invoke-OpenSSL -Arguments $kArgs) } finally { Remove-Item Env:PKI_CODESIGN_ISSUER_PW -ErrorAction SilentlyContinue }
            if ($IssuerChain) { Copy-Item -LiteralPath $IssuerChain -Destination $chain -Force } else { Write-Utf8NoBom -Path $chain -Content '' }
            $label = "files $IssuerCert"
        }
        else {
            $pfxPath = $null; $pfxPw = $pw
            if ($IssuerPfx) {
                if (-not (Test-Path -LiteralPath $IssuerPfx -PathType Leaf)) { throw "Issuer PFX not found: $IssuerPfx" }
                $pfxPath = (Resolve-Path -LiteralPath $IssuerPfx).Path; $label = "PFX $IssuerPfx"
            }
            else {
                if (-not $IsWindows) { throw '-IssuerThumbprint reads the Windows certificate store: Windows only. On Linux use -IssuerCert/-IssuerKey or -IssuerPfx.' }
                $parts = $IssuerStore -split '\\'
                if ($parts.Count -ne 2 -or $parts[0] -notin 'CurrentUser', 'LocalMachine') { throw "-IssuerStore must be CurrentUser\<name> or LocalMachine\<name> (got '$IssuerStore')." }
                $st = [System.Security.Cryptography.X509Certificates.X509Store]::new($parts[1], $parts[0]); $st.Open('ReadOnly')
                $hit = $st.Certificates | Where-Object { $_.Thumbprint -eq ($IssuerThumbprint -replace '\s', '').ToUpperInvariant() } | Select-Object -First 1; $st.Close()
                if (-not $hit) { throw "No certificate with thumbprint $IssuerThumbprint in $IssuerStore." }
                if (-not $hit.HasPrivateKey) { throw "The certificate $IssuerThumbprint in $IssuerStore has no private key on this computer." }
                $pfxPw = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
                try { $bytes = $hit.Export('Pfx', $pfxPw) } catch { throw "The private key of $IssuerThumbprint cannot be exported (it was imported as not exportable, or it lives on a smart card / HSM). Export it as a PFX by hand, or use the files." }
                $pfxPath = Join-Path $tmp 'store.pfx'; [System.IO.File]::WriteAllBytes($pfxPath, $bytes)
                $label = "Windows store $IssuerStore $IssuerThumbprint"
            }
            $env:PKI_CODESIGN_ISSUER_PW = [string]$pfxPw
            try {
                $base = @('pkcs12', '-in', $pfxPath, '-passin', 'env:PKI_CODESIGN_ISSUER_PW')
                $r1 = Invoke-OpenSSL -AllowFailure -Arguments ($base + @('-nokeys', '-clcerts', '-out', $crt))
                if ($r1.ExitCode -ne 0) { $base += '-legacy'; $r1 = Invoke-OpenSSL -AllowFailure -Arguments ($base + @('-nokeys', '-clcerts', '-out', $crt)) }
                if ($r1.ExitCode -ne 0) { throw "The issuer PFX cannot be opened (password in the variable ${IssuerPasswordEnv}?)." }
                [void](Invoke-OpenSSL -Arguments ($base + @('-nocerts', '-noenc', '-out', (Join-Path $tmp 'k.pem'))))
                [void](Invoke-OpenSSL -Arguments @('pkey', '-in', (Join-Path $tmp 'k.pem'), '-out', $key))
                Remove-Item -LiteralPath (Join-Path $tmp 'k.pem') -Force
                $r3 = Invoke-OpenSSL -AllowFailure -Arguments ($base + @('-nokeys', '-cacerts', '-out', $chain))
                if ($r3.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $chain)) { Write-Utf8NoBom -Path $chain -Content '' }
            }
            finally { Remove-Item Env:PKI_CODESIGN_ISSUER_PW -ErrorAction SilentlyContinue }
            if ($IssuerChain) { Copy-Item -LiteralPath $IssuerChain -Destination $chain -Force }
        }
        # strip the bag attributes: only the PEM blocks stay
        foreach ($f in $crt, $chain) {
            $t = [System.IO.File]::ReadAllText($f)
            $blocks = @([regex]::Matches($t, '-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----') | ForEach-Object { ($_.Value -replace "`r", '').Trim() })
            Write-Utf8NoBom -Path $f -Content $(if ($blocks.Count) { ($blocks -join "`n") + "`n" } else { '' })
        }
        $text = Get-PkiCertText -Path $crt
        if ($text -notmatch 'CA:TRUE') { throw "The issuer ($label) is not a CA certificate (basicConstraints CA:TRUE is missing): a leaf cannot sign another certificate." }
        if ($text -match 'X509v3 Key Usage:[^\r\n]*\r?\n\s*([^\r\n]+)' -and $Matches[1] -notmatch 'Certificate Sign') { throw "The issuer ($label) has no keyCertSign key usage." }
        if ((Get-PkiPublicKeyPem -Path $crt -Kind cert -Fips $false) -ne (Get-PkiPublicKeyPem -Path $key -Kind key -Fips $false)) { throw "The private key does not belong to the issuer certificate ($label)." }
        $fam = if ($text -match 'Public Key Algorithm:\s*id-ecPublicKey') { 'ecdsa' } elseif ($text -match 'Public Key Algorithm:\s*rsa') { 'rsa' } else { throw "The issuer key type is not RSA or ECDSA ($label): it cannot sign a code signing certificate." }
        $na = ''
        try { $x = $X::new($crt); $na = $x.NotAfter.ToUniversalTime(); $room = [int][Math]::Floor(($na - [DateTime]::UtcNow).TotalDays) - 1 } catch { $room = $null }
        $subj = ''; if ($text -match '(?m)^\s*Subject:\s*(.+)$') { $subj = $Matches[1].Trim() }
        Write-PkiLog "Issuer: EXTERNAL CA from $label  [$subj]" 'INFO'
        return [ordered]@{ Mode = 'External'; Crt = $crt; Key = $key; Chain = $chain; Family = $fam; Room = $room; Subject = $subj; Label = $label; Temp = $tmp; Ca = $null }
    }
    $id = if ($IssuerId) { $IssuerId.ToLowerInvariant() } elseif ($Issuer -eq 'QuadrantRoot') { "q$Quadrant-root" } else { "q$Quadrant-$($Level.ToLowerInvariant())" }
    $ca = Get-PkiCa -Id $id
    if ($ca.Kind -in 'root', 'track') { throw "The $($ca.Kind) CA '$id' is an offline anchor and never signs a leaf. Use the Quadrant Root (q$Quadrant-root) or an intermediate." }
    if ($ca.Quadrant -in 3, 4) { throw "The CA '$id' is a Quantum (ML-DSA) CA: code signing tools do not accept ML-DSA. Use a Classic CA (Quadrant 1 or 2)." }
    if ($null -eq $ca.Actual) { throw "The CA '$id' is not part of this PKI (built quadrants: $(($c.Quadrants | ForEach-Object { "Q$_" }) -join ', '))." }
    if (-not (Test-Path -LiteralPath (Get-PkiCaPaths -Ca $ca).Key)) { throw "The private key of the CA '$id' is not on this computer ($((Get-PkiCaPaths -Ca $ca).Key)). Choose another issuer (-ListIssuers)." }
    if ($ca.Kind -eq 'intermediate' -and $ca.Id -notmatch "-$($Level.ToLowerInvariant())$") { Write-PkiLog "The issuer $id is not the $Level intermediate: the level policy of the certificate and of its issuer differ." 'WARN' }
    if ($ca.Kind -eq 'quadrant') { Write-PkiLog "Issuer: the Quadrant Root $id signs directly (chain leaf -> Quadrant Root -> Track Root -> Enterprise Root). Usual practice is an intermediate." 'WARN' }
    return [ordered]@{ Mode = 'Catalog'; Ca = $ca; Room = (Get-PkiIssuerRemainingDays -IssuerId $ca.Id); Label = $id; Temp = $null }
}

function New-PkiCodeSignSpec {
    <#
    .SYNOPSIS
        Everything of ONE code signing certificate, decided before a file is written: the leaf spec of 14_LeafGenerator with the platform EKUs,
        the code signing subject, the CA/B Forum policy, the days and the names.
    #>
    param([Parameter(Mandatory)][string]$Platform, [Parameter(Mandatory)][hashtable]$Base, [Parameter(Mandatory)]$Issuer, [string[]]$CombinedPlatforms = @())
    $prof = $script:PkiCodeSignPlatforms[$Platform]
    $eku = [System.Collections.Generic.List[string]]::new()
    $plats = if ($CombinedPlatforms.Count -gt 0) { $CombinedPlatforms } else { @($Platform) }
    if (@($plats | Where-Object { $_ -ne 'AppleInstaller' }).Count -gt 0) { [void]$eku.Add('CodeSigning') }
    if ($plats -contains 'AppleInstaller') { [void]$eku.Add($script:PkiCodeSignEku.ApplePackage) }
    if ($plats -contains 'Windows') {
        if ($Base.LifetimeSigning) { [void]$eku.Add($script:PkiCodeSignEku.LifetimeSigning) }
        if ($Base.KernelMode) { [void]$eku.Add($script:PkiCodeSignEku.KernelMode) }
    }
    $policy = @(@($Base.Policy | Where-Object { $_ }) + @(Get-PkiCodeSignPolicyOids -Level $Base.Level -Cabf $Base.Cabf))
    $o = @{
        Level = $Base.Level; Quadrant = $Base.Quadrant; Eku = @($eku); KeyType = $Base.KeyType; KeyBits = $Base.KeyBits; Curve = $Base.Curve
        Hash = $Base.Hash; Policy = $policy; Format = $Base.Format; NoCrl = $Base.NoCrl; NoOcsp = $Base.NoOcsp
        PersonDn = $Base.Dn; NameOverride = $Base.Name
    }
    # days: Android signing keys live long (the key of an app never changes); others: the level default or -Days
    $days = [int]$Base.Days
    if ($days -le 0) {
        if ($plats -contains 'Android' -and $Base.Level -eq 'OV') { $days = [int]$Base.DaysAndroid }
        elseif ($Base.Level -eq 'OV') { $days = [int]$Base.DaysOV }
        else { $days = 397 }
    }
    $o.Days = $days
    if ($Issuer.Mode -eq 'External') { $spec = New-PkiCodeSignExternalSpec -Options $o -Issuer $Issuer }
    elseif ($Issuer.Ca.Kind -ne 'intermediate') {
        # New-PkiLeafSpec limits by the intermediate of the level; the real issuer decides
        $spec = New-PkiLeafSpec -Options $o
        $spec.Ca = $Issuer.Ca
        $room = $Issuer.Room
        if ($null -ne $room -and $spec.Days -gt $room) { [void]$spec.Notes.Add("validity limited by the issuer: $($spec.Days) -> $room days"); $spec.Days = $room }
        $spec.Md = (Resolve-PkiLeafHash -Ca $Issuer.Ca -Hash $Base.Hash).Md
    }
    else { $spec = New-PkiLeafSpec -Options $o }
    # a code signing certificate carries the CA/B Forum CODE SIGNING policy, not the TLS level policy (2.23.140.1.1 / 2.23.140.1.2.x)
    if ($Base.Cabf) { $spec.Policies = @($spec.Policies | Where-Object { $_.Oid -notin '2.23.140.1.1', '2.23.140.1.2.1', '2.23.140.1.2.2' }) }
    if ($plats -contains 'Android' -and $spec.Days -lt 9125) { [void]$spec.Notes.Add("Android: the app signing key is valid $($spec.Days) days. Google Play wants an upload / signing certificate valid after 22 October 2033; a key cannot be replaced without key rotation (APK signature scheme v3). Use -OV and a long -Days for a real app.") }
    if ($Base.Hash -match '^sha3') { [void]$spec.Notes.Add("$($Base.Hash.ToUpperInvariant()) signature: Windows before 11 24H2, Java before 17 and Android do not verify SHA-3 certificate signatures. Use sha256 / sha384 / sha512 for wide support.") }
    $tag = $spec.Tag
    $tok = if ($CombinedPlatforms.Count -gt 0) { 'multi' } else { $prof.Token }
    $spec.Stem = (ConvertTo-PkiSafeName ("{0}-codesign-{1}-{2}-{3}" -f $Base.Name, $tok, $Base.Level.ToLowerInvariant(), $tag))
    $spec.FriendlyName = "Code Signing $($prof.Label) for $($Base.Company) Sign by : $(if ($Issuer.Mode -eq 'External') { $Issuer.Subject } else { Get-PkiCaCommonName -Ca $spec.Ca })"
    $spec.CodeSign = [ordered]@{ Platform = $Platform; Platforms = @($plats); Token = $tok; Label = $(if ($CombinedPlatforms.Count -gt 0) { 'Multi-platform: ' + ($plats -join ', ') } else { $prof.Label }); Issuer = $Issuer.Label; IssuerMode = $Issuer.Mode }
    $spec.CodeSign.Company = $Base.Company
    return $spec
}

function New-PkiCodeSignExternalSpec {
    # The spec for an issuer that is NOT in the catalog: the same rules as New-PkiLeafSpec (key, hash, EKU, policies, days, formats)
    param([Parameter(Mandatory)][hashtable]$Options, [Parameter(Mandatory)]$Issuer)
    $level = [string]$Options.Level
    $eku = @($Options.Eku)
    $notes = [System.Collections.Generic.List[string]]::new()
    $key = Resolve-PkiLeafKey -Quadrant 1 -KeyType ([string]$Options.KeyType) -KeyBits ([int]$Options.KeyBits) -Curve ([string]$Options.Curve) -Eku $eku
    foreach ($n in $key.Notes) { [void]$notes.Add($n) }
    $h = [string]$Options.Hash
    if ($h) {
        $h = $h.Trim().ToLowerInvariant()
        if ($h -in $script:PkiRejectedHashes) { throw "Hash '$h' is rejected: a leaf signature needs SHA-256 or stronger." }
        if ($h -notin $script:PkiLeafHashes) { throw "Hash must be one of $($script:PkiLeafHashes -join ', ') (got '$h')." }
    }
    else { $h = if ($Issuer.Family -eq 'ecdsa') { 'sha384' } else { 'sha256' } }
    $ekuInfo = Get-PkiLeafEkuInfo -Eku $eku -Family $key.Family
    $policies = Get-PkiLeafPolicies -Level $level -PolicyText @($Options.Policy)
    $days = [int]$Options.Days
    if ($level -eq 'EV' -and $days -gt 397) { throw "An EV certificate may not be valid longer than 397 days (asked $days)." }
    if ($null -ne $Issuer.Room -and $days -gt $Issuer.Room) { [void]$notes.Add("validity limited by the issuer: $days -> $($Issuer.Room) days"); $days = $Issuer.Room }
    if ($days -lt 1) { throw 'The external issuer has expired or ends within a day.' }
    $fm = @($Options.Format) | ForEach-Object { $_.ToUpperInvariant() } | Select-Object -Unique
    if ($fm -contains 'ALL') { $fm = @('PEM', 'DER', 'CER', 'CERT', 'P7B', 'RFC7468', 'PFX') }
    return @{
        Level = $level; Quadrant = 1; Track = 'Classic'; Fips = $false; Ca = $null
        Family = $key.Family; Bits = $key.Bits; Curve = $key.Curve; PqcAlg = $null; KeyAlgorithm = $key.Algorithm; Tag = "ext-$($key.Tag)"
        Md = $h; Eku = $eku; EkuOpenSsl = $ekuInfo.Ekus; KeyUsage = $ekuInfo.KeyUsage; KeyUsageFixed = $false; ExtraExt = @($ekuInfo.Extra); ExtraConfig = @()
        San = [ordered]@{ Dns = @(); Ip = @(); Email = @(); Given = $false }; DnPairs = $Options.PersonDn; Policies = $policies; Days = $days
        Primary = [string]$Options.NameOverride; FriendlyName = ''; Folder = ''; PurposeFolder = ''; SetMode = $false; Stem = ''; OutputFolder = ''; UniqueSuffix = '_{Date}-{Time}'
        Formats = @($fm); Notes = $notes; Tokens = @{}; NoCrl = $true; NoOcsp = $true; DevSan = $false; EvSanOverride = $false; TimestampPolicyOid = ''; OutDir = $null; Extras = $true
    }
}

function New-PkiCodeSignExternalCertificate {
    <#
    .SYNOPSIS
        Issues the leaf with a CA that is NOT in the catalog (files, PFX, Windows store): openssl x509 -req with a random 128-bit serial.
        The same files as New-PkiLeafCertificate: .key .pub .pub.der .crt -chain.crt -fullchain.crt .cnf .pfx + the formats + hash files.
    #>
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)]$Issuer)
    $c = $script:Pki
    $dir = $Spec.OutDir; $stem = $Spec.Stem
    $key = Join-Path $dir "$stem.key"; $csr = Join-Path $dir "$stem.csr"; $crt = Join-Path $dir "$stem.crt"; $cnf = Join-Path $dir "$stem.cnf"
    $full = Join-Path $dir "$stem-fullchain.crt"; $chainF = Join-Path $dir "$stem-chain.crt"; $pfx = Join-Path $dir "$stem.pfx"
    Write-PkiLog "Leaf $stem  ($($Spec.Level), external issuer $($Issuer.Label))"
    foreach ($n in $Spec.Notes) { Write-PkiLog "  note       : $n" 'WARN' }
    $actual = New-PkiPrivateKey -KeyPath $key -Family $Spec.Family -Bits $Spec.Bits -Curve $Spec.Curve -Fips $false -Label $stem -PqcAlgorithm $null -FallbackBits $c.FallbackRsaBits
    [void](ConvertTo-PkiLfFile -Path $key)
    $pubPem = Join-Path $dir "$stem.pub"; $pubDer = Join-Path $dir "$stem.pub.der"
    Write-Utf8NoBom -Path $pubPem -Content (((Invoke-OpenSSL -Arguments @('pkey', '-in', $key, '-pubout')).StdOut -replace "`r", '').TrimEnd() + "`n")
    [void](Invoke-OpenSSL -Arguments @('pkey', '-in', $key, '-pubout', '-outform', 'DER', '-out', $pubDer))
    $L = [System.Collections.Generic.List[string]]::new()
    foreach ($x in '[ req ]', 'prompt = no', 'utf8 = yes', 'string_mask = utf8only', 'distinguished_name = dn', '', '[ dn ]') { [void]$L.Add($x) }
    foreach ($pair in $Spec.DnPairs) { [void]$L.Add("$($pair[0]) = $(ConvertTo-PkiConfValue $pair[1])") }
    [void]$L.Add('')
    $policyRefs = Add-PkiPolicySections -Lines $L -Policies $Spec.Policies -Prefix 'lp'
    foreach ($x in '[ ext ]', 'basicConstraints = critical,CA:false', "keyUsage = $($Spec.KeyUsage)", "extendedKeyUsage = $($Spec.EkuOpenSsl)", 'subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid,issuer', "certificatePolicies = $policyRefs") { [void]$L.Add($x) }
    Write-Utf8NoBom -Path $cnf -Content (($L -join "`n") + "`n")
    [void](Invoke-OpenSSL -Arguments @('req', '-new', '-key', $key, '-config', $cnf, '-out', $csr) -ConfigPath $cnf)
    $serial = '0x' + (New-PkiRandomSerialHex)
    [void](Invoke-OpenSSL -Arguments @('x509', '-req', '-in', $csr, '-CA', $Issuer.Crt, '-CAkey', $Issuer.Key, '-set_serial', $serial, '-days', [string]$Spec.Days, "-$($Spec.Md)", '-extfile', $cnf, '-extensions', 'ext', '-out', $crt) -ConfigPath $cnf)
    Remove-Item -LiteralPath $csr -Force -ErrorAction SilentlyContinue
    [void](ConvertTo-PkiLfFile -Path $crt)
    $chainText = (([System.IO.File]::ReadAllText($Issuer.Crt)) -replace "`r", '').TrimEnd() + "`n"
    $up = (([System.IO.File]::ReadAllText($Issuer.Chain)) -replace "`r", '').Trim()
    if ($up) { $chainText += $up + "`n" }
    Write-Utf8NoBom -Path $chainF -Content $chainText
    Write-Utf8NoBom -Path $full -Content (((([System.IO.File]::ReadAllText($crt)) -replace "`r", '').TrimEnd() + "`n") + $chainText)
    $pfxOk = $false
    if ($Spec.Formats -contains 'PFX') {
        try { [void](New-PkiPfxFile -KeyPath $key -CertPath $crt -PfxPath $pfx -ChainPath $chainF -Name $Spec.FriendlyName -Legacy:$c.LegacyPfx); $pfxOk = $true }
        catch { Write-PkiLog "PFX for $stem was not created: $($_.Exception.Message.Split("`n")[0])" 'WARN' }
    }
    $fp = Get-PkiCertificateFingerprint -Path $crt
    $notAfter = ''
    try { $notAfter = ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($crt)).NotAfter.ToUniversalTime().ToString('yyyy-MM-dd') } catch { }
    $R = @{
        Stem = $stem; Dir = $dir; Crt = $crt; Key = $key; Full = $full; Chain = $chainF; Cnf = $cnf; Pfx = $(if ($pfxOk) { $pfx } else { $null }); PfxFips = $null
        Sha1 = $fp.Sha1; Sha256 = $fp.Sha256; Actual = $actual; Md = $Spec.Md; Days = $Spec.Days; NotAfter = $notAfter; Files = @(); PubPem = $pubPem; PubDer = $pubDer
    }
    [void](Write-PkiLeafFormats -Spec $Spec -R $R)
    $hashAlgs = if (Test-Path variable:script:PkiHashFileAlgs) { @($script:PkiHashFileAlgs) } else { @('sha256', 'sha512') }
    [void](Write-PkiHashFiles -Directory $dir -Stem $stem -Algorithm $hashAlgs)
    # check: key matches, chain verifies against the issuer (and what is above it)
    if ((Get-PkiPublicKeyPem -Path $crt -Kind cert -Fips $false) -ne (Get-PkiPublicKeyPem -Path $key -Kind key -Fips $false)) { throw "The private key does not match the certificate [$stem]." }
    $anchor = Join-Path $dir "$stem.anchor.tmp.pem"
    Write-Utf8NoBom -Path $anchor -Content $chainText
    try {
        $v = Invoke-OpenSSL -AllowFailure -Arguments @('verify', '-partial_chain', '-purpose', 'codesign', '-CAfile', $anchor, $crt)
        if ($v.ExitCode -ne 0) { $v = Invoke-OpenSSL -AllowFailure -Arguments @('verify', '-partial_chain', '-CAfile', $anchor, $crt) }
        if ($v.ExitCode -ne 0) { throw "The certificate does not verify against the external issuer [$stem]: $(($v.StdErr + $v.StdOut) -replace '\s+', ' ')" }
    }
    finally { Remove-Item -LiteralPath $anchor -Force -ErrorAction SilentlyContinue }
    $R.Files = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -notlike '*.tmp.*' } | ForEach-Object { $_.Name } | Sort-Object)
    Write-PkiLog "  thumbprint : $($fp.Sha1)" 'OK'
    return $R
}

function Write-PkiCodeSignNotes {
    # CODESIGN-NOTES.txt next to the certificate: how to sign on this platform, in a pipeline, and what the receiver must trust
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [string]$Password = 'Abc12345!')
    $cs = $Spec.CodeSign
    $subject = (@($Spec.DnPairs) | ForEach-Object { '{0}={1}' -f $_[0], $_[1] }) -join ', '
    $pfxName = "$($R.Stem).pfx"
    $L = [System.Collections.Generic.List[string]]::new()
    [void]$L.Add("Code signing certificate - $($cs.Label)")
    [void]$L.Add("Subject   : $subject")
    [void]$L.Add("Issuer    : $($cs.Issuer)   Level: $($Spec.Level)   Valid until: $($R.NotAfter)   SHA-1: $($R.Sha1)")
    [void]$L.Add("Key       : $($R.Actual.Algorithm)   Signature hash: $($Spec.Md)   EKU: $($Spec.EkuOpenSsl)")
    [void]$L.Add("PFX       : $pfxName   (password: the one given with -Password; default Abc12345! = lab password, CHANGE IT)")
    [void]$L.Add('')
    [void]$L.Add('SIGN WITH THE PROJECT SCRIPT (any platform; timestamp DigiCert by default)')
    [void]$L.Add("  Windows : `$env:SIGN_PFX_PASSWORD = '<password>';  .\Sign-Code.ps1 -Pfx .\$pfxName -File <file> -Verbose")
    [void]$L.Add("  Linux   : export SIGN_PFX_PASSWORD='<password>';  ./Sign-Code.sh --pfx ./$pfxName --file <file> --verbose")
    [void]$L.Add('  Generated certificates are found by the signing script too:  Sign-Code.ps1 -UseGenerated -Folder <build output>')
    [void]$L.Add('')
    foreach ($p in $cs.Platforms) {
        switch ($p) {
            'Windows' {
                [void]$L.Add('WINDOWS (Authenticode)')
                [void]$L.Add('  signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f ' + $pfxName + ' /p <password> app.exe')
                [void]$L.Add('  PowerShell: Set-AuthenticodeSignature -FilePath x.ps1 -Certificate <cert> -TimestampServer http://timestamp.digicert.com -HashAlgorithm SHA256')
                [void]$L.Add('  Linux     : osslsigncode sign -pkcs12 ' + $pfxName + ' -pass <password> -h sha256 -ts http://timestamp.digicert.com -in app.exe -out app-signed.exe')
                [void]$L.Add('  MSIX / APPX: the Publisher of AppxManifest.xml must be EXACTLY the subject, in the RFC 4514 order of the certificate.')
                [void]$L.Add('  Trust: the Root CA of this PKI in Trusted Root, and (for no SmartScreen / UAC warning on your machines) this')
                [void]$L.Add('         certificate in Trusted Publishers:  Import-Certificate -FilePath ' + "$($R.Stem).cer" + ' -CertStoreLocation Cert:\LocalMachine\TrustedPublisher')
                [void]$L.Add('')
            }
            'Java' {
                [void]$L.Add('JAVA (jarsigner)')
                [void]$L.Add('  The PFX is a PKCS#12 key store (Java 9+ default). Alias = the friendly name: keytool -list -keystore ' + $pfxName + ' -storetype PKCS12')
                [void]$L.Add('  jarsigner -keystore ' + $pfxName + ' -storetype PKCS12 -digestalg SHA-256 -tsa http://timestamp.digicert.com app.jar "<alias>"')
                [void]$L.Add('  Maven: maven-jarsigner-plugin (keystore, storetype PKCS12, tsa);  Gradle: the signing / jar tasks with ant.signjar.')
                [void]$L.Add('  Trust: the receivers import the Root CA into their cacerts (keytool -importcert -cacerts) to see a trusted signer.')
                [void]$L.Add('')
            }
            'Android' {
                [void]$L.Add('ANDROID (apksigner)')
                [void]$L.Add('  apksigner sign --ks ' + $pfxName + ' --ks-type PKCS12 --ks-pass env:SIGN_PFX_PASSWORD --v4-signing-enabled true app.apk')
                [void]$L.Add('  Gradle: signingConfigs { release { storeFile file("' + $pfxName + '"); storeType "pkcs12"; keyAlias "<alias>"; storePassword / keyPassword from the environment } }')
                [void]$L.Add('  An APK signature has NO timestamp. The certificate is the identity of the app for ever: keep the key safe and backed up.')
                [void]$L.Add('  Google Play: this key can be the UPLOAD key (Play App Signing keeps the real one).')
                [void]$L.Add('')
            }
            'Apple' {
                [void]$L.Add('APPLE macOS / iOS (Application)')
                [void]$L.Add('  Windows / Linux: rcodesign sign --p12-file ' + $pfxName + ' --p12-password-file pw.txt --timestamp-url http://timestamp.apple.com/ts01 MyApp.app')
                [void]$L.Add('  macOS: security import ' + $pfxName + ' -k login.keychain-db;  codesign --sign "<CN>" --timestamp --options runtime MyApp.app')
                [void]$L.Add('  Gatekeeper and notarization accept ONLY Apple Developer ID certificates. A private PKI certificate is for internal / MDM')
                [void]$L.Add('  managed Macs that trust the Root CA (configuration profile), development and testing.')
                [void]$L.Add('')
            }
            'AppleInstaller' {
                [void]$L.Add('APPLE INSTALLER (.pkg)')
                [void]$L.Add('  rcodesign sign --p12-file ' + $pfxName + ' --p12-password-file pw.txt installer.pkg      macOS: productsign --sign "<CN>" in.pkg out.pkg')
                [void]$L.Add('  The certificate carries the Apple packageSign purpose (1.2.840.113635.100.4.13).')
                [void]$L.Add('')
            }
        }
    }
    [void]$L.Add('CI / CD: store the PFX as base64 in a pipeline secret and the password in a second secret, then')
    [void]$L.Add('  Sign-Code.ps1 -Ci -PfxBase64Env SIGN_PFX_B64 -Folder <output>      (Sign-Code.ps1 -Template all writes examples)')
    [void]$L.Add('This is a certificate of a private PKI. Only computers that trust its Root CA trust the signature.')
    Write-Utf8NoBom -Path (Join-Path $R.Dir 'CODESIGN-NOTES.txt') -Content (($L -join "`n") + "`n")
}

function Get-PkiCodeSignIndexPath { param([string]$Root) return (Join-Path $Root 'codesign-index.json') }

function Add-PkiCodeSignIndex {
    # leafcerts\codesign\codesign-index.json: every generated code signing certificate (Sign-Code -UseGenerated reads it). No passwords.
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [string]$Folder)
    $path = Get-PkiCodeSignIndexPath -Root $Root
    $list = [System.Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $path) { try { foreach ($e in @((Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).certificates)) { [void]$list.Add($e) } } catch { } }
    $entry = [ordered]@{
        name = $R.Stem; company = $Spec.CodeSign.Company; platform = $Spec.CodeSign.Platform; platforms = @($Spec.CodeSign.Platforms); level = $Spec.Level
        folder = $Folder; pfx = $(if ($R.Pfx) { [System.IO.Path]::GetRelativePath($Root, $R.Pfx) -replace '\\', '/' } else { '' })
        crt = ([System.IO.Path]::GetRelativePath($Root, $R.Crt) -replace '\\', '/'); key = ([System.IO.Path]::GetRelativePath($Root, $R.Key) -replace '\\', '/')
        chain = ([System.IO.Path]::GetRelativePath($Root, $R.Chain) -replace '\\', '/')
        sha1 = $R.Sha1; sha256 = $R.Sha256; keyAlgorithm = $R.Actual.Algorithm; hash = $Spec.Md; notAfter = $R.NotAfter; issuer = $Spec.CodeSign.Issuer
        createdUtc = [DateTime]::UtcNow.ToString('o')
    }
    [void]$list.Add($entry)
    Write-Utf8NoBom -Path $path -Content (([ordered]@{ generator = "GenerateCodeSigningCertificate.ps1 $($script:PkiGeneratorVersion)"; certificates = @($list) } | ConvertTo-Json -Depth 6) + "`n")
    # the same rows as codesign-index.tsv (one per platform), the format GenerateCodeSigningCertificate.sh writes and Sign-Code.sh reads
    $tsv = Join-Path (Split-Path -Parent $path) 'codesign-index.tsv'
    $rows = [System.Text.StringBuilder]::new()
    if (-not (Test-Path -LiteralPath $tsv)) { [void]$rows.Append("# platform`tlevel`tnotAfter`tsha1`tpfx`tcrt`tkey`n") }
    $na = "$($entry.notAfter)"; try { $na = ([datetime]$entry.notAfter).ToString('yyyy-MM-dd') } catch { }
    foreach ($pl in @($entry.platforms)) { $tk = if ($script:PkiCodeSignPlatforms.Contains("$pl")) { $script:PkiCodeSignPlatforms["$pl"].Token } else { "$pl".ToLowerInvariant() }; [void]$rows.Append("$tk`t$($entry.level)`t$na`t$($entry.sha1)`t$($entry.pfx)`t$($entry.crt)`t$($entry.key)`n") }
    [System.IO.File]::AppendAllText($tsv, $rows.ToString(), [System.Text.UTF8Encoding]::new($false))
    return $entry
}

function Get-PkiCodeSignIndex {
    param([Parameter(Mandatory)][string]$Root)
    $path = Get-PkiCodeSignIndexPath -Root $Root
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    return @((Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).certificates)
}

# ---------------------------------------------------------------- 7.6.4: more formats, Visual Studio MAUI / Xamarin
function Split-PkiCodeSignFormats {
    # -Format of the script -> the formats of the leaf generator and the code signing extras (ALL = every one of both)
    param([string[]]$Format)
    # pwsh -File hands "PEM,PFX" over as one string: split it here
    $f = @($Format | ForEach-Object { "$_" -split '[,; ]+' } | Where-Object { $_ } | ForEach-Object { $_.Trim('.').ToUpperInvariant() } | Select-Object -Unique)
    $bad = @($f | Where-Object { $_ -ne 'ALL' -and $_ -notin $script:PkiCodeSignLeafFormats -and $_ -notin $script:PkiCodeSignExtraFormats })
    if ($bad.Count -gt 0) { throw "Unknown -Format $($bad -join ', '). Use: $(($script:PkiCodeSignLeafFormats + $script:PkiCodeSignExtraFormats + 'ALL') -join ', ')" }
    if ($f.Count -eq 0 -or $f -contains 'ALL') { return @{ Leaf = @('ALL'); Extra = @($script:PkiCodeSignExtraFormats) } }
    $leaf = @($f | Where-Object { $_ -in $script:PkiCodeSignLeafFormats })
    $extra = @($f | Where-Object { $_ -in $script:PkiCodeSignExtraFormats })
    if ($leaf.Count -eq 0) { $leaf = @('PEM') }
    return @{ Leaf = $leaf; Extra = $extra }
}

function Get-PkiCodeSignAlias {
    # one simple key alias for the key stores: <company>-<platform>, lower case, letters digits . _ - only
    # (the friendly name of the PFX has spaces, commas and colons: jarsigner / Gradle / MSBuild need quoting for it)
    param([Parameter(Mandatory)][hashtable]$Spec)
    $n = if ($Spec.CodeSign.Contains('Company') -and $Spec.CodeSign.Company) { $Spec.CodeSign.Company } elseif ($Spec.Contains('Primary') -and $Spec.Primary) { $Spec.Primary } else { 'codesign' }
    $a = ("$n-$($Spec.CodeSign.Token)").ToLowerInvariant() -replace '[^a-z0-9._-]+', '_' -replace '_+', '_'
    return $a.Trim('_', '-', '.')
}

function Find-PkiKeytool {
    $c = Get-Command keytool, keytool.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
    foreach ($h in @($env:JAVA_HOME, $env:JDK_HOME) | Where-Object { $_ }) {
        foreach ($n in 'keytool.exe', 'keytool') { $p = Join-Path (Join-Path $h 'bin') $n; if (Test-Path -LiteralPath $p) { return $p } }
    }
    if ($IsWindows) {
        # Install-DevEnvironment.ps1 -Only Java and Visual Studio 2026 / MAUI install the Microsoft OpenJDK; Android Studio has its own
        $g = @("$env:ProgramFiles\Microsoft\jdk-*\bin\keytool.exe", "$env:ProgramFiles\Android\openjdk\*\bin\keytool.exe", "$env:ProgramFiles\Eclipse Adoptium\*\bin\keytool.exe",
               "$env:ProgramFiles\Java\*\bin\keytool.exe", "$env:ProgramFiles\Android\Android Studio\jbr\bin\keytool.exe")
        $f = Get-ChildItem -Path $g -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
        if ($f) { return $f.FullName }
    }
    return $null
}

function Test-PkiCodeSignTools {
    # Before anything is made: the programs the chosen formats need. Returns the missing ones as @{ Tool; For; Fix } (empty = all there).
    param([string[]]$Extra, [string]$KeyType)
    $miss = [System.Collections.Generic.List[object]]::new()
    $ide = if ($IsWindows) { '.\Install-DevEnvironment.ps1 -Only Java   (elevated window)' } else { 'sudo ./linux/Install-DevEnvironment.sh --yes --only java' }
    if (@($Extra) -contains 'JKS' -and -not (Find-PkiKeytool)) {
        [void]$miss.Add(@{ Tool = 'keytool (a JDK, Java 17 or newer)'; For = '.jks (Java key store)'; Fix = $ide })
    }
    if (@($Extra) -contains 'PVK' -and $KeyType -ne 'ECDSA') {
        $res = Invoke-OpenSSL -AllowFailure -Arguments @('list', '-providers', '-provider', 'legacy')
        if ($res.ExitCode -ne 0) {
            [void]$miss.Add(@{ Tool = 'OpenSSL legacy provider (legacy.dll / legacy.so)'; For = '.pvk (RC4 encrypted)'
                Fix = $(if ($IsWindows) { '.\Install-DevEnvironment.ps1 -Only OpenSSL   (FireDaemon OpenSSL has it)' } else { 'sudo ./linux/Install-DevEnvironment.sh --yes --only openssl --openssl-source build' }) })
        }
    }
    return , $miss
}

function Write-PkiCodeSignExtraFormats {
    # Writes the extra formats of -Format next to the certificate. Returns @{ Files; Alias; Keystore; Jks }.
    # The password of every key store is the PFX password (env:PKI_PFX_PASSWORD, set by Set-PkiSecretEnvironment).
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [string[]]$Extra, [switch]$Legacy)
    $dir = $R.Dir; $stem = $R.Stem
    $alias = Get-PkiCodeSignAlias -Spec $Spec
    $cnf = Get-PkiProviderConfigPath -Fips $false; $prov = Get-PkiProviderArgs -Fips $false
    $out = @{ Files = [System.Collections.Generic.List[string]]::new(); Alias = $alias; Keystore = $null; Jks = $null }
    $want = @($Extra | ForEach-Object { $_.ToUpperInvariant() })
    if ($want -contains 'P12') {
        $p12 = Join-Path $dir "$stem.p12"
        if ($R.Pfx -and (Test-Path -LiteralPath $R.Pfx)) { Copy-Item -LiteralPath $R.Pfx -Destination $p12 -Force }
        else { [void](New-PkiPfxFile -KeyPath $R.Key -CertPath $R.Crt -PfxPath $p12 -ChainPath $R.Chain -Name $Spec.FriendlyName -Legacy:$Legacy) }
        [void]$out.Files.Add("$stem.p12")
    }
    if ($want -contains 'KEYSTORE' -or $want -contains 'JKS') {
        $ks = Join-Path $dir "$stem.keystore"
        [void](New-PkiPfxFile -KeyPath $R.Key -CertPath $R.Crt -PfxPath $ks -ChainPath $R.Chain -Name $alias -Legacy:$Legacy)
        $out.Keystore = $ks
        if ($want -contains 'KEYSTORE') { [void]$out.Files.Add("$stem.keystore") }
        Write-PkiLog "  key store  : $stem.keystore  (PKCS#12, alias $alias)" 'OK'
    }
    if ($want -contains 'JKS') {
        $kt = Find-PkiKeytool
        if (-not $kt) { Write-PkiLog '  .jks not made: keytool (a JDK) was not found. Visual Studio / MAUI / Android Studio read the .keystore (PKCS#12) as well.' 'WARN' }
        else {
            $jks = Join-Path $dir "$stem.jks"
            if (Test-Path -LiteralPath $jks) { Remove-Item -LiteralPath $jks -Force }
            $a = @('-J-Duser.language=en', '-importkeystore', '-noprompt', '-srckeystore', $out.Keystore, '-srcstoretype', 'PKCS12', '-srcstorepass:env', 'PKI_PFX_PASSWORD',
                   '-srcalias', $alias, '-destkeystore', $jks, '-deststoretype', 'JKS', '-deststorepass:env', 'PKI_PFX_PASSWORD', '-destkeypass:env', 'PKI_PFX_PASSWORD', '-destalias', $alias)
            Write-PkiLog "  keytool $($a -join ' ')" 'DEBUG'
            $txt = (& $kt @a 2>&1 | ForEach-Object { "$_" }) -join ' '
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $jks)) { $out.Jks = $jks; [void]$out.Files.Add("$stem.jks"); Write-PkiLog "  key store  : $stem.jks  (JKS, alias $alias)" 'OK' }
            else { Write-PkiLog "  .jks not made: keytool said: $(($txt -replace 'Picked up JAVA_TOOL_OPTIONS:\S*[^\n]*?(?=keytool|$)', '').Trim())" 'WARN' }
        }
        if ($want -notcontains 'KEYSTORE' -and $out.Keystore) { Remove-Item -LiteralPath $out.Keystore -Force -ErrorAction SilentlyContinue; $out.Keystore = $null }
    }
    if ($want -contains 'PVK') {
        if ($R.Actual.Algorithm -notlike 'RSA*') { Write-PkiLog '  .pvk not made: the PVK format holds RSA keys only.' 'INFO' }
        else {
            $pvk = Join-Path $dir "$stem.pvk"
            # PVK encryption is RC4 (legacy provider): without it the .pvk cannot be written
            $res = Invoke-OpenSSL -AllowFailure -ConfigPath $cnf -Arguments @('rsa', '-in', $R.Key, '-outform', 'PVK', '-pvk-strong', '-passout', 'env:PKI_PFX_PASSWORD', '-out', $pvk, '-provider', 'legacy', '-provider', 'default')
            if ($res.ExitCode -eq 0 -and (Test-Path -LiteralPath $pvk)) { [void]$out.Files.Add("$stem.pvk") }
            else { Remove-Item -LiteralPath $pvk -Force -ErrorAction SilentlyContinue; Write-PkiLog "  .pvk not made (needs the OpenSSL legacy provider): $(($res.StdErr -split "`r?`n" | Where-Object { $_ } | Select-Object -First 1))" 'WARN' }
        }
    }
    if ($want -contains 'SPC') {
        $spc = Join-Path $dir "$stem.spc"
        [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('crl2pkcs7', '-nocrl', '-certfile', $R.Full, '-outform', 'DER', '-out', $spc) + $prov))
        [void]$out.Files.Add("$stem.spc")
    }
    return $out
}

function Get-PkiCodeSignWindowsSubject {
    # the subject as Windows writes it (Publisher of Package.appxmanifest must be exactly this)
    param([Parameter(Mandatory)][string]$CrtPath)
    try { return ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($CrtPath)).Subject } catch { return '' }
}

function Write-PkiCodeSignVisualStudio {
    # <name>.maui-signing.props (MSBuild) and VISUALSTUDIO-MAUI.txt: sign a .NET MAUI / Xamarin app in Visual Studio 2026
    # with this certificate (Android: the .keystore; Windows / WinUI MSIX: the thumbprint; Apple: see the limits).
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [hashtable]$Extra)
    $plats = @($Spec.CodeSign.Platforms)
    $android = ($plats -contains 'Android' -or $plats -contains 'Java')
    $windows = ($plats -contains 'Windows')
    $apple = ($plats -contains 'Apple' -or $plats -contains 'AppleInstaller')
    $stem = $R.Stem; $alias = if ($Extra) { $Extra.Alias } else { Get-PkiCodeSignAlias -Spec $Spec }
    $publisher = Get-PkiCodeSignWindowsSubject -CrtPath $R.Crt
    $x = [System.Collections.Generic.List[string]]::new()
    [void]$x.Add('<Project>')
    [void]$x.Add("  <!-- Made by GenerateCodeSigningCertificate $($script:PkiGeneratorVersion) for $($Spec.CodeSign.Label). Visual Studio 2026, .NET MAUI and Xamarin.")
    [void]$x.Add('       Use: import it at the END of the .csproj, just before </Project>, so it also completes what Project properties wrote:')
    [void]$x.Add("         <Import Project=`"<folder>\$stem.maui-signing.props`" />")
    [void]$x.Add('       Keep it next to the .keystore (the path is relative to this file). Every configuration (Debug and Release) is signed.')
    [void]$x.Add('       The password is NOT in this file: it comes from the variable CODESIGN_KEYSTORE_PASSWORD (a User variable; restart')
    [void]$x.Add('       Visual Studio after setting it). A password given in Project properties, a .csproj.user or -p: wins. -->')
    if ($android) {
        $cA = '$([MSBuild]::GetTargetPlatformIdentifier(''$(TargetFramework)'')) == ''android'''
        [void]$x.Add("  <PropertyGroup Condition=`"$cA`">")
        [void]$x.Add('    <AndroidKeyStore>true</AndroidKeyStore>')
        [void]$x.Add("    <AndroidSigningKeyStore>`$(MSBuildThisFileDirectory)$stem.keystore</AndroidSigningKeyStore>")
        [void]$x.Add("    <AndroidSigningKeyAlias>$alias</AndroidSigningKeyAlias>")
        [void]$x.Add('    <!-- Xamarin.Android (classic) reads the same properties. AndroidPackageFormat aab = Google Play, apk = direct. -->')
        [void]$x.Add('  </PropertyGroup>')
        # an empty password is error XA4314: fill only what is empty (the store and the key password are the same)
        [void]$x.Add("  <PropertyGroup Condition=`"$cA and '`$(AndroidSigningStorePass)' == ''`">")
        [void]$x.Add('    <AndroidSigningStorePass>env:CODESIGN_KEYSTORE_PASSWORD</AndroidSigningStorePass>')
        [void]$x.Add('  </PropertyGroup>')
        [void]$x.Add("  <PropertyGroup Condition=`"$cA and '`$(AndroidSigningKeyPass)' == ''`">")
        [void]$x.Add('    <AndroidSigningKeyPass>env:CODESIGN_KEYSTORE_PASSWORD</AndroidSigningKeyPass>')
        [void]$x.Add('  </PropertyGroup>')
        [void]$x.Add('  <Target Name="CodeSignCheckKeystorePassword" BeforeTargets="BeforeBuild;SignAndroidPackage"')
        [void]$x.Add("          Condition=`"$cA and '`$(CODESIGN_KEYSTORE_PASSWORD)' == '' and (`$(AndroidSigningStorePass.Contains('CODESIGN_KEYSTORE_PASSWORD')) or `$(AndroidSigningKeyPass.Contains('CODESIGN_KEYSTORE_PASSWORD')))`">")
        [void]$x.Add('    <Error Text="The key store password is not set. PowerShell: [Environment]::SetEnvironmentVariable(''CODESIGN_KEYSTORE_PASSWORD'', ''&lt;password&gt;'', ''User''), then CLOSE and reopen Visual Studio (or run GenerateCodeSigningCertificate.ps1 -InstallVisualStudio)." />')
        [void]$x.Add('  </Target>')
    }
    if ($windows) {
        [void]$x.Add('  <PropertyGroup Condition="$([MSBuild]::GetTargetPlatformIdentifier(''$(TargetFramework)'')) == ''windows'' and ''$(Configuration)'' == ''Release''">')
        [void]$x.Add('    <!-- MSIX: the certificate must be in Cert:\CurrentUser\My (GenerateCodeSigningCertificate -InstallVisualStudio or -InstallPfx) -->')
        [void]$x.Add('    <AppxPackageSigningEnabled>true</AppxPackageSigningEnabled>')
        [void]$x.Add("    <PackageCertificateThumbprint>$($R.Sha1)</PackageCertificateThumbprint>")
        [void]$x.Add('    <AppxPackageSigningTimestampServerUrl>http://timestamp.digicert.com</AppxPackageSigningTimestampServerUrl>')
        [void]$x.Add('    <AppxPackageSigningTimestampDigestAlgorithm>SHA256</AppxPackageSigningTimestampDigestAlgorithm>')
        [void]$x.Add("    <!-- Package.appxmanifest: Identity Publisher=`"$([System.Security.SecurityElement]::Escape($publisher))`" -->")
        [void]$x.Add('  </PropertyGroup>')
    }
    if ($apple) { [void]$x.Add('  <!-- iOS / Mac Catalyst: Apple accepts only certificates issued by Apple (CodesignKey, provisioning profiles). See VISUALSTUDIO-MAUI.txt. -->') }
    [void]$x.Add('</Project>')
    Write-Utf8NoBom -Path (Join-Path $R.Dir "$stem.maui-signing.props") -Content (($x -join "`n") + "`n")

    $L = [System.Collections.Generic.List[string]]::new()
    [void]$L.Add("VISUAL STUDIO 2026  -  .NET MAUI / XAMARIN SIGNING WITH THIS CERTIFICATE   ($($Spec.CodeSign.Label))")
    [void]$L.Add('')
    if ($android) {
        [void]$L.Add('ANDROID (MAUI net9.0-android / net10.0-android, Xamarin.Android)')
        [void]$L.Add("  Key store : $stem.keystore   (PKCS#12)   Alias: $alias   Store and key password: the -Password of the generator")
        if ($Extra -and $Extra.Jks) { [void]$L.Add("  Also      : $stem.jks (classic JKS, same alias and password) for old tools") }
        # 7.6.6: a block to paste, with the FULL path of the key store (Visual Studio Run / Deploy and Publish, Debug AND Release)
        $ksFull = Join-Path $R.Dir "$stem.keystore"; $propsFull = Join-Path $R.Dir "$stem.maui-signing.props"
        [void]$L.Add('  1. THE .csproj  (Debug AND Release: Visual Studio Run / Deploy, Publish, dotnet publish). Paste this block as the')
        [void]$L.Add('     LAST PropertyGroup, just before </Project>, and delete every other AndroidKeyStore / AndroidSigning* line in')
        [void]$L.Add('     the .csproj (old key stores, aliases, passwords: a group after this one would win):')
        [void]$L.Add('')
        [void]$L.Add('     <PropertyGroup Condition="$([MSBuild]::GetTargetPlatformIdentifier(''$(TargetFramework)'')) == ''android''">')
        [void]$L.Add('       <AndroidKeyStore>true</AndroidKeyStore>')
        [void]$L.Add("       <AndroidSigningKeyStore>$ksFull</AndroidSigningKeyStore>")
        [void]$L.Add("       <AndroidSigningKeyAlias>$alias</AndroidSigningKeyAlias>")
        [void]$L.Add('       <AndroidSigningStorePass>env:CODESIGN_KEYSTORE_PASSWORD</AndroidSigningStorePass>')
        [void]$L.Add('       <AndroidSigningKeyPass>env:CODESIGN_KEYSTORE_PASSWORD</AndroidSigningKeyPass>')
        [void]$L.Add('     </PropertyGroup>')
        [void]$L.Add('')
        [void]$L.Add('     The path is where the key store is NOW: moved the folder? Change the path. Instead of the block you can also put')
        [void]$L.Add("     <Import Project=`"$propsFull`" />  at the end (the same, plus a clear error when the password is missing).")
        [void]$L.Add('  2. THE PASSWORD  once (PowerShell), then CLOSE and reopen Visual Studio (it reads the variables when it starts):')
        [void]$L.Add("       [Environment]::SetEnvironmentVariable('CODESIGN_KEYSTORE_PASSWORD', '<password>', 'User')")
        [void]$L.Add('     The store password and the key password are the same: the -Password of the generator. -InstallVisualStudio sets it.')
        [void]$L.Add('     An empty password is error XA4314 "$(AndroidSigningKeyPass) is empty".')
        [void]$L.Add('  3. ARCHIVE MANAGER  (right-click the project > Publish > Distribute > Ad Hoc / Google Play) signs with a Signing')
        [void]$L.Add('     Identity from ITS OWN list, not with the .csproj: Signing Identity > + (Import) > choose')
        [void]$L.Add("     $stem.keystore, alias $alias, the password. -InstallVisualStudio puts it into that list for you")
        [void]$L.Add("     (%LOCALAPPDATA%\Xamarin\Mono for Android\Keystore\$alias\). Visual Studio asks for the password when it signs.")
        [void]$L.Add("  4. CHECK  apksigner verify --print-certs <app>-Signed.apk   shows: $($R.Sha1) (SHA-1)")
        if ($R.Days -lt 9125) {
            [void]$L.Add("  VALIDITY  this key ends $($R.NotAfter) ($($R.Days) days). Fine for testing and your own devices. Google Play wants a key")
            [void]$L.Add('     valid after 22 October 2033, and an app can never change its key (updates need the same one): for a real app')
            [void]$L.Add('     make an OV Android key (25 years):  .\GenerateCodeSigningCertificate.ps1 -OV -Platform Android')
        }
        [void]$L.Add('  The key store is the identity of the app for ever (updates must be signed with the same key): back it up.')
        [void]$L.Add('')
    }
    if ($windows) {
        [void]$L.Add('WINDOWS (MAUI net10.0-windows10.0.19041.0 MSIX, WinUI 3, UWP, WPF / WinForms ClickOnce)')
        [void]$L.Add("  Thumbprint: $($R.Sha1)")
        [void]$L.Add("  Publisher : $publisher")
        [void]$L.Add('  1. Put the certificate in Cert:\CurrentUser\My: run the generator with -InstallVisualStudio (or -InstallPfx), or')
        [void]$L.Add("     double-click $stem.pfx > Current User > Personal.")
        [void]$L.Add('  2. Package.appxmanifest > Packaging > Publisher: Choose Certificate > Select from store (Visual Studio fills the')
        [void]$L.Add('     Publisher), or write the Publisher above EXACTLY into <Identity Publisher="...">.')
        [void]$L.Add("  3. Publish > Create App Packages > Sign with a certificate > Select from store, or import $stem.maui-signing.props:")
        [void]$L.Add("       dotnet publish -f net10.0-windows10.0.19041.0 -c Release -p:PackageCertificateThumbprint=$($R.Sha1)")
        [void]$L.Add('  ClickOnce / VSTO: project properties > Signing > Select from Store (the same certificate). Plain exe / dll: Sign-Code.ps1.')
        [void]$L.Add('  The computers that install the MSIX must trust the Root CA of this PKI (and, for sideloading, the certificate).')
        [void]$L.Add('')
    }
    if ($apple) {
        [void]$L.Add('iOS / MAC CATALYST (MAUI)')
        [void]$L.Add('  Apple signs and runs apps only with certificates that APPLE issued (Apple Development / Distribution / Developer ID)')
        [void]$L.Add('  and a provisioning profile. A private PKI certificate cannot be used for iOS, and not for Mac Catalyst outside your')
        [void]$L.Add('  own managed Macs. Use it for macOS command-line tools / internal apps signed with rcodesign or codesign (CODESIGN-NOTES.txt).')
        [void]$L.Add('')
    }
    [void]$L.Add('Never put a password into the .csproj or into Git. In a pipeline: the .keystore / .pfx as a base64 secret, the password as')
    [void]$L.Add('a second secret mapped to CODESIGN_KEYSTORE_PASSWORD.')
    Write-Utf8NoBom -Path (Join-Path $R.Dir 'VISUALSTUDIO-MAUI.txt') -Content (($L -join "`n") + "`n")
    return @("$stem.maui-signing.props", 'VISUALSTUDIO-MAUI.txt')
}

function Install-PkiCodeSignVisualStudio {
    # Windows: the Android key store into the folder of the Visual Studio signing identities, the PFX into CurrentUser\My
    # (MSIX "Select from store"). Nothing is overwritten.
    param([Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [hashtable]$Extra, [Parameter(Mandatory)][string]$Password)
    $plats = @($Spec.CodeSign.Platforms)
    if (($plats -contains 'Android' -or $plats -contains 'Java') -and $Extra -and $Extra.Keystore) {
        $alias = $Extra.Alias
        $d = Join-Path $env:LOCALAPPDATA (Join-Path 'Xamarin\Mono for Android\Keystore' $alias)
        $dest = Join-Path $d "$alias.keystore"
        if (Test-Path -LiteralPath $dest) { Write-PkiLog "  Visual Studio: a key store with the alias $alias exists already ($dest): not replaced." 'WARN' }
        else { [void][System.IO.Directory]::CreateDirectory($d); Copy-Item -LiteralPath $Extra.Keystore -Destination $dest; Write-PkiLog "  Visual Studio: Android signing identity $alias -> $dest" 'OK' }
        # the .maui-signing.props reads the password from this User variable (an empty password is error XA4314)
        $cur = [Environment]::GetEnvironmentVariable('CODESIGN_KEYSTORE_PASSWORD', 'User')
        if (-not $cur) {
            [Environment]::SetEnvironmentVariable('CODESIGN_KEYSTORE_PASSWORD', $Password, 'User')
            Write-PkiLog '  Visual Studio: User variable CODESIGN_KEYSTORE_PASSWORD set (the key store password). CLOSE and reopen Visual Studio.' 'OK'
            Write-PkiLog '  It is stored in plain text in your user profile. Remove: [Environment]::SetEnvironmentVariable(''CODESIGN_KEYSTORE_PASSWORD'', $null, ''User'')' 'WARN'
        }
        elseif ($cur -ne $Password) { Write-PkiLog '  Visual Studio: CODESIGN_KEYSTORE_PASSWORD is already set to ANOTHER password: not changed. The build of this key store fails until it matches.' 'WARN' }
    }
    if ($plats -contains 'Windows' -and $R.Pfx) {
        $X = [System.Security.Cryptography.X509Certificates.X509Certificate2]; $fl = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
        $c = $X::new($R.Pfx, $Password, $fl::PersistKeySet -bor $fl::UserKeySet)
        $st = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser'); $st.Open('ReadWrite')
        try { if (-not ($st.Certificates | Where-Object { $_.Thumbprint -eq $c.Thumbprint })) { $st.Add($c) } } finally { $st.Close() }
        Write-PkiLog "  Visual Studio: MSIX certificate in CurrentUser\My ($($c.Thumbprint))" 'OK'
    }
}


# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCANO3sdDkMIdhoH
# Hphc+WC4wt8Y/FZ4FiCJUYbXOJn/zKCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEILg7
# 416yya2PK1uN/+sDH/UrPOu2GHn6x3pQfWpHBKfaMA0GCSqGSIb3DQEBAQUABIIC
# AEyEKzBiB4DY6oGk2hsLSprNUYETpn6ER1FS0JNKqUSnhnCtzUz8xnEHtu7SLfPd
# ToDJzizK5dh/aUmS9kZaoTZ8uJiqPDlFopIxLOtbCZ+ykWosfjul5T7bXY9ZUvm2
# DJhyDa+W59S2KrIsOgOqG02zM8LAs0uoR95F9WVmufheJVQTgiRuHq2fswg3jgn4
# NsposBeJ3vX1lsIByi4ni4i0bpzWT6ch581NA/zt4yH3oOApZcFBQffpcg2WFutO
# N/4A9zonB0UW55oWqiiKWXEzAcFGRA8PMdowfSHQ6E8kJyNdeu7TmqQjUgTwrSfy
# qeXWmTizkYetpLkO5xvf5tOYRfuIDEOKCPoU6ms9zMlB1mj1k2S/52uiQtFmm3oF
# yw3xmkmC91pC+gK5FM00oY5jVudF+yd7/eNfCPW5sy8VIgjnACCBzGQn96O3Fn4Z
# SKMPLz3q4bxMEx4HWSt0Wt/Y3nVRKBZNvr1UvjU1maHOS0qHHwxFYKCiQmZCVfjn
# NnstxhoNy4Mao1airmIcqphnkvHlEdMwDW/7NjZcUt6kjrvlaX9d3HA386FGPNi7
# bHUBvuVOXzivkImrecFA7+257y4eOVHNdKx1F80LOOpGzGo0v0Hb1t+AodcYcC7N
# ENAMMWussNBl3+2fHe37td6doPISKDM6dXjpR1hc4UBuoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM1NVowLwYJKoZIhvcNAQkEMSIEICi5OW+IHdwf
# 4stZKSNHFHCNYpAiscNliWku7ks4EkRMMA0GCSqGSIb3DQEBAQUABIICAFYYntvZ
# g3/wslOc8lS1/TDi+lMrbmSnEGemBhhl2qP1OoWa0sktm8l7hJ0x28kTRz0XPec+
# cqSr4BDjDQy2ldNQgfiCONI6r3s+cBykikXfQ11HQFIhW0fEjs8CSA3iiqRLdAm0
# a+EXtPvHRYm128jGUjH6M5cDR5RYmVtHvOsddmWb+cXV0rCTbYPN8PyNs6ycW9DS
# TtuQAUsk25VQmnTyrOb/jTiLU1+jFV6ACnHcvx+BjnUPzmHwyh23rTbAoAPqZd35
# 6W8OHU6U+0IyKfmsuaX0so5mQTwfd233Zl30h1mKSw/MocIlefctwIj9oUIOwnJn
# W6XNopXabGKnMC+7R+SYadVay2Rr389IkI9rWktNFEKUg54eXWnhpBtP6Qu13aGV
# oBqdVXXy1YJHdbF9v/X/LhIpMxvzm3ECDlEKcjGp8LDJAbOh3Qxw5ZhXY5x5Pw5s
# FjIYaqpt+SCb6i5GyIHXTDTHUSVWMvGwrgVSY2KYATheHlBxVftYyZ5YmzxjQwv7
# R2gte0oOma93mRGtX4T7AsXLSO8D55fd3YrMx7fUUcYt0EURhxSY+W9oidmcqWDd
# xkPabSwPg2jONV/+C/4H9BmxmFI/id8CxV6fKBueKQPcl8txoXaemudQCvhvbU4E
# 8nN0OOHKteViRDmsbwQxBAbMe/WHHvu5pTHY
# SIG # End signature block
