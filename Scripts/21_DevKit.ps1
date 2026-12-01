# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OU (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 21_DevKit.ps1  -  the DevKit: ONE zip (or 7z) a developer unpacks and works with.
#   PkiTransport.ps1 -DevKit builds it:
#     * the .certpacked (CA certificates + the PKI folder with the ISSUING (intermediate) CA keys only, no root key)
#     * Install-PkiTrust.ps1 / .sh               unpack the .certpacked and put the PKI in the Local Machine store / the Ubuntu store
#     * GenerateLeafCertificate / GeneratePersonLeafCertificate / GenerateOffice365LeafCertificate / GenerateCodeSigningCertificate  (.ps1 and .sh)
#     * Make-ShExecutable.ps1 / make-executable.sh  make the .sh files executable (Windows developers: no Linux knowledge needed)
#     * devkit.env (written from the live configuration), examples, docs, START-HERE.txt, RUN-SCRIPTS-WINDOWS.txt
#   7.9.5: -DevKitNoKeys makes a TRUST kit: no generator, no SignCsr, no Sign-Code, no lib\, devkit.env or examples\.
# Needs the Library module set (configuration, catalog, leaf generator, transport).

function ConvertTo-PkiShellQuoted {
    param([AllowNull()][string]$Value)
    if ($null -eq $Value) { return "''" }
    return "'" + ($Value -replace "'", "'\''") + "'"
}

function Get-PkiDevKitSourceFile {
    # a file of the project: docs\ first (4.9.5 layout), then the root, then linux\
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Name)
    foreach ($p in (Join-Path (Join-Path $Root 'docs') $Name), (Join-Path $Root $Name), (Join-Path (Join-Path $Root 'linux') $Name), (Join-Path (Join-Path $Root 'devkit') $Name)) {
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
    }
    return $null
}

function Write-PkiDevKitEnv {
    <#
    .SYNOPSIS
        devkit.env: everything the shell generators need from the configuration of THIS PKI (policies, CPS URLs, CRL / OCSP / AIA
        templates, subject, validity, development SAN, person / office defaults, the CA locations). Sourced by bash.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $c = $script:Pki
    $q = { param($v) ConvertTo-PkiShellQuoted ([string]$v) }
    $L = [System.Collections.Generic.List[string]]::new()
    [void]$L.Add('# devkit.env - written by PkiTransport.ps1 -DevKit from the configuration of the PKI. Sourced by the *.sh generators.')
    [void]$L.Add("# Made $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC on $([Environment]::MachineName). Do not edit by hand: rebuild the DevKit instead.")
    [void]$L.Add("PKI_KIT_VERSION=$(& $q $script:PkiGeneratorVersion)")
    [void]$L.Add("PKI_PROFILE=$(& $q $c.Profile)")
    [void]$L.Add("PKI_FOLDER=$(& $q (Split-Path -Leaf ([string]$c.PkiRoot).TrimEnd('\', '/')))")
    [void]$L.Add("ORG_NAME=$(& $q (Get-PkiLeafSubjectValue 'Organization' 'O' 'Agantra Inovatif OU' 'OV'))")
    [void]$L.Add("CPS_URL=$(& $q (Get-PkiCpsUrl -Level 'OV'))")
    [void]$L.Add("CPS_URL_EV=$(& $q (Get-PkiCpsUrl -Level 'EV'))")
    foreach ($lvl in 'DV', 'OV', 'EV') {
        $pol = @(Get-PkiLeafPolicies -Level $lvl | ForEach-Object { "$($_.Oid)|$($_.Cps)" })
        [void]$L.Add("POLICIES_$lvl=$(& $q ($pol -join ' '))")
        [void]$L.Add("DAYS_$lvl=$(Get-PkiLeafDays -Level $lvl)")
        $san = [ordered]@{ Dns = @('placeholder.example.com'); Ip = @(); Email = @(); Given = $true }
        $dn = Get-PkiLeafDn -Level $lvl -San $san -CommonName '__CN__'
        [void]$L.Add("DN_$lvl=$(& $q (($dn | ForEach-Object { '{0}={1}' -f $_[0], ($_[1] -replace '\|', '/') }) -join '|'))")
    }
    [void]$L.Add("CRL_URLS=$(& $q (@($c.CrlUrls) -join ' '))")
    [void]$L.Add("OCSP_URLS=$(& $q (@($c.OcspUrls) -join ' '))")
    [void]$L.Add("CA_ISSUER_URLS=$(& $q (@($c.CaIssuerUrls) -join ' '))")
    $ls = Get-PkiLeafSan
    [void]$L.Add("LEAF_SAN_DNS=$(& $q (@($ls.Dns) -join ' '))")
    [void]$L.Add("LEAF_SAN_IP=$(& $q (@($ls.Ip) -join ' '))")
    [void]$L.Add("LEAF_SAN_EMAIL=$(& $q (@($ls.Email) -join ' '))")
    $dev = Get-PkiDevelopmentSan
    [void]$L.Add("DEV_SAN_DNS=$(& $q (@($dev.Dns) -join ' '))")
    [void]$L.Add("DEV_SAN_IP=$(& $q (@($dev.Ip) -join ' '))")
    [void]$L.Add("DEV_SAN_EMAIL=$(& $q (@($dev.Email) -join ' '))")
    $cm = if ($c.Bound.Contains('ContactEmail')) { [string]$c.Bound['ContactEmail'] } else { Get-PkiIniValue -Ini $c.Ini -Section 'subject_ov' -Key 'ContactEmail' -Default 'info@nextmantra.com' }
    [void]$L.Add("CONTACT_EMAIL=$(& $q $cm)")
    $ts = Get-PkiTimestampSettings
    [void]$L.Add("TSA_DAYS=$($ts.Days)")
    [void]$L.Add("TSA_POLICY_OID=$(& $q ([string]$ts.PolicyOid))")
    [void]$L.Add("RSA_PSS=$(if ($c.RsaPss) { 1 } else { 0 })")
    [void]$L.Add("PKI_RELEASE=$([int]$c.Release)")
    [void]$L.Add("PKI_VARIANT=$(& $q $(if ($c.NoCaRevocationInfo) { 'NoCR' } else { 'normal' }))")
    [void]$L.Add("OCSP_DAYS=$([int]$c.OcspDays)")
    foreach ($pair in @(@('PERSON_', (Get-PkiPersonSettings)), @('OFFICE_', (Get-PkiOfficeSettings)))) {
        $pre = $pair[0]; $s = $pair[1]
        foreach ($k in $s.Keys) {
            $name = $pre + (($k -creplace '([a-z])([A-Z])', '$1_$2').ToUpperInvariant())
            $v = $s[$k]; if ($v -is [bool]) { $v = $v.ToString().ToLowerInvariant() }
            [void]$L.Add("$name=$(& $q $v)")
        }
    }
    $ids = [System.Collections.Generic.List[string]]::new()
    foreach ($ca in $c.Catalog) {
        if ($ca.Kind -ne 'intermediate') { continue }       # all intermediates: Classic 1-2 and Quantum 3-4 (the generators use 1-2, SignCsr also 3-4)
        $p = Get-PkiCaPaths -Ca $ca
        $base = [System.IO.Path]::Combine($ca.RelDir, $ca.Id) -replace '\\', '/'
        $fam = if ($null -ne $ca.Actual) { [string]$ca.Actual.Family } else { 'rsa' }
        $md = Get-PkiIssueMd -Kind 'intermediate' -Family $fam
        [void]$ids.Add($ca.Id)
        $slugBase = $ca.Slug -replace '(-nocr)?(-r\d+)?$', ''      # the shell adds -nocr / -rN itself, from the manifest of the PKI folder it picks
        [void]$L.Add("CA_$($ca.Id -replace '-', '_')=$(& $q "$base|$slugBase|$fam|$md")")
    }
    [void]$L.Add("CA_IDS=$(& $q ($ids -join ' '))")
    Write-Utf8NoBom -Path $Path -Content (($L -join "`n") + "`n")
}

# 7.9.5: the scripts that issue or sign. A kit WITHOUT keys (-DevKitNoKeys) leaves all of them out: it is a trust kit only.
$script:PkiDevKitIssuerScripts = @('GenerateLeafCertificate', 'GeneratePersonLeafCertificate', 'GenerateOffice365LeafCertificate', 'GenerateCodeSigningCertificate', 'SignCsr', 'Sign-Code')
$script:PkiDevKitIssuerManuals = @('GenerateLeafCertificate-MANUAL.txt', 'GeneratePersonLeafCertificate-MANUAL.txt', 'GenerateOffice365LeafCertificate-MANUAL.txt', 'GenerateCodeSigningCertificate-MANUAL.txt', 'SignCsr-MANUAL.txt', 'Sign-Code-MANUAL.txt')

function Copy-PkiDevKitTree {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Kit, [bool]$WithKeys = $true, [string[]]$ConfigPaths = @(), [string]$DefaultProfile)
    Ensure-PkiDirectory -Path $Kit
    $issuers = $script:PkiDevKitIssuerScripts
    # scripts and project files the PowerShell generators and the transport need
    $top = [System.Collections.Generic.List[string]]::new()
    foreach ($f in 'PkiTransport.ps1', 'Unpack-PkiTransport.ps1', 'Create-WebServerConfig.ps1', 'Install-DevEnvironment.ps1', '.gitattributes') { [void]$top.Add($f) }
    if ($WithKeys) { foreach ($n in $issuers) { [void]$top.Add("$n.ps1") } }
    foreach ($f in $top) {
        $src = Join-Path $Root $f
        if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Item -LiteralPath $src -Destination $Kit -Force }
        elseif ($f -ne '.gitattributes') { throw "DevKit: $src is missing." }
    }
    # 7.9.8: the configuration of EVERY company in the kit (<name>_pki.cnf), so -Pki <name> works in the kit as on the master
    if (@($ConfigPaths).Count -eq 0) { $ConfigPaths = @($script:Pki.ConfigPath) }
    foreach ($cp in @($ConfigPaths | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $cp -PathType Leaf)) { throw "DevKit: the configuration $cp is missing." }
        Copy-Item -LiteralPath $cp -Destination $Kit -Force
    }
    # pki_tools.cnf of the kit: the default company of the kit is its default PKI (the scripts of the kit need -Pki only for another one)
    if (-not $DefaultProfile) { $DefaultProfile = $script:Pki.Profile }
    $tools = Join-Path $Root 'pki_tools.cnf'
    $tt = if (Test-Path -LiteralPath $tools) { [System.IO.File]::ReadAllText($tools) } else { "[ general ]`nDefaultPki = agantra`n" }
    $tt = if ($tt -match '(?im)^\s*DefaultPki\s*=') { [regex]::Replace($tt, '(?im)^(\s*DefaultPki\s*=).*$', "`$1 $DefaultProfile") } else { "[ general ]`nDefaultPki = $DefaultProfile`n" + $tt }
    Write-Utf8NoBom -Path (Join-Path $Kit 'pki_tools.cnf') -Content $tt
    $shTop = @('pki-transport.sh', 'Install-DevEnvironment.sh', 'Create-WebServerConfig.sh')
    if ($WithKeys) { $shTop += 'Sign-Code.sh' }
    foreach ($f in $shTop) {
        $src = Get-PkiDevKitSourceFile -Root $Root -Name $f
        if ($null -eq $src) { throw "DevKit: $f is missing." }
        Copy-Item -LiteralPath $src -Destination $Kit -Force
    }
    $sc = Join-Path $Kit 'scripts'; Ensure-PkiDirectory -Path $sc
    foreach ($f in Get-ChildItem -LiteralPath (Join-Path $Root 'scripts') -File | Where-Object { $_.Extension -eq '.ps1' -and $_.Name -ne 'PkiBackupCommon.ps1' }) { Copy-Item -LiteralPath $f.FullName -Destination $sc -Force }
    # the DevKit's own files (devkit\ in the project)
    $dk = Join-Path $Root 'devkit'
    if (-not (Test-Path -LiteralPath $dk -PathType Container)) { throw "DevKit: the folder $dk is missing." }
    foreach ($f in Get-ChildItem -LiteralPath $dk -File | Where-Object { $_.Name -notlike 'START-HERE*.txt' }) {
        if (-not $WithKeys -and $issuers -contains $f.BaseName) { continue }        # GenerateLeafCertificate.sh, SignCsr.sh, ...
        Copy-Item -LiteralPath $f.FullName -Destination $Kit -Force
    }
    # 7.9.5: how to run the scripts on Windows (execution policy, Windows Sandbox), at the top of the kit
    $run = Get-PkiDevKitSourceFile -Root $Root -Name 'RUN-SCRIPTS-WINDOWS.txt'
    if ($run) { Copy-Item -LiteralPath $run -Destination $Kit -Force }
    # 5.2.2: the destination tools - CSR maker and OpenSSL installer (templates in trustkit\)
    foreach ($f in 'New-PkiCsr.ps1', 'Prepare-Computer.ps1', 'new-pki-csr.sh', 'prepare-computer.sh') {
        $src = Join-Path (Join-Path $Root 'trustkit') $f
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "DevKit: $src is missing." }
        Copy-Item -LiteralPath $src -Destination $Kit -Force
    }
    if ($WithKeys) {
        # lib\: the shell libraries of the generators and SignCsr (not needed by a trust kit)
        $lib = Join-Path $Kit 'lib'; Ensure-PkiDirectory -Path $lib
        foreach ($f in Get-ChildItem -LiteralPath (Join-Path $dk 'lib') -File) { Copy-Item -LiteralPath $f.FullName -Destination $lib -Force }
    }
    # manuals
    $docs = Join-Path $Kit 'docs'; Ensure-PkiDirectory -Path $docs
    $manuals = @('DevKit-MANUAL.txt', 'PkiTransport-MANUAL.txt', 'NewPkiCsr-MANUAL.txt', 'PrepareComputer-MANUAL.txt', 'Install-DevEnvironment-MANUAL.txt', 'Create-WebServerConfig-MANUAL.txt', 'RUN-SCRIPTS-WINDOWS.txt')
    if ($WithKeys) { $manuals += $script:PkiDevKitIssuerManuals }
    foreach ($n in $manuals) {
        $src = Get-PkiDevKitSourceFile -Root $Root -Name $n
        if ($src) { Copy-Item -LiteralPath $src -Destination $docs -Force } else { Write-PkiLog "DevKit: manual $n not found (skipped)." 'WARN' }
    }
}

function Add-PkiDevKitServerKit {
    <#
    .SYNOPSIS
        Puts the SERVER KIT into the DevKit as the folder  server\ : server\linux\pki-server\pki-server.sh (+ the OCSP dispatcher and the time stamp service),
        server\pki\ = this PKI WITHOUT any private key (publish, CA certificates, index.txt, server\ files), the manuals and README-SERVER-PACKAGE.txt.
        It is the package of  New-PkiServerPackage.ps1  (no key is ever in it; the package is scanned) unpacked into the kit. ONE kit serves all four
        installs on Ubuntu 24.04 / 26.04:  CRL only (--crl-only), CRL + OCSP (--no-tsa), time stamp only (--tsa-only), everything (no flag).
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Kit, [Parameter(Mandatory)][string]$PkiRoot, [Parameter(Mandatory)][string]$Work, [string]$RootName = 'server', [string]$Company)
    $np = Join-Path $Root 'New-PkiServerPackage.ps1'
    if (-not (Test-Path -LiteralPath $np -PathType Leaf)) { throw "DevKit: $np is missing (the server kit goes into the DevKit; -DevKitNoServer leaves it out)." }
    $zip = Join-Path $Work "$RootName-kit.zip"
    $pw = (Get-Process -Id $PID).Path
    $na = @('-NoProfile', '-File', $np, '-PkiRoot', $PkiRoot, '-Output', $zip, '-RootName', $RootName, '-Force')
    if ($Company) { $na += @('-PkiProfile', $Company) }          # 7.9.8: the configuration of the company of THIS PKI folder
    $out = & $pw @na 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $zip)) { throw "DevKit: the server kit could not be made (exit $LASTEXITCODE): $((@($out) | Select-Object -Last 3) -join ' | ')" }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $Kit)
    Remove-Item -LiteralPath $zip -Force
    Write-PkiLog "DevKit: the server kit of $(Split-Path -Leaf $PkiRoot) is in the folder $RootName\ (pki-server.sh: CRL, OCSP, time stamping; no private key)." 'OK'
}

function ConvertTo-PkiLf {
    # shell scripts must have LF line endings: a CRLF file fails on Linux with  $'\r': command not found
    param([Parameter(Mandatory)][string]$Path)
    $t = [System.IO.File]::ReadAllText($Path)
    if ($t.Contains("`r")) { [System.IO.File]::WriteAllText($Path, ($t -replace "`r`n", "`n" -replace "`r", "`n"), [System.Text.UTF8Encoding]::new($false)) }
}

function New-PkiDevKitArchive {
    # zip (the .NET engine; unix mode 755 for *.sh, 644 for the rest - Linux honours it when the zip is made on Linux; Windows-made zips lose
    # the bit, which is why Make-ShExecutable.ps1 / make-executable.sh exist) or 7z (7-Zip, no password: the .certpacked inside is encrypted).
    param([Parameter(Mandatory)][string]$KitDirectory, [Parameter(Mandatory)][string]$OutFile, [ValidateSet('zip', '7z')][string]$Format = 'zip', [string]$SevenZipPath)
    if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
    Ensure-PkiDirectory -Path (Split-Path -Parent $OutFile)
    $top = Split-Path -Leaf $KitDirectory
    if ($Format -eq '7z') {
        $x = Find-PkiSevenZip -Explicit $SevenZipPath
        if (-not $x) { throw '-ArchiveFormat 7z needs 7-Zip; none found (winget install 7zip.7zip, or use the default zip).' }
        $parent = Split-Path -Parent $KitDirectory
        $r = Invoke-PkiSevenZip -Exe $x -Arguments @('a', '-t7z', '-mx=9', '-bd', '-y', $OutFile, $top) -WorkingDirectory $parent
        if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $OutFile)) { throw "7-Zip failed (exit $($r.ExitCode))." }
        return
    }
    Add-Type -AssemblyName System.IO.Compression
    $fs = [System.IO.File]::Create($OutFile)
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            $rootLen = $KitDirectory.TrimEnd('\', '/').Length
            foreach ($f in Get-ChildItem -LiteralPath $KitDirectory -Recurse -File -Force | Sort-Object FullName) {
                $rel = $f.FullName.Substring($rootLen).TrimStart('\', '/') -replace '\\', '/'
                $e = $zip.CreateEntry("$top/$rel", [System.IO.Compression.CompressionLevel]::Optimal)
                $mode = if ($f.Extension -in '.sh', '.py') { 0x81ED } else { 0x81A4 }       # 100755 / 100644
                $e.ExternalAttributes = ($mode -shl 16)
                $e.LastWriteTime = [DateTimeOffset]::Now
                $in = [System.IO.File]::OpenRead($f.FullName); $outS = $e.Open()
                try { $in.CopyTo($outS) } finally { $outS.Dispose(); $in.Dispose() }
            }
        }
        finally { $zip.Dispose() }
    }
    finally { $fs.Dispose() }
}

function New-PkiDevKit {
    <#
    .SYNOPSIS
        Builds the DevKit archive. Returns @{ Path; Folder; Files; Bytes; Package }.
    #>
    param(
        [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$Password,
        [ValidateSet('zip', '7z')][string]$KitFormat = 'zip', [ValidateSet('zip', '7z')][string]$PackageFormat = 'zip',
        [string]$SevenZipPath, [string]$Comment = '', [string]$LeafRoot, [bool]$WithKeys = $true, [switch]$NoVerify, [bool]$WithServer = $true,
        # 7.9.8: the PKI folders of the kit (Resolve-PkiPackPkis: default every company, release, normal and NoCR) and the -Ca choice
        [Parameter(Mandatory)][object[]]$Pkis, [string[]]$CaFilter = @(), [hashtable]$Selection
    )
    $work = Join-Path ([System.IO.Path]::GetTempPath()) "devkit-$([guid]::NewGuid().ToString('N'))"
    $kitName = [System.IO.Path]::GetFileNameWithoutExtension($OutFile)
    $kit = Join-Path $work $kitName
    try {
        # the default PKI of the kit: the latest normal release of the default company (pki_tools.cnf DefaultPki), else of the first company
        $profiles = @($Pkis | ForEach-Object { [string]$_.Profile } | Select-Object -Unique)
        $defProfile = Get-PkiDefaultProfileName
        if ($profiles -notcontains $defProfile) { $defProfile = $profiles[0] }
        $ofDefault = @($Pkis | Where-Object { $_.Profile -eq $defProfile })
        $defPki = @($ofDefault | Where-Object { -not $_.NoCr } | Sort-Object Release -Descending) + @($ofDefault | Sort-Object Release -Descending) | Select-Object -First 1
        $configs = @(foreach ($p in $profiles) { (Resolve-PkiProfile -ScriptRoot $Root -Name $p).ConfigPath })
        Copy-PkiDevKitTree -Root $Root -Kit $kit -WithKeys $WithKeys -ConfigPaths $configs -DefaultProfile $defProfile
        if ($WithServer) {
            # one server kit per PKI folder: server\ for a kit of ONE PKI, server-<folder>\ for each PKI of a kit of several
            foreach ($pk in $Pkis) { Add-PkiDevKitServerKit -Root $Root -Kit $kit -PkiRoot ([string]$pk.Path) -Company ([string]$pk.Profile) -Work $work -RootName $(if (@($Pkis).Count -eq 1) { 'server' } else { "server-$($pk.Folder)" }) }
        }
        if ($WithKeys) {
            # the settings of EVERY PKI for the shell generators: env\<folder>.env (from the configuration of its company), env\pkis.tsv,
            # and devkit.env = the default PKI. They and the examples are read by the generators only.
            $envDir = Join-Path $kit 'env'; Ensure-PkiDirectory -Path $envDir
            $tsv = [System.Collections.Generic.List[string]]::new(); [void]$tsv.Add("# folder`tcompany`trelease`tnocr   (PkiTransport.ps1 -DevKit; the shell generators choose with --pki / --release / --no-ca-revocation-info)")
            foreach ($pk in $Pkis) {
                Initialize-PkiConfiguration -ScriptRoot $Root -Bound @{ PkiRoot = [string]$pk.Path; PkiProfile = [string]$pk.Profile }
                [void](Import-PkiExisting -SkipProviders)
                Write-PkiDevKitEnv -Path (Join-Path $envDir "$($pk.Folder).env")
                [void]$tsv.Add("$($pk.Folder)`t$($pk.Profile)`t$([int]$pk.Release)`t$(if ($pk.NoCr) { 1 } else { 0 })")
            }
            Write-Utf8NoBom -Path (Join-Path $envDir 'pkis.tsv') -Content (($tsv -join "`n") + "`n")
            Copy-Item -LiteralPath (Join-Path $envDir "$($defPki.Folder).env") -Destination (Join-Path $kit 'devkit.env') -Force
            Initialize-PkiConfiguration -ScriptRoot $Root -Bound @{ PkiRoot = [string]$defPki.Path; PkiProfile = [string]$defPki.Profile }
            [void](Import-PkiExisting -SkipProviders)
            $ex = Join-Path $kit 'examples'; Ensure-PkiDirectory -Path $ex
            [void](Write-PkiPersonExample -Path (Join-Path $ex 'persons.example.json'))
            [void](Write-PkiOfficeExample -Path (Join-Path $ex 'office365.example.json'))
        }
        # START-HERE.txt from the template (START-HERE-TRUST.txt for a kit without keys)
        $tpl = Join-Path (Join-Path $Root 'devkit') $(if ($WithKeys) { 'START-HERE.txt' } else { 'START-HERE-TRUST.txt' })
        if (Test-Path -LiteralPath $tpl) {
            $t = [System.IO.File]::ReadAllText($tpl).Replace('{{VERSION}}', [string]$script:PkiGeneratorVersion).Replace('{{DATE}}', [DateTime]::UtcNow.ToString('yyyy-MM-dd')).Replace('{{PACKAGE}}', "$kitName.certpacked").Replace('{{KEYS}}', $(if ($WithKeys) { 'the CA certificates AND the private keys of the ISSUING (intermediate) CAs - no root key' } else { 'the CA certificates only (no private keys): the generators cannot issue' }))
            Write-Utf8NoBom -Path (Join-Path $kit 'START-HERE.txt') -Content $t
        }
        # the package
        $pkgFile = Join-Path $kit "$kitName.certpacked"
        $cmt = if ($Comment) { $Comment } else { 'DevKit' }
        $res = New-PkiCertPackage -OutFile $pkgFile -Password $Password -ArchiveFormat $PackageFormat -ZipEncryption 'Aes256' `
            -IncludeLeafCerts:$false -IncludeCaKeys:$WithKeys -IssuingKeysOnly:$WithKeys -LeafRoot $LeafRoot -Comment $cmt -SevenZipPath $SevenZipPath -NoVerify:$NoVerify `
            -Pkis $Pkis -CaFilter $CaFilter -Selection $Selection
        # line endings of every shell file, then SHA256SUMS of the kit
        foreach ($f in Get-ChildItem -LiteralPath $kit -Recurse -File | Where-Object { $_.Extension -in '.sh', '.py', '.env' }) { ConvertTo-PkiLf -Path $f.FullName }
        $sums = [System.Text.StringBuilder]::new()
        foreach ($f in Get-ChildItem -LiteralPath $kit -Recurse -File | Sort-Object FullName) {
            $rel = $f.FullName.Substring($kit.TrimEnd('\', '/').Length).TrimStart('\', '/') -replace '\\', '/'
            [void]$sums.Append("$(Get-PkiFileSha256 -Path $f.FullName)  $rel`n")
        }
        Write-Utf8NoBom -Path (Join-Path $kit 'SHA256SUMS') -Content $sums.ToString()
        New-PkiDevKitArchive -KitDirectory $kit -OutFile $OutFile -Format $KitFormat -SevenZipPath $SevenZipPath
        $n = @(Get-ChildItem -LiteralPath $kit -Recurse -File).Count
        return [ordered]@{ Path = $OutFile; Folder = $kitName; Files = $n; Bytes = ([System.IO.FileInfo]::new($OutFile)).Length; Package = $res; Format = $KitFormat }
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBX9NL6qnE0dSLu
# oSqUcxWNJ7cSSIn2C6A2eacAQe54gaCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIFQe
# IamuHjenTRdsgDkYLGCAdbFGlkw4TNIbHdv63X5iMA0GCSqGSIb3DQEBAQUABIIC
# AJE/53OJyZ0TMqi16z7i5W5bDzWu8Aevfye2iFS3IsFZYp18oAq54ZAt6Ojx3NBq
# Nquz4Xe9coq87zKwobJzfjJGPOF4W38629hZ7fGvc9bnZq64BS/ZHej9N+lcKih/
# iRVgiCh7/Rt6njJvu8py9h2z2TCcVCBSQUovyh4EWCDeZM4R8b6PldWCmHz+oewt
# cK0sG7CzCtUOl/r/qP8jvoyaiV5d1qR+oWz9L8xVdRgtivDKXXXNUt+mSQSzDbln
# M7LHNAI3Nxs2QC5Z3NMSi77aQt9uovg2mVd2jB+398c2gDDfx1XC/vp+8DBa1H11
# xmtbOrDBORNcLpfwQp3cSHVb6NWW12ptsd2BiKsyEk/cpcUR9X5/ZBmx8vE44Kap
# vhTt7yEC71eGChr7PWhTI2oUbaANNL0jEfJ+Og1RuLAeEjAWSoUtLGkkkJ6kaGPs
# Gi0OXzk/YRXIe6GkCJrIPT+6JqsyEvWNkoJbxOfYGoxOWCDuivOHiX9ure/tV3/Y
# MHIjkmt09nxAhiVcFJt1U+vI41h5KE30lmlvHRAJo0m4ohNKOCOIFMNz4mCSaav8
# pa0hfQ5/GxtUrdQ+WZfz35xWL+LPivJI7vcQ4cTcD8rylM2oyxzI6Xcjx55no+jW
# 9d4EkLn6N+Ez1xdOF4T/zUoT1m0xPTA6lzdA+xKjfq5eoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM1M1owLwYJKoZIhvcNAQkEMSIEIG+0eF8SeFQ0
# XPNSzZL5ktDvf2JOeJHbn25uO0txcCFBMA0GCSqGSIb3DQEBAQUABIICAI3XUnK5
# 1N6ZRvw9QCtfflRp6wuG/6/LDkjVDHE74WdwUG1OxjKc8bJs74hlSqzZFpiNAYxe
# cIs1WDk1R/2qHhl205omdJT845ZjiTAuU2b4jDlECDRbog7cwGf4RYaIyo2fdf1g
# uPmJSSTO8PApmQrFez1qp7+yDr/xPmsZisGyMxKsqzPDli5qC79TwDojtiNV6Tr3
# K+K0+tr1WMBNwfiDWOf0IHgyAjtmW2vH2SOstFQBNF9r8LMf6iOMQVi70+dzn539
# /in8ck3pcRPJ79F5+Q/Pn+GFozLF/r2bqzqKhrObXWxy0lsErBrjyVaP13kMeeSr
# O4r7ZaKlTSs5vtsCmn9uzjFff1M0Ba2JkNAUbEPgF/Awf3FDFJ287ogLze35uYCX
# Kz3MYiFeN9yEjSX6nIUvq39zzy1w01C4nYAqAUjaj7yIp4PgNO3DdLuVaPE6QJy7
# Tj2p0v5WB3X0KaMRyZ6anP1hfRmmD/21PrG+BdiWHT0C+xsWjF5Uokrfp+60arGU
# G/ImJFVItBtjIuIQePkPqxo+P6O7n2XYMEf67l8V9wJZIgrovRSQeACHZja8il9t
# LvOtWTAjBC/SepQ9JHIdYjitKqq8t5wgR4ze3TSl7YftveWJlSK4sOiQ8HLkDeM8
# VJHg0vSAZ6wHtCkXzxjKQIzyacpNLV4BnPI6
# SIG # End signature block
