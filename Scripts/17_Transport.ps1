# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 17_Transport.ps1  -  Phase C: carry a PKI to another machine as a password-protected ".certpacked" file
#
# SOURCE        PkiTransport.ps1 -Pack            makes the .certpacked (this module: plan, manifest, pack)
# DESTINATION   Unpack-PkiTransport.ps1           unpacks only (this module: open, verify, export)
#               PkiTransport.ps1 -Install         Windows 11 24H2 or newer, Windows Server 2025 / 2022: scan, unpack, install the trust
#               pki-transport.sh                  Linux and macOS: unpack and install the trust (own script)
#
# What goes into a package (the "scope"):
#   CA certificates only (default)   public certificates, chains and bundles: enough to TRUST the PKI
#   + -IncludeLeafCerts              the leafcerts folders (they contain the PRIVATE KEYS of the leaves)
#   + -IncludeCaKeys                 the whole pki folder with the CA private keys: the destination can ISSUE too
#
# Inside the archive:
#   certpack.json  certpack.tsv  SHA256SUMS  README.txt          description, SHA-256 of every file
#   ca\roots\<slug>.crt        ca\intermediates\<slug>.crt        every root (Enterprise, Track, Quadrant) / DV OV EV CA
#   (7.9.1, several PKIs: ca\roots\<folder>-<slug>.crt ..., ca\publish\<folder>\, pki\<folder>\ - the -Pack default)
#   ca\ca-bundle-roots.crt     ca\ca-bundle-all.crt               all roots / all CAs in one PEM file
#   ca\chains\<slug>-fullchain.crt                                intermediate + its parents, one PEM file each
#   ca\publish\...   ca\external-chain.pem   ca\cross-sign\...    CRLs, public-CA chain, cross-certificates (if any)
#   leafcerts\...                                                 (-IncludeLeafCerts)
#   pki\...                                                       (-IncludeCaKeys)
#
# Provides : Get-PkiWindowsSupport, Get-PkiDestinationOpenSsl, Test-PkiPackagePassword, New-PkiPackagePassword,
#            Read-PkiPackagePassword, Get-PkiPackagePlan, New-PkiCertPackage, Open-PkiCertPackage,
#            Get-PkiPackageSelection, Export-PkiPackageSelection, Install-PkiPackageWindows,
#            Remove-PkiPackageTrustWindows, Write-PkiTransportKit, Write-PkiScanLine
#            7.9.1 (several PKIs in one package, the strict replace): Resolve-PkiPackPkis, Select-PkiCaTree,
#            Get-PkiMultiPackagePlan, Get-PkiPackagePkiList, Get-PkiTaggedManifest, Select-PkiPackageContent,
#            Write-PkiPackagePkiTable, Read-PkiTrustLedger, Update-PkiTrustLedger, Get-PkiOldTrustPlan, Remove-PkiOldTrustWindows
# Requires : 00_Common, 02_OpenSSL, 07_TrustStore, 09_Administrator, 16_CertPack
#            (packing also 01 - 04, 12, 13: the 'Library' set)
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PkiPackageExtension = '.certpacked'
$script:PkiMinWindowsBuild = 26100                  # Windows 11 24H2 / Windows Server 2025 (5.0.0; before: 25H2). Windows Server 2022 (20348) is allowed too: classic only
$script:PkiMinWindowsName = 'Windows 11 24H2'
$script:PkiMinOpenSsl = [version]'4.0.1'
$script:PkiTestedOpenSslMax = [version]'4.0.3'
$script:PkiPackageSelections = @('roots', 'intermediates', 'chains', 'ca', 'leafcerts', 'pki', 'all', 'fullchain')

# ------------------------------------------------------------
# Scans
# ------------------------------------------------------------
function Write-PkiScanLine {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')][string]$Status, [string]$Text = '')
    $color = switch ($Status) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } 'FAIL' { 'Red' } default { 'Gray' } }
    Write-Host ('[{0}] {1,-30} {2}' -f $Status, $Name, $Text) -ForegroundColor $color
}

function Get-PkiWindowsSupport {
    <#
    .SYNOPSIS
        Is this machine a supported destination for installing the trust? Windows 11 24H2 (build 26100) or newer, Windows Server 2025, or Windows Server 2022
        (classic certificates only). Windows 10 and older, Windows 11 before 24H2, Windows Server before 2022: not supported.
    .PARAMETER Simulate
        For tests: @{ IsWindows; Major; Minor; Build; ProductType; Caption; DisplayVersion; Ubr }
    #>
    param([hashtable]$Simulate)
    $i = [ordered]@{ IsWindows = $false; Caption = ''; Major = 0; Minor = 0; Build = 0; Ubr = 0; ProductType = 0; DisplayVersion = '' }
    if ($null -ne $Simulate) { foreach ($k in $Simulate.Keys) { $i[$k] = $Simulate[$k] } }
    elseif ($IsWindows) {
        $i.IsWindows = $true
        try {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            $i.Caption = [string]$os.Caption; $i.ProductType = [int]$os.ProductType
            $v = [version]$os.Version; $i.Major = $v.Major; $i.Minor = $v.Minor; $i.Build = [int]$os.BuildNumber
        }
        catch {
            $v = [System.Environment]::OSVersion.Version; $i.Major = $v.Major; $i.Minor = $v.Minor; $i.Build = $v.Build; $i.ProductType = 1
        }
        try {
            $rk = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
            if ($rk.PSObject.Properties['DisplayVersion']) { $i.DisplayVersion = [string]$rk.DisplayVersion }
            if ($rk.PSObject.Properties['UBR']) { $i.Ubr = [int]$rk.UBR }
        }
        catch { }
    }
    else { $i.Caption = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription }

    $reason = ''
    if (-not $i.IsWindows) { $reason = 'This is not Windows. On Linux and macOS use pki-transport.sh.' }
    elseif ($i.Major -lt 10) {
        $old = switch ("$($i.Major).$($i.Minor)") { '6.1' { 'Windows 7' } '6.2' { 'Windows 8' } '6.3' { 'Windows 8.1' } '6.0' { 'Windows Vista' } '5.1' { 'Windows XP' } default { "Windows $($i.Major).$($i.Minor)" } }
        $reason = "$old (and every Windows before Windows 11 24H2 / Windows Server 2022) is not supported."
    }
    elseif ($i.ProductType -ne 1) {
        # Windows Server (Server 2022 build 20348 = classic certificates only; Server 2025 = everything). The edition rules are in scripts\00a_Platform.ps1.
        if ($i.Build -lt 20348) { $reason = "Windows Server before 2022 (build $($i.Build)) is not supported." }
        elseif ($i.Build -ge 22000 -and $i.Build -lt $script:PkiMinWindowsBuild) { $reason = "This Windows Server build ($($i.Build)) is not supported: Windows Server 2022 (RTM) or Windows Server 2025 (build 26100 or newer)." }
    }
    elseif ($i.Build -lt 22000) { $reason = "Windows 10 (build $($i.Build)) is not supported." }
    elseif ($i.Build -lt $script:PkiMinWindowsBuild) { $reason = "Windows 11 before 24H2 (build $($i.Build)) is not supported. Update to Windows 11 24H2 (build $($script:PkiMinWindowsBuild)) or newer." }
    $name = if (-not $i.IsWindows) { $i.Caption }
            elseif ($i.Build -ge 22000) { "Windows 11 $(if ($i.DisplayVersion) { $i.DisplayVersion } else { 'build ' + $i.Build })" }
            elseif ($i.Major -ge 10) { 'Windows 10' } else { "Windows $($i.Major).$($i.Minor)" }
    return [ordered]@{
        Supported = ($reason -eq ''); Reason = $reason; Name = $name; Caption = $i.Caption; Build = $i.Build; Ubr = $i.Ubr
        DisplayVersion = $i.DisplayVersion; ProductType = $i.ProductType; IsWindows = $i.IsWindows
        Required = "$($script:PkiMinWindowsName) (build $($script:PkiMinWindowsBuild)) or newer, Windows Server 2025, or Windows Server 2022 (classic certificates only)"
    }
}

function Get-PkiDestinationOpenSsl {
    <#
    .SYNOPSIS
        Finds an OpenSSL 4.0.1 or newer (4.0.1 to 4.0.3 is the tested range). Status: Ok | TooOld | Missing.
    #>
    param([string]$ExplicitPath)
    $found = [System.Collections.Generic.List[object]]::new()
    $cands = if ($ExplicitPath) { @($ExplicitPath) } else { @(Get-PkiOpenSslCandidates) }
    foreach ($exe in $cands) {
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
        $v = Get-PkiOpenSslVersionOf -Exe $exe
        if ($null -ne $v) { [void]$found.Add($v) }
    }
    $good = @($found | Where-Object { $_.Product -eq 'OpenSSL' -and ([version]::new($_.Major, $_.Minor, $_.Patch) -ge $script:PkiMinOpenSsl) })
    $best = $null
    if ($good.Count -gt 0) { $best = $good | Sort-Object -Property @{ Expression = 'Major'; Descending = $true }, @{ Expression = 'Minor'; Descending = $true }, @{ Expression = 'Patch'; Descending = $true } | Select-Object -First 1 }
    $anyOpenSsl = @($found | Where-Object { $_.Product -eq 'OpenSSL' }).Count -gt 0
    $status = if ($null -ne $best) { 'Ok' } elseif ($anyOpenSsl) { 'TooOld' } else { 'Missing' }
    return [ordered]@{
        Status = $status; Best = $best; Found = @($found)
        Required = "OpenSSL $($script:PkiMinOpenSsl) or newer (tested up to $($script:PkiTestedOpenSslMax))"
        Newer = ($null -ne $best -and ([version]::new($best.Major, $best.Minor, $best.Patch) -gt $script:PkiTestedOpenSslMax))
    }
}

# ------------------------------------------------------------
# Password
# ------------------------------------------------------------
function Test-PkiPackagePassword {
    # Returns the problems (empty = fine). Printable ASCII only: 7-Zip refuses other characters for AES zip.
    param([AllowEmptyString()][string]$Password)
    $p = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrEmpty($Password)) { [void]$p.Add('the password is empty'); return ,@($p) }
    if ($Password -cnotmatch '^[\x20-\x7E]+$') { [void]$p.Add('only printable ASCII characters are allowed (7-Zip and the other tools cannot agree on anything else)') }
    if ($Password.Length -lt 12) { [void]$p.Add("it has $($Password.Length) characters; at least 12 are required") }
    $classes = 0
    foreach ($re in '[a-z]', '[A-Z]', '[0-9]', '[^A-Za-z0-9]') { if ($Password -cmatch $re) { $classes++ } }
    if ($classes -lt 3) { [void]$p.Add('it must use at least 3 of: lower case, upper case, digits, symbols') }
    return ,@($p)      # the comma keeps an EMPTY list from vanishing
}

function New-PkiPackagePassword {
    # 20 characters, shell-safe symbols only (no quotes, $, !, backslash, space), all four classes present.
    $lower = 'abcdefghijkmnopqrstuvwxyz'; $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; $digit = '23456789'; $sym = '-_.+=@#%'
    $all = $lower + $upper + $digit + $sym
    $rng = [System.Security.Cryptography.RandomNumberGenerator]
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($set in $lower, $upper, $digit, $sym) { [void]$chars.Add($set[$rng::GetInt32($set.Length)]) }
    while ($chars.Count -lt 20) { [void]$chars.Add($all[$rng::GetInt32($all.Length)]) }
    for ($i = $chars.Count - 1; $i -gt 0; $i--) { $j = $rng::GetInt32($i + 1); $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t }
    return (-join $chars)
}

function Read-PkiPackagePassword {
    # Prompts (not echoed). -Confirm asks twice and checks the policy.
    param([switch]$Confirm, [string]$Prompt = 'Package password')
    $s1 = Read-Host -Prompt $Prompt -AsSecureString
    $plain = [System.Net.NetworkCredential]::new('', $s1).Password
    if ($Confirm) {
        $s2 = Read-Host -Prompt "$Prompt (again)" -AsSecureString
        if ($plain -cne [System.Net.NetworkCredential]::new('', $s2).Password) { throw 'The two passwords differ.' }
    }
    return $plain
}

# ------------------------------------------------------------
# SOURCE: what goes into the package
# ------------------------------------------------------------
function Get-PkiFileSha256 {
    # Direct .NET: works for hidden files (.agantra-pki) and streams large files.
    param([Parameter(Mandatory)][string]$Path)
    $fs = [System.IO.File]::OpenRead($Path)
    try { return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($fs)).ToLowerInvariant() }
    finally { $fs.Dispose() }
}

function Get-PkiPackagePlan {
    <#
    .SYNOPSIS
        Collects everything the package will hold. Needs the config and the catalog (Initialize-PkiConfiguration, then
        Import-PkiExisting -SkipProviders): the files are found from the PKI folder, not from stale paths in the manifest.
    .OUTPUTS
        @{ Entries = list of @{ Source; Entry; Role; Sha1; ... }; Staging = folder with the generated files;
           CaList; Leaves }
    #>
    param(
        [Parameter(Mandatory)][string]$LeafRoot, [bool]$IncludeLeafCerts = $false, [bool]$IncludeCaKeys = $false,
        [string[]]$LeafName = @(), [Parameter(Mandatory)][string]$Staging, [bool]$IssuingKeysOnly = $false
    )
    $c = $script:Pki
    Ensure-PkiDirectory -Path $Staging
    $entries = [System.Collections.Generic.List[hashtable]]::new()
    $add = { param($src, $name, $role, $extra) $h = @{ Source = $src; Entry = ($name -replace '\\', '/'); Role = $role }; if ($extra) { foreach ($k in $extra.Keys) { $h[$k] = $extra[$k] } }; [void]$entries.Add($h) }
    $caList = [System.Collections.Generic.List[hashtable]]::new()

    $rootsPem = [System.Text.StringBuilder]::new()
    $allPem = [System.Text.StringBuilder]::new()
    $pemOf = { param($f) ([System.IO.File]::ReadAllText($f)).TrimEnd() + "`n" }

    foreach ($ca in $c.Catalog) {
        $paths = Get-PkiCaPaths -Ca $ca
        if (-not (Test-Path -LiteralPath $paths.Crt)) { throw "The PKI is incomplete: $($paths.Crt) is missing." }
        $b = $c.Built[$ca.Id]
        $isRoot = $ca.Kind -in 'root', 'track', 'quadrant'
        $rel = if ($isRoot) { "ca/roots/$($ca.Slug).crt" } else { "ca/intermediates/$($ca.Slug).crt" }
        $ext = ($b.Contains('externallySigned') -and [bool]$b['externallySigned'])
        & $add $paths.Crt $rel $(if ($isRoot) { 'root' } else { 'intermediate' }) @{ Kind = $ca.Kind; Sha1 = [string]$b['sha1']; Name = [string]$b['commonName']; Store = $(if ($ext) { 'CA' } elseif ($isRoot) { 'Root' } else { 'CA' }); ExternallySigned = $ext; Id = [string]$ca.Id; Parent = [string]$ca.Parent }
        [void]$allPem.Append((& $pemOf $paths.Crt))
        if ($isRoot) { [void]$rootsPem.Append((& $pemOf $paths.Crt)) }
        [void]$caList.Add([ordered]@{
            id = $ca.Id; kind = $ca.Kind; commonName = [string]$b['commonName']; track = $ca.Track; quadrant = $ca.Quadrant; fips = [bool]$ca.Fips
            validation = $ca.Validation; keyAlgorithm = [string]$b['keyAlgorithm']; slug = $ca.Slug; notAfter = [string]$b['notAfter']
            sha1 = [string]$b['sha1']; sha256 = [string]$b['sha256']; externallySigned = $ext; file = $rel
            store = $(if ($ext) { 'CA' } elseif ($isRoot) { 'Root' } else { 'CA' }); parent = [string]$ca.Parent
        })
        if (-not $isRoot) {
            # one fullchain file per intermediate: it + its parents up to and including the Enterprise Root
            $sb = [System.Text.StringBuilder]::new()
            [void]$sb.Append((& $pemOf $paths.Crt))
            foreach ($anc in (Get-PkiCaAncestors -Ca $ca)) { [void]$sb.Append((& $pemOf (Get-PkiCaPaths -Ca $anc).Crt)) }
            $f = Join-Path $Staging "$($ca.Slug)-fullchain.crt"
            Write-Utf8NoBom -Path $f -Content $sb.ToString()
            & $add $f "ca/chains/$($ca.Slug)-fullchain.crt" 'chain' $null
        }
    }
    $f = Join-Path $Staging 'ca-bundle-roots.crt'; Write-Utf8NoBom -Path $f -Content $rootsPem.ToString(); & $add $f 'ca/ca-bundle-roots.crt' 'bundle-roots' $null
    $f = Join-Path $Staging 'ca-bundle-all.crt';   Write-Utf8NoBom -Path $f -Content $allPem.ToString();   & $add $f 'ca/ca-bundle-all.crt' 'bundle' $null

    # public CA chain and cross-certificates, if the Enterprise Root was signed / cross-signed by a public CA
    $rootDir = Join-Path $c.PkiRoot 'root'
    if (Test-Path -LiteralPath (Join-Path $rootDir 'external-chain.pem')) { & $add (Join-Path $rootDir 'external-chain.pem') 'ca/external-chain.pem' 'external' $null }
    $cross = Join-Path $rootDir 'cross-sign'
    if (Test-Path -LiteralPath $cross) {
        foreach ($f in Get-ChildItem -LiteralPath $cross -File -Filter 'root-cross-*' | Where-Object { $_.Extension -in '.crt', '.pem' }) { & $add $f.FullName "ca/cross-sign/$($f.Name)" 'cross' $null }
    }
    # CRLs and the files pki_setup.ps1 wrote for publishing
    if (Test-Path -LiteralPath $c.PublishDir) {
        foreach ($f in Get-ChildItem -LiteralPath $c.PublishDir -File) { & $add $f.FullName "ca/publish/$($f.Name)" 'publish' $null }
    }

    # leafcerts
    $leaves = [System.Collections.Generic.List[object]]::new()
    if ($IncludeLeafCerts) {
        if (-not (Test-Path -LiteralPath $LeafRoot -PathType Container)) { throw "-IncludeLeafCerts: the leaf folder does not exist: $LeafRoot" }
        $tops = @(Get-ChildItem -LiteralPath $LeafRoot -Directory)
        if (@($LeafName).Count -gt 0) { $tops = @($tops | Where-Object { $n = $_.Name; @($LeafName | Where-Object { $n -like $_ }).Count -gt 0 }) }
        if ($tops.Count -eq 0) { throw "-IncludeLeafCerts: no leaf folder in $LeafRoot$(if (@($LeafName).Count) { " matches $($LeafName -join ', ')" })." }
        foreach ($t in $tops) {
            foreach ($f in Get-ChildItem -LiteralPath $t.FullName -Recurse -File) {
                $rel = $f.FullName.Substring($LeafRoot.TrimEnd('\', '/').Length).TrimStart('\', '/')
                & $add $f.FullName "leafcerts/$rel" 'leaf' $null
            }
        }
        $idxPath = Join-Path $LeafRoot 'leaf-index.json'
        if (Test-Path -LiteralPath $idxPath) {
            $all = @(Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json -AsHashtable)
            $topNames = @($tops | ForEach-Object { $_.Name })
            foreach ($e in $all) {
                $folder = [string]$e['folder']; $top = ($folder -split '[\\/]')[0]
                if ($topNames -contains $top) { [void]$leaves.Add($e) }
            }
            $f = Join-Path $Staging 'leaf-index.json'
            Write-Utf8NoBom -Path $f -Content (ConvertTo-Json -InputObject @($leaves) -Depth 6)
            & $add $f 'leafcerts/leaf-index.json' 'leaf-index' $null
        }
    }

    # the whole PKI folder with the CA private keys
    if ($IncludeCaKeys) {
        $root = $c.PkiRoot.TrimEnd('\', '/')
        # -IssuingKeysOnly (DevKit): private keys only inside the folders of the INTERMEDIATE (issuing) CAs. No root, track-root,
        # quadrant-root, OCSP, TSA or old leaf key, and no .pfx/.p12 (they hold keys too). Certificates, CRLs, databases stay.
        $issuingDirs = [System.Collections.Generic.List[string]]::new()
        if ($IssuingKeysOnly) {
            foreach ($ca in $c.Catalog) {
                if ($ca.Kind -in 'root', 'track', 'quadrant') { continue }
                [void]$issuingDirs.Add(([System.IO.Path]::GetFullPath((Split-Path -Parent (Get-PkiCaPaths -Ca $ca).Crt))).TrimEnd('\', '/'))
            }
        }
        $isSecret = { param($f) ($f.Extension -in '.key', '.pfx', '.p12', '.p8', '.pk8') -or ($f.Name -match '(?i)private|\.key\.') }
        foreach ($f in Get-ChildItem -LiteralPath $c.PkiRoot -Recurse -File -Force | Where-Object { $_.Extension -notin '.tmp' -and $_.Name -notlike '*.untrusted.tmp' -and $_.Name -ne 'telemetry.json' }) {
            if ($IssuingKeysOnly -and (& $isSecret $f)) {
                $dir = [System.IO.Path]::GetFullPath($f.DirectoryName).TrimEnd('\', '/')
                $inIssuing = $f.Extension -in '.key' -and ($issuingDirs -contains $dir)
                if (-not $inIssuing) { continue }
            }
            elseif ($IssuingKeysOnly -and $f.Extension -eq '.pem' -and ((Get-Content -LiteralPath $f.FullName -TotalCount 40 -ErrorAction SilentlyContinue) -match 'PRIVATE KEY')) { continue }
            $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
            & $add $f.FullName "pki/$rel" 'pki' $null
        }
    }
    return [ordered]@{ Entries = $entries; Staging = $Staging; CaList = $caList; Leaves = $leaves }
}

# ------------------------------------------------------------
# SOURCE (7.9.1): several PKIs in ONE package - every company, every release, chosen by parameters
# ------------------------------------------------------------
function Resolve-PkiPackPkis {
    <#
    .SYNOPSIS
        Which PKI folders go into a -Pack package. Default (no parameter): EVERY PKI folder in .\pki\ - every company, every
        release, normal and NoCR. The parameters narrow it down:
          -Pki <names or <name>_pki.cnf files>   only these companies
          -Release <n,...>                       only these release numbers        -NoCr   only the NoCR family
          -Latest                                only the latest release of each company
          -PkiRoot <folders>                     exactly these PKI folders (the others are not used)
    .OUTPUTS
        objects: Path, Folder (unique name, used in the package paths), Profile, Release, NoCr, Label
    #>
    param([Parameter(Mandatory)][string]$ScriptRoot, [string[]]$Pki = @(), [int[]]$Release = @(), [switch]$NoCr, [switch]$Latest, [string[]]$PkiRoot = @())
    $out = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $addOne = {
        param([string]$Path)
        $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
        if ($seen.ContainsKey($full)) { return }
        if (-not (Test-Path -LiteralPath (Join-Path $full 'pki-manifest.json') -PathType Leaf)) { throw "No PKI in $full (pki-manifest.json is missing). Build it with pki_setup.ps1, or leave it out." }
        $fi = Get-PkiFolderInfo -Path $full
        $prof = if ($null -ne $fi) { [string]$fi.Profile } else { 'agantra' }
        $rel = if ($null -ne $fi) { [int]$fi.Release } else { 1 }
        $nocr = ($null -ne $fi -and [bool]$fi.NoCr)
        $folder = Split-Path -Leaf $full
        if ($folder -notmatch '^pki-[a-z][a-z0-9]*-(nocr-)?\d{2,}$') { $folder = Get-PkiFolderName -NoCr $nocr -Release $rel -Profile $prof }   # old layouts (pki\, R1, NoCR-R1): a unique, readable name
        foreach ($o in $out) { if ($o.Folder -eq $folder) { throw "Two PKI folders would have the same name in the package ($folder): $($o.Path) and $full. Pack them separately." } }
        $seen[$full] = $true
        [void]$out.Add([pscustomobject]@{ Path = $full; Folder = $folder; Profile = $prof; Release = $rel; NoCr = $nocr; Label = "$prof $(if ($nocr) { 'NoCR ' })R$rel" })
    }
    if (@($PkiRoot | Where-Object { $_ }).Count -gt 0) {
        foreach ($p in @($PkiRoot | Where-Object { $_ })) { & $addOne $p }
        return @($out)
    }
    # the companies: a short name (agantra) or a configuration file (D:\cfg\raksaka_pki.cnf): the name comes from the file name
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($Pki | Where-Object { $_ })) {
        $n = $n.Trim()
        if ($n -match '\.cnf$' -or $n -match '[\\/]') {
            if (-not (Test-Path -LiteralPath $n -PathType Leaf)) { throw "-Pki: the configuration file $n does not exist." }
            $leaf = [System.IO.Path]::GetFileName($n).ToLowerInvariant()
            if ($leaf -notmatch '^(?<n>[a-z][a-z0-9]*)_pki\.cnf$') { throw "-Pki: $n is not a PKI configuration file (the name must be <name>_pki.cnf, like agantra_pki.cnf)." }
            $n = $Matches['n']
        }
        if ($names -notcontains $n.ToLowerInvariant()) { [void]$names.Add($n.ToLowerInvariant()) }
    }
    $all = @(Get-PkiInstalledPkis -ScriptRoot $ScriptRoot)
    $all = @($all | Where-Object { Test-Path -LiteralPath (Join-Path $_.Path 'pki-manifest.json') -PathType Leaf })
    if ($names.Count -gt 0) {
        foreach ($n in $names) {
            if (@($all | Where-Object { $_.Profile -eq $n }).Count -eq 0) {
                $known = @($all | ForEach-Object { $_.Profile } | Select-Object -Unique)
                throw "No PKI is built for '$n'. PKIs found here: $(if ($known.Count) { $known -join ', ' } else { '(none)' }). Build it: .\pki_setup.ps1 -Pki $n"
            }
        }
        $all = @($all | Where-Object { $names -contains $_.Profile })
    }
    if ($NoCr) { $all = @($all | Where-Object { $_.NoCr }) }
    if (@($Release | Where-Object { $_ -gt 0 }).Count -gt 0) {
        $want = @($Release | Where-Object { $_ -gt 0 })
        foreach ($r in $want) { if (@($all | Where-Object { $_.Release -eq $r }).Count -eq 0) { Write-PkiLog "Release R$r was not found$(if ($names.Count) { ' for ' + ($names -join ', ') })$(if ($NoCr) { ' (NoCR)' }): left out." 'WARN' } }
        $all = @($all | Where-Object { $want -contains $_.Release })
    }
    if ($Latest) {
        $keep = [System.Collections.Generic.List[object]]::new()
        foreach ($g in ($all | Group-Object Profile)) {
            $fam = @($g.Group | Where-Object { -not $_.NoCr }); if ($NoCr -or $fam.Count -eq 0) { $fam = @($g.Group) }
            [void]$keep.Add(($fam | Sort-Object Release -Descending | Select-Object -First 1))
        }
        $all = @($keep)
    }
    foreach ($i in $all) { & $addOne $i.Path }
    if ($out.Count -eq 0) { throw "No PKI matches the selection (container $(Get-PkiContainer -ScriptRoot $ScriptRoot)). List the PKIs: .\pki_setup.ps1 -ListPki" }
    return @($out)
}

function Select-PkiCaTree {
    <#
    .SYNOPSIS
        -Ca patterns -> the ids of the CAs of ONE PKI that are taken. A pattern is a CA id (q1-dv), a slug (agantra-q1-dv-g1)
        or a common name; wildcards allowed. A ROOT (Enterprise, track or quadrant root) brings every CA below it; any CA brings
        its parents up to the Enterprise Root (a chain must be complete). No pattern = every CA.
        -Chosen: only the CAs that match and the CAs below a matching root, WITHOUT the parents (whose private keys may be packed).
    #>
    param([Parameter(Mandatory)][object[]]$Cas, [string[]]$Filter = @(), [switch]$Chosen)
    $ids = [System.Collections.Generic.List[string]]::new()
    $byId = @{}; foreach ($c in $Cas) { $byId[[string]$c['id']] = $c }
    $pats = @($Filter | Where-Object { $_ } | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($pats.Count -eq 0) { foreach ($c in $Cas) { [void]$ids.Add([string]$c['id']) }; return @($ids) }
    $addUp = { param($c) $x = $c; $guard = 0; while ($null -ne $x -and $guard -lt 20) { $i = [string]$x['id']; if (-not $ids.Contains($i)) { [void]$ids.Add($i) }; $p = [string]$x['parent']; $x = if ($p -and $byId.ContainsKey($p)) { $byId[$p] } else { $null }; $guard++ } }
    $addDown = $null
    $addDown = { param([string]$Id) foreach ($c in $Cas) { if ([string]$c['parent'] -eq $Id) { $i = [string]$c['id']; if (-not $ids.Contains($i)) { [void]$ids.Add($i) }; & $addDown $i } } }
    foreach ($c in $Cas) {
        $hit = $false
        foreach ($p in $pats) { foreach ($v in @([string]$c['id'], [string]$c['slug'], [string]$c['commonName'])) { if ($v -and $v -like $p) { $hit = $true } } }
        if (-not $hit) { continue }
        if ($Chosen) { $i = [string]$c['id']; if (-not $ids.Contains($i)) { [void]$ids.Add($i) } } else { & $addUp $c }
        if ([string]$c['kind'] -in 'root', 'track', 'quadrant') { & $addDown ([string]$c['id']) }
    }
    return @($ids)
}

function Get-PkiFolderCaFile {
    # The certificate file of a CA of a PKI folder: the path of pki-manifest.json moved into the folder (the folder may have been copied), else publish\<slug>.crt.
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)]$Ca)
    $cands = [System.Collections.Generic.List[string]]::new()
    $cert = [string]$Ca['certificate']
    if ($cert) {
        $norm = $cert -replace '\\', '/'
        $m = [regex]::Match($norm, '/' + [regex]::Escape((Split-Path -Leaf $Folder)) + '/(?<rest>.+)$')
        if ($m.Success) { [void]$cands.Add((Join-Path $Folder ($m.Groups['rest'].Value -replace '/', [System.IO.Path]::DirectorySeparatorChar))) }
        # a renamed PKI folder (pki-default-01 -> pki-agantra-01): the part after the old pki-<name>-NN folder
        $m2 = [regex]::Match($norm, '/pki-[a-z][a-z0-9]*-(?:nocr-)?\d{2,}/(?<rest>.+)$', 'IgnoreCase')
        if ($m2.Success) { [void]$cands.Add((Join-Path $Folder ($m2.Groups['rest'].Value -replace '/', [System.IO.Path]::DirectorySeparatorChar))) }
        [void]$cands.Add($cert)
    }
    if ($Ca['slug']) { [void]$cands.Add((Join-Path (Join-Path $Folder 'publish') "$($Ca['slug']).crt")) }
    foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) { return $c } }
    throw "The certificate of '$($Ca['commonName'])' was not found in $Folder."
}

function Get-PkiMultiPackagePlan {
    <#
    .SYNOPSIS
        What a package of SEVERAL PKIs holds (7.9.1). Read from the pki-manifest.json of every PKI folder; no configuration needed.
        Paths: ca/roots/<folder>-<slug>.crt  ca/intermediates/<folder>-<slug>.crt  ca/chains/<folder>-<slug>-fullchain.crt
               ca/publish/<folder>/...  ca/external/<folder>-external-chain.pem  ca/cross-sign/<folder>-<file>  pki/<folder>/... (keys)
        Every entry carries the company (pki) and the PKI folder (release) it belongs to.
    #>
    param(
        [Parameter(Mandatory)][object[]]$Pkis, [string[]]$CaFilter = @(), [Parameter(Mandatory)][string]$Staging,
        [bool]$IncludeCaKeys = $false, [bool]$IssuingKeysOnly = $false, [bool]$IncludeLeafCerts = $false, [string[]]$LeafName = @(), [string]$LeafRoot
    )
    Ensure-PkiDirectory -Path $Staging
    $entries = [System.Collections.Generic.List[hashtable]]::new()
    $add = { param($src, $name, $role, $extra) $h = @{ Source = $src; Entry = ($name -replace '\\', '/'); Role = $role }; if ($extra) { foreach ($k in $extra.Keys) { $h[$k] = $extra[$k] } }; [void]$entries.Add($h) }
    $caList = [System.Collections.Generic.List[object]]::new(); $pkiList = [System.Collections.Generic.List[object]]::new()
    $rootsPem = [System.Text.StringBuilder]::new(); $allPem = [System.Text.StringBuilder]::new()
    $pemOf = { param($f) ([System.IO.File]::ReadAllText($f)).TrimEnd() + "`n" }
    $restricted = (@($CaFilter | Where-Object { $_ }).Count -gt 0)
    foreach ($pk in $Pkis) {
        $man = Get-Content -LiteralPath (Join-Path $pk.Path 'pki-manifest.json') -Raw | ConvertFrom-Json -AsHashtable
        $cas = @($man['certificateAuthorities'])
        if ($cas.Count -eq 0) { throw "No CA certificate is listed in $(Join-Path $pk.Path 'pki-manifest.json')." }
        $ids = @(Select-PkiCaTree -Cas $cas -Filter $CaFilter)
        $keyIds = @(Select-PkiCaTree -Cas $cas -Filter $CaFilter -Chosen)      # private keys: never of a parent that is only there for the chain
        if ($ids.Count -eq 0) { Write-PkiLog "$($pk.Label): no CA matches -Ca $($CaFilter -join ','); this PKI is left out." 'INFO'; continue }
        $tag = @{ Pki = $pk.Profile; Release = $pk.Folder }
        $byId = @{}; foreach ($c in $cas) { $byId[[string]$c['id']] = $c }
        $fileOf = @{}; $caDirs = @{}; $slugs = @{}; $allSlugs = @{}
        foreach ($c in $cas) { if ($c['slug']) { $allSlugs[[string]$c['slug']] = $true } }
        foreach ($c in $cas) {
            $id = [string]$c['id']; if ($ids -notcontains $id) { continue }
            $src = Get-PkiFolderCaFile -Folder $pk.Path -Ca $c
            $fileOf[$id] = $src
            $kind = [string]$c['kind']; $isRoot = $kind -in 'root', 'track', 'quadrant'
            $ext = ($c.ContainsKey('externallySigned') -and [bool]$c['externallySigned'])
            $slug = if ($c['slug']) { [string]$c['slug'] } else { $id }
            $slugs[$slug] = $true
            if ($keyIds -contains $id) { $caDirs[([System.IO.Path]::GetFullPath((Split-Path -Parent $src))).TrimEnd('\', '/')] = @{ Id = $id; IsRoot = $isRoot } }
            $rel = "ca/$(if ($isRoot) { 'roots' } else { 'intermediates' })/$($pk.Folder)-$slug.crt"
            $store = if ($ext) { 'CA' } elseif ($isRoot) { 'Root' } else { 'CA' }
            & $add $src $rel $(if ($isRoot) { 'root' } else { 'intermediate' }) @{ Kind = $kind; Sha1 = [string]$c['sha1']; Name = [string]$c['commonName']; Store = $store; ExternallySigned = $ext; Pki = $pk.Profile; Release = $pk.Folder; Id = $id; Parent = [string]$c['parent'] }
            [void]$allPem.Append((& $pemOf $src)); if ($isRoot) { [void]$rootsPem.Append((& $pemOf $src)) }
            [void]$caList.Add([ordered]@{
                id = $id; kind = $kind; commonName = [string]$c['commonName']; track = $c['track']; quadrant = $c['quadrant']; fips = [bool]$c['fips']
                validation = $c['validation']; keyAlgorithm = [string]$c['keyAlgorithm']; slug = $slug; notAfter = [string]$c['notAfter']
                sha1 = [string]$c['sha1']; sha256 = [string]$c['sha256']; externallySigned = $ext; file = $rel; store = $store
                parent = [string]$c['parent']; pki = $pk.Profile; release = $pk.Folder
            })
        }
        # one fullchain file per intermediate: it + its parents up to the Enterprise Root
        foreach ($c in $cas) {
            $id = [string]$c['id']; if ($ids -notcontains $id) { continue }
            if ([string]$c['kind'] -in 'root', 'track', 'quadrant') { continue }
            $sb = [System.Text.StringBuilder]::new(); $x = $c; $guard = 0
            while ($null -ne $x -and $guard -lt 20) { $xi = [string]$x['id']; if ($fileOf.ContainsKey($xi)) { [void]$sb.Append((& $pemOf $fileOf[$xi])) }; $p = [string]$x['parent']; $x = if ($p -and $byId.ContainsKey($p)) { $byId[$p] } else { $null }; $guard++ }
            $slug = if ($c['slug']) { [string]$c['slug'] } else { $id }
            $f = Join-Path $Staging "$($pk.Folder)-$slug-fullchain.crt"
            Write-Utf8NoBom -Path $f -Content $sb.ToString()
            & $add $f "ca/chains/$($pk.Folder)-$slug-fullchain.crt" 'chain' $tag
        }
        # the public CA chain and cross-certificates (if the Enterprise Root was signed / cross-signed by a public CA), the CRLs and published files
        $rootDir = Join-Path $pk.Path 'root'
        if (Test-Path -LiteralPath (Join-Path $rootDir 'external-chain.pem')) { & $add (Join-Path $rootDir 'external-chain.pem') "ca/external/$($pk.Folder)-external-chain.pem" 'external' $tag }
        $cross = Join-Path $rootDir 'cross-sign'
        if (Test-Path -LiteralPath $cross) { foreach ($f in Get-ChildItem -LiteralPath $cross -File -Filter 'root-cross-*' | Where-Object { $_.Extension -in '.crt', '.pem' }) { & $add $f.FullName "ca/cross-sign/$($pk.Folder)-$($f.Name)" 'cross' $tag } }
        $pub = Join-Path $pk.Path 'publish'
        if (Test-Path -LiteralPath $pub) {
            foreach ($f in Get-ChildItem -LiteralPath $pub -File) {
                if ($restricted) { $stem = ($f.Name -split '\.')[0]; if ($allSlugs.ContainsKey($stem) -and -not $slugs.ContainsKey($stem)) { continue } }     # the files of a CA that was not chosen stay out
                & $add $f.FullName "ca/publish/$($pk.Folder)/$($f.Name)" 'publish' $tag
            }
        }
        # the PKI folder with the CA private keys
        $keys = 0
        if ($IncludeCaKeys) {
            $root = $pk.Path.TrimEnd('\', '/')
            $isSecret = { param($f) ($f.Extension -in '.key', '.pfx', '.p12', '.p8', '.pk8') -or ($f.Name -match '(?i)private|\.key\.') }
            foreach ($f in Get-ChildItem -LiteralPath $pk.Path -Recurse -File -Force | Where-Object { $_.Extension -notin '.tmp' -and $_.Name -notlike '*.untrusted.tmp' -and $_.Name -ne 'telemetry.json' }) {
                if (($IssuingKeysOnly -or $restricted) -and (& $isSecret $f)) {
                    # only the key of a CHOSEN CA, in its own folder (<id>.key; -IssuingKeysOnly: intermediates only, and only the .key)
                    $dir = [System.IO.Path]::GetFullPath($f.DirectoryName).TrimEnd('\', '/')
                    if (-not $caDirs.ContainsKey($dir)) { continue }
                    $owner = $caDirs[$dir]
                    if ($f.BaseName -ne $owner.Id) { continue }
                    if ($IssuingKeysOnly -and ($owner.IsRoot -or $f.Extension -ne '.key')) { continue }
                    if ($f.Extension -notin '.key', '.pfx') { continue }
                    $keys++
                }
                elseif (($IssuingKeysOnly -or $restricted) -and $f.Extension -eq '.pem' -and ((Get-Content -LiteralPath $f.FullName -TotalCount 40 -ErrorAction SilentlyContinue) -match 'PRIVATE KEY')) { continue }
                elseif (& $isSecret $f) { $keys++ }
                $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
                & $add $f.FullName "pki/$($pk.Folder)/$rel" 'pki' $tag
            }
        }
        [void]$pkiList.Add([ordered]@{ pki = $pk.Profile; release = $pk.Folder; releaseNumber = [int]$pk.Release; noCr = [bool]$pk.NoCr; label = $pk.Label; caCertificates = $ids.Count; privateKeys = $keys; sourcePath = $pk.Path })
    }
    if ($caList.Count -eq 0) { throw "No CA matches -Ca $($CaFilter -join ', '). See the CAs of a PKI with: .\PkiTransport.ps1 -Pack -ListCa" }
    $f = Join-Path $Staging 'ca-bundle-roots.crt'; Write-Utf8NoBom -Path $f -Content $rootsPem.ToString(); & $add $f 'ca/ca-bundle-roots.crt' 'bundle-roots' $null
    $f = Join-Path $Staging 'ca-bundle-all.crt';   Write-Utf8NoBom -Path $f -Content $allPem.ToString();   & $add $f 'ca/ca-bundle-all.crt' 'bundle' $null

    # leafcerts (one folder for the project, as for one PKI)
    $leaves = [System.Collections.Generic.List[object]]::new()
    if ($IncludeLeafCerts) {
        if (-not (Test-Path -LiteralPath $LeafRoot -PathType Container)) { throw "-IncludeLeafCerts: the leaf folder does not exist: $LeafRoot" }
        $tops = @(Get-ChildItem -LiteralPath $LeafRoot -Directory)
        if (@($LeafName).Count -gt 0) { $tops = @($tops | Where-Object { $n = $_.Name; @($LeafName | Where-Object { $n -like $_ }).Count -gt 0 }) }
        if ($tops.Count -eq 0) { throw "-IncludeLeafCerts: no leaf folder in $LeafRoot$(if (@($LeafName).Count) { " matches $($LeafName -join ', ')" })." }
        foreach ($t in $tops) { foreach ($f in Get-ChildItem -LiteralPath $t.FullName -Recurse -File) { & $add $f.FullName ("leafcerts/" + $f.FullName.Substring($LeafRoot.TrimEnd('\', '/').Length).TrimStart('\', '/')) 'leaf' $null } }
        $idxPath = Join-Path $LeafRoot 'leaf-index.json'
        if (Test-Path -LiteralPath $idxPath) {
            $topNames = @($tops | ForEach-Object { $_.Name })
            foreach ($e in @(Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json -AsHashtable)) { if ($topNames -contains (([string]$e['folder']) -split '[\\/]')[0]) { [void]$leaves.Add($e) } }
            $f = Join-Path $Staging 'leaf-index.json'; Write-Utf8NoBom -Path $f -Content (ConvertTo-Json -InputObject @($leaves) -Depth 6)
            & $add $f 'leafcerts/leaf-index.json' 'leaf-index' $null
        }
    }
    return [ordered]@{ Entries = $entries; Staging = $Staging; CaList = $caList; Leaves = $leaves; Pkis = $pkiList }
}

function New-PkiCertPackage {
    <#
    .SYNOPSIS
        Builds the .certpacked file. Returns @{ Path; Format; Encryption; Files; Bytes; Scope }.
    #>
    param(
        [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$Password,
        [ValidateSet('zip', '7z')][string]$ArchiveFormat = 'zip', [ValidateSet('Aes256', 'ZipCrypto')][string]$ZipEncryption = 'Aes256',
        [bool]$IncludeLeafCerts = $false, [bool]$IncludeCaKeys = $false, [bool]$IssuingKeysOnly = $false, [string[]]$LeafName = @(), [string]$LeafRoot,
        [string]$Comment = '', [string]$SevenZipPath, [switch]$NoVerify,
        # 7.9.1: several PKIs (Resolve-PkiPackPkis) and the -Ca choice. Without -Pkis: the ONE PKI of the configuration (DevKit)
        [object[]]$Pkis, [string[]]$CaFilter = @(), [hashtable]$Selection
    )
    $c = $script:Pki
    $multi = ($null -ne $Pkis -and @($Pkis).Count -gt 0)
    $staging = Join-Path ([System.IO.Path]::GetTempPath()) "certpacked-$([guid]::NewGuid().ToString('N'))"
    try {
        if ($multi) {
            $plan = Get-PkiMultiPackagePlan -Pkis $Pkis -CaFilter $CaFilter -Staging (Join-Path $staging 'gen') -IncludeCaKeys $IncludeCaKeys -IssuingKeysOnly $IssuingKeysOnly `
                -IncludeLeafCerts $IncludeLeafCerts -LeafName $LeafName -LeafRoot $LeafRoot
            $pkiList = @($plan.Pkis)
        }
        else {
            $plan = Get-PkiPackagePlan -LeafRoot $LeafRoot -IncludeLeafCerts $IncludeLeafCerts -IncludeCaKeys $IncludeCaKeys -IssuingKeysOnly $IssuingKeysOnly -LeafName $LeafName -Staging (Join-Path $staging 'gen')
            # 7.9.1: the one PKI carries its company and folder too, so the destination can replace an older copy of exactly this PKI
            $oneProf = if ($c.Contains('Profile') -and $c.Profile) { ([string]$c.Profile).ToLowerInvariant() } else { 'agantra' }
            $oneFolder = Split-Path -Leaf ($c.PkiRoot.TrimEnd('\', '/'))
            foreach ($e in $plan.Entries) { if ($e.Role -notin 'bundle', 'bundle-roots', 'leaf', 'leaf-index') { $e['Pki'] = $oneProf; $e['Release'] = $oneFolder } }
            foreach ($ca in $plan.CaList) { $ca['pki'] = $oneProf; $ca['release'] = $oneFolder }
            $pkiList = @([ordered]@{ pki = $oneProf; release = $oneFolder; releaseNumber = [int]$c.Release; noCr = [bool]$c.NoCaRevocationInfo; label = "$oneProf $(if ($c.NoCaRevocationInfo) { 'NoCR ' })R$([int]$c.Release)"; caCertificates = @($plan.CaList).Count; privateKeys = $(if ($IncludeCaKeys) { -1 } else { 0 }); sourcePath = $c.PkiRoot })
        }
        $entries = $plan.Entries
        # de-duplicate by entry name
        $seen = @{}; $uniq = [System.Collections.Generic.List[hashtable]]::new()
        foreach ($e in $entries) { if (-not $seen.ContainsKey($e.Entry)) { $seen[$e.Entry] = $true; [void]$uniq.Add($e) } }
        $entries = $uniq

        $files = foreach ($e in $entries) {
            $fe = [ordered]@{ path = $e.Entry; sha256 = (Get-PkiFileSha256 -Path $e.Source); size = ([System.IO.FileInfo]::new($e.Source)).Length; role = $e.Role }
            if ($e.ContainsKey('Pki') -and $e.Pki) { $fe['pki'] = $e.Pki; $fe['release'] = $e.Release }
            $fe
        }
        $scope = [ordered]@{ caCertificates = $true; leafcerts = $IncludeLeafCerts; caPrivateKeys = $IncludeCaKeys; issuingKeysOnly = ($IncludeCaKeys -and $IssuingKeysOnly); multiPki = (@($pkiList).Count -gt 1) }
        if ($null -ne $Selection) { $scope['selection'] = $Selection }
        $manifest = [ordered]@{
            format = 'agantra-certpacked'; formatVersion = 1
            createdUtc = [DateTime]::UtcNow.ToString('o'); generator = "PkiTransport.ps1 $($script:PkiGeneratorVersion)"
            comment = $Comment
            source = [ordered]@{ machine = [Environment]::MachineName; os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription; pkiRoot = $(if ($multi) { '' } else { $c.PkiRoot }) }
            archive = [ordered]@{ format = $ArchiveFormat; encryption = $(if ($ArchiveFormat -eq '7z') { 'AES-256, headers encrypted' } elseif ($ZipEncryption -eq 'Aes256') { 'AES-256 (WinZip AE-2)' } else { 'ZipCrypto (legacy, weak)' }) }
            scope = $scope
            mode = $(if ($multi) { 'MultiPKI' } elseif ($c.ClassicPki) { 'ClassicPKI' } else { 'Full' }); quadrants = @($(if (-not $multi) { $c.Quadrants }))
            pkis = @($pkiList)
            requirements = [ordered]@{
                windows = "$($script:PkiMinWindowsName) (build $($script:PkiMinWindowsBuild)) or newer, client edition (to install the trust)"
                openssl = "OpenSSL $($script:PkiMinOpenSsl) or newer, tested up to $($script:PkiTestedOpenSslMax)"
                linux = 'Ubuntu, Debian, RHEL / CentOS Stream / Rocky / Oracle / Alma Linux, SUSE / openSUSE (pki-transport.sh); macOS (pki-transport.sh)'
            }
            certificateAuthorities = @($plan.CaList)
            leaves = @($plan.Leaves | ForEach-Object { [ordered]@{ set = $_['set']; folder = (([string]$_['folder']) -replace '\\', '/'); stem = $_['stem']; level = $_['level']; quadrant = $_['quadrant']; purposes = $_['purposes']; keyAlgorithm = $_['keyAlgorithm']; notAfter = $_['notAfter']; sha1 = $_['sha1']; pfx = (@($_['files']) | Where-Object { $_ -like '*.pfx' -and $_ -notlike '*-fips.pfx' } | Select-Object -First 1) } })
            files = @($files)
        }
        # certpack.json, certpack.tsv (for shell scripts: no JSON parser needed), SHA256SUMS, README.txt
        $gen = Join-Path $staging 'gen'
        $jsonF = Join-Path $gen 'certpack.json'; Write-Utf8NoBom -Path $jsonF -Content ($manifest | ConvertTo-Json -Depth 8)
        $tsv = [System.Text.StringBuilder]::new()
        [void]$tsv.Append("# role`tpath`tsha256`tsize`tsha1`tstore`texternallySigned`tkind`tname`tpki`trelease`tid`tparent`n")
        foreach ($e in $entries) {
            $f = $files | Where-Object { $_.path -eq $e.Entry } | Select-Object -First 1
            $sha1 = if ($e.ContainsKey('Sha1')) { $e.Sha1 } else { '' }
            $store = if ($e.ContainsKey('Store')) { $e.Store } else { '' }
            $extS = if ($e.ContainsKey('ExternallySigned') -and $e.ExternallySigned) { '1' } else { '0' }
            $nm = if ($e.ContainsKey('Name')) { $e.Name } else { '' }
            $kd = if ($e.ContainsKey('Kind')) { $e.Kind } else { '' }
            $pkT = if ($e.ContainsKey('Pki')) { $e.Pki } else { '' }; $relT = if ($e.ContainsKey('Release')) { $e.Release } else { '' }
            $idT = if ($e.ContainsKey('Id')) { $e.Id } else { '' }; $parT = if ($e.ContainsKey('Parent')) { $e.Parent } else { '' }
            [void]$tsv.Append("$($e.Role)`t$($e.Entry)`t$($f.sha256)`t$($f.size)`t$sha1`t$store`t$extS`t$kd`t$nm`t$pkT`t$relT`t$idT`t$parT`n")
        }
        $tsvF = Join-Path $gen 'certpack.tsv'; Write-Utf8NoBom -Path $tsvF -Content $tsv.ToString()
        $sums = [System.Text.StringBuilder]::new()
        foreach ($f in $files) { [void]$sums.Append("$($f.sha256)  $($f.path)`n") }
        $sumF = Join-Path $gen 'SHA256SUMS'; Write-Utf8NoBom -Path $sumF -Content $sums.ToString()
        $readme = @"
CERTPACKED - Agantra Inovatif Enterprise PKI transport package
==============================================================
Created : $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC on $([Environment]::MachineName)
Archive : $($manifest.archive.format), $($manifest.archive.encryption)
Scope   : CA certificates$(if ($IncludeLeafCerts) { ', LEAF CERTIFICATES (with private keys)' })$(if ($IncludeCaKeys -and $IssuingKeysOnly) { ', the PKI folder with the PRIVATE KEYS OF THE ISSUING (intermediate) CAs only - no root key' } elseif ($IncludeCaKeys) { ', the whole PKI with the CA PRIVATE KEYS' })
PKIs    : $((@($pkiList) | ForEach-Object { "$($_.label) ($($_.release), $($_.caCertificates) CA)" }) -join ', ')
$(if ($Comment) { "Comment : $Comment`n" })
This file is a password-protected archive. Rename it to .zip or .7z and open it with 7-Zip, or use:
  Windows 11 24H2+ / Server 2025 / 2022   PkiTransport.ps1 -Install -Package <file>      (unpacks and installs the trust)
  any pwsh 7         Unpack-PkiTransport.ps1 -Package <file>        (unpacks only)
  Linux, macOS       pki-transport.sh --package <file>              (unpacks and installs the trust)

Every file is listed with its SHA-256 in certpack.json, certpack.tsv and SHA256SUMS.
Install only the CA certificates (ca\roots) on machines that merely have to TRUST the PKI.
$(if ($IncludeLeafCerts -or $IncludeCaKeys) { "THIS PACKAGE CONTAINS PRIVATE KEYS. Protect the file and the password; delete the extracted keys when done.`n" })
"@
        $readF = Join-Path $gen 'README.txt'; Write-Utf8NoBom -Path $readF -Content ($readme + "`n")

        $final = [System.Collections.Generic.List[hashtable]]::new()
        [void]$final.Add(@{ Source = $jsonF; Entry = 'certpack.json' }); [void]$final.Add(@{ Source = $tsvF; Entry = 'certpack.tsv' })
        [void]$final.Add(@{ Source = $sumF; Entry = 'SHA256SUMS' }); [void]$final.Add(@{ Source = $readF; Entry = 'README.txt' })
        foreach ($e in $entries) { [void]$final.Add(@{ Source = $e.Source; Entry = $e.Entry }) }

        Ensure-PkiDirectory -Path (Split-Path -Parent $OutFile)
        if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
        if ($ArchiveFormat -eq 'zip') {
            New-PkiAesZipArchive -Path $OutFile -Files $final -Password $Password -Encryption $ZipEncryption
        }
        else {
            $stage7 = Join-Path $staging 'seven'
            foreach ($e in $final) {
                $dest = Join-Path $stage7 ($e.Entry -replace '/', [System.IO.Path]::DirectorySeparatorChar)
                Ensure-PkiDirectory -Path (Split-Path -Parent $dest)
                Copy-Item -LiteralPath $e.Source -Destination $dest -Force
            }
            New-PkiSevenZipArchive -Path $OutFile -StagingDirectory $stage7 -Password $Password -Exe $SevenZipPath
        }
        if (-not $NoVerify) {
            [void](Expand-PkiArchive -Path $OutFile -Password $Password -SevenZipPath $SevenZipPath)      # decrypts and authenticates every entry
        }
        return [ordered]@{ Path = $OutFile; Format = $ArchiveFormat; Encryption = $manifest.archive.encryption; Files = $final.Count; Bytes = ([System.IO.FileInfo]::new($OutFile)).Length; Scope = $scope; Manifest = $manifest }
    }
    finally { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
}

# ------------------------------------------------------------
# DESTINATION: open, select, export
# ------------------------------------------------------------
function Open-PkiCertPackage {
    <#
    .SYNOPSIS
        Decrypts a .certpacked into a temporary folder, reads certpack.json and checks the SHA-256 of EVERY file
        against it. Returns @{ Dir; Manifest; Type; Verified }. Remove the folder with Remove-PkiOpenedPackage.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Password, [string]$SevenZipPath)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Package not found: $Path" }
    $type = Get-PkiArchiveType -Path $Path
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) "certpacked-open-$([guid]::NewGuid().ToString('N'))"
    Ensure-PkiDirectory -Path $dir
    try {
        [void](Expand-PkiArchive -Path $Path -Destination $dir -Password $Password -SevenZipPath $SevenZipPath)
        $mf = Join-Path $dir 'certpack.json'
        if (-not (Test-Path -LiteralPath $mf)) { throw 'This archive has no certpack.json: it is not a .certpacked made by PkiTransport.ps1.' }
        $m = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json -AsHashtable
        if ($m['format'] -ne 'agantra-certpacked') { throw "Unknown package format '$($m['format'])'." }
        if ([int]$m['formatVersion'] -gt 1) { throw "This package has format version $($m['formatVersion']); this script understands version 1. Use a newer PkiTransport.ps1." }
        $bad = [System.Collections.Generic.List[string]]::new()
        foreach ($f in @($m['files'])) {
            $p = Join-Path $dir (([string]$f['path']) -replace '/', [System.IO.Path]::DirectorySeparatorChar)
            if (-not (Test-Path -LiteralPath $p)) { [void]$bad.Add("$($f['path']) is missing"); continue }
            if ((Get-PkiFileSha256 -Path $p) -ne [string]$f['sha256']) { [void]$bad.Add("$($f['path']) has a different SHA-256") }
        }
        if ($bad.Count -gt 0) { throw ("The package does not match its own list of files:`n  - " + ($bad -join "`n  - ")) }
        return [ordered]@{ Dir = $dir; Manifest = $m; Type = $type; Verified = @($m['files']).Count }
    }
    catch { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue; throw }
}

function Remove-PkiOpenedPackage {
    param($Opened)
    if ($null -ne $Opened -and $Opened.Dir -and (Test-Path -LiteralPath $Opened.Dir)) {
        [void](Unlock-PkiTree -Path @($Opened.Dir))
        Remove-Item -LiteralPath $Opened.Dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-PkiPackageSelection {
    # Select names -> the files of the manifest. roots, intermediates, chains, ca, leafcerts, pki, all (= fullchain).
    param([Parameter(Mandatory)][hashtable]$Manifest, [string[]]$Select = @('ca'), [string[]]$LeafName = @())
    $want = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $Select) {
        switch ($s.ToLowerInvariant()) {
            'roots'         { foreach ($r in 'root', 'bundle-roots') { [void]$want.Add($r) } }
            'intermediates' { [void]$want.Add('intermediate') }
            'chains'        { foreach ($r in 'chain', 'bundle', 'bundle-roots') { [void]$want.Add($r) } }
            'ca'            { foreach ($r in 'root', 'intermediate', 'chain', 'bundle', 'bundle-roots', 'publish', 'external', 'cross') { [void]$want.Add($r) } }
            'leafcerts'     { foreach ($r in 'leaf', 'leaf-index') { [void]$want.Add($r) } }
            'pki'           { [void]$want.Add('pki') }
            { $_ -in 'all', 'fullchain' } { foreach ($r in 'root', 'intermediate', 'chain', 'bundle', 'bundle-roots', 'publish', 'external', 'cross', 'leaf', 'leaf-index', 'pki') { [void]$want.Add($r) } }
            default { throw "Unknown selection '$s'. Use: $($script:PkiPackageSelections -join ', ')." }
        }
    }
    $out = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($f in @($Manifest['files'])) {
        $role = [string]$f['role']
        if (-not $want.Contains($role)) { continue }
        if ($role -in 'leaf', 'leaf-index' -and @($LeafName).Count -gt 0) {
            $rel = ([string]$f['path']) -replace '^leafcerts/', ''
            $top = ($rel -split '/')[0]
            if ($role -eq 'leaf' -and -not (@($LeafName | Where-Object { $top -like $_ }).Count -gt 0)) { continue }
        }
        [void]$out.Add(@{ Path = [string]$f['path']; Role = $role; Sha256 = [string]$f['sha256'] })
    }
    return $out
}

function ConvertTo-PkiRebasedValue {
    # Replaces the old PKI root at the start of a path string by the new one.
    param($Value, [string]$OldRoot, [string]$NewRoot)
    if ($Value -is [string]) {
        $norm = $Value -replace '\\', '/'; $o = ($OldRoot -replace '\\', '/').TrimEnd('/')
        if ($o -and $norm.StartsWith($o, [StringComparison]::OrdinalIgnoreCase)) {
            $rest = $norm.Substring($o.Length).TrimStart('/') -replace '/', [System.IO.Path]::DirectorySeparatorChar
            return (Join-Path $NewRoot $rest)
        }
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}; foreach ($k in $Value.Keys) { $h[$k] = ConvertTo-PkiRebasedValue -Value $Value[$k] -OldRoot $OldRoot -NewRoot $NewRoot }; return $h
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        return @($Value | ForEach-Object { ConvertTo-PkiRebasedValue -Value $_ -OldRoot $OldRoot -NewRoot $NewRoot })
    }
    return $Value
}

function Export-PkiPackageSelection {
    <#
    .SYNOPSIS
        Copies the selected files from an opened package to -Destination (structure kept; certpack.json always).
        When the whole PKI (pki\) is extracted, the absolute paths in pki\pki-manifest.json are rewritten to the new place.
    #>
    param([Parameter(Mandatory)]$Opened, [Parameter(Mandatory)][string]$Destination, [string[]]$Select = @('ca'), [string[]]$LeafName = @(), [switch]$Force)
    $sel = @(Get-PkiPackageSelection -Manifest $Opened.Manifest -Select $Select -LeafName $LeafName)
    if ($sel.Count -eq 0) {
        $roles = (@($Opened.Manifest['files']) | ForEach-Object { $_['role'] } | Select-Object -Unique) -join ', '
        $has = @('CA certificates')
        if ($Opened.Manifest['scope']['leafcerts']) { $has += 'leafcerts' }
        if ($Opened.Manifest['scope']['caPrivateKeys']) { $has += 'pki with the CA keys' }
        throw ('Nothing in this package matches the selection ' + ($Select -join ', ') + '. The package holds: ' + ($has -join ', ') + ' (roles: ' + $roles + ').')
    }
    Ensure-PkiDirectory -Path $Destination
    $written = [System.Collections.Generic.List[string]]::new()
    $copy = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($s in $sel) { [void]$copy.Add($s) }
    foreach ($extra in 'certpack.json', 'README.txt') { [void]$copy.Add(@{ Path = $extra; Role = 'meta' }) }
    foreach ($s in $copy) {
        $src = Join-Path $Opened.Dir ($s.Path -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        $dst = Join-Path $Destination ($s.Path -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        if ((Test-Path -LiteralPath $dst) -and -not $Force) {
            if ((Get-PkiFileSha256 -Path $dst) -eq (Get-PkiFileSha256 -Path $src)) { [void]$written.Add($s.Path); continue }
            throw "$dst exists and differs. Use -Force to overwrite, or another -Destination."
        }
        Ensure-PkiDirectory -Path (Split-Path -Parent $dst)
        Copy-Item -LiteralPath $src -Destination $dst -Force
        [void]$written.Add($s.Path)
    }
    # where each unpacked PKI folder came from: pki\ (one PKI, before 7.9.1 and the DevKit) or pki\<folder>\ (7.9.1: several PKIs)
    $moves = [System.Collections.Generic.List[object]]::new()
    $multiDirs = @(@($Opened.Manifest['pkis']) | Where-Object { $_ -and $_.Contains('sourcePath') -and $_['sourcePath'] -and (Test-Path -LiteralPath (Join-Path (Join-Path $Destination 'pki') ([string]$_['release'])) -PathType Container) })
    if (@($Opened.Manifest['files'] | Where-Object { ([string]$_['path']) -like 'pki/pki-manifest.json' }).Count -gt 0) { [void]$moves.Add(@([string]$Opened.Manifest['source']['pkiRoot'], (Join-Path $Destination 'pki'))) }
    else { foreach ($p in $multiDirs) { [void]$moves.Add(@([string]$p['sourcePath'], (Join-Path (Join-Path $Destination 'pki') ([string]$p['release'])))) } }
    foreach ($mv in $moves) { Update-PkiUnpackedPkiPaths -OldRoot $mv[0] -PkiDest $mv[1] }
    [void](Unblock-PkiTree -Path @($Destination)); [void](Unlock-PkiTree -Path @($Destination))
    return @($written)
}

function Update-PkiUnpackedPkiPaths {
    # An unpacked PKI folder: the absolute paths of the machine it came from (pki-manifest.json, the CA configuration files, the notes) are rewritten to the new place.
    param([string]$OldRoot, [Parameter(Mandatory)][string]$PkiDest)
    if (-not $OldRoot -or -not (Test-Path -LiteralPath $PkiDest -PathType Container)) { return }
    $pm = Join-Path $PkiDest 'pki-manifest.json'
    if (Test-Path -LiteralPath $pm) {
        $m = Get-Content -LiteralPath $pm -Raw | ConvertFrom-Json -AsHashtable
        $m2 = ConvertTo-PkiRebasedValue -Value $m -OldRoot $OldRoot -NewRoot $PkiDest
        Write-Utf8NoBom -Path $pm -Content ($m2 | ConvertTo-Json -Depth 20)
    }
    # The CA configuration files (dir = <absolute path>) and the revocation notes hold the OLD pki path too: without this the
    # unpacked PKI would still read and WRITE the database of the machine it came from (or fail when that path does not exist).
    $pkiDest = $PkiDest
    if (Test-Path -LiteralPath $pkiDest -PathType Container) {
        $oldRoot = $OldRoot
        if ($oldRoot) {
            $pairs = [System.Collections.Generic.List[object]]::new()
            $oF = ($oldRoot -replace '\\', '/').TrimEnd('/'); $nF = ($pkiDest -replace '\\', '/').TrimEnd('/')
            [void]$pairs.Add(@($oF, $nF)); [void]$pairs.Add(@($oldRoot.TrimEnd('\', '/'), $pkiDest.TrimEnd('\', '/')))
            [void]$pairs.Add(@(($oldRoot.TrimEnd('\', '/') -replace '\\', '\\'), ($pkiDest.TrimEnd('\', '/') -replace '\\', '\\')))
            $nRewritten = 0
            foreach ($f in Get-ChildItem -LiteralPath $pkiDest -Recurse -File | Where-Object { $_.Extension -in '.cnf', '.txt', '.json' -and $_.Name -ne 'pki-manifest.json' -and $_.Length -lt 5MB }) {
                $t = [System.IO.File]::ReadAllText($f.FullName); $t2 = $t
                $doneOld = @{}
                foreach ($pr in $pairs) { if ($pr[0] -and -not $doneOld.ContainsKey([string]$pr[0])) { $doneOld[[string]$pr[0]] = $true; $t2 = $t2.Replace([string]$pr[0], [string]$pr[1], [StringComparison]::OrdinalIgnoreCase) } }
                if ($t2 -ne $t) { Write-Utf8NoBom -Path $f.FullName -Content $t2; $nRewritten++ }
            }
            if ($nRewritten -gt 0) { Write-PkiLog "The old PKI path ($oldRoot) was replaced by the new one in $nRewritten configuration / note file(s)." 'INFO' }
        }
    }
}

# ------------------------------------------------------------
# DESTINATION (7.9.1): the PKIs of a package, choosing some of them, and replacing an older copy of OUR PKI only
# ------------------------------------------------------------
function Get-PkiPackagePkiList {
    <#
    .SYNOPSIS
        The PKIs a package holds: @{ pki; release (the PKI folder); releaseNumber; noCr; label; caCertificates }.
        Packages of 7.9.1 list them (pkis); older ones: from the tags of the CAs, else from the source folder name, else one PKI without a name.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)
    $out = [System.Collections.Generic.List[object]]::new()
    $cas = @($Manifest['certificateAuthorities'])
    if ($Manifest.Contains('pkis') -and @($Manifest['pkis']).Count -gt 0) {
        foreach ($p in @($Manifest['pkis'])) {
            $n = @($cas | Where-Object { [string]$_['release'] -eq [string]$p['release'] -and [string]$_['pki'] -eq [string]$p['pki'] }).Count
            $x = [ordered]@{}; foreach ($k in $p.Keys) { $x[$k] = $p[$k] }        # keeps sourcePath, privateKeys ...
            $x['pki'] = [string]$p['pki']; $x['release'] = [string]$p['release']
            $x['releaseNumber'] = $(if ($p.Contains('releaseNumber')) { [int]$p['releaseNumber'] } else { Get-PkiReleaseNumberOfFolder ([string]$p['release']) })
            $x['noCr'] = $(if ($p.Contains('noCr')) { [bool]$p['noCr'] } else { ([string]$p['release']) -match '-nocr-' })
            $x['label'] = $(if ($p['label']) { [string]$p['label'] } else { "$($p['pki']) $($p['release'])" }); $x['caCertificates'] = $n
            [void]$out.Add($x)
        }
        return @($out)
    }
    $tagged = @($cas | Where-Object { $_.Contains('release') -and $_['release'] })
    if ($tagged.Count -gt 0) {
        foreach ($g in ($tagged | Group-Object { "$($_['pki'])|$($_['release'])" })) {
            $pk, $rl = $g.Name -split '\|', 2
            [void]$out.Add([ordered]@{ pki = $pk; release = $rl; releaseNumber = (Get-PkiReleaseNumberOfFolder $rl); noCr = ($rl -match '-nocr-'); label = "$pk $rl"; caCertificates = $g.Count })
        }
        return @($out)
    }
    # a package made before 7.9.1: one PKI; its folder name (pki-default-01 ...) says which
    $src = ''; if ($Manifest.Contains('source') -and $Manifest['source'] -and $Manifest['source'].Contains('pkiRoot')) { $src = [string]$Manifest['source']['pkiRoot'] }
    $leaf = if ($src) { (($src -replace '\\', '/').TrimEnd('/') -split '/')[-1] } else { '' }
    if ($leaf -match '^pki-(?<tok>[a-z][a-z0-9]*)-(?<nocr>nocr-)?(?<rel>\d{2,})$') {
        $pk = if ($Matches['tok'] -eq 'default') { 'agantra' } else { $Matches['tok'] }
        [void]$out.Add([ordered]@{ pki = $pk; release = $leaf; releaseNumber = [int]$Matches['rel']; noCr = ($Matches['nocr'] -ne ''); label = "$pk $leaf"; caCertificates = $cas.Count })
    }
    else { [void]$out.Add([ordered]@{ pki = ''; release = ''; releaseNumber = 0; noCr = $false; label = 'one PKI (the package does not name it)'; caCertificates = $cas.Count }) }
    return @($out)
}

function Get-PkiReleaseNumberOfFolder {
    param([string]$Folder)
    if ($Folder -match '-(\d{2,})$') { return [int]$Matches[1] }
    return 0
}

function Get-PkiTaggedManifest {
    # A copy of the manifest where every CA and every file of a PKI carries pki / release (older packages: from Get-PkiPackagePkiList).
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)
    $list = @(Get-PkiPackagePkiList -Manifest $Manifest)
    $m = [ordered]@{}; foreach ($k in $Manifest.Keys) { $m[$k] = $Manifest[$k] }
    if ($list.Count -eq 1) {
        $one = $list[0]
        $m['certificateAuthorities'] = @(foreach ($c in @($Manifest['certificateAuthorities'])) { $x = [ordered]@{}; foreach ($k in $c.Keys) { $x[$k] = $c[$k] }; if (-not $x.Contains('release') -or -not $x['release']) { $x['pki'] = $one.pki; $x['release'] = $one.release }; $x })
        $m['files'] = @(foreach ($f in @($Manifest['files'])) { $x = [ordered]@{}; foreach ($k in $f.Keys) { $x[$k] = $f[$k] }; if ((-not $x.Contains('release') -or -not $x['release']) -and [string]$x['role'] -notin 'bundle', 'bundle-roots', 'leaf', 'leaf-index') { $x['pki'] = $one.pki; $x['release'] = $one.release }; $x })
    }
    $m['pkis'] = @($list)
    return $m
}

function Select-PkiPackageContent {
    <#
    .SYNOPSIS
        Narrows an opened package to some of its PKIs and CAs (-Pki <company>, -Release <n | folder>, -Ca <id | slug | name>).
        Nothing given: the whole package. Shared files (the bundles, the leaf certificates) always stay. Returns a manifest.
        -Release 2 = release 2 of each company (normal and NoCR); -Release pki-raksaka-nocr-01 = that folder (wildcards allowed).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest, [string[]]$Pki = @(), [string[]]$Release = @(), [string[]]$Ca = @())
    $m = Get-PkiTaggedManifest -Manifest $Manifest
    $pk = @($Pki | Where-Object { $_ } | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
    $rl = @($Release | Where-Object { $_ } | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $caF = @($Ca | Where-Object { $_ })
    if ($pk.Count -eq 0 -and $rl.Count -eq 0 -and $caF.Count -eq 0) { return $m }
    $keepPki = @(foreach ($p in @($m['pkis'])) {
        if ($pk.Count -gt 0 -and $pk -notcontains ([string]$p['pki']).ToLowerInvariant()) { continue }
        if ($rl.Count -gt 0) {
            $hit = $false
            foreach ($r in $rl) { if ($r -match '^\d+$') { if ([int]$r -eq [int]$p['releaseNumber']) { $hit = $true } } elseif ([string]$p['release'] -like $r) { $hit = $true } }
            if (-not $hit) { continue }
        }
        $p
    })
    if ($keepPki.Count -eq 0) {
        throw ("No PKI of this package matches$(if ($pk.Count) { ' -Pki ' + ($pk -join ',') })$(if ($rl.Count) { ' -Release ' + ($rl -join ',') }). The package holds: " + ((@($m['pkis']) | ForEach-Object { "$($_['pki']) $($_['release'])" }) -join ', ') + '.')
    }
    $keyOf = { param($x) "$($x['pki'])|$($x['release'])" }
    $keepKeys = @($keepPki | ForEach-Object { & $keyOf $_ })
    $cas = @($m['certificateAuthorities'] | Where-Object { $keepKeys -contains (& $keyOf $_) })
    if ($caF.Count -gt 0) {
        $sel = [System.Collections.Generic.List[object]]::new()
        foreach ($g in ($cas | Group-Object { & $keyOf $_ })) { $ids = @(Select-PkiCaTree -Cas @($g.Group) -Filter $caF); foreach ($c in $g.Group) { if ($ids -contains [string]$c['id']) { [void]$sel.Add($c) } } }
        if ($sel.Count -eq 0) { throw "No CA of the chosen PKI(s) matches -Ca $($caF -join ', '). See them with -List." }
        $cas = @($sel)
        $keepPki = @($keepPki | Where-Object { $k = & $keyOf $_; @($cas | Where-Object { (& $keyOf $_) -eq $k }).Count -gt 0 })
        $keepKeys = @($keepPki | ForEach-Object { & $keyOf $_ })
    }
    $caFiles = @($cas | ForEach-Object { [string]$_['file'] })
    $chainNames = @($cas | ForEach-Object { $s = if ($_['slug']) { [string]$_['slug'] } else { [string]$_['id'] }; "$s-fullchain.crt"; "$($_['release'])-$s-fullchain.crt" })
    $files = @(foreach ($f in @($m['files'])) {
        $role = [string]$f['role']
        if (-not $f.Contains('release') -or -not $f['release']) { $f; continue }          # shared: bundles, leaf certificates
        if ($keepKeys -notcontains (& $keyOf $f)) { continue }
        if ($caF.Count -gt 0) {
            if ($role -in 'root', 'intermediate' -and $caFiles -notcontains [string]$f['path']) { continue }
            if ($role -eq 'chain' -and $chainNames -notcontains (([string]$f['path']) -split '/')[-1]) { continue }
        }
        $f
    })
    $m['certificateAuthorities'] = @($cas); $m['files'] = @($files); $m['pkis'] = @($keepPki)
    return $m
}

function Write-PkiPackagePkiTable {
    # -List: the PKIs of the package, then every CA with its company and PKI folder.
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)
    $m = Get-PkiTaggedManifest -Manifest $Manifest
    Write-Host ''
    Write-Host ('PKIs IN THIS PACKAGE: {0}' -f @($m['pkis']).Count) -ForegroundColor Cyan
    Write-Host ('  {0,-12} {1,-26} {2,-8} {3}' -f 'COMPANY', 'PKI FOLDER (-Release)', 'CAs', 'LABEL') -ForegroundColor Cyan
    foreach ($p in @($m['pkis'])) { Write-Host ('  {0,-12} {1,-26} {2,-8} {3}' -f $p['pki'], $p['release'], $p['caCertificates'], $p['label']) }
    Write-Host ''
    Write-Host ('{0,-12} {1,-24} {2,-12} {3,-12} {4,-11} {5}' -f 'COMPANY', 'PKI FOLDER', 'KIND', 'KEY', 'EXPIRES', 'COMMON NAME   [id]') -ForegroundColor Cyan
    foreach ($ca in @($m['certificateAuthorities'])) { Write-Host ('{0,-12} {1,-24} {2,-12} {3,-12} {4,-11} {5}   [{6}]' -f $ca['pki'], $ca['release'], $ca['kind'], $ca['keyAlgorithm'], $ca['notAfter'], $ca['commonName'], $ca['id']) }
}

# ---- the list of what WE installed (the only proof that a certificate in a store is ours) ----
function Get-PkiTrustLedgerPath {
    # PkiTransport: %ProgramData%\PkiTransport\installed.tsv (Windows) | /var/lib/pki-transport/installed.tsv. PKI_TRANSPORT_STATE_DIR moves it (tests).
    param([ValidateSet('Transport', 'TrustKit')][string]$Kind = 'Transport')
    $base = if ($env:PKI_TRANSPORT_STATE_DIR) { $env:PKI_TRANSPORT_STATE_DIR } elseif ($IsWindows) { $(if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }) } else { '/var/lib' }
    $dir = if ($Kind -eq 'Transport') { $(if ($IsWindows -or $env:PKI_TRANSPORT_STATE_DIR) { 'PkiTransport' } else { 'pki-transport' }) } else { $(if ($IsWindows -or $env:PKI_TRANSPORT_STATE_DIR) { 'PkiTrustKit' } else { 'pki-trust-kit' }) }
    return (Join-Path (Join-Path $base $dir) 'installed.tsv')
}

function Read-PkiTrustLedger {
    # Every certificate PkiTransport (and the trust kits, Machine scope) installed: @{ Pki; Release; Store; Thumbprint; Name; From }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($kind in 'Transport', 'TrustKit') {
        $p = Get-PkiTrustLedgerPath -Kind $kind
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        foreach ($l in [System.IO.File]::ReadAllLines($p)) {
            if (-not $l -or $l.StartsWith('#')) { continue }
            $c = $l.Split("`t")
            if ($c.Count -lt 4 -or $c[3] -notmatch '^[0-9A-Fa-f]{40}$') { continue }
            if ($kind -eq 'TrustKit' -and $c.Count -ge 7 -and $c[6] -and $c[6] -ne 'Machine') { continue }     # a kit installed for one user only: not in LocalMachine
            [void]$rows.Add([pscustomobject]@{ Pki = $c[0].ToLowerInvariant(); Release = $c[1]; Store = $c[2]; Thumbprint = $c[3].ToUpperInvariant(); Name = $(if ($c.Count -gt 4) { $c[4] } else { '' }); From = $kind })
        }
    }
    return @($rows)
}

function Update-PkiTrustLedger {
    # Adds the rows of the certificates installed now and drops the rows of the certificates removed now (PkiTransport list only).
    param([object[]]$Add = @(), [string[]]$RemoveThumbprints = @())
    $p = Get-PkiTrustLedgerPath -Kind 'Transport'
    $drop = @{}; foreach ($t in @($RemoveThumbprints) + @($Add | ForEach-Object { $_.Thumbprint })) { if ($t) { $drop[$t.ToUpperInvariant()] = $true } }
    $keep = [System.Collections.Generic.List[string]]::new()
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        foreach ($l in [System.IO.File]::ReadAllLines($p)) { if (-not $l -or $l.StartsWith('#')) { continue }; $c = $l.Split("`t"); if ($c.Count -ge 4 -and $drop.ContainsKey($c[3].ToUpperInvariant())) { continue }; [void]$keep.Add($l) }
    }
    $now = [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm')
    foreach ($a in $Add) { [void]$keep.Add((@($a.Pki, $a.Release, $a.Store, $a.Thumbprint.ToUpperInvariant(), $a.Name, '', 'Machine', $now) -join "`t")) }
    Ensure-PkiDirectory -Path (Split-Path -Parent $p)
    [System.IO.File]::WriteAllLines($p, [string[]](@("# pki`trelease`tstore`tthumbprint`tname`torganization`tscope`tinstalledUtc   (PkiTransport.ps1: the CA certificates it installed; only these are ever replaced)") + $keep))
    return $p
}

function Get-PkiOldTrustPlan {
    <#
    .SYNOPSIS
        Which certificates in the stores are an OLDER copy of a PKI of this package, and may be removed before the new one is installed.
        STRICT: a certificate is removed only when its SHA-1 thumbprint is in OUR list of installed certificates (PkiTransport,
        or a trust kit) for the SAME company AND the SAME PKI folder - or it is a certificate file of that PKI folder on this
        computer. A certificate of the package itself is never removed. A name is never enough: public CAs, other companies'
        PKIs and any other private PKI are never touched, whatever their name.
    .PARAMETER StoreCerts
        what the stores hold: @{ Store; Thumbprint; Name }
    .PARAMETER LocalThumbprints
        PKI folder name -> SHA-1 thumbprints of the certificate files of that folder on this computer (pki\<folder>)
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest, [Parameter(Mandatory)][System.Collections.IDictionary]$FullManifest,
          [object[]]$StoreCerts = @(), [object[]]$Ledger = @(), [hashtable]$LocalThumbprints = @{})
    $inPackage = @{}; foreach ($c in @($FullManifest['certificateAuthorities'])) { if ($c['sha1']) { $inPackage[([string]$c['sha1']).ToUpperInvariant()] = $true } }
    $targets = @{}
    foreach ($c in @($Manifest['certificateAuthorities'])) { if ($c['release']) { $targets["$(([string]$c['pki']).ToLowerInvariant())|$($c['release'])"] = $true } }
    $ours = @{}
    foreach ($r in $Ledger) { $k = "$($r.Pki)|$($r.Release)"; if ($r.Release -and $targets.ContainsKey($k)) { $ours[$r.Thumbprint] = [pscustomobject]@{ Pki = $r.Pki; Release = $r.Release; Why = "installed earlier ($($r.From) list)" } } }
    foreach ($k in $targets.Keys) {
        $pk, $rl = $k -split '\|', 2
        if ($LocalThumbprints.ContainsKey($rl)) { foreach ($t in $LocalThumbprints[$rl]) { $u = ([string]$t).ToUpperInvariant(); if (-not $ours.ContainsKey($u)) { $ours[$u] = [pscustomobject]@{ Pki = $pk; Release = $rl; Why = "a certificate file of pki\$rl on this computer" } } } }
    }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $StoreCerts) {
        $t = ([string]$s.Thumbprint).ToUpperInvariant()
        if ($inPackage.ContainsKey($t)) { continue }        # the new PKI itself: kept
        if (-not $ours.ContainsKey($t)) { continue }        # not proven ours: never touched
        $o = $ours[$t]
        [void]$out.Add([pscustomobject]@{ Store = $s.Store; Thumbprint = $t; Name = $s.Name; Pki = $o.Pki; Release = $o.Release; Why = $o.Why })
    }
    return @($out)
}

function Remove-PkiOldTrustWindows {
    # Step 1 of -Install: the older copy of each PKI of the package is removed (strict, see Get-PkiOldTrustPlan). Returns the thumbprints removed.
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest, [Parameter(Mandatory)][System.Collections.IDictionary]$FullManifest, [string]$ScriptRoot)
    $targets = @(@($Manifest['certificateAuthorities']) | Where-Object { $_['release'] } | ForEach-Object { "$($_['pki']) $($_['release'])" } | Select-Object -Unique)
    if ($targets.Count -eq 0) { Write-PkiLog 'This package does not say which PKI it holds (made before 7.9.1 from an old layout): no older copy is removed. Remove one by hand with -RemoveTrust -Package <the older package>.' 'INFO'; return @() }
    $storeCerts = [System.Collections.Generic.List[object]]::new()
    foreach ($name in 'Root', 'CA') {
        try {
            $st = [System.Security.Cryptography.X509Certificates.X509Store]::new($name, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            try { foreach ($c in $st.Certificates) { [void]$storeCerts.Add([pscustomobject]@{ Store = $name; Thumbprint = $c.Thumbprint; Name = (Get-PkiCertDisplayName -Certificate $c) }) } }
            finally { $st.Close() }
        }
        catch { Write-PkiLog "LocalMachine\$name could not be read ($($_.Exception.Message.Split("`n")[0])): nothing is removed from it." 'WARN' }
    }
    $local = @{}
    if ($ScriptRoot) {
        $container = Join-Path $ScriptRoot 'pki'
        foreach ($rl in @(@($Manifest['certificateAuthorities']) | Where-Object { $_['release'] } | ForEach-Object { [string]$_['release'] } | Select-Object -Unique)) {
            $d = Join-Path $container $rl
            if (Test-Path -LiteralPath $d -PathType Container) { $local[$rl] = @(Get-PkiFolderThumbprints -Folder $d) }
        }
    }
    $plan = @(Get-PkiOldTrustPlan -Manifest $Manifest -FullManifest $FullManifest -StoreCerts @($storeCerts) -Ledger @(Read-PkiTrustLedger) -LocalThumbprints $local)
    Write-PkiLog "Replace: $($targets.Count) PKI(s) in this package ($($targets -join ', ')); $($plan.Count) older certificate(s) of exactly these PKIs found (matched by thumbprint against the list of what was installed). Public CAs and other PKIs are not touched." 'INFO'
    $removed = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $plan) {
        if (Remove-PkiCertificateFromStore -Thumbprint $p.Thumbprint -Store $p.Store) { [void]$removed.Add($p.Thumbprint); Write-PkiLog "  removed the old $($p.Store) : $($p.Name)   [$($p.Thumbprint.Substring(0, 12))...] $($p.Pki) $($p.Release), $($p.Why)" 'OK' }
        else { Write-PkiLog "  could not remove the old $($p.Store) : $($p.Name) [$($p.Thumbprint.Substring(0, 12))...]" 'WARN' }
    }
    return @($removed)
}

# ------------------------------------------------------------
# DESTINATION (Windows): trust
# ------------------------------------------------------------
function Install-PkiPackageWindows {
    <#
    .SYNOPSIS
        Installs the CA certificates of an extracted package: every root in Trusted Root, every intermediate in the
        Intermediate store (the rules of pki_setup.ps1 -InstallTrust), reads the stores back, and with -InstallLeafPfx
        imports the leaf PFX files into My (only the leaf). The caller has already passed the Windows scan.
        7.9.1: FIRST the older copy of each PKI of the package is removed (only certificates proven ours: Get-PkiOldTrustPlan),
        THEN the new certificates are installed and written to the list of what PkiTransport installed.
    #>
    param(
        [Parameter(Mandatory)]$Opened, [Parameter(Mandatory)][string]$Destination,
        [switch]$InstallLeafPfx, [string]$PfxPassword = 'Abc12345!', [string]$ScriptRoot, [switch]$KeepOld
    )
    $fullManifest = if ($Opened.Contains('FullManifest') -and $Opened.FullManifest) { $Opened.FullManifest } else { $Opened.Manifest }
    $tagged = Get-PkiTaggedManifest -Manifest $Opened.Manifest
    $removedOld = @()
    if ($KeepOld) { Write-PkiLog '-KeepOld: older copies of these PKIs stay in the stores.' 'INFO' }
    else { $removedOld = @(Remove-PkiOldTrustWindows -Manifest $tagged -FullManifest (Get-PkiTaggedManifest -Manifest $fullManifest) -ScriptRoot $ScriptRoot) }
    # Windows Server 2022 cannot use post-quantum (ML-DSA) certificates: only the classic CAs are installed there
    $plat = if ($null -ne (Get-Variable -Name PkiPlatform -Scope Global -ErrorAction SilentlyContinue)) { $global:PkiPlatform } else { $null }
    $classicOnly = ($null -ne $plat -and [bool]$plat.ClassicOnly)
    $allCas = @($Opened.Manifest['certificateAuthorities'])
    if ($classicOnly) {
        $skip = @($allCas | Where-Object { [string]$_['track'] -eq 'Quantum' -or [string]$_['id'] -match '^(quantum-root|q[34]-)' })
        if ($skip.Count -gt 0) { Write-PkiLog "Windows Server 2022: $($skip.Count) post-quantum (ML-DSA) CA certificate(s) of the package are NOT installed (only the classic PKI is)." 'WARN' }
        $allCas = @($allCas | Where-Object { $skip -notcontains $_ })
    }
    $cas = foreach ($c in $allCas) {
        [ordered]@{
            id = $c['id']; kind = $c['kind']; commonName = $c['commonName']; sha1 = $c['sha1']; externallySigned = [bool]$c['externallySigned']
            certificate = (Join-Path $Destination (([string]$c['file']) -replace '/', [System.IO.Path]::DirectorySeparatorChar))
        }
    }
    $leaves = @()
    if ($InstallLeafPfx) {
        $leaves = @(foreach ($l in @($Opened.Manifest['leaves'])) {
            if (-not $l['pfx']) { continue }
            $pfx = Join-Path (Join-Path (Join-Path $Destination 'leafcerts') (([string]$l['folder']) -replace '/', [System.IO.Path]::DirectorySeparatorChar)) ([string]$l['pfx'])
            if (Test-Path -LiteralPath $pfx) { [ordered]@{ name = [string]$l['stem']; pfx = $pfx; sha1 = [string]$l['sha1'] } }
        })
        Write-PkiLog "Leaf PFX files to import into My (leaf only): $($leaves.Count)"
    }
    Initialize-PkiMinimalContext -PkiRoot $Destination -Password $PfxPassword
    $manifest = [ordered]@{ certificateAuthorities = @($cas); leaves = @($leaves) }
    Install-PkiTrust -Manifest ([pscustomobject]$manifest)
    # remember what was installed: the next package of the same PKI replaces exactly these certificates, nothing else
    $tagOf = @{}; foreach ($c in @($tagged['certificateAuthorities'])) { if ($c['sha1']) { $tagOf[([string]$c['sha1']).ToUpperInvariant()] = $c } }
    $rows = @(foreach ($c in $allCas) {
        $t = ([string]$c['sha1']).ToUpperInvariant(); $tg = $tagOf[$t]
        if (-not $t -or $null -eq $tg -or -not $tg['release']) { continue }
        if (-not (Test-PkiCertificateInStore -Thumbprint $t -Store (Get-PkiTrustStoreOf -Entry $c))) { continue }
        [pscustomobject]@{ Pki = ([string]$tg['pki']).ToLowerInvariant(); Release = [string]$tg['release']; Store = (Get-PkiTrustStoreOf -Entry $c); Thumbprint = $t; Name = [string]$c['commonName'] }
    })
    try { $lp = Update-PkiTrustLedger -Add $rows -RemoveThumbprints $removedOld; Write-PkiLog "Remembered $($rows.Count) installed CA certificate(s) in $lp (a newer package of the same PKI replaces exactly these)." 'INFO' }
    catch { Write-PkiLog "Could not write the list of installed certificates ($($_.Exception.Message.Split("`n")[0])): the next package of this PKI cannot replace them automatically." 'WARN' }
}

function Remove-PkiPackageTrustWindows {
    # Removes the CA certificates of the package (by thumbprint) from LocalMachine Root and CA. Leaf PFX files in My stay.
    param([Parameter(Mandatory)]$Opened)
    Assert-PkiWindows; Assert-Administrator
    $n = 0; $gone = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($Opened.Manifest['certificateAuthorities'])) {
        foreach ($store in 'Root', 'CA') {
            if (Test-PkiCertificateInStore -Thumbprint ([string]$c['sha1']) -Store $store) {
                if (Remove-PkiCertificateFromStore -Thumbprint ([string]$c['sha1']) -Store $store) { $n++; [void]$gone.Add([string]$c['sha1']); Write-PkiLog "  removed from $store : $($c['commonName'])" 'OK' }
                else { Write-PkiLog "  could not remove from $store : $($c['commonName'])" 'WARN' }
            }
        }
    }
    if ($gone.Count -gt 0) { try { [void](Update-PkiTrustLedger -RemoveThumbprints @($gone)) } catch { } }
    Write-PkiLog "$n certificate(s) removed from the Windows stores (matched by the thumbprints of the package; nothing else is touched)." 'OK'
}

function Write-PkiTransportKit {
    <#
    .SYNOPSIS
        Copies what a destination needs next to a package: the three transport scripts, the shared modules the
        destination uses, and the manual. The kit does not need the rest of the project.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$KitDirectory)
    Ensure-PkiDirectory -Path $KitDirectory
    $scripts = Join-Path $KitDirectory 'scripts'
    Ensure-PkiDirectory -Path $scripts
    $top = 'PkiTransport.ps1', 'Unpack-PkiTransport.ps1', 'pki-transport.sh', 'Install-DevEnvironment.ps1', 'Install-DevEnvironment.sh', 'Create-WebServerConfig.ps1', 'Create-WebServerConfig.sh'
    $kitDocs = Join-Path $KitDirectory 'docs'
    foreach ($d in 'PkiTransport-MANUAL.txt', 'Install-DevEnvironment-MANUAL.txt', 'NewPkiCsr-MANUAL.txt', 'PrepareComputer-MANUAL.txt', 'Create-WebServerConfig-MANUAL.txt', 'RUN-SCRIPTS-WINDOWS.txt') {
        $dsrc = Join-Path (Join-Path $Root 'docs') $d
        if (Test-Path -LiteralPath $dsrc -PathType Leaf) { Ensure-PkiDirectory -Path $kitDocs; Copy-Item -LiteralPath $dsrc -Destination $kitDocs -Force }
    }
    # 7.9.5: blocked scripts and Windows Sandbox, also at the top of the kit. The kit never holds a generator, SignCsr or Sign-Code.
    $run = Join-Path (Join-Path $Root 'docs') 'RUN-SCRIPTS-WINDOWS.txt'
    if (Test-Path -LiteralPath $run -PathType Leaf) { Copy-Item -LiteralPath $run -Destination $KitDirectory -Force }
    foreach ($f in $top) {
        # the shell scripts are in <root>/linux/; the kit is flat
        $src = @((Join-Path $Root $f), (Join-Path (Join-Path $Root 'linux') $f)) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($src) { Copy-Item -LiteralPath $src -Destination $KitDirectory -Force }
    }
    # 5.2.2: the destination tools - CSR maker and OpenSSL installer (templates in trustkit\)
    foreach ($f in 'New-PkiCsr.ps1', 'Prepare-Computer.ps1', 'new-pki-csr.sh', 'prepare-computer.sh') {
        $src = Join-Path (Join-Path $Root 'trustkit') $f
        if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Item -LiteralPath $src -Destination $KitDirectory -Force } else { throw "Kit: $src is missing." }
    }
    foreach ($f in 'PkiModules.ps1', '00a_Platform.ps1', '00b_Profiles.ps1', '00_Common.ps1', '02_OpenSSL.ps1', '07_TrustStore.ps1', '09_Administrator.ps1', '16_CertPack.ps1', '17_Transport.ps1') {
        $src = Join-Path (Join-Path $Root 'scripts') $f
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $scripts -Force } else { throw "Kit: $src is missing." }
    }
    foreach ($shn in 'pki-transport.sh', 'new-pki-csr.sh', 'prepare-computer.sh', 'Create-WebServerConfig.sh') { $sh = Join-Path $KitDirectory $shn; if (Test-Path -LiteralPath $sh) { try { if (-not $IsWindows) { & chmod +x $sh } } catch { } } }
    return @(Get-ChildItem -LiteralPath $KitDirectory -Recurse -File | ForEach-Object { $_.FullName.Substring($KitDirectory.TrimEnd('\', '/').Length).TrimStart('\', '/') })
}

function Test-PkiPackageChains {
    <#
    .SYNOPSIS
        Proves with OpenSSL 4 that every CA (and every extracted leaf) of the package chains to the roots of the package.
        ML-DSA signatures need OpenSSL 4: this is what the destination OpenSSL is for.
    #>
    param([Parameter(Mandatory)]$Opened, [Parameter(Mandatory)][string]$Destination, [Parameter(Mandatory)][string]$OpenSslExe)
    $script:Pki.OpenSslExe = $OpenSslExe
    $roots = Join-Path $Destination 'ca/ca-bundle-roots.crt'; $all = Join-Path $Destination 'ca/ca-bundle-all.crt'
    if (-not (Test-Path -LiteralPath $roots) -or -not (Test-Path -LiteralPath $all)) { Write-PkiLog 'The CA bundles were not extracted: the chain check is skipped.' 'WARN'; return $true }
    $ok = 0; $bad = [System.Collections.Generic.List[string]]::new()
    $targets = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($c in @($Opened.Manifest['certificateAuthorities'])) { [void]$targets.Add(@{ Name = [string]$c['commonName']; Path = (Join-Path $Destination (([string]$c['file']) -replace '/', [System.IO.Path]::DirectorySeparatorChar)) }) }
    foreach ($f in @($Opened.Manifest['files'])) {
        if ($f['role'] -ne 'leaf') { continue }
        $p = [string]$f['path']
        if ($p -match '\.crt$' -and $p -notmatch '-(full)?chain\.crt$') {
            $full = Join-Path $Destination ($p -replace '/', [System.IO.Path]::DirectorySeparatorChar)
            if (Test-Path -LiteralPath $full) { [void]$targets.Add(@{ Name = $p; Path = $full }) }
        }
    }
    foreach ($t in $targets) {
        if (-not (Test-Path -LiteralPath $t.Path)) { [void]$bad.Add("$($t.Name): file missing"); continue }
        $r = Invoke-OpenSSL -AllowFailure -Arguments @('verify', '-CAfile', $roots, '-untrusted', $all, $t.Path)
        if ($r.ExitCode -eq 0) { $ok++ } else { [void]$bad.Add("$($t.Name): $((($r.StdErr + $r.StdOut) -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 1))") }
    }
    if ($bad.Count -eq 0) { Write-PkiLog "$(if (Get-Variable -Name PkiDestOpenSslText -Scope Script -ErrorAction SilentlyContinue) { $script:PkiDestOpenSslText } else { 'OpenSSL' }): all $ok certificate(s) chain to the roots of the package." 'OK'; return $true }
    Write-PkiLog "$($bad.Count) of $($targets.Count) certificate(s) do NOT chain to the roots of the package:" 'ERROR'
    foreach ($b in $bad) { Write-PkiLog "  $b" 'ERROR' }
    return $false
}


function Install-PkiOpenSsl {
    <#
    .SYNOPSIS
        Installs OpenSSL 4 (FIPS and quantum-safe, proven) with the bootstrap script: Install-DevEnvironment.ps1 on Windows
        (-Only OpenSSL, elevated), Install-DevEnvironment.sh elsewhere (--yes --only openssl). Returns $true when the bootstrap
        reports success; the caller scans again.
    #>
    if ($IsWindows) {
        $ide = Find-PkiCompanionScript -Name 'Install-DevEnvironment.ps1'
        if (-not $ide) { Write-PkiLog 'Install-DevEnvironment.ps1 was not found next to the scripts. Copy it here (the -Kit has it) and run it:  .\Install-DevEnvironment.ps1 -Only OpenSSL' 'WARN'; return $false }
        Assert-Administrator
        Write-PkiLog "Installing OpenSSL 4 with $ide (FireDaemon OpenSSL: FIPS + quantum-safe, then proven)" 'INFO'
        & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy RemoteSigned -File $ide -Only OpenSSL | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        return ($LASTEXITCODE -eq 0)
    }
    $sh = Find-PkiCompanionScript -Name 'Install-DevEnvironment.sh'
    if (-not $sh) { Write-PkiLog 'Install-DevEnvironment.sh was not found next to the scripts (the -Kit has it).' 'WARN'; return $false }
    Write-PkiLog "Installing OpenSSL 4 with $sh (a FULL build: FIPS + ML-DSA / ML-KEM; minutes on several cores, over an hour on one)" 'INFO'
    & bash $sh --yes --only openssl | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
    return ($LASTEXITCODE -eq 0)
}

function Confirm-PkiInstall {
    # Asks (when a person is there) whether to install what is missing.
    param([Parameter(Mandatory)][string]$Question)
    if ([Console]::IsInputRedirected -or -not [Environment]::UserInteractive) { return $false }
    return ((Read-Host "$Question [y/N]") -match '^(y|yes)$')
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBkHbkmzPKuo7w+
# O+innMERTBOafTLZE9jYFguC0qQ08qCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIPNa
# 72yc03VsJOkePIfm6cQXnJczDJIk+vAR4kttM6kfMA0GCSqGSIb3DQEBAQUABIIC
# AATQBKc0IbBqvzf8JW4yb9tIVOhTdLP6H+eCwV0ws9aEY6+mwkdmeZ4ri1XECd6O
# 2YFKc35PeGB0pOt8L0UvQ1TXx0YrkUpbwhkLWav7NQyxrNXisUvmJas3WdevnKyL
# xbXX1HQ5919+jk3M+6UM5VR32jTqV85icy0FFqWn3GJJujq9GDDW2bVfzhYNga8x
# 345euTI3m1COZLzsaOF/2mx8Ao7y8CRzmq8yQ7S50J3mdiQCNyz/1v1AyS5ZJFAv
# ssad2eWeBpx5l0p4pR6EcIrnTfoUvczbZbN2xVjAFNhcQgBxpxu4jfItMHLr58bG
# b1MwpVRNqGHbx5tTRAw26n2/R6aXD+llJR5lG8BaBDONFlDJ2aLFnfmFgpKqmdAM
# cpctL+4Zg8iryTZ4OUaHHsBxXt+1vlnr9eU/hpF8UDD6sG42S/UQpc1BSorqeTu4
# IZ3lw55GwahLVrwSPNcfCM/+LroHI88mYWAV9Cjdc+xytoz0FvneLTMKgG7A9zY8
# lG2HTUuadKTMU6yOhOv/0Enay1+ULJnw/K2ZQcVDxkJN5bcCJ7dBm3NVR/Zm3LQ9
# pSrZUMX2ApDnIsTYx1HncE81de+cWnwk+3bS4aFCfHWTTYHurR+vCxOE9S9LOmt/
# TnLIR5RHIWnHwpLLh/SuakZL/5o6Jy2cuY7I/2GliecAoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM0OVowLwYJKoZIhvcNAQkEMSIEIIiJftLlQ6gp
# YSnCMViXURzTT/dYNAKUOZ8ecQ31/BuPMA0GCSqGSIb3DQEBAQUABIICAFzcxKmG
# viRr0L2yf8SPDXdHi+bGkSKWFtDCO0FHSYRouI2pkzcdO7+AyOkTqSwNgP03jfT2
# kGTOWrQ97YtfJB/QO4/TyNizMeFaCcVkHfYVKjNHUd7oUxyrw1dexJGJ4eXxA1Ur
# Pz0pxbHdF/ebU5IpfCZWssQxRt01vP5xTFOzdo09HZSTJHRZXxlI5HWX3/WfsgKn
# 4FLIwUwjnh7oD0Gv7avs4IO7t4P8QqBVC1ukDfSp9y2gEAOaqLFy5Z4eqfF71yFh
# HWjuepNTwyZ5xbS7rb6IT4SflS96PjhFe+dMxVhRUqyvV9AOF7UAF9lzX6R+tXcM
# mTzKIsPACqlsmKmkgdXCmBm/dU6uwYfv0wwH9ibY5WuiUNKBY03WCMedeICiUgu3
# DdEx5zkodt5ilaSqmG4nIYvgniVdFuCJgD/7WplOHQhFjKMX0C4UgklCieb0kZsz
# y5w6ECs93MzLQHaNyHnTMElro0IgljevgfHVE3I1cHqsYj9GGVsAQE3t9uF/U24/
# 0d5F7+Oo+o8vD1EnX+zcOHCKibz25kWH01vwX/i+4jmJrWgL0okJIxN/FWrIAgt7
# Ui7M9jHRXrkEGaGWXCoQltqeCsmt5Am5mZSBOu6CZZTPux+ArcKX5ujANwAhN9Rk
# 9aeIa7UfZ0ag2mV2qY7dcQXVxj0K9A2t0SZl
# SIG # End signature block
