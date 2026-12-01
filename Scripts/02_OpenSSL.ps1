# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 02_OpenSSL.ps1
#
# OpenSSL 4.x only.
#   * Version gate: OpenSSL older than 4.0 stops the script.
#   * No ENGINE API: no "openssl engine", no OPENSSL_NO_ENGINE.
#   * Native providers only, selected with -provider flags and the
#     provider sections written by 03_RuntimeConfig.ps1:
#         non-FIPS : -provider default
#         FIPS     : -provider fips -provider base -propquery fips=yes
#   * Algorithms: RSA, ECDSA and ML-DSA (native in OpenSSL 3.5 / 4.x, default and FIPS
#     providers). The Quantum quadrants use ML-DSA at every level. A failed ML-DSA key is an
#     ERROR. Only with -PqcFallback does the script create an RSA key instead (genrsa), with a
#     warning per key, so a build can continue; such a certificate is NOT quantum-safe.
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PkiOpenSslVersionOf {
    # Runs "<exe> version"; $null when it is not OpenSSL / LibreSSL or does not run.
    param([Parameter(Mandatory)][string]$Exe)
    try {
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $Exe
        [void]$psi.ArgumentList.Add('version')
        $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
        $psi.Environment['OPENSSL_CONF'] = (Get-PkiNeutralOpenSslConf)
        $p = [System.Diagnostics.Process]::Start($psi)
        $out = $p.StandardOutput.ReadToEnd()
        [void]$p.WaitForExit(20000)
        if ($out -match '^(?<prod>OpenSSL|LibreSSL)\s+(?<maj>\d+)\.(?<min>\d+)(\.(?<pat>\d+))?') {
            return [pscustomobject]@{
                Exe = $Exe; Product = $Matches['prod']; Major = [int]$Matches['maj']; Minor = [int]$Matches['min']
                Patch = $(if ($Matches['pat']) { [int]$Matches['pat'] } else { 0 }); Text = $out.Trim()
            }
        }
    }
    catch { }
    return $null
}

function Get-PkiOpenSslCandidates {
    # Every openssl in PATH (in PATH order), then the usual install folders (FireDaemon, Shining Light, Homebrew).
    $list = [System.Collections.Generic.List[string]]::new()
    $add = { param($p) if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p -PathType Leaf)) { $r = (Resolve-Path -LiteralPath $p).Path; if (-not ($list | Where-Object { $_ -ieq $r })) { [void]$list.Add($r) } } }
    foreach ($name in 'openssl.exe', 'openssl') {
        foreach ($cmd in @(Get-Command $name -All -CommandType Application -ErrorAction SilentlyContinue)) { & $add $cmd.Source }
    }
    if ($IsWindows) {
        $pf = $env:ProgramFiles
        foreach ($d in 'FireDaemon OpenSSL 4', 'FireDaemon OpenSSL', 'FireDaemon OpenSSL 3', 'OpenSSL-Win64', 'OpenSSL') { & $add (Join-Path $pf "$d\bin\openssl.exe") }
    }
    else {
        foreach ($p in '/opt/homebrew/opt/openssl@4/bin/openssl', '/usr/local/opt/openssl@4/bin/openssl', '/opt/homebrew/bin/openssl', '/usr/local/bin/openssl') { & $add $p }
        foreach ($g in '/opt/openssl-4*/bin/openssl', '/usr/local/openssl-4*/bin/openssl', (Join-Path $HOME '.local/openssl-4*/bin/openssl')) { foreach ($f in @(Get-ChildItem -Path $g -ErrorAction SilentlyContinue)) { & $add $f.FullName } }
    }
    return ,$list
}

function Get-PkiBootstrapCommand {
    # The command that installs OpenSSL (FireDaemon, FIPS module, fipsmodule.cnf) with the bootstrap script only.
    $boot = $null
    foreach ($root in @($(if ($null -ne $script:Pki -and $script:Pki.Contains('ScriptRoot')) { $script:Pki.ScriptRoot }), $PSScriptRoot, (Split-Path -Parent $PSScriptRoot))) {
        if ($root -and (Test-Path -LiteralPath (Join-Path $root 'Install-DevEnvironment.ps1'))) { $boot = Join-Path $root 'Install-DevEnvironment.ps1'; break }
    }
    $b = if ($boot) { $boot } else { '.\Install-DevEnvironment.ps1' }
    return "$b -Only OpenSSL,7Zip"
}

function Get-PkiOpenSslCapabilityAdvice {
    # OpenSSL 4.x is there but FIPS and / or ML-DSA do not work.
    param([string[]]$Missing, [bool]$Windows = $IsWindows)
    $head = @"
This OpenSSL cannot do: $($Missing -join ', ').
The PKI needs OpenSSL 4.x WITH the FIPS module (fipsmodule.cnf) and native ML-DSA (post-quantum).

"@
    if ($Windows) {
        $cmd = Get-PkiBootstrapCommand
        return $head + @"
HOW TO FIX (Windows)
  1. In an ELEVATED PowerShell run your bootstrap script. It installs FireDaemon OpenSSL with FIPS and
     quantum-safe support, adds it to PATH and creates fipsmodule.cnf. OpenSSL only:
         $cmd
  2. Open a NEW PowerShell window and check:  openssl version   (OpenSSL 4.x.x)
  3. Run this script again. To use one specific OpenSSL:  -OpenSslPath "C:\Program Files\FireDaemon OpenSSL 4\bin\openssl.exe"
     FIPS only:  openssl fipsinstall -out fipsmodule.cnf -module <path to fips.dll>   then  -FipsModuleConfig <path>
"@
    }
    return $head + @"
HOW TO FIX
  Run the bootstrap: it builds OpenSSL 4 as a FULL build (FIPS module, ML-DSA, ML-KEM) and proves it:
      ./linux/Install-DevEnvironment.sh --yes --only openssl        (minutes on several cores, over an hour on one core)
  Then pass it:  -OpenSslPath <prefix>/bin/openssl  -FipsModuleConfig <prefix>/ssl/fipsmodule.cnf
  (On Windows: Install-DevEnvironment.ps1 -Only OpenSSL.)
"@
}

function Get-PkiOpenSslAdvice {
    param([string[]]$Found = @(), [bool]$Windows = $IsWindows)
    $foundText = if ($Found.Count -gt 0) { "Found:`n    " + ($Found -join "`n    ") } else { 'No openssl was found.' }
    $bootCmdLine = Get-PkiBootstrapCommand
    if ($Windows) {
        return @"
This PKI needs OpenSSL 4.x (OpenSSL 3.x is not supported): the Quantum quadrants use native ML-DSA and the
FIPS quadrants use the OpenSSL 4 FIPS provider.
$foundText

HOW TO FIX
  1. In an ELEVATED PowerShell run your bootstrap script (it installs FireDaemon OpenSSL through winget,
     package FireDaemon.OpenSSL, puts it in PATH and creates fipsmodule.cnf). OpenSSL only:
         $bootCmdLine
     (or run it without the -Skip switches to prepare the whole development environment)
  2. Open a NEW PowerShell window (PATH is read at start) and check:      openssl version
     It must say OpenSSL 4.x.x. If an older OpenSSL comes first in PATH, give the new one explicitly:
         .\pki_setup.ps1 -OpenSslPath "C:\Program Files\FireDaemon OpenSSL 4\bin\openssl.exe"
"@
    }
    return @"
This PKI needs OpenSSL 4.x (OpenSSL 3.x is not supported): the Quantum quadrants use native ML-DSA and the
FIPS quadrants use the OpenSSL 4 FIPS provider.
$foundText

HOW TO FIX   Install OpenSSL 4.x (Homebrew: brew install openssl@4, or build it from source with enable-fips)
and pass it explicitly:   ./pki_setup.ps1 -OpenSslPath /path/to/openssl
"@
}

function Find-OpenSSL {
    # Best OpenSSL 4.x or newer: an explicit -OpenSslPath is used as given (its version is checked by
    # Initialize-OpenSSL); otherwise every candidate is asked for its version and the newest 4.x wins,
    # even when an older OpenSSL (Git for Windows, an old package) comes first in PATH.
    param([string]$ExplicitPath)
    $script:PkiOpenSslNotes = [System.Collections.Generic.List[string]]::new()

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            $advice = Get-PkiOpenSslAdvice
            throw ('OpenSSL executable given with -OpenSslPath was not found: ' + $ExplicitPath + [Environment]::NewLine + [Environment]::NewLine + $advice)
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($exe in (Get-PkiOpenSslCandidates)) {
        $v = Get-PkiOpenSslVersionOf -Exe $exe
        if ($null -ne $v) { [void]$found.Add($v) }
    }
    $good = @($found | Where-Object { $_.Product -eq 'OpenSSL' -and $_.Major -ge 4 })
    if ($good.Count -eq 0) {
        $lines = @($found | ForEach-Object { ($_.Text.Split('(')[0].Trim()) + '   at ' + $_.Exe })
        $advice = Get-PkiOpenSslAdvice -Found $lines
        throw ('OpenSSL 4.0 or newer was not found.' + [Environment]::NewLine + $advice)
    }
    $best = $good | Sort-Object -Property @{ Expression = 'Major'; Descending = $true }, @{ Expression = 'Minor'; Descending = $true }, @{ Expression = 'Patch'; Descending = $true } | Select-Object -First 1
    foreach ($f in $found) {
        if ($f.Exe -ine $best.Exe -and ($f.Major -lt 4 -or $f.Product -ne 'OpenSSL')) {
            $fv = $f.Text.Split([char]40)[0].Trim()
            [void]$script:PkiOpenSslNotes.Add('skipped ' + $fv + ' at ' + $f.Exe + ' (OpenSSL 4.x is required)')
        }
    }
    return $best.Exe
}

function Get-PkiNeutralOpenSslConf {
    # A minimal configuration (default provider only) for commands that need no PKI configuration,
    # such as "openssl version". Written once per user to the temp folder.
    $path = Join-Path ([System.IO.Path]::GetTempPath()) 'agantra-pki-neutral-openssl.cnf'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $text = "# Neutral OpenSSL configuration of the Agantra PKI scripts: default provider only.`nopenssl_conf = openssl_init`n`n[ openssl_init ]`nproviders = provider_sect`n`n[ provider_sect ]`ndefault = default_sect`n`n[ default_sect ]`nactivate = 1`n"
        [System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))
    }
    return $path
}

function Invoke-OpenSSL {
    <#
    .SYNOPSIS
        Runs OpenSSL with System.Diagnostics.Process (no shell quoting issues).
    .PARAMETER ConfigPath
        Set as OPENSSL_CONF for this process only, so every command (also
        those without a -config option) loads the provider sections in it.
    .PARAMETER AllowFailure
        Return the result instead of throwing when the exit code is not 0.
    #>
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$ConfigPath,
        [switch]$AllowFailure
    )

    Assert-PkiFile -Path $script:Pki.OpenSslExe

    $shown = [System.Collections.Generic.List[string]]::new()
    $hide = $false
    foreach ($a in $Arguments) {
        if ($hide) { [void]$shown.Add('[REDACTED]'); $hide = $false; continue }
        [void]$shown.Add($a)
        if ($a -in '-passin', '-passout', '-pass') { $hide = $true }
    }
    Write-PkiVerbose ('openssl ' + ($shown -join ' '))

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $script:Pki.OpenSslExe
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add([string]$a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    # 7.5.3 (the fix of 6.6.19): a relative path (.\leafcerts\x.pfx) is relative to the PowerShell location, but a child process starts in
    # [Environment]::CurrentDirectory, which Set-Location does not change. Start OpenSSL where the user is.
    try { $loc = (Get-Location -PSProvider FileSystem).ProviderPath; if ($loc -and (Test-Path -LiteralPath $loc -PathType Container)) { $psi.WorkingDirectory = $loc } } catch { }
    # ALWAYS set OPENSSL_CONF. A machine-wide OPENSSL_CONF (for example a master configuration that also
    # activates the third-party oqsprovider) must never reach the PKI scripts: native providers only.
    $psi.Environment['OPENSSL_CONF'] = $(if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath } else { Get-PkiNeutralOpenSslConf })

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    try {
        [void]$process.Start()
        $errTask = $process.StandardError.ReadToEndAsync()
        $stdout = $process.StandardOutput.ReadToEnd()
        $process.WaitForExit()
        $stderr = $errTask.GetAwaiter().GetResult()
        $exit = $process.ExitCode
    }
    finally { $process.Dispose() }

    $result = [pscustomobject]@{ ExitCode = $exit; StdOut = $stdout; StdErr = $stderr }
    if ($exit -ne 0 -and -not $AllowFailure) {
        $msg = "OpenSSL exited with code $exit (openssl $($shown -join ' '))."
        if (-not [string]::IsNullOrWhiteSpace($stderr)) { $msg += "`nSTDERR:`n$($stderr.Trim())" }
        if (-not [string]::IsNullOrWhiteSpace($stdout)) { $msg += "`nSTDOUT:`n$($stdout.Trim())" }
        throw $msg
    }
    return $result
}

function Initialize-OpenSSL {
    $script:Pki.OpenSslExe = Find-OpenSSL -ExplicitPath $script:Pki.OpenSslPath
    $v = Invoke-OpenSSL -Arguments @('version')
    $text = $v.StdOut.Trim()
    $script:Pki.OpenSslVersion = $text

    $short = $text.Split('(')[0].Trim()
    $exe = $script:Pki.OpenSslExe
    if ($text -notmatch '^OpenSSL\s+(?<maj>\d+)\.(?<min>\d+)(\.(?<pat>\d+))?') {
        $advice = Get-PkiOpenSslAdvice -Found @($short + '   at ' + $exe)
        throw ('Unrecognised OpenSSL version string: ' + $text + ' (' + $exe + '). This PKI requires OpenSSL 4.0 or newer (LibreSSL and BoringSSL are not supported).' + [Environment]::NewLine + $advice)
    }
    $major = [int]$Matches['maj']
    if ($major -lt 4) {
        $advice = Get-PkiOpenSslAdvice -Found @($short + '   at ' + $exe)
        throw ('OpenSSL 4.0 or newer is required. This is ' + $short + ' (' + $exe + ').' + [Environment]::NewLine + $advice)
    }
    Write-PkiLog "OpenSSL: $text"
    Write-PkiLog "  executable: $($script:Pki.OpenSslExe)"
    if ($null -ne (Get-Variable -Name PkiOpenSslNotes -Scope Script -ErrorAction SilentlyContinue)) {
        foreach ($n in $script:PkiOpenSslNotes) { Write-PkiLog "  $n" 'INFO' }
    }

    # The default provider must load: every non-FIPS operation relies on it.
    $p = Invoke-OpenSSL -Arguments @('list', '-providers', '-provider', 'default') -AllowFailure
    if ($p.ExitCode -ne 0) {
        throw "The OpenSSL default provider could not be loaded.`n$($p.StdErr.Trim())"
    }
    Write-PkiVerbose ($p.StdOut.Trim())
}

# ------------------------------------------------------------
# Providers
# ------------------------------------------------------------
function Get-PkiProviderArgs {
    param([bool]$Fips)
    if ($Fips) { return @('-provider', 'fips', '-provider', 'base', '-propquery', 'fips=yes') }
    return @('-provider', 'default')
}

function Get-PkiProviderConfigPath {
    param([bool]$Fips)
    if ($Fips) { return (Join-Path $script:Pki.PkiRoot 'provider-fips.cnf') }
    return (Join-Path $script:Pki.PkiRoot 'provider-default.cnf')
}

function Test-PkiFipsProvider {
    # Loads the FIPS provider (runs its self-tests). Throws a clear message on failure.
    $cnf = Get-PkiProviderConfigPath -Fips $true
    $r = Invoke-OpenSSL -Arguments (@('list', '-providers') + (Get-PkiProviderArgs -Fips $true)) -ConfigPath $cnf -AllowFailure
    if ($r.ExitCode -ne 0) {
        throw @"
The OpenSSL FIPS provider could not be loaded, so FIPS quadrants (2 and 4) cannot be generated.
$($r.StdErr.Trim())

Fix one of:
  0. Run your Install-DevEnvironment.ps1 (FireDaemon OpenSSL with the FIPS module and fipsmodule.cnf), then retry
  1. Install the FIPS module and create its configuration:
       openssl fipsinstall -out fipsmodule.cnf -module <path to fips.dll>
     then run again with  -FipsModuleConfig <path to fipsmodule.cnf>
  2. Generate only the non-FIPS quadrants:  -Quadrant 1,3
"@
    }
    Write-PkiLog 'FIPS provider loaded.' 'OK'
}

# ------------------------------------------------------------
# Key protection (Windows ACL): owner, SYSTEM and Administrators only
# ------------------------------------------------------------
function Protect-PkiKeyFile {
    param([Parameter(Mandatory)][string]$Path)
    if ($IsWindows) {
        try {
            $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            & icacls.exe $Path /inheritance:r /grant:r "${user}:(F)" 'SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null
        }
        catch { Write-PkiLog "Could not restrict key file ACL: $Path ($($_.Exception.Message))" 'WARN' }
    }
    else {
        try { & chmod 600 $Path } catch { }
    }
}

# ------------------------------------------------------------
# Private key generation (PKCS#8 PEM)
#   Family rsa   : genpkey -algorithm RSA  -pkeyopt rsa_keygen_bits:N
#   Family ecdsa : genpkey -algorithm EC   -pkeyopt ec_paramgen_curve:<curve>
#   Family pqc   : genpkey -algorithm mldsa87 | mldsa65 | mldsa44
# Returns @{ Family; Bits; Curve; Algorithm; Fallback }
# ------------------------------------------------------------
function New-PkiPrivateKey {
    param(
        [Parameter(Mandatory)][string]$KeyPath,
        [Parameter(Mandatory)][ValidateSet('rsa', 'ecdsa', 'pqc')][string]$Family,
        [int]$Bits = 0,
        [string]$Curve = 'P-384',
        [bool]$Fips = $false,
        [string]$Label = 'key',
        [string]$PqcAlgorithm,
        [int]$FallbackBits = 0
    )
    if ([string]::IsNullOrWhiteSpace($PqcAlgorithm)) { $PqcAlgorithm = $script:Pki.PqcAlgorithm }
    if ($FallbackBits -le 0) { $FallbackBits = $script:Pki.FallbackRsaBits }

    $prov = Get-PkiProviderArgs -Fips $Fips
    $cnf  = Get-PkiProviderConfigPath -Fips $Fips
    Ensure-PkiDirectory -Path (Split-Path -Parent $KeyPath)
    if (Test-Path -LiteralPath $KeyPath) { Remove-Item -LiteralPath $KeyPath -Force }

    $info = $null
    switch ($Family) {
        'rsa' {
            [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('genpkey', '-algorithm', 'RSA', '-pkeyopt', "rsa_keygen_bits:$Bits", '-out', $KeyPath) + $prov))
            $info = [ordered]@{ Family = 'rsa'; Bits = $Bits; Curve = $null; Algorithm = "RSA-$Bits"; Fallback = $false }
        }
        'ecdsa' {
            [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('genpkey', '-algorithm', 'EC', '-pkeyopt', "ec_paramgen_curve:$Curve", '-pkeyopt', 'ec_param_enc:named_curve', '-out', $KeyPath) + $prov))
            $info = [ordered]@{ Family = 'ecdsa'; Bits = 0; Curve = $Curve; Algorithm = "ECDSA-$($Curve -replace '-','')"; Fallback = $false }
        }
        'pqc' {
            try {
                [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('genpkey', '-algorithm', $PqcAlgorithm, '-out', $KeyPath) + $prov))
                $info = [ordered]@{ Family = 'pqc'; Bits = 0; Curve = $null; Algorithm = (Get-PkiPqcDisplayName $PqcAlgorithm); Fallback = $false }
            }
            catch {
                $reason = ($_.Exception.Message -split "`n" | Where-Object { $_ -match 'error|unsupported|unknown|not found|fail|initializ' } | Select-Object -First 1)
                if ([string]::IsNullOrWhiteSpace($reason)) { $reason = ($_.Exception.Message -split "`n")[0] }
                if (Test-Path -LiteralPath $KeyPath) { Remove-Item -LiteralPath $KeyPath -Force -ErrorAction SilentlyContinue }
                $mode = if ($Fips) { 'FIPS provider' } else { 'default provider' }
                if (-not $script:Pki.PqcFallback) {
                    throw @"
ML-DSA key generation failed for '$Label' ($PqcAlgorithm, $mode).
Reason: $reason
The Quantum quadrants must use a post-quantum algorithm, so the script stops instead of creating an
RSA key. Use OpenSSL 4.x with native ML-DSA (and, for FIPS, a FIPS module that includes ML-DSA).
To build anyway with RSA-$FallbackBits keys in their place (NOT quantum-safe), add -PqcFallback.
"@
                }
                Write-PkiLog "ML-DSA key '$Label' ($PqcAlgorithm, $mode) failed: $reason" 'WARN'
                Write-PkiLog "  -PqcFallback: creating a classical RSA-$FallbackBits key instead (genrsa). This certificate is NOT quantum-safe." 'WARN'
                [void](Invoke-OpenSSL -ConfigPath $cnf -Arguments (@('genrsa', '-out', $KeyPath) + $prov + @([string]$FallbackBits)))
                $info = [ordered]@{ Family = 'rsa'; Bits = $FallbackBits; Curve = $null; Algorithm = "RSA-$FallbackBits"; Fallback = $true }
                [void]$script:Pki.PqcFallbacks.Add([ordered]@{ Label = $Label; RequestedAlgorithm = $PqcAlgorithm; UsedAlgorithm = "RSA-$FallbackBits"; Fips = $Fips; Reason = $reason })
            }
        }
    }

    if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf) -or (Get-Item -LiteralPath $KeyPath).Length -lt 64) {
        throw "OpenSSL reported success but did not write a key for '$Label': $KeyPath"
    }
    if ((Get-Content -LiteralPath $KeyPath -TotalCount 1) -ne '-----BEGIN PRIVATE KEY-----') {
        throw "Key for '$Label' is not PKCS#8 PEM: $KeyPath"
    }
    Protect-PkiKeyFile -Path $KeyPath
    return $info
}

# Signature digest / options -------------------------------------------------
function Get-PkiIssueMd {
    # Digest used when a CA signs the certificates it issues.
    param([string]$Kind, [string]$Family)
    if ($Family -eq 'pqc') { return 'default' }          # ML-DSA is a pure signature: no external digest
    if ($Kind -in 'root', 'track') { return 'sha512' }
    if ($Kind -eq 'quadrant') { return $script:PkiQuadDigest }     # Quadrant Roots sign the intermediates with SHA-384
    if ($Family -eq 'ecdsa') { return 'sha384' }
    return 'sha256'
}

function Get-PkiSigOpts {
    # RSA-PSS (optional shield). Not used for ECDSA / ML-DSA.
    param([string]$Family, [string]$Md)
    if ($script:Pki.RsaPss -and $Family -eq 'rsa' -and $Md -ne 'default') {
        return @('-sigopt', 'rsa_padding_mode:pss', '-sigopt', "rsa_mgf1_md:$Md", '-sigopt', 'rsa_pss_saltlen:digest')
    }
    return @()
}

function Get-PkiOwnMd {
    # Digest of a CA's own CSR (proof of possession). Root-level CAs: SHA-512.
    param([string]$Kind, [string]$Family)
    if ($Family -eq 'pqc') { return 'default' }
    if ($Kind -in 'root', 'track') { return 'sha512' }
    if ($Kind -eq 'quadrant') { return $script:PkiQuadDigest }
    if ($Family -eq 'ecdsa') { return 'sha384' }
    return 'sha256'
}

function Get-PkiMdArgs {
    # -sha512 for req (not for pure-signature keys)
    param([string]$Md)
    if ($Md -eq 'default') { return @() }
    return @("-$Md")
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDCnK65Oc4btaNI
# F96qakHwYeVxJRIj2PJGOHZaQKdPAaCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIEAn
# 8+EJmhlpXGpmyu1854abqrZJq8qAZpfVmDdEw0ALMA0GCSqGSIb3DQEBAQUABIIC
# AFvx7EHbM7CtXQ8euynWryFQQUy/s4fZ2WW0H4B0DSwDI5OF8nGB7Zcz1IwTTn+G
# 0+EJN9wJo1Acp4ECy2B0fmrE1XIzJYZ/HVCzEc6vSaEPMK18H9tTktR/eOwRJDl1
# 5ZOTAlkhVl7bRp54hpkp3CTJv+znbGqhHnu6Mjx1nDlDonWicnrMPg9eweplxELU
# k4pIFnINtBY5xmxsnL7+zWBZgILCxEFdDlniDGvhsvAJJgpLFdKk8u/Drxer8PW7
# PoQI5jZK8cE/bQrCF7qpTySavyFdQ/FV+qa7/Cbw+To829p+pLVRvTiH8dqi8N8g
# lYduZqJABfMIdCva9Lb1U2tDVEsUKrffrO3MgCnVJYOzMKMuE6UiEoURLbaWLb36
# gVz037GCWxBhloEX0WTrApWTXV4ILGZyuu4oF/a15orK/3f3g3iRPfO0i3AikuRN
# ywn93aLsBP5bVtQ/yb3WJ6kl6vcxjB6BkiCG+STo4V0ZhBGGeA7wLkeRZZF9GE3U
# 1gTLqPz6VZ6XBJMqA044IqBq/PltTMK8fCxgE1dDAb6YPGVB3EF3arB+pM8l9idV
# p38hMlPCT+XmkE84r1S3/vAZ6rh7+meLpNCdIPZTu1Ji6+EvK1zQvk5+8uDLFkhY
# HP6+RaXPhCA+JOHsHWH0kEoLoYevwA+LV83ZvsgQX/R/oYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjMzN1owLwYJKoZIhvcNAQkEMSIEILbiwewvzucf
# onLuX2Al24jr647tcmX78o8/7kbeeQPRMA0GCSqGSIb3DQEBAQUABIICAFXMJpXi
# Oxen6eAV6sdezfte1nQuPVyqTOr00YJEvDrmd0GnH+ozu06jZUJfLwFZyI1yLIJ1
# n8t5MoKh8WGj06bb3TatAiZoprMEAqHepDTRQcRBbPPte++mg7hRPDTnMHOjmraw
# /gBkpGEH/VUmVkka93tH3UOzPlNwFZyubLSPMbsOfCw0Trycz7uxVgmEkWXIRaCE
# ysZBRRJRacV2MlCZCTzgNFG7K6WpXFhFFsfa6E6ocuiLtAaAipaOHgB6qsvBu2Bc
# Gh0ptjuOCznvJPZwbKOsKuFd2nPAXyIt9J5DJFbkQNKzK+srODbDo+0QbPzWJ3Dy
# 4iXJnW+TjBYZyb4Z7X+BR3FY0Us7X+zVY29MhooU3/UVyNmfXk4o+TpoYItMfoIQ
# U3Xn52G7+NxY6jFvDo2CICYTBZhlyXavKofMDCOokY+Bx5lb/rQtUDp3+UxlFY0x
# IPlw2e9qPOFaL+Ch0faXO3HTmALdigo672attMmekJDA+oCCT2l9RsBvUTDIEey2
# 37R6tIww+4JRP2Iyxcjt1iND6TlPQcoH1vINWxeR8DKtKJK9naTLl3/2P6pB1iiQ
# /IjRClf94h2J/i/bxMoqxW3s6GgJjv+at/iOCMrOShdvhp10A83nJ8v7z8FPM02h
# 8FAeQQyxFhAWaW4/7a20RMTFTgkBd0mZPorn
# SIG # End signature block
