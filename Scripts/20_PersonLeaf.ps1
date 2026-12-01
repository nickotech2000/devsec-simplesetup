# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# Module 20: leaf certificates of NATURAL PERSONS (e-mail + client authentication), modelled on the national ID card certificate:
#   Subject   serialNumber = <the ID>   givenName   surname   CN = SURNAME,GIVEN,<ID>   C = <country, default EE>      (in that order)
#             the ID can be ANY identifier: national ID, passport, driver licence, tax number, staff number ... (no country-specific check by default)
#   SAN       rfc822Name <e-mail>  +  DNS <domain of the e-mail> and DNS *.<domain>      (the DNS names are extracted from the e-mail address)
#   EKU       clientAuth + emailProtection      Key usage  digitalSignature + keyAgreement (EC) | keyEncipherment (RSA)
#   Key       Classic only (RSA / ECDSA P-384 default); Quadrant 1 non-FIPS by default, Quadrant 2 FIPS on request; level OV (EV on request, never DV)
#   Input     one JSON file with many persons ("isGenerate": true | false per person)   (optional) qcStatements: QcType eSign, never QcCompliance
# The same module serves GenerateOffice365LeafCertificate.ps1 (Profile office365: EKU emailProtection + documentEncryption + documentSigning,
# key usage digitalSignature + nonRepudiation + keyEncipherment | keyAgreement, ID optional, folder leafcerts\office365).
# Used by GeneratePersonLeafCertificate.ps1 through New-PkiLeafSpec / New-PkiLeafCertificate (module 14).
# Depends on: 00, 01, 01b, 03, 14
# ============================================================

function Test-PkiEstonianIdCode {
    # Isikukood: 11 digits, the last one is the check digit (weights 1..9,1 and, when the remainder is 10, 3..9,1,2,3).
    param([string]$Code)
    if ($Code -notmatch '^[1-8]\d{10}$') { return $false }
    $d = $Code.ToCharArray() | ForEach-Object { [int]::Parse([string]$_) }
    $w1 = 1, 2, 3, 4, 5, 6, 7, 8, 9, 1; $w2 = 3, 4, 5, 6, 7, 8, 9, 1, 2, 3
    $s = 0; for ($i = 0; $i -lt 10; $i++) { $s += $d[$i] * $w1[$i] }
    $r = $s % 11
    if ($r -eq 10) { $s = 0; for ($i = 0; $i -lt 10; $i++) { $s += $d[$i] * $w2[$i] }; $r = $s % 11; if ($r -eq 10) { $r = 0 } }
    return ($r -eq $d[10])
}

function Get-PkiPersonSettings {
    # agantra_pki.cnf [ person ]; every value can be replaced on the command line
    $c = $script:Pki
    $g = { param($k, $d) Get-PkiIniValue -Ini $c.Ini -Section 'person' -Key $k -Default $d }
    return [ordered]@{
        Days = [int](& $g 'Days' '730')
        Level = [string](& $g 'Level' 'OV')
        CommonNameFormat = [string](& $g 'CommonNameFormat' '{Surname},{Given},{IdCode}')
        SerialNumberFormat = [string](& $g 'SerialNumberFormat' '{IdCode}')
        Country = [string](& $g 'Country' 'EE')
        KeyType = [string](& $g 'KeyType' 'ECDSA')
        Curve = [string](& $g 'Curve' 'P-384')
        DnsFromEmail = ([string](& $g 'DnsFromEmail' 'true')).Trim().ToLowerInvariant() -notin 'false', 'no', '0', 'off'
        NoCrl = ([string](& $g 'NoCrl' 'false')).Trim().ToLowerInvariant() -in 'true', 'yes', '1', 'on'
        NoOcsp = ([string](& $g 'NoOcsp' 'false')).Trim().ToLowerInvariant() -in 'true', 'yes', '1', 'on'
    }
}

$script:PkiPersonAliases = @{
    idcode = 'IdCode'; id = 'IdCode'; idnumber = 'IdCode'; nationalid = 'IdCode'; personalcode = 'IdCode'; personalnumber = 'IdCode'; isikukood = 'IdCode'; nik = 'IdCode'
    passport = 'IdCode'; passportnumber = 'IdCode'; licence = 'IdCode'; license = 'IdCode'; drivinglicence = 'IdCode'; driverlicense = 'IdCode'; documentnumber = 'IdCode'
    givenname = 'GivenName'; given = 'GivenName'; firstname = 'GivenName'; forename = 'GivenName'; gn = 'GivenName'; g = 'GivenName'
    surname = 'Surname'; lastname = 'Surname'; familyname = 'Surname'; sn = 'Surname'
    email = 'Email'; emailaddress = 'Email'; mail = 'Email'; rfc822 = 'Email'; rfc822name = 'Email'
    country = 'Country'; c = 'Country'; idtype = 'IdType'; type = 'IdType'
    days = 'Days'; validity = 'Days'; validitydays = 'Days'; password = 'Password'; pfxpassword = 'Password'
    level = 'Level'; quadrant = 'Quadrant'; keytype = 'KeyType'; keybits = 'KeyBits'; curve = 'Curve'; commonname = 'CommonName'; cn = 'CommonName'
    serialnumber = 'SerialNumber'; serial = 'SerialNumber'; name = 'Name'; foldername = 'Name'; policy = 'Policy'
    isgenerate = 'IsGenerate'; generate = 'IsGenerate'; enabled = 'IsGenerate'; dnsfromemail = 'DnsFromEmail'
    nocrl = 'NoCrl'; noocsp = 'NoOcsp'; norevocationinfo = 'NoRevocationInfo'; norevocation = 'NoRevocationInfo'
}

function ConvertTo-PkiPersonRecord {
    # a row / object with any spelling of the column names -> hashtable with the canonical names
    param([Parameter(Mandatory)]$Row, [int]$Line = 0)
    $rec = [ordered]@{ _Line = $Line }
    $props = if ($Row -is [System.Collections.IDictionary]) { @($Row.Keys | ForEach-Object { [pscustomobject]@{ Name = [string]$_; Value = $Row[$_] } }) } else { @($Row.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value } }) }
    foreach ($p in $props) {
        $k = ([string]$p.Name -replace '[\s_\-\.]', '').ToLowerInvariant()
        if ($k -eq '' -or $k.StartsWith('_')) { continue }
        if (-not $script:PkiPersonAliases.ContainsKey($k)) { throw "Line ${Line}: unknown column '$($p.Name)'. Known: isGenerate, noCrl, noOcsp, noRevocationInfo, idCode, idType, serialNumber, givenName, surname, email, country, level, quadrant, days, keyType, keyBits, curve, commonName, password, name, policy, dnsFromEmail." }
        $v = $p.Value
        if ($null -eq $v) { continue }
        if ($v -is [string]) { $v = $v.Trim(); if ($v -eq '') { continue } }
        $rec[$script:PkiPersonAliases[$k]] = $v
    }
    return $rec
}

function Read-PkiPersonFile {
    <#
    .SYNOPSIS
        Reads the persons of a JSON file: { "persons": [ {..}, {..} ] }, a bare array [ {..}, {..} ] or one object.
        Keys starting with "_" (for example "_readme", "_note") are comments. CSV and other formats are not accepted.
        Returns a list of canonical records (one per person).
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Person file not found: $Path" }
    if ([System.IO.Path]::GetExtension($Path) -ne '.json') { throw "The person file must be a JSON file (.json); other formats such as CSV are not accepted: $Path. Write an example with -ExampleFile persons.json." }
    $raw = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).Path, [System.Text.UTF8Encoding]::new($false))
    if ($raw.Length -gt 0 -and [int]$raw[0] -eq 0xFEFF) { $raw = $raw.Substring(1) }
    try { $j = $raw | ConvertFrom-Json -Depth 8 } catch { throw "The person file is not valid JSON ($Path): $($_.Exception.Message)" }
    $items = if ($j -is [System.Array]) { $j } elseif ($null -ne $j.PSObject.Properties['persons']) { @($j.persons) } else { @($j) }
    $out = [System.Collections.Generic.List[object]]::new()
    $n = 0; foreach ($it in $items) { $n++; [void]$out.Add((ConvertTo-PkiPersonRecord -Row $it -Line $n)) }
    return , $out
}

function ConvertTo-PkiBool {
    param($Value, [bool]$Default = $true)
    if ($null -eq $Value -or "$Value" -eq '') { return $Default }
    if ($Value -is [bool]) { return $Value }
    switch (([string]$Value).Trim().ToLowerInvariant()) { { $_ -in 'true', 'yes', 'y', '1', 'on' } { return $true } { $_ -in 'false', 'no', 'n', '0', 'off' } { return $false } }
    throw "'$Value' is not true or false."
}

function ConvertTo-PkiPersonEntry {
    <#
    .SYNOPSIS
        Validates one record and fills in the defaults. Returns the entry (canonical, checked) or throws a message naming the person / line.
        IsGenerate = $false is returned as an entry with Skip = $true (it is not validated further).
    #>
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][hashtable]$Defaults)
    $r = $Record
    $where = if ($r.Contains('_Line') -and $r['_Line']) { "Person $($r['_Line'])" } else { 'Person' }
    $get = { param($k, $d) if ($r.Contains($k) -and "$($r[$k])" -ne '') { $r[$k] } elseif ($Defaults.ContainsKey($k) -and "$($Defaults[$k])" -ne '') { $Defaults[$k] } else { $d } }
    $line = if ($r.Contains('_Line')) { $r['_Line'] } else { 0 }
    try { $gen = ConvertTo-PkiBool -Value $(if ($r.Contains('IsGenerate')) { $r['IsGenerate'] } else { $null }) -Default $true } catch { throw "${where}: isGenerate: $($_.Exception.Message)" }
    if (-not $gen) {
        $nm = (@($r['GivenName'], $r['Surname']) | Where-Object { $_ }) -join ' '
        return [ordered]@{ Line = $line; Skip = $true; Label = "$nm ($($r['IdCode']))"; IdCode = [string]$r['IdCode']; SerialNumber = [string]$r['SerialNumber']; Email = [string]$r['Email'] }
    }
    $idReq = if ($Defaults.ContainsKey('IdRequired')) { [bool]$Defaults['IdRequired'] } else { $true }
    foreach ($req in @('IdCode', 'GivenName', 'Surname', 'Email') | Where-Object { $_ -ne 'IdCode' -or $idReq }) { if (-not ($r.Contains($req) -and "$($r[$req])" -ne '') -and -not ($Defaults.ContainsKey($req) -and "$($Defaults[$req])" -ne '')) { throw "${where}: $req is missing." } }
    $idCode = ([string](& $get 'IdCode' '')).Trim()
    $country = ([string](& $get 'Country' 'EE')).Trim().ToUpperInvariant()
    $idType = ([string](& $get 'IdType' '')).Trim().ToUpperInvariant()
    $given = ([string](& $get 'GivenName' '')).Trim() -replace '\s+', ' '
    $sur = ([string](& $get 'Surname' '')).Trim() -replace '\s+', ' '
    $label = if ($idCode -ne '') { "$sur $given ($idCode)" } else { "$sur $given" }
    if ($country -notmatch '^[A-Z]{2}$') { throw "${where} [$label]: Country must be a two-letter ISO code (EE, ID, FI ...), got '$country'." }
    if ($idType -ne '' -and $idType -notmatch '^[A-Z0-9]{2,6}$') { throw "${where} [$label]: IdType is a short code of 2 to 6 letters / digits (PNO, PAS, IDC, TIN, NIK, DL ...), got '$idType'." }
    if ($idCode -ne '' -and $idCode -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._/:+()\-]{0,62}[A-Za-z0-9]$') { throw "${where} [$label]: the ID '$idCode' must be 2 to 64 characters: letters, digits and . _ / : + ( ) - (not at the ends)." }
    if ([bool]$Defaults['CheckEstonianId'] -and $country -eq 'EE' -and -not (Test-PkiEstonianIdCode -Code $idCode)) {
        throw "${where} [$label]: '$idCode' is not a valid Estonian personal code (11 digits with check digit)."
    }
    foreach ($nm in @(@('GivenName', $given), @('Surname', $sur))) {
        if ($nm[1].Length -lt 1 -or $nm[1].Length -gt 64) { throw "${where} [$label]: $($nm[0]) must be 1 to 64 characters." }
        if ($nm[1] -match '[\x00-\x1F\x7F]|[=+"\\<>;]') { throw "${where} [$label]: $($nm[0]) contains a character that does not belong in a name (= + `" \ < > ;)." }
    }
    $email = ([string](& $get 'Email' '')).Trim()
    if ($email -notmatch '^[^@\s,;<>"]+@[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)+$') { throw "${where} [$label]: '$email' is not a valid e-mail address." }
    $level = ([string](& $get 'Level' 'OV')).ToUpperInvariant()
    if ($level -eq 'DV') { throw "${where} [$label]: Level DV is not used for person certificates (a person certificate carries the name of a person). Use OV (default) or EV." }
    if ($level -notin 'OV', 'EV') { throw "${where} [$label]: Level must be OV (default) or EV." }
    $q = 0; if (-not [int]::TryParse([string](& $get 'Quadrant' 1), [ref]$q) -or $q -notin 1, 2) { throw "${where} [$label]: Quadrant must be 1 (Classic non-FIPS, default) or 2 (Classic FIPS); person certificates are Classic only." }
    $days = [int](& $get 'Days' 0)
    $daysGiven = ($r.Contains('Days') -and "$($r['Days'])" -ne '') -or [bool]$Defaults['DaysGiven']
    if ($level -eq 'EV' -and -not $daysGiven) { $days = 397 }
    if ($days -lt 0 -or $days -gt 36500) { throw "${where} [$label]: Days must be 1 to 36500." }
    if ($level -eq 'EV' -and $days -gt 397) { throw "${where} [$label]: an EV certificate may not be valid longer than 397 days." }
    try { $dnsFrom = ConvertTo-PkiBool -Value $(if ($r.Contains('DnsFromEmail')) { $r['DnsFromEmail'] } else { $null }) -Default ([bool]$Defaults['DnsFromEmail']) } catch { throw "${where} [$label]: dnsFromEmail: $($_.Exception.Message)" }
    $dns = @(); if ($dnsFrom) { $dom = $email.Substring($email.LastIndexOf('@') + 1).ToLowerInvariant(); $dns = @($dom, "*.$dom") }
    $noCrl = [bool]$Defaults['NoCrl']; $noOcsp = [bool]$Defaults['NoOcsp']
    foreach ($rk in 'NoCrl', 'NoOcsp', 'NoRevocationInfo') {
        if ($r.Contains($rk)) {
            try { $bv = ConvertTo-PkiBool -Value $r[$rk] -Default $false } catch { throw "${where} [$label]: $($rk.Substring(0,1).ToLower() + $rk.Substring(1)): $($_.Exception.Message)" }
            if ($rk -eq 'NoCrl' -or $rk -eq 'NoRevocationInfo') { $noCrl = $bv }
            if ($rk -eq 'NoOcsp' -or $rk -eq 'NoRevocationInfo') { $noOcsp = $bv }
        }
    }
    $keep = [bool]$Defaults['KeepCase']
    $upper = { param($x) if ($keep) { $x } else { $x.ToUpperInvariant() } }
    $serialNumber = ([string](& $get 'SerialNumber' '')).Trim()
    if ($serialNumber -eq '') { $serialNumber = ([string]$Defaults['SerialNumberFormat']).Replace('{IdType}', $idType).Replace('{Country}', $country).Replace('{IdCode}', $idCode) }
    if ($serialNumber.Length -gt 64 -or ($serialNumber.Length -lt 1 -and $idCode -ne '')) { throw "${where} [$label]: the serial number '$serialNumber' must be 1 to 64 characters (X.520)." }
    $cn = ([string](& $get 'CommonName' '')).Trim()
    if ($cn -eq '') {
        $fmt = [string]$Defaults['CommonNameFormat']
        $cn = $fmt.Replace('{Surname}', $sur).Replace('{Given}', $given).Replace('{IdCode}', $idCode).Replace('{Country}', $country).Replace('{SurnameFirst}', "$sur $given")
        $cn = & $upper $cn
    }
    if ($cn.Length -gt 64) { throw "${where} [$label]: the common name '$cn' is longer than 64 characters (X.520 limit): use a shorter -CommonNameFormat or a commonName in the file." }
    $folder = ([string](& $get 'Name' '')).Trim()
    if ($folder -eq '') {
        # file-system name only: strip diacritics (Männik -> Mannik); the certificate keeps the real characters
        $fs = $(if ($idCode -ne '') { "$idCode-$sur-$given" } else { "$sur-$given" }).Normalize([Text.NormalizationForm]::FormD)
        $fs = (($fs.ToCharArray() | Where-Object { [Globalization.CharUnicodeInfo]::GetUnicodeCategory($_) -ne 'NonSpacingMark' }) -join '').Normalize([Text.NormalizationForm]::FormC)
        $fs = $fs -replace 'ß','ss' -replace 'ø','o' -replace 'Ø','O' -replace 'æ','ae' -replace 'Æ','AE' -replace 'đ','d' -replace 'ł','l' -replace 'Ł','L'
        $folder = ($fs -replace '[^A-Za-z0-9._-]+', '-').Trim('-', '.')
    }
    $keyType = ([string](& $get 'KeyType' '')).Trim().ToUpperInvariant()
    if ($keyType -notin '', 'RSA', 'ECDSA') { throw "${where} [$label]: KeyType must be RSA or ECDSA (person certificates are Classic only)." }
    return [ordered]@{
        Line = $line; Skip = $false; Label = $label
        IdCode = $idCode; Country = $country; IdType = $idType; SerialNumber = $serialNumber
        GivenName = (& $upper $given); Surname = (& $upper $sur); CommonName = $cn; Email = $email; Dns = @($dns)
        NoCrl = $noCrl; NoOcsp = $noOcsp; Level = $level; Quadrant = $q; Days = $days; Password = [string](& $get 'Password' ''); Name = $folder
        KeyType = $keyType; KeyBits = [int](& $get 'KeyBits' 0); Curve = [string](& $get 'Curve' ''); Policy = @(& $get 'Policy' @())
    }
}

function Get-PkiPersonDn {
    # Same order as the national ID card:  serialNumber, givenName, surname, CN, C   (UTF-8, no transliteration: õ ä ö ü stay)
    param([Parameter(Mandatory)]$Entry)
    $pairs = [System.Collections.Generic.List[object]]::new()
    if ($Entry.SerialNumber) { [void]$pairs.Add(@('serialNumber', $Entry.SerialNumber)) }
    [void]$pairs.Add(@('givenName', $Entry.GivenName))
    [void]$pairs.Add(@('surname', $Entry.Surname))
    [void]$pairs.Add(@('CN', $Entry.CommonName))
    [void]$pairs.Add(@('C', $Entry.Country))
    return , $pairs
}

function Get-PkiPersonKeyUsage {
    param([string]$Family, [switch]$NonRepudiation)
    $ku = [System.Collections.Generic.List[string]]::new()
    [void]$ku.Add('digitalSignature')
    if ($NonRepudiation) { [void]$ku.Add('nonRepudiation') }
    switch ($Family) { 'ecdsa' { [void]$ku.Add('keyAgreement') } 'rsa' { [void]$ku.Add('keyEncipherment') } }
    return 'critical,' + ($ku -join ',')
}

function New-PkiPersonOptions {
    <#
    .SYNOPSIS
        The options for New-PkiLeafSpec of one person. $Common: Format, Hash, QcStatements, NonRepudiation, Policy, KeyType, Curve, Days.
    #>
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][hashtable]$Common)
    $kt = if ($Entry.KeyType) { $Entry.KeyType } else { [string]$Common.KeyType }
    $family = if ($kt.ToUpperInvariant() -eq 'RSA') { 'rsa' } else { 'ecdsa' }
    $office = ($Common.ContainsKey('Profile') -and [string]$Common['Profile'] -eq 'office365')
    $o = @{
        Level = $Entry.Level; Quadrant = [int]$Entry.Quadrant; Eku = $(if ($office) { @('EmailProtection', 'DocumentEncryption') + $(if (-not $Common.ContainsKey('DocumentSigning') -or [bool]$Common['DocumentSigning']) { @('DocumentSigning') } else { @() }) } else { @('EmailProtection', 'ClientAuth') }); EmailAddress = @($Entry.Email); DnsName = @($Entry.Dns); NoCrl = [bool]$Entry.NoCrl; NoOcsp = [bool]$Entry.NoOcsp
        PersonDn = (Get-PkiPersonDn -Entry $Entry); CommonName = $Entry.CommonName
        KeyUsage = (Get-PkiPersonKeyUsage -Family $family -NonRepudiation:([bool]$Common.NonRepudiation -or $office))
        KeyType = $kt; KeyBits = $(if ($family -eq 'rsa') { $Entry.KeyBits } else { 0 }); Curve = $(if ($Entry.Curve) { $Entry.Curve } elseif ($family -eq 'ecdsa') { [string]$Common.Curve } else { '' })
        Hash = $Common.Hash; Days = $(if ($Entry.Days -gt 0) { $Entry.Days } else { [int]$Common.Days })
        Policy = @(@($Common.Policy) + @($Entry.Policy) | Where-Object { $_ }); Format = $Common.Format; NameOverride = $Entry.Name
    }
    if ([bool]$Common.QcStatements) {
        $o.ExtraConfig = @('[ person_qcs ]', 'qc1 = SEQUENCE:person_qc_type', '[ person_qc_type ]', 'oid = OID:0.4.0.1862.1.6', 'types = SEQUENCE:person_qc_types', '[ person_qc_types ]', 't1 = OID:0.4.0.1862.1.6.1', '')
        $o.ExtraExt = @('1.3.6.1.5.5.7.1.3 = ASN1:SEQUENCE:person_qcs')
    }
    return $o
}

function Test-PkiPersonResult {
    # what is specific to a person certificate, read back from the finished certificate
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][hashtable]$Spec, [Parameter(Mandatory)][hashtable]$R, [switch]$QcStatements, [string]$Profile = 'person', [bool]$DocumentSigning = $true)
    $t = Get-PkiCertText -Path $R.Crt -Fips ([bool]$Spec.Fips)
    $p = [System.Collections.Generic.List[string]]::new()
    $subj = if ($t -match '(?m)^\s*Subject:\s*(?<s>.+)$') { $Matches['s'] } else { '' }
    if ($Entry.SerialNumber -and $subj -notmatch '(?i)serialNumber\s*=\s*' + [regex]::Escape($Entry.SerialNumber)) { [void]$p.Add("subject serialNumber $($Entry.SerialNumber) missing") }
    if ($subj -notmatch '(?i)(givenName|GN)\s*=') { [void]$p.Add('subject givenName missing') }
    if ($subj -notmatch '(?i)(surname|SN)\s*=') { [void]$p.Add('subject surname missing') }
    if ($subj -notmatch '(?i)\bC\s*=\s*' + [regex]::Escape($Entry.Country)) { [void]$p.Add("subject C=$($Entry.Country) missing") }
    if ($t -notmatch '(?i)email:' + [regex]::Escape($Entry.Email)) { [void]$p.Add("SAN e-mail $($Entry.Email) missing") }
    foreach ($d in @($Entry.Dns)) { if ($t -notmatch '(?i)DNS:' + [regex]::Escape($d) + '(,|\s|$)') { [void]$p.Add("SAN DNS:$d missing") } }
    if (@($Entry.Dns).Count -eq 0 -and $t -match 'DNS:') { [void]$p.Add('unexpected DNS name in the SAN') }
    if ($t -match 'IP Address:') { [void]$p.Add('a person certificate must not carry an IP address') }
    if ($Profile -ne 'office365' -and $t -notmatch 'TLS Web Client Authentication') { [void]$p.Add('clientAuth missing') }
    if ($Profile -eq 'office365') {
        if ($t -notmatch '1\.3\.6\.1\.4\.1\.311\.80\.1|Document Encryption') { [void]$p.Add('documentEncryption (1.3.6.1.4.1.311.80.1) missing') }
        if ($DocumentSigning -and $t -notmatch '1\.3\.6\.1\.4\.1\.311\.10\.3\.12|Document Signing') { [void]$p.Add('documentSigning (1.3.6.1.4.1.311.10.3.12) missing') }
        if ($t -notmatch '(?s)Key Usage:.*?Digital Signature') { [void]$p.Add('keyUsage digitalSignature missing') }
        if ($t -notmatch '(?s)Key Usage:[^\n]*\n[^\n]*(Non Repudiation|Content Commitment)') { [void]$p.Add('keyUsage nonRepudiation (contentCommitment) missing') }
    }
    if ($t -notmatch 'E-mail Protection') { [void]$p.Add('emailProtection missing') }
    if ($t -match 'TLS Web Server Authentication') { [void]$p.Add('serverAuth must not be in a person certificate') }
    if ($QcStatements -and $t -notmatch '(?i)qcStatements|1\.3\.6\.1\.5\.5\.7\.1\.3|0\.4\.0\.1862|id-etsi-qcs-QcType|ETSI') { [void]$p.Add('qcStatements missing') }
    if ($p.Count -gt 0) { throw ("The person certificate failed validation [$($Entry.Label)]:`n  - " + ($p -join "`n  - ")) }
    return $subj
}

function Write-PkiPersonExample {
    # JSON only. Five made-up people from different countries; "isGenerate" switches a person on or off.
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    if ([System.IO.Path]::GetExtension($full) -ne '.json') { $full = [System.IO.Path]::ChangeExtension($full, '.json') }
    [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $full))
    $json = @'
{
  "_readme": [
    "Persons for GeneratePersonLeafCertificate.ps1 -File persons.json   (JSON only; keys that start with _ are comments).",
    "isGenerate: true = issue the certificate, false = skip this person (default true).",
    "idCode: ANY identifier - national ID, passport, driver licence, tax number ...   idType: free short code (PNO PAS IDC TIN NIK DL ...), optional.",
    "serialNumber: goes into the subject serialNumber; here it is the same as idCode. Empty = idCode (see -SerialNumberFormat).",
    "email: becomes the SAN rfc822Name; the DNS names are taken from it (nicko@nextmantra.com -> DNS:nextmantra.com and DNS:*.nextmantra.com).",
    "country: ISO 3166 two letters, default EE.   level: OV (default) or EV, never DV.   quadrant: 1 = Classic non-FIPS (default), 2 = Classic FIPS.",
    "Optional per person: days, keyType (RSA|ECDSA), keyBits, curve, commonName, password, name (folder), policy, dnsFromEmail.",
    "All five people below are made up."
  ],
  "persons": [
    { "isGenerate": true,  "idCode": "3674010101900001", "idType": "NIK", "serialNumber": "3674010101900001", "givenName": "Budi",      "surname": "Santoso",  "email": "budi.santoso@example.co.id", "country": "ID" },
    { "isGenerate": true,  "idCode": "37605030299",      "idType": "PNO", "serialNumber": "37605030299",      "givenName": "Mari-Liis", "surname": "Männik",   "email": "mari-liis.mannik@example.ee" },
    { "isGenerate": false, "idCode": "AB1234567",        "idType": "DL",  "serialNumber": "AB1234567",        "givenName": "Jaan",      "surname": "Tamm",     "email": "jaan.tamm@example.ee", "country": "EE", "days": 1095 },
    { "isGenerate": true,  "idCode": "XP1234567",        "idType": "PAS", "serialNumber": "XP1234567",        "givenName": "Anna",      "surname": "Virtanen", "email": "anna.virtanen@example.fi", "country": "FI", "level": "EV" },
    { "isGenerate": false, "idCode": "D1234567890",      "idType": "DL",  "serialNumber": "D1234567890",      "givenName": "John",      "surname": "Smith",    "email": "john.smith@example.com", "country": "US", "quadrant": 2 }
  ]
}
'@
    Write-Utf8NoBom -Path $full -Content ($json.Replace("`r", '') + "`n")
    return @($full)
}

function Get-PkiOfficeSettings {
    # agantra_pki.cnf [ office365 ]; every value can be replaced on the command line / in the JSON file
    $c = $script:Pki
    $g = { param($k, $d) Get-PkiIniValue -Ini $c.Ini -Section 'office365' -Key $k -Default $d }
    return [ordered]@{
        Days = [int](& $g 'Days' '730')
        Level = [string](& $g 'Level' 'OV')
        CommonNameFormat = [string](& $g 'CommonNameFormat' '{Given} {Surname}')
        SerialNumberFormat = [string](& $g 'SerialNumberFormat' '{IdCode}')
        Country = [string](& $g 'Country' 'EE')
        KeyType = [string](& $g 'KeyType' 'RSA')
        KeyBits = [int](& $g 'KeyBits' '4096')
        Curve = [string](& $g 'Curve' 'P-384')
        DnsFromEmail = ([string](& $g 'DnsFromEmail' 'false')).Trim().ToLowerInvariant() -in 'true', 'yes', '1', 'on'
        NoCrl = ([string](& $g 'NoCrl' 'false')).Trim().ToLowerInvariant() -in 'true', 'yes', '1', 'on'
        NoOcsp = ([string](& $g 'NoOcsp' 'false')).Trim().ToLowerInvariant() -in 'true', 'yes', '1', 'on'
        KeepCase = ([string](& $g 'KeepCase' 'true')).Trim().ToLowerInvariant() -notin 'false', 'no', '0', 'off'
    }
}

function Write-PkiOfficeExample {
    # JSON only. Five made-up people; "isGenerate" switches a person on or off.
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    if ([System.IO.Path]::GetExtension($full) -ne '.json') { $full = [System.IO.Path]::ChangeExtension($full, '.json') }
    [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $full))
    $json = @'
{
  "_readme": [
    "Signers for GenerateOffice365LeafCertificate.ps1 -File office365.json   (JSON only; keys that start with _ are comments).",
    "isGenerate: true = issue the certificate, false = skip this person (default true).",
    "email: the SAN rfc822Name (the address of the Microsoft 365 account). givenName + surname: the name Office shows next to the signature (CN = 'Given Surname').",
    "idCode / serialNumber: optional. Any identifier (staff number, national ID, passport ...); it goes into the subject serialNumber.",
    "country: ISO 3166 two letters, default EE.   level: OV (default) or EV, never DV.   quadrant: 1 = Classic non-FIPS (default), 2 = Classic FIPS.",
    "Optional per person: days, keyType (RSA|ECDSA), keyBits, curve, commonName, password, name (folder), policy, dnsFromEmail.",
    "Office needs RSA >= 2048 (RSA 4096 is the default here) or ECDSA >= P-256, and SHA-2. ECDSA cannot do key encipherment: use RSA when the certificate must also ENCRYPT documents.",
    "All five people below are made up."
  ],
  "persons": [
    { "isGenerate": true,  "givenName": "Budi",      "surname": "Santoso",  "email": "budi.santoso@example.co.id", "country": "ID", "idCode": "STAFF-0001", "serialNumber": "STAFF-0001" },
    { "isGenerate": true,  "givenName": "Mari-Liis", "surname": "Männik",   "email": "mari-liis.mannik@example.ee" },
    { "isGenerate": false, "givenName": "Jaan",      "surname": "Tamm",     "email": "jaan.tamm@example.ee", "days": 1095 },
    { "isGenerate": true,  "givenName": "Anna",      "surname": "Virtanen", "email": "anna.virtanen@example.fi", "country": "FI", "level": "EV", "keyType": "ECDSA" },
    { "isGenerate": false, "givenName": "John",      "surname": "Smith",    "email": "john.smith@example.com", "country": "US", "quadrant": 2 }
  ]
}
'@
    Write-Utf8NoBom -Path $full -Content ($json.Replace("`r", '') + "`n")
    return @($full)
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB9592e3AVo5xjL
# BWsPSkHiu9p81B5W92AAKyYPp5q086CCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIAAt
# z1b36nGdn86uy31BfqQdTf6192iTeuCj3XjLICdWMA0GCSqGSIb3DQEBAQUABIIC
# AC2O78m8pzGw96FcPmw8/agsgcn/VFqBABAO0zo8iYK7qC3ggUAbV69uCeWFaf/q
# InP1eA0vINTs/sv2wl8HdrtxzVTCElfsFE6VaLn5tuZ3JqFJeZPBynogoZar2MG6
# qzSqsyx13CbYhuw89zYjUe6eZ/Rto4Kn16eE3FHwmTvgbu51qZvuexsBuqo8EFQY
# pMi9ELhrfEp2q3eBb8qsqPop5gDhDX9rkPvJKiJxc4htxtOxytw8h5+Z4GeNZ1f8
# 9beFgxOMaUtcOlf44OX3K6iNkokiTZ95FAEp6IJlT/Kz2rTJENlLBWyfNiGvh3HW
# Ra8Ah3wW6SasJmxklCldE6Tp6dWATwP7MmYm3xD9qEoIOY7FHz1jsn3QjYust94S
# X38BI9kj9fMa5E0elQu6BLXTINNSf0QZjo9vAN5Z9hXSqopgU8WQ3WJRUSoqzxS7
# bSvM20BG0IrcDDWKAVe9sN4RCtnHsc0kJWHaWAIzMc9pg6HJGxIuS/fqMt2xi8GU
# k0plux43C8rtpxYt6v/CcQmqG2lvSGl/wn1CweEYCrXfuEK0jjhLgcvBkD139BXV
# coQjeg4KMTfWzddupxbxOukmjdyDKxv9tS2t2hwrHe2R2Ky9bSd6YESOTQc/OSUw
# dpNkcoYn+KhOSQNg1/ihVwrDvEiA//qVk9ARKV9GgVgjoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM1MlowLwYJKoZIhvcNAQkEMSIEILwFqpobAu5X
# 5qSqU6UVlPVDFdmVcwjzi56MTOqjVQa/MA0GCSqGSIb3DQEBAQUABIICAI9iv62l
# RzbJHDjjSwE5s2smUNx2VpBwFhFDt/bO55lwHIMP5kmbeQQno7yYYRd6L0zV81he
# V2srqzQ/BYdpBbCGTg+golMieR2M+wKZY81dRyFG7/eu6BEDF6bKh0oo9D9vS7i4
# c3w+Fd9JxgAby2OyRmFYAEOcQWgtH+mre1W50nnJps6D3EQmahtyafQGHL1aWvA/
# 2VFOAEQLCSqX9Ehs2+zML+ePq/lZKZ6xrN+aEIWlKi6aRDtKwkJvD+1BlDbMRhuz
# wvmkBTWD6clo1gwuqvH54AwZR6qJw8Sg0DByWw8TXcOmW8wp9K85sZUx9tLpHDBw
# oTugcfMkBVsm7fJaQs/lJNimeqdDw/mC6o29rVH9+kOGw+c90apCHG5Bk1Tl6TGY
# 4T77Ilt4/eBwV4Hb/8G+nRLhM9/7DD42vtmosaLxMPUkwa+YzaPNQhPgBCbdBZbR
# NRMf1HCRd5j1liluiVd4SPCrY+To6gAOFPkUGKTDKbetSBuxYbWaWjpBQxY5RiVy
# W/n2ILXkJgeRGubn9MN5TEhqrjoyAeqyJWxzEGxoqQtH3ojVKyrHf9RRAGc2X4pp
# v2BIB0AL0l1goAdA5aWn79UGAB6Tp4J0c68/ZRfClCXxfK+f1EHxoG3MtfJDZdUn
# 47sjaakU0Kc/53ZTRHrrStNxsPFkBQKnRdiH
# SIG # End signature block
