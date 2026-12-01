# ============================================================
# PKI Script
# Author : Nicko Satria Utama
# Company: Agantra Inovatif OÜ (NextMantra)
# Email  : nicko@nextmantra.com
# ============================================================
# 16_CertPack.ps1  -  the password-protected archive layer of the transport (".certpacked")
#
# A .certpacked file IS a password-protected archive under another name. Rename it to .zip or .7z and any
# 7-Zip compatible program opens it with the password. Three kinds:
#
#   zip + AES-256   (default)  WinZip AES (AE-2): PBKDF2-HMAC-SHA1, AES-256-CTR, HMAC-SHA1 authentication of every
#                              entry. Made and read by THIS module with .NET only: no 7-Zip on Windows needed.
#                              Linux / macOS: 7-Zip (7z, 7zz, 7za) reads it; pki-transport.sh installs it if it can.
#   zip + ZipCrypto (legacy)   The old PKWARE encryption: weak against known-plaintext attacks. Only for packages
#                              that carry nothing secret (CA certificates). Plain "unzip -P" reads it everywhere.
#   7z  + AES-256              LZMA2 with encrypted headers (file names hidden). Needs 7-Zip to make and to read.
#
# The kind is found from the first bytes of the file, never from the extension.
#
# Provides : Initialize-PkiZipLibrary, Get-PkiArchiveType, New-PkiAesZipArchive, Expand-PkiAesZipArchive,
#            Get-PkiAesZipEntries, Find-PkiSevenZip, New-PkiSevenZipArchive, Expand-PkiSevenZipArchive,
#            Expand-PkiArchive, Test-PkiArchivePassword
# Requires : 00_Common
# ============================================================
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PkiZipSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

public static class PkiZip
{
    // ---------------------------------------------------------------- CRC-32
    private static readonly uint[] CrcTable = MakeTable();
    private static uint[] MakeTable()
    {
        var t = new uint[256];
        for (uint n = 0; n < 256; n++) { uint c = n; for (int k = 0; k < 8; k++) c = ((c & 1) != 0) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1); t[n] = c; }
        return t;
    }
    public static uint Crc32(byte[] data)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < data.Length; i++) crc = CrcTable[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        return ~crc;
    }
    private static uint CrcStep(uint crc, byte b) { return CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8); }

    // ---------------------------------------------------------------- WinZip AES
    private static void AesKeys(string password, byte[] salt, int keyLen, out byte[] encKey, out byte[] authKey, out byte[] pwv)
    {
        byte[] pw = Encoding.UTF8.GetBytes(password);
        byte[] km = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 1000, HashAlgorithmName.SHA1, 2 * keyLen + 2);
        encKey = new byte[keyLen]; authKey = new byte[keyLen]; pwv = new byte[2];
        Buffer.BlockCopy(km, 0, encKey, 0, keyLen);
        Buffer.BlockCopy(km, keyLen, authKey, 0, keyLen);
        Buffer.BlockCopy(km, 2 * keyLen, pwv, 0, 2);
    }

    // AES-CTR with a LITTLE-endian counter that starts at 1 (the WinZip way; not the OpenSSL way)
    private static byte[] AesCtr(byte[] key, byte[] data)
    {
        byte[] output = new byte[data.Length];
        using (var aes = Aes.Create())
        {
            aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None; aes.Key = key;
            using (var enc = aes.CreateEncryptor())
            {
                byte[] counter = new byte[16]; counter[0] = 1;
                byte[] ks = new byte[16];
                for (int pos = 0; pos < data.Length; pos += 16)
                {
                    enc.TransformBlock(counter, 0, 16, ks, 0);
                    int n = Math.Min(16, data.Length - pos);
                    for (int i = 0; i < n; i++) output[pos + i] = (byte)(data[pos + i] ^ ks[i]);
                    for (int i = 0; i < 16; i++) { if (++counter[i] != 0) break; }
                }
            }
        }
        return output;
    }

    private static byte[] Mac(byte[] authKey, byte[] cipher)
    {
        using (var h = new HMACSHA1(authKey)) { byte[] full = h.ComputeHash(cipher); byte[] t = new byte[10]; Buffer.BlockCopy(full, 0, t, 0, 10); return t; }
    }

    // ---------------------------------------------------------------- ZipCrypto (legacy)
    private sealed class ZcKeys
    {
        public uint K0 = 0x12345678u, K1 = 0x23456789u, K2 = 0x34567890u;
        public void Update(byte c)
        {
            K0 = CrcStep(K0, c);
            K1 = (K1 + (K0 & 0xFF)) * 134775813u + 1u;
            K2 = CrcStep(K2, (byte)(K1 >> 24));
        }
        public byte Next() { uint t = (K2 | 2u) & 0xFFFFu; return (byte)(((t * (t ^ 1u)) >> 8) & 0xFFu); }
        public ZcKeys(string password) { foreach (byte b in Encoding.UTF8.GetBytes(password)) Update(b); }
    }
    private static byte[] ZcEncrypt(byte[] data, string password, uint crc)
    {
        var k = new ZcKeys(password);
        byte[] header = new byte[12];
        byte[] rnd = new byte[11]; RandomNumberGenerator.Fill(rnd);
        Buffer.BlockCopy(rnd, 0, header, 0, 11);
        header[11] = (byte)(crc >> 24);
        byte[] outp = new byte[12 + data.Length];
        for (int i = 0; i < 12; i++) { byte p = header[i]; outp[i] = (byte)(p ^ k.Next()); k.Update(p); }
        for (int i = 0; i < data.Length; i++) { byte p = data[i]; outp[12 + i] = (byte)(p ^ k.Next()); k.Update(p); }
        return outp;
    }

    // ---------------------------------------------------------------- helpers
    private static void U16(Stream s, int v) { s.WriteByte((byte)v); s.WriteByte((byte)(v >> 8)); }
    private static void U32(Stream s, uint v) { s.WriteByte((byte)v); s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)(v >> 16)); s.WriteByte((byte)(v >> 24)); }
    private static ushort R16(byte[] b, long o) { return (ushort)(b[o] | (b[o + 1] << 8)); }
    private static uint R32(byte[] b, long o) { return (uint)(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)); }

    private static void DosTime(DateTime t, out ushort time, out ushort date)
    {
        if (t.Year < 1980) t = new DateTime(1980, 1, 1);
        time = (ushort)((t.Hour << 11) | (t.Minute << 5) | (t.Second / 2));
        date = (ushort)(((t.Year - 1980) << 9) | (t.Month << 5) | t.Day);
    }
    private static DateTime FromDos(ushort time, ushort date)
    {
        try { return new DateTime(((date >> 9) & 0x7F) + 1980, Math.Max(1, (date >> 5) & 0x0F), Math.Max(1, date & 0x1F), (time >> 11) & 0x1F, (time >> 5) & 0x3F, (time & 0x1F) * 2); }
        catch { return DateTime.Now; }
    }

    // ---------------------------------------------------------------- Create
    public static void Create(string archivePath, string[] sources, string[] names, string password, string encryption)
    {
        if (sources.Length != names.Length) throw new ArgumentException("sources and names differ in length");
        bool aes = !string.Equals(encryption, "ZipCrypto", StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("A password is required");
        var central = new List<byte[]>();
        using (var fs = new FileStream(archivePath, FileMode.Create, FileAccess.Write))
        {
            for (int i = 0; i < sources.Length; i++)
            {
                byte[] data = File.ReadAllBytes(sources[i]);
                string name = names[i].Replace('\\', '/').TrimStart('/');
                byte[] nameBytes = Encoding.UTF8.GetBytes(name);
                ushort dt, dd; DosTime(File.GetLastWriteTime(sources[i]), out dt, out dd);
                uint crc = Crc32(data);

                byte[] comp; ushort actual = 8;
                using (var ms = new MemoryStream())
                {
                    using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, true)) ds.Write(data, 0, data.Length);
                    comp = ms.ToArray();
                }
                if (comp.Length >= data.Length) { comp = data; actual = 0; }

                byte[] payload, extra; ushort method, verNeeded; uint crcField;
                if (aes)
                {
                    byte[] salt = new byte[16]; RandomNumberGenerator.Fill(salt);
                    byte[] ek, ak, pwv; AesKeys(password, salt, 32, out ek, out ak, out pwv);
                    byte[] ct = AesCtr(ek, comp);
                    byte[] mac = Mac(ak, ct);
                    payload = new byte[16 + 2 + ct.Length + 10];
                    Buffer.BlockCopy(salt, 0, payload, 0, 16); Buffer.BlockCopy(pwv, 0, payload, 16, 2);
                    Buffer.BlockCopy(ct, 0, payload, 18, ct.Length); Buffer.BlockCopy(mac, 0, payload, 18 + ct.Length, 10);
                    method = 99; verNeeded = 51; crcField = 0;                    // AE-2: no CRC
                    extra = new byte[] { 0x01, 0x99, 0x07, 0x00, 0x02, 0x00, 0x41, 0x45, 0x03, (byte)(actual & 0xFF), (byte)(actual >> 8) };
                }
                else
                {
                    payload = ZcEncrypt(comp, password, crc);
                    method = actual; verNeeded = 20; crcField = crc; extra = new byte[0];
                }
                ushort flags = 0x0801;                                          // encrypted + UTF-8 names
                long offset = fs.Position;

                U32(fs, 0x04034b50u); U16(fs, verNeeded); U16(fs, flags); U16(fs, method); U16(fs, dt); U16(fs, dd);
                U32(fs, crcField); U32(fs, (uint)payload.Length); U32(fs, (uint)data.Length);
                U16(fs, nameBytes.Length); U16(fs, extra.Length);
                fs.Write(nameBytes, 0, nameBytes.Length); fs.Write(extra, 0, extra.Length); fs.Write(payload, 0, payload.Length);

                using (var c = new MemoryStream())
                {
                    U32(c, 0x02014b50u); U16(c, 63); U16(c, verNeeded); U16(c, flags); U16(c, method); U16(c, dt); U16(c, dd);
                    U32(c, crcField); U32(c, (uint)payload.Length); U32(c, (uint)data.Length);
                    U16(c, nameBytes.Length); U16(c, extra.Length); U16(c, 0); U16(c, 0); U16(c, 0); U32(c, 0x20u); U32(c, (uint)offset);
                    c.Write(nameBytes, 0, nameBytes.Length); c.Write(extra, 0, extra.Length);
                    central.Add(c.ToArray());
                }
            }
            long cdStart = fs.Position;
            foreach (var b in central) fs.Write(b, 0, b.Length);
            long cdSize = fs.Position - cdStart;
            U32(fs, 0x06054b50u); U16(fs, 0); U16(fs, 0); U16(fs, central.Count); U16(fs, central.Count);
            U32(fs, (uint)cdSize); U32(fs, (uint)cdStart); U16(fs, 0);
        }
    }

    // ---------------------------------------------------------------- Read
    private sealed class Entry
    {
        public string Name; public ushort Flags, Method, Actual, DosT, DosD; public bool Aes; public int Version, Strength;
        public uint Crc; public long CSize, USize, Offset;
    }

    private static List<Entry> ReadDirectory(byte[] a)
    {
        long eocd = -1;
        for (long i = a.Length - 22; i >= Math.Max(0, a.Length - 22 - 65535); i--) { if (R32(a, i) == 0x06054b50u) { eocd = i; break; } }
        if (eocd < 0) throw new InvalidDataException("Not a zip archive (no end-of-directory record)");
        int count = R16(a, eocd + 10); long cdOff = R32(a, eocd + 16);
        if (cdOff == 0xFFFFFFFFu || count == 0xFFFF) throw new NotSupportedException("Zip64 archives are not supported");
        var list = new List<Entry>();
        long p = cdOff;
        for (int n = 0; n < count; n++)
        {
            if (R32(a, p) != 0x02014b50u) throw new InvalidDataException("Damaged central directory");
            var e = new Entry();
            e.Flags = R16(a, p + 8); e.Method = R16(a, p + 10); e.DosT = R16(a, p + 12); e.DosD = R16(a, p + 14);
            e.Crc = R32(a, p + 16); e.CSize = R32(a, p + 20); e.USize = R32(a, p + 24);
            int nl = R16(a, p + 28), el = R16(a, p + 30), cl = R16(a, p + 32);
            e.Offset = R32(a, p + 42);
            e.Name = Encoding.UTF8.GetString(a, (int)(p + 46), nl);
            e.Actual = e.Method;
            long x = p + 46 + nl, xe = x + el;
            while (x + 4 <= xe)
            {
                int id = R16(a, x), sz = R16(a, x + 2);
                if (id == 0x9901 && sz >= 7) { e.Aes = true; e.Version = R16(a, x + 4); e.Strength = a[x + 8]; e.Actual = R16(a, x + 9); }
                x += 4 + sz;
            }
            list.Add(e);
            p += 46 + nl + el + cl;
        }
        return list;
    }

    public static string[] ListNames(string archivePath)
    {
        byte[] a = File.ReadAllBytes(archivePath);
        var r = new List<string>();
        foreach (var e in ReadDirectory(a)) if (!e.Name.EndsWith("/")) r.Add(e.Name);
        return r.ToArray();
    }

    public static string Describe(string archivePath)
    {
        byte[] a = File.ReadAllBytes(archivePath);
        var l = ReadDirectory(a);
        if (l.Count == 0) return "empty";
        var e = l[0];
        if (e.Aes) return "AES-" + (e.Strength == 3 ? "256" : e.Strength == 2 ? "192" : "128");
        return (e.Flags & 1) != 0 ? "ZipCrypto" : "not encrypted";
    }

    private static byte[] Inflate(byte[] comp, long usize)
    {
        using (var src = new MemoryStream(comp))
        using (var ds = new DeflateStream(src, CompressionMode.Decompress))
        using (var dst = new MemoryStream())
        {
            ds.CopyTo(dst);
            if (dst.Length != usize) throw new InvalidDataException("Size mismatch after decompression");
            return dst.ToArray();
        }
    }

    private static byte[] ReadEntry(byte[] a, Entry e, string password)
    {
        long o = e.Offset;
        if (R32(a, o) != 0x04034b50u) throw new InvalidDataException("Damaged local header of " + e.Name);
        long start = o + 30 + R16(a, o + 26) + R16(a, o + 28);
        byte[] raw = new byte[e.CSize];
        Buffer.BlockCopy(a, (int)start, raw, 0, (int)e.CSize);
        byte[] comp;
        bool checkCrc = true;
        if ((e.Flags & 1) == 0 && !e.Aes) { comp = raw; }
        else if (e.Aes)
        {
            int keyLen = e.Strength == 3 ? 32 : e.Strength == 2 ? 24 : 16, saltLen = keyLen / 2;
            if (raw.Length < saltLen + 2 + 10) throw new InvalidDataException("Damaged AES entry " + e.Name);
            byte[] salt = new byte[saltLen]; Buffer.BlockCopy(raw, 0, salt, 0, saltLen);
            byte[] ek, ak, pwv; AesKeys(password, salt, keyLen, out ek, out ak, out pwv);
            if (raw[saltLen] != pwv[0] || raw[saltLen + 1] != pwv[1]) throw new UnauthorizedAccessException("WRONG_PASSWORD");
            int clen = raw.Length - saltLen - 2 - 10;
            byte[] ct = new byte[clen]; Buffer.BlockCopy(raw, saltLen + 2, ct, 0, clen);
            byte[] mac = new byte[10]; Buffer.BlockCopy(raw, saltLen + 2 + clen, mac, 0, 10);
            if (!CryptographicOperations.FixedTimeEquals(mac, Mac(ak, ct))) throw new InvalidDataException("AUTHENTICATION_FAILED: " + e.Name + " is damaged or was changed");
            comp = AesCtr(ek, ct);
            if (e.Version == 2) checkCrc = false;
        }
        else
        {
            if (raw.Length < 12) throw new InvalidDataException("Damaged ZipCrypto entry " + e.Name);
            var k = new ZcKeys(password);
            byte[] plain = new byte[raw.Length - 12];
            byte last = 0;
            for (int i = 0; i < raw.Length; i++)
            {
                byte p = (byte)(raw[i] ^ k.Next()); k.Update(p);
                if (i < 12) last = p; else plain[i - 12] = p;
            }
            byte expect = ((e.Flags & 8) != 0) ? (byte)(e.DosT >> 8) : (byte)(e.Crc >> 24);
            if (last != expect) throw new UnauthorizedAccessException("WRONG_PASSWORD");
            comp = plain;
        }
        byte[] data = (e.Actual == 8) ? Inflate(comp, e.USize) : comp;
        if (e.Actual != 0 && e.Actual != 8) throw new NotSupportedException("Compression method " + e.Actual + " of " + e.Name);
        if (data.Length != e.USize) throw new InvalidDataException("Size mismatch of " + e.Name);
        if (checkCrc && Crc32(data) != e.Crc) throw new UnauthorizedAccessException("WRONG_PASSWORD (or damaged data) in " + e.Name);
        return data;
    }

    private static string SafePath(string dest, string name)
    {
        string rel = name.Replace('\\', '/').TrimStart('/');
        if (rel.Length == 0 || rel.IndexOf(':') >= 0) throw new InvalidDataException("Unsafe entry name: " + name);
        foreach (string seg in rel.Split('/')) if (seg == "..") throw new InvalidDataException("Unsafe entry name (..): " + name);
        string root = Path.GetFullPath(dest);
        string full = Path.GetFullPath(Path.Combine(root, rel.Replace('/', Path.DirectorySeparatorChar)));
        if (!full.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidDataException("Unsafe entry name (outside the destination): " + name);
        return full;
    }

    // destDir == null: only test (decrypt + authenticate every entry). Returns the entry names.
    public static string[] Extract(string archivePath, string destDir, string password, string[] prefixes)
    {
        byte[] a = File.ReadAllBytes(archivePath);
        var done = new List<string>();
        foreach (var e in ReadDirectory(a))
        {
            if (e.Name.EndsWith("/")) continue;
            if (prefixes != null && prefixes.Length > 0)
            {
                bool hit = false;
                foreach (string p in prefixes) { if (e.Name.Replace('\\', '/').StartsWith(p, StringComparison.OrdinalIgnoreCase)) { hit = true; break; } }
                if (!hit) continue;
            }
            byte[] data = ReadEntry(a, e, password);
            if (!string.IsNullOrEmpty(destDir))        // PowerShell passes $null as ""
            {
                string full = SafePath(destDir, e.Name);
                Directory.CreateDirectory(Path.GetDirectoryName(full));
                File.WriteAllBytes(full, data);
                File.SetLastWriteTime(full, FromDos(e.DosT, e.DosD));
            }
            done.Add(e.Name);
        }
        return done.ToArray();
    }

    public static string Detect(string path)
    {
        byte[] h = new byte[6];
        using (var f = new FileStream(path, FileMode.Open, FileAccess.Read)) { int n = f.Read(h, 0, 6); if (n < 4) return "unknown"; }
        if (h[0] == 0x50 && h[1] == 0x4B && (h[2] == 3 || h[2] == 5)) return "zip";
        if (h[0] == 0x37 && h[1] == 0x7A && h[2] == 0xBC && h[3] == 0xAF && h[4] == 0x27 && h[5] == 0x1C) return "7z";
        return "unknown";
    }
}
'@

function Initialize-PkiZipLibrary {
    if (-not ('PkiZip' -as [type])) { Add-Type -TypeDefinition $script:PkiZipSource -Language CSharp }
}

function Get-PkiArchiveType {
    # "zip" | "7z" | "unknown", from the first bytes of the file (the extension .certpacked says nothing).
    param([Parameter(Mandatory)][string]$Path)
    Initialize-PkiZipLibrary
    return [PkiZip]::Detect($Path)
}

function New-PkiAesZipArchive {
    <#
    .PARAMETER Files
        A list of @{ Source = <file on disk>; Entry = <name inside the archive> }
    .PARAMETER Encryption
        Aes256 (default) | ZipCrypto
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Files, [Parameter(Mandatory)][string]$Password, [ValidateSet('Aes256', 'ZipCrypto')][string]$Encryption = 'Aes256')
    Initialize-PkiZipLibrary
    $src = [string[]]@($Files | ForEach-Object { $_.Source })
    $ent = [string[]]@($Files | ForEach-Object { $_.Entry })
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    [PkiZip]::Create($Path, $src, $ent, $Password, $Encryption)
}

function Expand-PkiAesZipArchive {
    # Extracts (or, with no -Destination, only tests) a zip: AES-128/192/256 or ZipCrypto. Entry prefixes filter.
    # Wrong password: the message starts with WRONG_PASSWORD.
    param([Parameter(Mandatory)][string]$Path, [string]$Destination, [Parameter(Mandatory)][string]$Password, [string[]]$Prefix)
    Initialize-PkiZipLibrary
    $dest = if ([string]::IsNullOrWhiteSpace($Destination)) { $null } else { $Destination }
    try { return [string[]][PkiZip]::Extract($Path, $dest, $Password, [string[]]@($Prefix)) }
    catch {
        $m = $_.Exception.GetBaseException().Message
        if ($m -like 'WRONG_PASSWORD*') { throw 'WRONG_PASSWORD: the password is wrong (or the file is damaged).' }
        throw $m
    }
}

function Get-PkiAesZipEntries {
    param([Parameter(Mandatory)][string]$Path)
    Initialize-PkiZipLibrary
    return [string[]][PkiZip]::ListNames($Path)
}

# ------------------------------------------------------------
# 7-Zip
# ------------------------------------------------------------
function Find-PkiSevenZip {
    # The 7-Zip command line program, or $null. -Explicit wins.
    param([string]$Explicit)
    if ($Explicit) { if (Test-Path -LiteralPath $Explicit -PathType Leaf) { return (Resolve-Path -LiteralPath $Explicit).Path } else { return $null } }
    $cands = [System.Collections.Generic.List[string]]::new()
    if ($IsWindows) {
        foreach ($d in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($d) { [void]$cands.Add((Join-Path $d '7-Zip\7z.exe')) } }
    }
    foreach ($n in '7zz', '7z', '7za', '7zr', '7z.exe') {
        foreach ($cmd in @(Get-Command $n -All -CommandType Application -ErrorAction SilentlyContinue)) { [void]$cands.Add($cmd.Source) }
    }
    foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) { return (Resolve-Path -LiteralPath $c).Path } }
    return $null
}

function Invoke-PkiSevenZip {
    # Runs 7-Zip and captures its output. The password is given as  -p<password>  (7-Zip reads it from standard input
    # only when it creates an archive, so an argument is the only way that works in both directions). It is visible in a
    # process list while 7-Zip runs. The default zip format uses the built-in engine and has no such exposure.
    param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string[]]$Arguments, [string]$WorkingDirectory)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Exe
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()                      # never wait for a prompt
    $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    return [ordered]@{ ExitCode = $p.ExitCode; StdOut = $outTask.Result; StdErr = $errTask.Result }
}

function New-PkiSevenZipArchive {
    # 7z with AES-256 and ENCRYPTED HEADERS (-mhe=on): the file names are hidden too.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$StagingDirectory, [Parameter(Mandatory)][string]$Password, [string]$Exe)
    $x = Find-PkiSevenZip -Explicit $Exe
    if (-not $x) { throw "7-Zip was not found. A 7z package needs it (Windows: winget install 7zip.7zip; Linux: p7zip / 7zip; macOS: brew install sevenzip) or give -SevenZipPath. The default zip format needs no 7-Zip." }
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $r = Invoke-PkiSevenZip -Exe $x -Arguments @('a', '-t7z', '-mhe=on', '-mx=9', "-p$Password", '-bd', '-y', $Path, '*') -WorkingDirectory $StagingDirectory
    if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $Path)) { throw "7-Zip failed (exit $($r.ExitCode)): $(($r.StdErr + $r.StdOut).Trim() -split "`n" | Select-Object -Last 3)" }
}

function Expand-PkiSevenZipArchive {
    param([Parameter(Mandatory)][string]$Path, [string]$Destination = '', [Parameter(Mandatory)][string]$Password, [string]$Exe, [switch]$TestOnly)
    $x = Find-PkiSevenZip -Explicit $Exe
    if (-not $x) { throw "7-Zip was not found. This package is a 7z archive. Install 7-Zip (Windows: winget install 7zip.7zip; Linux: p7zip / 7zip; macOS: brew install sevenzip) or give -SevenZipPath." }
    if ($TestOnly) { $r = Invoke-PkiSevenZip -Exe $x -Arguments @('t', "-p$Password", '-bd', '-y', $Path) }
    else {
        Ensure-PkiDirectory -Path $Destination
        $r = Invoke-PkiSevenZip -Exe $x -Arguments @('x', "-p$Password", '-bd', '-y', "-o$Destination", $Path)
    }
    if ($r.ExitCode -ne 0) {
        $t = ($r.StdErr + $r.StdOut)
        if ($t -match 'Wrong password|Can not open encrypted archive|ERROR: Data Error in encrypted|Cannot open encrypted') { throw 'WRONG_PASSWORD: the password is wrong (or the file is damaged).' }
        throw "7-Zip failed (exit $($r.ExitCode)): $(($t.Trim() -split "`n" | Select-Object -Last 3) -join ' | ')"
    }
}

function Expand-PkiArchive {
    # Any .certpacked: finds out whether it is zip or 7z and extracts it (or tests it when -Destination is empty).
    param([Parameter(Mandatory)][string]$Path, [string]$Destination, [Parameter(Mandatory)][string]$Password, [string]$SevenZipPath, [string[]]$Prefix)
    $type = Get-PkiArchiveType -Path $Path
    switch ($type) {
        'zip' { return (Expand-PkiAesZipArchive -Path $Path -Destination $Destination -Password $Password -Prefix $Prefix) }
        '7z' {
            if ([string]::IsNullOrWhiteSpace($Destination)) { Expand-PkiSevenZipArchive -Path $Path -Destination '' -Password $Password -Exe $SevenZipPath -TestOnly; return @() }
            Expand-PkiSevenZipArchive -Path $Path -Destination $Destination -Password $Password -Exe $SevenZipPath
            return @(Get-ChildItem -LiteralPath $Destination -Recurse -File | ForEach-Object { $_.FullName.Substring($Destination.Length).TrimStart('\', '/') })
        }
        default { throw "$Path is not a zip or 7z archive (first bytes not recognised): it is not a .certpacked file, or it is damaged." }
    }
}


# ------------------------------------------------------------
# Installing what is missing (7-Zip): the bootstrap scripts do the work
# ------------------------------------------------------------
function Find-PkiCompanionScript {
    # Install-DevEnvironment.ps1 / .sh: next to the running script, in its parent, or next to the modules.
    param([Parameter(Mandatory)][string]$Name)
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($(if ($null -ne $script:Pki -and $script:Pki.Contains('ScriptRoot')) { $script:Pki.ScriptRoot }), $PSScriptRoot, (Split-Path -Parent $PSScriptRoot))) {
        if ($r) { [void]$roots.Add($r); [void]$roots.Add((Split-Path -Parent $r)) }
    }
    # the shell scripts live in <root>/linux/ (a flat transport kit keeps them next to the PowerShell scripts)
    foreach ($r in $roots) { if ($r) { foreach ($sub in @('', 'linux')) { $p = Join-Path (Join-Path $r $sub) $Name; if (Test-Path -LiteralPath $p -PathType Leaf) { return (Resolve-Path -LiteralPath $p).Path } } } }
    return $null
}

function Install-PkiSevenZip {
    # Windows: Install-DevEnvironment.ps1 -Only 7Zip, else WinGet directly. Linux / macOS: Install-DevEnvironment.sh --only 7zip.
    # Returns $true when 7-Zip can be found afterwards.
    if ($IsWindows) {
        $ide = Find-PkiCompanionScript -Name 'Install-DevEnvironment.ps1'
        $pwsh = (Get-Process -Id $PID).Path
        if ($ide) {
            Write-PkiLog "Installing 7-Zip with $ide" 'INFO'
            & $pwsh -NoProfile -ExecutionPolicy RemoteSigned -File $ide -Only 7Zip | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        }
        elseif (Get-Command winget.exe -ErrorAction SilentlyContinue) {
            Write-PkiLog 'Installing 7-Zip with WinGet (7zip.7zip)' 'INFO'
            & winget.exe install --id 7zip.7zip --exact --source winget --accept-source-agreements --accept-package-agreements --silent --disable-interactivity | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        }
        else { Write-PkiLog 'Neither Install-DevEnvironment.ps1 nor WinGet is available: install 7-Zip by hand (https://www.7-zip.org).' 'WARN'; return $false }
    }
    else {
        $sh = Find-PkiCompanionScript -Name 'Install-DevEnvironment.sh'
        if (-not $sh) { Write-PkiLog 'Install-DevEnvironment.sh was not found next to the scripts: install 7-Zip with your package manager (7zip or p7zip).' 'WARN'; return $false }
        Write-PkiLog "Installing 7-Zip with $sh" 'INFO'
        & bash $sh --yes --only 7zip | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
    }
    return [bool](Find-PkiSevenZip)
}

# SIG # Begin signature block
# MIJEJwYJKoZIhvcNAQcCoIJEGDCCRBQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAulyQVBcfvKzP2
# wxXmAb0gRFULociPT3jyS9t2ztpXPKCCPIIwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIPEZ
# te5tylMj6vgxZdi7W9Gx8SMeolwoi2Sg8Rb6GBBuMA0GCSqGSIb3DQEBAQUABIIC
# AJjTIZCMeE6KpUUblU5tApaUNgfMiUwwQ0a4paReNHtcsc8yMcGMoeq6VXUXWG9w
# tl+XNnDKz+IL+OUUCyG0qtBMmAM4cvKPaergNRmLB5vhcxtLx2msU+QnHvfvnSnM
# WLltTS8oBjNPyegXnYy9977EFdQOTLnCQPXTnLiFlIKmDACFq9DkE+kMdxQWm7Fl
# q436b01O0/oEfQk0/EVLRaI+RguxG+KCHEnSEqBpneUMUKZl6W6SJtAajHxId/C/
# nubgHq6v+0jHbAtsQE2Y9NqNfqRXYH5+ybfnDVWGA+gclV+JfOkXmOKVXlQ4Sg7/
# OpkZmcgZOGVIu9mylEnTRgRqJz52RZUXQL2LpoRaWIsQ1usJ/+vAAOCxinSQnwrd
# qGWN65V/HAIh27VfCA5XNi7D2F5FPbDc66q27KG+aKrSkAxXrpO0jA61H+s6UpCS
# 3a4eKVZnVOCzp4Yvyx/cxlxxlLuRNDh/9B5pnHSZFTJtsEi3Nx88iVi83yKhKdh3
# eR+Jk5mFErYWxxE2SgoVPLJsVSXPcTQYf13FcRlhRIgpX7QegiIqJVAVJEklJVdD
# IJ95ikhPM+ew7TZC7aWBHl8COMz+RlBTukJaBL08qitiGYKC6us9LQS48A1YjLO6
# HfhdI8/X4H8SnSsOmaTAKHXYLZlKj9b7SkUpOPyyZIuaoYIDJjCCAyIGCSqGSIb3
# DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
# cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTAN
# BglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZI
# hvcNAQkFMQ8XDTI2MTIwMTA1MjM0OVowLwYJKoZIhvcNAQkEMSIEIP2sh/hhppnu
# 5DJEOdd6Nf3BnPrb2LPZgKry0axPiK/4MA0GCSqGSIb3DQEBAQUABIICAGBeGb74
# 1IXhJoup1sButtFYKoUPJpD8DlWQq6pa70JzHHbG7K0UKwFrjVJeGrSzFJ7XJL9v
# Cn/TsTfWzAk+CYxU58MrQ2EzPSBxKL7FTrWtBHbW87cXC/HGNrh1ttdGy7Y2deTJ
# B+iwfJ9hH5Zv2UOOtycLuFN8qMfptW2pbZTWrTHWXWiVLTsOSfP9j8S8TK66ucyN
# uUepmvFVoI6o4gsarTKzXaf0wbJgv3KSTOCH+f9uTrO06Ue7rHYgL+lp5/3r+WN1
# LTaHGeSUO6Rj12xNXLNpKVJ7VxD7WI2upxBDHFDa5X6pmmL9budvyWRf2bkwvE4+
# VJrMrC4afbXL3LZqsAqaVixXcVrT8yGaZcsRaoOEJnaMqspvPEnz8rUhfqQR94ub
# yacDaEaXMDArXgG6fXThZc1ch/G09sxX13B8mVmnPcrdlG/Nt5ai99A/B1wtSdrI
# u60EG5FRhp0ZMydWtLtlJpqDPvXcQ+cKw31uXv2EyfjoeEUnF+tcTIazwl6vGrun
# PKYxCVZr+4X7+/zouL+WZK7oRblRt6g+lx8I9+K0PpwrPiq3xJOkKe75tsxHOnbw
# DFUYSeFoH9oRA0mn4sSsmEM33b548NZ9dPqyO++vjg/rwuSXgInc67Ma7024EMsm
# JMckR0aszuvp/st/2cxxJY7nFMxu8AXs9ord
# SIG # End signature block
