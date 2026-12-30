param(
    [string]$Chip               = "",
    [string]$TargetSource       = "",
    [string]$BridgeFirmware     = "",
    [string]$SourcePattern      = "",
    [string]$IgnorePattern      = "",
    [string]$SourcePassword     = "expresslrs",
    [string]$BridgePrefix       = "RX_OTA_BRIDGE",
    [string]$Stage1Ip           = "",
    [string]$Stage2Ip           = "",
    [string]$VerifyIp           = "",
    [string]$VerifyPassword     = "",
    [string]$Interface          = "",
    [string]$LogsDir            = "",
    [int]$EbootWaitSec          = 0,
    [int]$Stage1WaitSec         = 0,
    [int]$VerifyTimeoutSec      = 75,
    [int]$MaxRetries            = 3,
    [int]$FailureCooldownSec    = 45,
    [int]$PromptAfterScans      = 3,
    [switch]$NoManualPrompt,
    [switch]$SkipVerify,
    [switch]$AllowReflash,
    [switch]$ForceNonDout,
    [switch]$ScanOnly
)

$ErrorActionPreference = "Stop"

# 1. Native Windows WLAN API helper (live scan + locale-independent security & connection state)
if (-not ("WlanApiHelper" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public class WlanConnectionInfo { public string Ssid; public string Bssid; public Guid InterfaceGuid; }

public static class WlanApiHelper {
    [DllImport("wlanapi.dll")] private static extern uint WlanOpenHandle(uint v, IntPtr r, out uint nv, out IntPtr h);
    [DllImport("wlanapi.dll")] private static extern uint WlanEnumInterfaces(IntPtr h, IntPtr r, out IntPtr list);
    [DllImport("wlanapi.dll")] private static extern uint WlanScan(IntPtr h, ref Guid g, IntPtr s, IntPtr ie, IntPtr r);
    [DllImport("wlanapi.dll")] private static extern uint WlanGetAvailableNetworkList(IntPtr h, ref Guid g, uint f, IntPtr r, out IntPtr list);
    [DllImport("wlanapi.dll")] private static extern uint WlanQueryInterface(IntPtr h, ref Guid g, int op, IntPtr r, out uint sz, out IntPtr data, IntPtr vt);
    [DllImport("wlanapi.dll")] private static extern void WlanFreeMemory(IntPtr m);
    [DllImport("wlanapi.dll")] private static extern uint WlanCloseHandle(IntPtr h, IntPtr r);

    private static List<Guid> EnumGuids(IntPtr h, string filterStr) {
        Guid parsed; Guid? filter = (!string.IsNullOrEmpty(filterStr) && Guid.TryParse(filterStr, out parsed)) ? parsed : (Guid?)null;
        var res = new List<Guid>();
        IntPtr list = IntPtr.Zero;
        if (WlanEnumInterfaces(h, IntPtr.Zero, out list) == 0 && list != IntPtr.Zero) {
            try {
                int count = Marshal.ReadInt32(list, 0);
                for (int i = 0; i < count; i++) {
                    byte[] gb = new byte[16];
                    Marshal.Copy(IntPtr.Add(list, 8 + i * 532), gb, 0, 16);
                    Guid g = new Guid(gb);
                    if (!filter.HasValue || filter.Value == g) res.Add(g);
                }
            } finally { WlanFreeMemory(list); }
        }
        return res;
    }

    public static void TriggerScan(string guidStr) {
        uint nv; IntPtr h;
        if (WlanOpenHandle(2, IntPtr.Zero, out nv, out h) != 0) return;
        try {
            foreach (Guid g in EnumGuids(h, guidStr)) { Guid c = g; WlanScan(h, ref c, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
        } finally { WlanCloseHandle(h, IntPtr.Zero); }
    }

    public static Dictionary<string, bool> GetSsidSecurityMap(string guidStr) {
        var map = new Dictionary<string, bool>(StringComparer.Ordinal);
        uint nv; IntPtr h;
        if (WlanOpenHandle(2, IntPtr.Zero, out nv, out h) != 0) return map;
        try {
            foreach (Guid g in EnumGuids(h, guidStr)) {
                Guid c = g; IntPtr nl;
                if (WlanGetAvailableNetworkList(h, ref c, 0, IntPtr.Zero, out nl) == 0 && nl != IntPtr.Zero) {
                    try {
                        int count = Marshal.ReadInt32(nl, 0);
                        for (int i = 0; i < count; i++) {
                            IntPtr item = IntPtr.Add(nl, 8 + i * 628);
                            int len = Marshal.ReadInt32(item, 512);
                            if (len <= 0 || len > 32) continue;
                            byte[] sb = new byte[len];
                            Marshal.Copy(IntPtr.Add(item, 516), sb, 0, len);
                            string ssid = Encoding.UTF8.GetString(sb);
                            if (!map.ContainsKey(ssid)) map[ssid] = Marshal.ReadInt32(item, 608) != 0;
                        }
                    } finally { WlanFreeMemory(nl); }
                }
            }
        } finally { WlanCloseHandle(h, IntPtr.Zero); }
        return map;
    }

    public static WlanConnectionInfo GetCurrentConnection(string guidStr) {
        uint nv; IntPtr h;
        if (WlanOpenHandle(2, IntPtr.Zero, out nv, out h) != 0) return null;
        try {
            foreach (Guid g in EnumGuids(h, guidStr)) {
                Guid c = g; uint sz; IntPtr data;
                if (WlanQueryInterface(h, ref c, 7, IntPtr.Zero, out sz, out data, IntPtr.Zero) == 0 && data != IntPtr.Zero) {
                    try {
                        if (sz >= 566 && Marshal.ReadInt32(data, 0) == 1) {
                            int len = Marshal.ReadInt32(data, 520);
                            string ssid = "";
                            if (len > 0 && len <= 32) {
                                byte[] sb = new byte[len];
                                Marshal.Copy(IntPtr.Add(data, 524), sb, 0, len);
                                ssid = Encoding.UTF8.GetString(sb);
                            }
                            byte[] mac = new byte[6];
                            Marshal.Copy(IntPtr.Add(data, 560), mac, 0, 6);
                            string bssid = string.Format("{0:x2}:{1:x2}:{2:x2}:{3:x2}:{4:x2}:{5:x2}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                            return new WlanConnectionInfo { Ssid = ssid, Bssid = bssid, InterfaceGuid = c };
                        }
                    } finally { WlanFreeMemory(data); }
                }
            }
        } finally { WlanCloseHandle(h, IntPtr.Zero); }
        return null;
    }
}
"@
}

# 2. Core helpers
function Invoke-Native {
    param([Parameter(Mandatory)][string]$FilePath, [string[]]$Arguments = @(), [string]$WorkingDirectory = "")
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $pushed = $false
    try {
        if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory; $pushed = $true }
        $allLines = New-Object 'System.Collections.Generic.List[string]'
        $outLines = New-Object 'System.Collections.Generic.List[string]'
        $errLines = New-Object 'System.Collections.Generic.List[string]'
        & $FilePath @Arguments 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $s = $_.ToString()
                $errLines.Add($s)
                $allLines.Add($s)
            } else {
                $s = "$_"
                $outLines.Add($s)
                $allLines.Add($s)
            }
        }
        $allArr = $allLines.ToArray()
        $outArr = $outLines.ToArray()
        $errArr = $errLines.ToArray()
        return [PSCustomObject]@{
            ExitCode    = $LASTEXITCODE
            Lines       = @($allArr)
            Output      = [string]($allArr -join "`n")
            StdOut      = [string]($outArr -join "`n")
            StdErr      = [string]($errArr -join "`n")
            StdOutLines = @($outArr)
            StdErrLines = @($errArr)
        }
    } finally {
        if ($pushed) { Pop-Location }
        $ErrorActionPreference = $prev
    }
}

function Normalize-Path([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return "" }
    return $p.Trim().Trim('"').Trim("'")
}

function Get-FlashModeName([byte]$b) {
    switch ([int]$b) { 0 { "QIO" } 1 { "QOUT" } 2 { "DIO" } 3 { "DOUT" } default { "UNKNOWN" } }
}

function Compress-GzipFile([string]$src, [string]$dst) {
    $tmp = "$dst.tmp"
    $raw = [IO.File]::ReadAllBytes($src)
    $fs = $null; $gs = $null
    try {
        $fs = [IO.File]::Create($tmp)
        $gs = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionLevel]::Optimal)
        $gs.Write($raw, 0, $raw.Length)
    } finally {
        if ($gs) { $gs.Dispose() }
        if ($fs) { $fs.Dispose() }
    }
    Move-Item -LiteralPath $tmp -Destination $dst -Force
}

function Read-TargetImage([string]$path) {
    $raw = [IO.File]::ReadAllBytes($path)
    $wasGz = ($raw.Length -ge 2 -and $raw[0] -eq 0x1F -and $raw[1] -eq 0x8B)
    if (-not $wasGz) {
        return [PSCustomObject]@{ Bytes = $raw; WasGzipped = $false }
    }
    $msIn = $null; $gs = $null; $msOut = $null
    try {
        $msIn = New-Object IO.MemoryStream(, $raw)
        $gs = New-Object IO.Compression.GZipStream($msIn, [IO.Compression.CompressionMode]::Decompress)
        $msOut = New-Object IO.MemoryStream
        $gs.CopyTo($msOut)
        return [PSCustomObject]@{ Bytes = $msOut.ToArray(); WasGzipped = $true }
    } finally {
        if ($msOut) { $msOut.Dispose() }
        if ($gs) { $gs.Dispose() }
        if ($msIn) { $msIn.Dispose() }
    }
}

function Open-FirmwareDialog([string]$title, [string]$initialDir = "") {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = $title
        $dlg.Filter = "ESP Firmware (*.bin;*.bin.gz)|*.bin;*.bin.gz|All Files (*.*)|*.*"
        $dlg.CheckFileExists = $true
        if ($initialDir -and (Test-Path -LiteralPath $initialDir -PathType Container)) { $dlg.InitialDirectory = $initialDir }
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.FileName }
    } catch {
        Write-Host "[WARN] File picker unavailable; please paste or drag-and-drop the path." -ForegroundColor DarkYellow
    }
    return ""
}

function Find-PioCli {
    foreach ($cmd in @("pio", "platformio")) {
        $f = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($f) { return $f.Source }
    }
    foreach ($p in @(
        $(if ($env:PLATFORMIO_CORE_DIR) { Join-Path $env:PLATFORMIO_CORE_DIR "penv\Scripts\pio.exe" }),
        $(if ($env:USERPROFILE) { Join-Path $env:USERPROFILE ".platformio\penv\Scripts\pio.exe" })
    )) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { return $p }
    }
    return $null
}

function Get-WifiAdapters {
    try {
        return @(Get-NetAdapter -ErrorAction Stop | Where-Object {
            ($_.NdisPhysicalMedium -eq 9) -or ($_.InterfaceDescription -match 'Wi-?Fi|Wireless|802\.11|WLAN')
        } | ForEach-Object {
            [PSCustomObject]@{ Name = $_.Name; Description = $_.InterfaceDescription; Status = $_.Status; Guid = ($_.InterfaceGuid -replace '[{}]', '') }
        })
    } catch { return @() }
}

function Test-Hotkey([ConsoleKey]$key) {
    try {
        while ([Console]::KeyAvailable) {
            if ([Console]::ReadKey($true).Key -eq $key) { return $true }
        }
    } catch {}
    return $false
}

function Parse-CurlResponse([string]$raw) {
    if ($raw -match '(?s)^(.*?)\r?\nHTTP:(\d{3})\s*$') {
        return [PSCustomObject]@{ HttpCode = [int]$Matches[2]; Body = $Matches[1].Trim() }
    }
    return [PSCustomObject]@{ HttpCode = 0; Body = $raw.Trim() }
}

function Get-Stage1UploadResult {
    param([PSCustomObject]$Parsed, [int]$ExitCode)
    if ($ExitCode -ne 0 -or $null -eq $Parsed -or $Parsed.HttpCode -ne 200) { return "error" }
    $body = [string]$Parsed.Body
    $trimmed = $body.Trim()
    if ($trimmed.StartsWith("{") -or $trimmed.StartsWith("[")) {
        try {
            $j = $trimmed | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $j -and ($j -is [PSCustomObject]) -and ($j.PSObject.Properties.Name -contains 'status')) {
                $st = ([string]$j.status).Trim().ToLowerInvariant()
                if ($st -eq "ok" -or $st -eq "success") { return "ok" }
                if ($st -eq "mismatch") { return "mismatch" }
                return "error"
            }
            return "error"
        } catch {}
    }
    if ($body -match '(?is)^\s*(<!doctype|<html\b)' -or $body -match '(?is)<html\b') { return "error" }
    if ($body -match '(?i)\bmismatch\b') { return "mismatch" }
    if ($body -match '(?i)^\s*(OK|Update\s+(Succeed(ed)?|Success|Complete)|Rebooting)') { return "ok" }
    return "error"
}

function Test-Stage1ForceUpdateOk {
    param([PSCustomObject]$Parsed, [int]$ExitCode)
    return ((Get-Stage1UploadResult -Parsed $Parsed -ExitCode $ExitCode) -eq "ok")
}

function Load-ChipCatalog([string]$root) {
    $path = Join-Path $root "chips.json"
    if (Test-Path -LiteralPath $path -PathType Leaf) { return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) }
    return [PSCustomObject]@{
        defaultChip = "esp8285"
        chips = [PSCustomObject]@{
            esp8285 = [PSCustomObject]@{
                label = "ESP8285 (1 MB internal DOUT flash)"; pioEnv = "esp8285"; requireDout = $true; stage1Format = "gz"
                maxBridgeRawBytes = 360000; maxBridgeGzBytes = 280000; maxTargetBytes = 700000
                stage1WaitSec = 9; ebootWaitSec = 18; sourcePattern = "^(ExpressLRS|MILELRS)"
                stage1Ip = "10.0.0.1"; stage2Ip = "192.168.4.1"
            }
        }
    }
}

function Select-ChipProfile($catalog, [string]$explicit, [string]$fwRoot, [bool]$interactive) {
    $names = @($catalog.chips.PSObject.Properties | ForEach-Object { $_.Name })
    if (-not [string]::IsNullOrWhiteSpace($explicit)) {
        $m = $names | Where-Object { $_ -ieq $explicit.Trim() } | Select-Object -First 1
        if (-not $m) { throw "Unknown chip '$explicit'. Available chips: $($names -join ', ')" }
        return $m
    }
    $def = if ($catalog.defaultChip -and ($names -contains $catalog.defaultChip)) { $catalog.defaultChip } else { $names[0] }
    if (-not $interactive -or $names.Count -eq 1) { return $def }

    Write-Host "`n=== Target Chip / Board Selection ===" -ForegroundColor Cyan
    for ($i = 0; $i -lt $names.Count; $i++) {
        $n = $names[$i]; $c = $catalog.chips.$n
        $tDir = Join-Path (Join-Path $fwRoot $n) "targets"
        $bDir = Join-Path (Join-Path $fwRoot $n) "bridge"
        $tCnt = if (Test-Path -LiteralPath $tDir) { @(Get-ChildItem -LiteralPath $tDir -File | Where-Object { $_.Name -match '\.bin(\.gz)?$' }).Count } else { 0 }
        $hasB = (Test-Path -LiteralPath (Join-Path $bDir "ota_bridge.bin")) -or (Test-Path -LiteralPath (Join-Path $bDir "ota_bridge.bin.gz"))
        $mark = if ($n -eq $def) { " (default)" } else { "" }
        Write-Host ("  [{0}] {1,-8} - {2}{3} [bridge={4}, targets={5}]" -f ($i + 1), $n, $c.label, $mark, $(if ($hasB) { "ready" } else { "build" }), $tCnt) -ForegroundColor Gray
    }
    while ($true) {
        $pick = Read-Host "Select chip number or name [Enter = '$def']"
        if ([string]::IsNullOrWhiteSpace($pick)) { return $def }
        if ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $names.Count) { return $names[[int]$pick - 1] }
        $byName = $names | Where-Object { $_ -ieq $pick.Trim() } | Select-Object -First 1
        if ($byName) { return $byName }
        Write-Host "Invalid selection. Enter 1-$($names.Count) or chip name." -ForegroundColor Yellow
    }
}

function Resolve-TargetPath([string]$explicit, [string]$targetsDir, [string]$chipName) {
    if (-not [string]::IsNullOrWhiteSpace($explicit)) {
        $clean = Normalize-Path $explicit
        if (-not (Test-Path -LiteralPath $clean -PathType Leaf)) { throw "Target firmware file not found: $clean" }
        return (Resolve-Path -LiteralPath $clean).Path
    }
    $local = if (Test-Path -LiteralPath $targetsDir -PathType Container) {
        @(Get-ChildItem -LiteralPath $targetsDir -File | Where-Object { $_.Name -match '\.bin(\.gz)?$' } | Sort-Object LastWriteTimeUtc -Descending)
    } else { @() }

    Write-Host "`n=== Target Firmware Selection ($chipName) ===" -ForegroundColor Cyan
    Write-Host "Drop .bin or .bin.gz files in: $targetsDir" -ForegroundColor DarkGray
    for ($i = 0; $i -lt $local.Count; $i++) {
        $f = $local[$i]
        try {
            $img = Read-TargetImage $f.FullName
            $mode = if ($img.Bytes.Length -ge 3 -and $img.Bytes[0] -eq 0xE9) { Get-FlashModeName $img.Bytes[2] } else { "non-0xE9" }
            $gzTag = if ($img.WasGzipped) { ", gz->raw" } else { "" }
            Write-Host ("  [{0}] {1} ({2:N1} KB, {3}{4})" -f ($i + 1), $f.Name, ($img.Bytes.Length / 1024), $mode, $gzTag) -ForegroundColor Gray
        } catch {
            Write-Host ("  [{0}] {1} (unreadable)" -f ($i + 1), $f.Name) -ForegroundColor DarkYellow
        }
    }
    if ($local.Count -eq 0) { Write-Host "  (No .bin or .bin.gz files found yet)" -ForegroundColor DarkYellow }

    while ($true) {
        $prompt = if ($local.Count -eq 1) { "Select [1] (Enter = '$($local[0].Name)'), paste path, or 'B' to browse" }
                  elseif ($local.Count -gt 1) { "Select [1-$($local.Count)], paste path, or 'B' to browse" }
                  else { "Paste/drag-and-drop target .bin/.bin.gz path, or 'B' to browse" }
        $ans = Read-Host $prompt
        if ([string]::IsNullOrWhiteSpace($ans)) {
            if ($local.Count -eq 1) { return $local[0].FullName }
            continue
        }
        if ($ans.Trim().ToUpperInvariant() -eq "B") {
            $p = Open-FirmwareDialog "Select target $chipName firmware (.bin / .bin.gz)" $targetsDir
            if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { return (Resolve-Path -LiteralPath $p).Path }
            continue
        }
        if ($ans -match '^\d+$' -and [int]$ans -ge 1 -and [int]$ans -le $local.Count) { return $local[[int]$ans - 1].FullName }
        $clean = Normalize-Path $ans
        if (Test-Path -LiteralPath $clean -PathType Leaf) { return (Resolve-Path -LiteralPath $clean).Path }
        Write-Host "File not found: $clean" -ForegroundColor Red
    }
}

# 3. Tracking, Wi-Fi & HTTP helpers
$script:projectRoot   = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:doneBssids    = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:warnedBssids  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:stage1ByBssid = @{}
$script:failTracker   = @{}
$script:selectedGuid  = ""

function Test-BssidEligible([string]$b) {
    if (-not $script:AllowReflash -and $script:doneBssids.Contains($b)) { return $false }
    if (-not $script:AllowReflash -and $script:warnedBssids.Contains($b)) { return $false }
    if ($script:failTracker.ContainsKey($b) -and $script:failTracker[$b].CooldownUntil -gt [DateTime]::UtcNow) { return $false }
    return $true
}

function Register-BssidFailure([string]$b, [string]$reason) {
    if (-not $script:failTracker.ContainsKey($b)) { $script:failTracker[$b] = @{ Count = 0; CooldownUntil = [DateTime]::MinValue } }
    $script:failTracker[$b].Count++
    if ($script:failTracker[$b].Count -ge $script:MaxRetries) {
        $script:failTracker[$b].CooldownUntil = [DateTime]::UtcNow.AddSeconds($script:FailureCooldownSec)
        $script:failTracker[$b].Count = 0
        Write-Host "[COOLDOWN] $b failed $($script:MaxRetries) times ($reason) -> skipping for $($script:FailureCooldownSec)s." -ForegroundColor DarkYellow
    }
}

function Clear-BssidFailure([string]$b) { if ($script:failTracker.ContainsKey($b)) { $script:failTracker.Remove($b) } }

function Remove-WlanProfile([string]$ssid) {
    $a = @("wlan", "delete", "profile", "name=$ssid"); if ($script:Interface) { $a += "interface=$($script:Interface)" }
    [void](Invoke-Native -FilePath "netsh.exe" -Arguments $a)
}

function Disconnect-Wlan {
    $a = @("wlan", "disconnect"); if ($script:Interface) { $a += "interface=$($script:Interface)" }
    [void](Invoke-Native -FilePath "netsh.exe" -Arguments $a)
}

function Ensure-WlanProfile([string]$ssid, [string]$pass) {
    Remove-WlanProfile $ssid
    $xmlPath = Join-Path ([IO.Path]::GetTempPath()) ("ota_bridge_profile_{0}.xml" -f $PID)
    $eSsid = [Security.SecurityElement]::Escape($ssid)
    $ePass = [Security.SecurityElement]::Escape($pass)
    $sec = if ([string]::IsNullOrEmpty($pass)) {
        "<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>"
    } else {
        "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>$ePass</keyMaterial></sharedKey>"
    }
    $xml = "<?xml version=`"1.0`" encoding=`"UTF-8`"?>`n<WLANProfile xmlns=`"http://www.microsoft.com/networking/WLAN/profile/v1`"><name>$eSsid</name><SSIDConfig><SSID><name>$eSsid</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security>$sec</security></MSM></WLANProfile>"
    try {
        [IO.File]::WriteAllText($xmlPath, $xml, (New-Object System.Text.UTF8Encoding($false)))
        $a = @("wlan", "add", "profile", "filename=$xmlPath", "user=current"); if ($script:Interface) { $a += "interface=$($script:Interface)" }
        $res = Invoke-Native -FilePath "netsh.exe" -Arguments $a
        if ($res.ExitCode -ne 0) {
            $fa = @("wlan", "add", "profile", "filename=$xmlPath"); if ($script:Interface) { $fa += "interface=$($script:Interface)" }
            $res = Invoke-Native -FilePath "netsh.exe" -Arguments $fa
        }
        if ($res.ExitCode -ne 0) { Write-Host "[WIFI] Failed to add profile for '$ssid': $($res.Output.Trim())" -ForegroundColor Red; return $false }
        return $true
    } finally {
        if (Test-Path -LiteralPath $xmlPath) { Remove-Item -LiteralPath $xmlPath -Force -ErrorAction SilentlyContinue }
    }
}

function Test-Port80([string]$ip) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($ip, 80, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(600, $false) -and $c.Connected) { $c.EndConnect($ar); return $true }
        return $false
    } catch { return $false } finally { $c.Close() }
}

function Connect-Ssid([string]$ssid, [string]$pass, [string]$ip, [int]$timeoutSec = 20) {
    if (-not (Ensure-WlanProfile $ssid $pass)) { return [PSCustomObject]@{ Connected = $false; ActualBssid = "" } }
    $a = @("wlan", "connect", "name=$ssid", "ssid=$ssid"); if ($script:Interface) { $a += "interface=$($script:Interface)" }
    $cRes = Invoke-Native -FilePath "netsh.exe" -Arguments $a
    if ($cRes.ExitCode -ne 0) { Write-Host "[WIFI] Connect failed for '$ssid': $($cRes.Output.Trim())" -ForegroundColor Red; return [PSCustomObject]@{ Connected = $false; ActualBssid = "" } }

    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        $cur = $null; try { $cur = [WlanApiHelper]::GetCurrentConnection($script:selectedGuid) } catch {}
        if (($null -ne $cur) -and ($cur.Ssid -eq $ssid) -and (Test-Port80 $ip)) {
            return [PSCustomObject]@{ Connected = $true; ActualBssid = $cur.Bssid }
        }
        Start-Sleep -Milliseconds 350
    }
    return [PSCustomObject]@{ Connected = $false; ActualBssid = "" }
}

function ConvertFrom-NetshNetworks {
    param([string[]]$Lines = @(), [object]$SecurityMap = $null)
    $nets = @(); $curSsid = $null; $curOpen = $false; $curBssid = $null; $curSig = 0; $hasSig = $false
    $openRx = ':\s*(Open|\u0412\u0456\u0434\u043A\u0440\u0438\u0442\u0430|\u041E\u0442\u043A\u0440\u044B\u0442\u0430\u044F|Offen|Otwarte|Ouvert|Abierta|Aperta|Openbaar|\u00D6ppen|\u00C5ben|\u00C5pen|Avoin)\s*$'

    foreach ($line in $Lines) {
        if ($line -match '^\s*SSID\s+\d+\s*:\s*(.*)$') {
            if ($curSsid -and $curBssid) {
                $isO = if ($SecurityMap -and $SecurityMap.ContainsKey($curSsid)) { -not $SecurityMap[$curSsid] } else { $curOpen }
                $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $isO; Signal = $curSig }
            }
            $curSsid = $Matches[1].Trim(); $curOpen = $false; $curBssid = $null; $curSig = 0; $hasSig = $false
        } elseif ($line -match $openRx) { $curOpen = $true }
        elseif ($line -match '^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})') {
            if ($curSsid -and $curBssid) {
                $isO = if ($SecurityMap -and $SecurityMap.ContainsKey($curSsid)) { -not $SecurityMap[$curSsid] } else { $curOpen }
                $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $isO; Signal = $curSig }
            }
            $curBssid = $Matches[1].ToLower(); $curSig = 0; $hasSig = $false
        } elseif ($curBssid -and (-not $hasSig) -and ($line -match ':\s*(\d+)%\s*$')) {
            $curSig = [int]$Matches[1]; $hasSig = $true
        }
    }
    if ($curSsid -and $curBssid) {
        $isO = if ($SecurityMap -and $SecurityMap.ContainsKey($curSsid)) { -not $SecurityMap[$curSsid] } else { $curOpen }
        $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $isO; Signal = $curSig }
    }
    return @($nets | Where-Object { $_.SSID } | Sort-Object Signal -Descending)
}

function Get-VisibleNetworks {
    try { [WlanApiHelper]::TriggerScan($script:selectedGuid) } catch {}
    Start-Sleep -Milliseconds 1500
    $secMap = $null; try { $secMap = [WlanApiHelper]::GetSsidSecurityMap($script:selectedGuid) } catch {}

    $a = @("wlan", "show", "networks", "mode=bssid"); if ($script:Interface) { $a += "interface=$($script:Interface)" }
    $res = Invoke-Native -FilePath "netsh.exe" -Arguments $a
    if ($res.ExitCode -ne 0) { return @() }
    return @(ConvertFrom-NetshNetworks -Lines $res.StdOutLines -SecurityMap $secMap)
}

function Select-ManualStage1Network([object[]]$networks, $doneSet, [string]$defPass, [string]$pattern) {
    $list = @($networks | Select-Object -First 20)
    Write-Host "`nNo stock Wi-Fi matched '$pattern'." -ForegroundColor Yellow
    Write-Host "=== Visible Wi-Fi Networks ===" -ForegroundColor Cyan
    for ($i = 0; $i -lt $list.Count; $i++) {
        $n = $list[$i]
        $sec = if ($n.IsOpen) { "Open" } else { "Secured" }
        $tags = @()
        if ($doneSet.Contains($n.BSSID)) { $tags += "[FLASHED]" }
        if ($script:warnedBssids.Contains($n.BSSID)) { $tags += "[WARN]" }
        $tag = if ($tags.Count -gt 0) { " " + ($tags -join " ") } else { "" }
        Write-Host ("  [{0,2}] {1,-32} ({2}, {3,3}%, {4}){5}" -f ($i + 1), $n.SSID, $n.BSSID, $n.Signal, $sec, $tag) -ForegroundColor Gray
    }
    while ($true) {
        $c = Read-Host "Select Wi-Fi [1-$($list.Count)] for Stage 1, [Enter/R] rescan, [A] auto-scan silently"
        if ([string]::IsNullOrWhiteSpace($c) -or $c.Trim().ToUpperInvariant() -eq "R") { return [PSCustomObject]@{ Action = "Rescan"; Network = $null; Password = "" } }
        if ($c.Trim().ToUpperInvariant() -eq "A") { return [PSCustomObject]@{ Action = "AutoOnly"; Network = $null; Password = "" } }
        if ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $list.Count) {
            $p = $list[[int]$c - 1]; $pw = ""
            if (-not $p.IsOpen) {
                $inPw = Read-Host "Password for '$($p.SSID)' [Enter = '$defPass']"
                $pw = if ([string]::IsNullOrEmpty($inPw)) { $defPass } else { $inPw }
            }
            return [PSCustomObject]@{ Action = "Connect"; Network = $p; Password = $pw }
        }
        Write-Host "Invalid choice. Enter 1-$($list.Count), R, or A." -ForegroundColor Yellow
    }
}

function Test-ElrsBoardAlive([string]$ip) {
    $cfgCall = Invoke-Native -FilePath "curl.exe" -Arguments @("-sS", "-w", "`nHTTP:%{http_code}", "--connect-timeout", "5", "--max-time", "8", "http://${ip}/config")
    $cfgP = Parse-CurlResponse $cfgCall.StdOut
    if ($cfgCall.ExitCode -eq 0 -and $cfgP.HttpCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($cfgP.Body)) {
        $parts = @()
        try {
            $j = $cfgP.Body | ConvertFrom-Json -ErrorAction Stop
            $objs = @($j, $j.settings, $j.config) | Where-Object { $_ }
            foreach ($k in @("product_name", "target", "version", "reg_domain", "domain")) {
                foreach ($o in $objs) {
                    if (($o.PSObject.Properties.Name -contains $k) -and "$($o.$k)".Trim()) { $parts += "$k=$($o.$k)"; break }
                }
            }
        } catch {}
        $sum = if ($parts.Count -gt 0) { $parts -join ", " } else { "/config HTTP 200 ($($cfgP.Body.Length) B)" }
        return [PSCustomObject]@{ Alive = $true; Endpoint = "/config"; HttpCode = 200; Summary = $sum }
    }
    $rootCall = Invoke-Native -FilePath "curl.exe" -Arguments @("-sS", "-w", "`nHTTP:%{http_code}", "--connect-timeout", "5", "--max-time", "8", "http://${ip}/")
    $rootP = Parse-CurlResponse $rootCall.StdOut
    if ($rootCall.ExitCode -eq 0 -and $rootP.HttpCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($rootP.Body)) {
        $sum = if ($rootP.Body -match '(?is)<title>\s*(.*?)\s*</title>') { "title='$($Matches[1].Trim())'" } else { "/ HTTP 200 ($($rootP.Body.Length) B)" }
        return [PSCustomObject]@{ Alive = $true; Endpoint = "/"; HttpCode = 200; Summary = $sum }
    }
    $errSummary = if ($rootCall.ExitCode -ne 0) {
        if ($rootCall.StdErr.Trim()) { $rootCall.StdErr.Trim() } else { $rootCall.Output.Trim() }
    } else {
        "HTTP $($rootP.HttpCode)"
    }
    return [PSCustomObject]@{ Alive = $false; Endpoint = "/"; HttpCode = $rootP.HttpCode; Summary = $errSummary }
}

function Invoke-PostFlashVerify([string]$bridgeSsid, [string]$bssid, [string]$bridgeIp, [string]$verifyIp, [ref]$pwRef, [int]$timeoutSec, [bool]$allowPrompt) {
    Write-Host "[VERIFY] Waiting up to ${timeoutSec}s for flashed receiver ($bssid) Wi-Fi + HTTP ${verifyIp} (press 'S' to skip)..." -ForegroundColor Cyan
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $sawBridge = $false; $lastSsid = ""; $prompted = $false; $connFails = 0

    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        if (Test-Hotkey ([ConsoleKey]::S)) { Write-Host "`n[VERIFY] Skipped by user." -ForegroundColor DarkYellow; return [PSCustomObject]@{ Status = "SKIPPED"; Ssid = ""; Summary = "skipped" } }
        $scan = @(Get-VisibleNetworks)
        # Prefer non-bridge AP on same BSSID (Windows keeps old bridge AP in BSS cache for 30-60s)
        $booted = $scan | Where-Object { $_.BSSID -eq $bssid -and $_.SSID -ne $bridgeSsid } | Select-Object -First 1
        if ($scan | Where-Object { $_.SSID -eq $bridgeSsid -and $_.BSSID -eq $bssid } | Select-Object -First 1) { $sawBridge = $true }

        if ($booted) {
            $vSsid = $booted.SSID; $lastSsid = $vSsid
            $vPass = if ($booted.IsOpen) { "" } else { $pwRef.Value }
            Write-Host ("`n[VERIFY] Trying booted AP '{0}' ({1}, {2}%, open={3}) at {4}s..." -f $vSsid, $bssid, $booted.Signal, $booted.IsOpen, [int]$sw.Elapsed.TotalSeconds) -ForegroundColor Cyan
            try {
                $conn = Connect-Ssid $vSsid $vPass $verifyIp 12
                if ($conn.Connected) {
                    $alive = Test-ElrsBoardAlive $verifyIp
                    if ($alive.Alive) {
                        Write-Host "[VERIFY] ELRS ALIVE! AP='$vSsid' | $($alive.Endpoint) HTTP $($alive.HttpCode) | $($alive.Summary)" -ForegroundColor Green
                        return [PSCustomObject]@{ Status = "OK"; Ssid = $vSsid; Summary = $alive.Summary }
                    }
                    Write-Host "[VERIFY] Connected to '$vSsid' but HTTP check failed ($($alive.Summary)); retrying..." -ForegroundColor DarkYellow
                } else {
                    $connFails++
                    Write-Host "[VERIFY] '$vSsid' not reachable yet (stale cache or still booting)..." -ForegroundColor DarkGray
                    if ((-not $booted.IsOpen) -and $allowPrompt -and (-not $prompted) -and ($connFails -ge 2)) {
                        $prompted = $true
                        $sw.Stop()
                        try {
                            $newPw = Read-Host "Enter Wi-Fi password for flashed AP '$vSsid' [Enter = keep retrying]"
                            if (-not [string]::IsNullOrEmpty($newPw)) { $pwRef.Value = $newPw }
                        } finally {
                            $sw.Start()
                        }
                    }
                }
            } finally { Disconnect-Wlan; Remove-WlanProfile $vSsid }
        } else {
            Write-Host -NoNewline ("`r[VERIFY] Waiting for receiver Wi-Fi ($bssid)... {0}s / {1}s   " -f [int]$sw.Elapsed.TotalSeconds, $timeoutSec) -ForegroundColor Gray
        }
        Start-Sleep -Seconds 2
    }
    Write-Host ""

    if ($sawBridge) {
        Write-Host "[VERIFY] Probing '$bridgeSsid' at ${bridgeIp}:80 to confirm if bridge is still active..." -ForegroundColor DarkYellow
        try {
            if ((Connect-Ssid $bridgeSsid "" $bridgeIp 10).Connected) {
                Write-Host "[VERIFY] FAIL: Bridge AP '$bridgeSsid' ($bssid) is still alive after flash!" -ForegroundColor Red
                return [PSCustomObject]@{ Status = "STILL_BRIDGE"; Ssid = $bridgeSsid; Summary = "bridge still active" }
            }
        } finally { Disconnect-Wlan; Remove-WlanProfile $bridgeSsid }
    }
    if ($lastSsid) { return [PSCustomObject]@{ Status = "CONNECT_FAIL"; Ssid = $lastSsid; Summary = "HTTP ${verifyIp} unreachable within ${timeoutSec}s" } }
    return [PSCustomObject]@{ Status = "TIMEOUT"; Ssid = ""; Summary = "no Wi-Fi AP within ${timeoutSec}s" }
}

# 4. Main entry point (preflight, firmware preparation & conveyor loop)
function Invoke-Main {
    if (-not (Get-Command "netsh.exe" -ErrorAction SilentlyContinue)) { throw "netsh.exe not found." }
    if (-not $ScanOnly -and -not (Get-Command "curl.exe" -ErrorAction SilentlyContinue)) { throw "curl.exe not found in PATH." }

    $hasPio  = Test-Path -LiteralPath (Join-Path $script:projectRoot "platformio.ini") -PathType Leaf
    $fwRoot  = Join-Path $script:projectRoot "firmware"
    $catalog = Load-ChipCatalog $script:projectRoot

    $interactive = (-not $ScanOnly) -and [string]::IsNullOrWhiteSpace($TargetSource)
    $activeChip  = Select-ChipProfile $catalog $Chip $fwRoot $interactive
    $chipCfg     = $catalog.chips.$activeChip

    $activeSourcePattern = if ([string]::IsNullOrWhiteSpace($SourcePattern)) { [string]$chipCfg.sourcePattern } else { $SourcePattern }
    $activeStage1Ip      = if ([string]::IsNullOrWhiteSpace($Stage1Ip))      { [string]$chipCfg.stage1Ip }      else { $Stage1Ip }
    $activeStage2Ip      = if ([string]::IsNullOrWhiteSpace($Stage2Ip))      { [string]$chipCfg.stage2Ip }      else { $Stage2Ip }
    $activeVerifyIp      = if ([string]::IsNullOrWhiteSpace($VerifyIp))      { $activeStage1Ip }                else { $VerifyIp }
    $activeStage1WaitSec = if ($Stage1WaitSec -le 0)                         { [int]$chipCfg.stage1WaitSec }    else { $Stage1WaitSec }
    $activeEbootWaitSec  = if ($EbootWaitSec  -le 0)                         { [int]$chipCfg.ebootWaitSec }     else { $EbootWaitSec }
    $activeSourcePass    = $SourcePassword

    $bridgeDir  = Join-Path (Join-Path $fwRoot $activeChip) "bridge"
    $targetsDir = Join-Path (Join-Path $fwRoot $activeChip) "targets"
    $activeLogsDir = if ([string]::IsNullOrWhiteSpace($LogsDir)) { Join-Path (Join-Path $script:projectRoot "logs") $activeChip } else { $LogsDir }
    New-Item -ItemType Directory -Path $bridgeDir, $targetsDir, $activeLogsDir -Force | Out-Null

    $bridgeBinLocal = Join-Path $bridgeDir "ota_bridge.bin"
    $bridgeGzLocal  = Join-Path $bridgeDir "ota_bridge.bin.gz"
    $logFile        = Join-Path $activeLogsDir "flashed_log.txt"
    $bssidFile      = Join-Path $activeLogsDir "flashed_bssids.txt"

    # Wi-Fi adapter selection
    $wifiAdapters = @(Get-WifiAdapters)
    $script:selectedGuid = ""
    if (-not [string]::IsNullOrWhiteSpace($script:Interface)) {
        $m = $wifiAdapters | Where-Object { $_.Name -eq $script:Interface } | Select-Object -First 1
        if ($m) { $script:selectedGuid = $m.Guid }
    } elseif ($wifiAdapters.Count -gt 1 -and $interactive) {
        Write-Host "`nMultiple Wi-Fi adapters detected:" -ForegroundColor Cyan
        for ($i = 0; $i -lt $wifiAdapters.Count; $i++) {
            Write-Host ("  [{0}] {1} ({2}) - {3}" -f ($i + 1), $wifiAdapters[$i].Name, $wifiAdapters[$i].Description, $wifiAdapters[$i].Status) -ForegroundColor Gray
        }
        $pick = Read-Host "Select Wi-Fi adapter number [Enter = Windows default]"
        if ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $wifiAdapters.Count) {
            $script:Interface    = $wifiAdapters[[int]$pick - 1].Name
            $script:selectedGuid = $wifiAdapters[[int]$pick - 1].Guid
        }
    } elseif ($wifiAdapters.Count -eq 1) {
        $script:selectedGuid = $wifiAdapters[0].Guid
    }

    $stage1Format = [string]$chipCfg.stage1Format
    $stage1BridgePath = ""; $stage1BridgeName = ""; $stage1BridgeLen = 0
    $targetPath = ""; $targetFileName = ""; $binLen = 0; $fmName = ""; $targetMd5 = ""; $targetWasGz = $false
    $curlStageDir = ""

    if (-not $ScanOnly) {
        $pioEnv = [string]$chipCfg.pioEnv
        $curlStageDir = Join-Path ([IO.Path]::GetTempPath()) ("ota_bridge_stage_{0}" -f $PID)
        $stage1BridgeName = if ($stage1Format -eq "gz") { "ota_bridge.bin.gz" } else { "ota_bridge.bin" }

        if (-not [string]::IsNullOrWhiteSpace($BridgeFirmware)) {
            $cleanB = Normalize-Path $BridgeFirmware
            if (-not (Test-Path -LiteralPath $cleanB -PathType Leaf)) { throw "Bridge firmware file not found: $cleanB" }
            $cleanB = (Resolve-Path -LiteralPath $cleanB).Path
            $bBytes = [IO.File]::ReadAllBytes($cleanB)
            if ($bBytes.Length -lt 4) { throw "Bridge firmware file is too small: $cleanB" }
            $isGz = ($bBytes[0] -eq 0x1F -and $bBytes[1] -eq 0x8B)
            if (-not $isGz -and $bBytes[0] -ne 0xE9) { throw "Invalid bridge firmware header in $cleanB." }

            if ($stage1Format -eq "gz") {
                if ($isGz) { $stage1BridgePath = $cleanB }
                else {
                    if ($bBytes.Length -gt [int]$chipCfg.maxBridgeRawBytes) { throw "Bridge too large ($($bBytes.Length) B > $($chipCfg.maxBridgeRawBytes) B)." }
                    New-Item -ItemType Directory -Path $curlStageDir -Force | Out-Null
                    $stage1BridgePath = Join-Path $curlStageDir $stage1BridgeName
                    Compress-GzipFile $cleanB $stage1BridgePath
                }
            } else {
                if ($isGz) { throw "Chip '$activeChip' expects an uncompressed .bin bridge image for Stage 1, not a .gz file." }
                $stage1BridgePath = $cleanB
            }
        } else {
            $expectedExport = if ($stage1Format -eq "gz") { $bridgeGzLocal } else { $bridgeBinLocal }
            if ($hasPio) {
                $needBuild = -not (Test-Path -LiteralPath $expectedExport -PathType Leaf)
                if (-not $needBuild) {
                    $expTime = (Get-Item -LiteralPath $expectedExport).LastWriteTimeUtc
                    $watch = @("platformio.ini", "chips.json", "scripts\export_firmware.py") |
                        ForEach-Object { Join-Path $script:projectRoot $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Get-Item
                    foreach ($sub in @("src", "include")) {
                        $sd = Join-Path $script:projectRoot $sub
                        if (Test-Path -LiteralPath $sd -PathType Container) { $watch += Get-ChildItem -LiteralPath $sd -File -Recurse }
                    }
                    if ($watch | Where-Object { $_.LastWriteTimeUtc -gt $expTime } | Select-Object -First 1) { $needBuild = $true }
                }
                if ($needBuild) {
                    $pio = Find-PioCli
                    if (-not $pio) {
                        if (-not (Test-Path -LiteralPath $expectedExport -PathType Leaf)) {
                            throw "PlatformIO CLI ('pio') not found and no prebuilt bridge at $expectedExport. Install PlatformIO or pass -BridgeFirmware."
                        }
                        Write-Host "[WARN] PlatformIO CLI not found; reusing $expectedExport" -ForegroundColor DarkYellow
                    } else {
                        Write-Host "[PREP] Building '$pioEnv' bridge firmware via PlatformIO..." -ForegroundColor Cyan
                        $bRes = Invoke-Native -FilePath $pio -Arguments @("run", "-e", $pioEnv) -WorkingDirectory $script:projectRoot
                        if ($bRes.Output) { Write-Host $bRes.Output }
                        if ($bRes.ExitCode -ne 0) { throw "PlatformIO build failed (exit $($bRes.ExitCode))." }
                    }
                }
                $pioBin = Join-Path $script:projectRoot ".pio\build\$pioEnv\firmware.bin"
                if ((-not (Test-Path -LiteralPath $expectedExport -PathType Leaf)) -and (Test-Path -LiteralPath $pioBin -PathType Leaf)) {
                    Copy-Item -LiteralPath $pioBin -Destination $bridgeBinLocal -Force
                    Compress-GzipFile $bridgeBinLocal $bridgeGzLocal
                }
            }
            $stage1BridgePath = $expectedExport
            if (Test-Path -LiteralPath $bridgeBinLocal -PathType Leaf) {
                $rawBLen = (Get-Item -LiteralPath $bridgeBinLocal).Length
                if ($rawBLen -gt [int]$chipCfg.maxBridgeRawBytes) { throw "Bridge raw size too large ($rawBLen B > $($chipCfg.maxBridgeRawBytes) B)." }
            }
        }

        if (-not (Test-Path -LiteralPath $stage1BridgePath -PathType Leaf)) {
            throw "Bridge firmware not found at $stage1BridgePath. Build with 'pio run -e $pioEnv' or pass -BridgeFirmware."
        }
        $stage1BridgeLen = (Get-Item -LiteralPath $stage1BridgePath).Length
        $maxS1 = if ($stage1Format -eq "gz") { [int]$chipCfg.maxBridgeGzBytes } else { [int]$chipCfg.maxBridgeRawBytes }
        if ($stage1BridgeLen -gt $maxS1) { throw "$stage1BridgeName too large for $activeChip ($stage1BridgeLen B > $maxS1 B)!" }

        # Target firmware (supports both .bin and .bin.gz)
        $targetPath = Resolve-TargetPath $TargetSource $targetsDir $activeChip
        $targetFileName = Split-Path -Leaf $targetPath
        if ($interactive) {
            $pwIn = Read-Host "Stage 1 Wi-Fi password [Enter = '$activeSourcePass']"
            if (-not [string]::IsNullOrEmpty($pwIn)) { $activeSourcePass = $pwIn }
        }

        $loadedTarget = Read-TargetImage $targetPath
        $targetBytes  = $loadedTarget.Bytes
        $targetWasGz  = $loadedTarget.WasGzipped
        $binLen       = $targetBytes.Length

        if ($binLen -lt 4) { throw "Target firmware '$targetFileName' is too small ($binLen B)." }
        if ($targetBytes[0] -ne 0xE9) { throw ("Target '$targetFileName' has invalid ESP magic byte: 0x{0:X2} (expected 0xE9)." -f $targetBytes[0]) }
        if ($binLen -gt [int]$chipCfg.maxTargetBytes) { throw "Target '$targetFileName' is too large for $activeChip OTA ($binLen B > $($chipCfg.maxTargetBytes) B)!" }

        $fmByte = [byte]$targetBytes[2]
        $fmName = Get-FlashModeName $fmByte
        if ([bool]$chipCfg.requireDout -and $fmByte -ne 3) {
            $msg = ("Target '$targetFileName' flash mode is 0x{0:X2} ({1}), not DOUT (0x03). Flashing a non-DOUT image onto $activeChip can brick it." -f $fmByte, $fmName)
            if (-not $ForceNonDout) { throw "$msg Recompile for DOUT or pass -ForceNonDout." }
            Write-Host "[WARN] $msg Proceeding due to -ForceNonDout." -ForegroundColor Red
        }

        # Stage clean ASCII filenames in %TEMP% for curl.exe
        New-Item -ItemType Directory -Path $curlStageDir -Force | Out-Null
        $stagedBridge = Join-Path $curlStageDir $stage1BridgeName
        if ($stage1BridgePath -ne $stagedBridge) { Copy-Item -LiteralPath $stage1BridgePath -Destination $stagedBridge -Force }
        $stagedTarget = Join-Path $curlStageDir "target_rx.bin"
        [IO.File]::WriteAllBytes($stagedTarget, $targetBytes)
        $targetMd5 = (Get-FileHash -LiteralPath $stagedTarget -Algorithm MD5).Hash.ToLower()
        if ($targetWasGz) { Write-Host "[PREP] Decompressed '$targetFileName' -> $binLen B raw (MD5=$targetMd5)" -ForegroundColor Gray }
    }

    $script:doneBssids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if (-not $script:AllowReflash -and (Test-Path -LiteralPath $bssidFile -PathType Leaf)) {
        Get-Content -LiteralPath $bssidFile | ForEach-Object { $v = $_.Trim(); if ($v) { [void]$script:doneBssids.Add($v) } }
    }
    $script:warnedBssids  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $script:stage1ByBssid = @{}
    $script:failTracker   = @{}

    $doneCount = 0; $emptyScans = 0; $silentAuto = $false
    $sessionCustomStage1 = @{}; $pendingManual = $null
    $activeVerifyPass = if (-not [string]::IsNullOrEmpty($VerifyPassword)) { $VerifyPassword } else { $activeSourcePass }

    Write-Host "`n==========================================================" -ForegroundColor Cyan
    Write-Host "  Wi-Fi OTA Bridge Conveyor (Ctrl+C to stop)" -ForegroundColor Cyan
    Write-Host "  Chip     : $activeChip ($($chipCfg.label))" -ForegroundColor Gray
    Write-Host "  LogsDir  : $activeLogsDir" -ForegroundColor Gray
    if ($script:Interface) { Write-Host "  Adapter  : $($script:Interface)" -ForegroundColor Gray }
    if ($ScanOnly) {
        Write-Host "  Mode     : SCAN ONLY (no connections or flashing)" -ForegroundColor Yellow
    } else {
        $gzNote = if ($targetWasGz) { " [from .gz]" } else { "" }
        Write-Host "  Bridge   : $stage1BridgePath ($stage1BridgeLen B)" -ForegroundColor Gray
        Write-Host "  Target   : $targetFileName ($binLen B, mode=$fmName)$gzNote" -ForegroundColor Gray
        Write-Host "  MD5      : $targetMd5" -ForegroundColor Gray
        Write-Host "  Pattern  : $activeSourcePattern | Skip DB: $($script:doneBssids.Count)" -ForegroundColor Gray
        Write-Host "  Verify   : $(if ($SkipVerify) { 'DISABLED' } else { "ENABLED (${VerifyTimeoutSec}s, HTTP ${activeVerifyIp})" })" -ForegroundColor Gray
        if (-not $NoManualPrompt) { Write-Host "  Manual   : Press 'M' anytime (or wait $PromptAfterScans scans) to pick Wi-Fi" -ForegroundColor DarkGray }
    }
    Write-Host "==========================================================" -ForegroundColor Cyan

    try {
        while ($true) {
            $nets = if ($null -eq $pendingManual) { @(Get-VisibleNetworks) } else { @() }

            if ($ScanOnly) {
                $matches = @($nets | Where-Object {
                    ($_.SSID -match "^$([regex]::Escape($BridgePrefix))") -or
                    (($_.SSID -match $activeSourcePattern) -and ([string]::IsNullOrEmpty($IgnorePattern) -or ($_.SSID -notmatch $IgnorePattern)))
                })
                if ($matches.Count -gt 0) {
                    Write-Host ""
                    foreach ($m in $matches) {
                        $st = if ($m.SSID -match "^$([regex]::Escape($BridgePrefix))") { "STAGE2" } else { "STAGE1" }
                        $sk = if (-not $script:AllowReflash -and $script:doneBssids.Contains($m.BSSID)) { " [SKIPPED]" } else { "" }
                        Write-Host ("[{0}] SSID='{1}' BSSID={2} Signal={3}% Open={4}{5}" -f $st, $m.SSID, $m.BSSID, $m.Signal, $m.IsOpen, $sk) -ForegroundColor Cyan
                    }
                } else { Write-Host -NoNewline "." }
                Start-Sleep -Seconds 2; continue
            }

            # STAGE 2 (priority): RX_OTA_BRIDGE* -> Target firmware
            $bridgeNet = if ($null -eq $pendingManual) {
                $nets | Where-Object { ($_.SSID -match "^$([regex]::Escape($BridgePrefix))") -and (Test-BssidEligible $_.BSSID) } | Select-Object -First 1
            } else { $null }

            if ($bridgeNet) {
                $emptyScans = 0; $bSsid = $bridgeNet.SSID; $bBssid = $bridgeNet.BSSID
                Write-Host "`n[STAGE 2] Found '$bSsid' ($bBssid, $($bridgeNet.Signal)%) -> connecting..." -ForegroundColor Yellow
                $uploadOk = $false; $chipId = "unknown"

                try {
                    $conn = Connect-Ssid $bSsid "" $activeStage2Ip 20
                    if (-not $conn.Connected) { Write-Host "[STAGE 2] Cannot reach ${activeStage2Ip}:80, retrying..." -ForegroundColor Red; Register-BssidFailure $bBssid "connect timeout"; continue }
                    if ($conn.ActualBssid) {
                        $bBssid = $conn.ActualBssid
                        if (-not (Test-BssidEligible $bBssid)) {
                            Write-Host "[STAGE 2] Connected BSSID $bBssid already flashed/cooldown/warned, skipping..." -ForegroundColor DarkYellow
                            continue
                        }
                    }

                    $infoCall = Invoke-Native -FilePath "curl.exe" -Arguments @("-sS", "--connect-timeout", "5", "--max-time", "8", "http://${activeStage2Ip}/info")
                    if ($infoCall.ExitCode -ne 0) {
                        $errTxt = if ($infoCall.StdErr.Trim()) { $infoCall.StdErr.Trim() } else { $infoCall.Output.Trim() }
                        Write-Host "[STAGE 2] /info failed: $errTxt" -ForegroundColor Red
                        Register-BssidFailure $bBssid "/info failed"; continue
                    }
                    try { $info = $infoCall.StdOut | ConvertFrom-Json } catch { Write-Host "[STAGE 2] Invalid /info JSON" -ForegroundColor Red; Register-BssidFailure $bBssid "invalid /info"; continue }

                    if ([string]::IsNullOrWhiteSpace([string]$info.chip) -or ($info.chip -ine $activeChip)) {
                        Write-Host "[STAGE 2] ABORT: Bridge chip '$($info.chip)' != selected '$activeChip'!" -ForegroundColor Red
                        Register-BssidFailure $bBssid "chip mismatch"; continue
                    }
                    $chipId = if ($info.chipId) { "$($info.chipId)" } else { "unknown" }
                    $avail  = 0
                    $rawSpace = if ($null -ne $info.maxOtaSpace) { [string]$info.maxOtaSpace } elseif ($null -ne $info.freeSketchSpace) { [string]$info.freeSketchSpace } else { "" }
                    if (-not [int]::TryParse($rawSpace, [ref]$avail)) { $avail = 0 }
                    $verTag = if ($info.bridgeVersion) { " v$($info.bridgeVersion)" } else { "" }
                    $chTag  = if ($info.channel) { " ch=$($info.channel)" } else { "" }
                    Write-Host "[STAGE 2] Bridge=$($info.chip)$verTag$chTag ID=$chipId | FreeOTA=$avail B | Need=$binLen B" -ForegroundColor Gray
                    if ($avail -le 0 -or $avail -lt $binLen) { Write-Host "[STAGE 2] ABORT: Not enough OTA space ($avail < $binLen)!" -ForegroundColor Red; Register-BssidFailure $bBssid "no OTA space"; continue }

                    Write-Host "[STAGE 2] Uploading $targetFileName ($binLen B, MD5=$targetMd5)..." -ForegroundColor Yellow
                    $cArgs = @("-sS", "-w", "`nHTTP:%{http_code}", "--connect-timeout", "10", "--max-time", "60", "-H", "Expect:", "-H", "X-FileSize: $binLen", "-H", "X-MD5: $targetMd5")
                    if ($ForceNonDout) { $cArgs += @("-H", "X-Allow-Non-Dout: 1") }
                    $cArgs += @("-F", "firmware=@target_rx.bin", "http://${activeStage2Ip}/update")

                    $upCall = Invoke-Native -FilePath "curl.exe" -Arguments $cArgs -WorkingDirectory $curlStageDir
                    Write-Host $upCall.Output.Trim()
                    $parsed = Parse-CurlResponse $upCall.StdOut
                    if ($upCall.ExitCode -eq 0 -and $parsed.HttpCode -eq 200 -and $parsed.Body -match "^OK$") { $uploadOk = $true }
                    else { Write-Host "[STAGE 2] Upload/MD5 failed (curl=$($upCall.ExitCode), HTTP=$($parsed.HttpCode)) - bridge stays alive." -ForegroundColor Red; Register-BssidFailure $bBssid "upload failed"; try { [console]::Beep(400, 400) } catch {} }
                } finally { Disconnect-Wlan; Remove-WlanProfile $bSsid }

                if (-not $uploadOk) { Start-Sleep -Seconds 2; continue }

                Write-Host ("`n[WAIT] DO NOT UNPLUG POWER! Flashing ~{0} KB..." -f [math]::Round($binLen / 1024)) -ForegroundColor Red -BackgroundColor Black
                for ($sec = $activeEbootWaitSec; $sec -gt 0; $sec--) { Write-Host -NoNewline "`r[WAIT] Flash copy... ${sec}s remaining (KEEP POWER ON!)   " -ForegroundColor Red; Start-Sleep -Seconds 1 }
                Write-Host ""

                # STAGE 3: Post-flash alive check
                $vRes = if ($SkipVerify) { [PSCustomObject]@{ Status = "SKIPPED"; Ssid = ""; Summary = "verify skipped" } }
                        else { Invoke-PostFlashVerify $bSsid $bBssid $activeStage2Ip $activeVerifyIp ([ref]$activeVerifyPass) $VerifyTimeoutSec (-not $NoManualPrompt) }

                $srcName = if ($script:stage1ByBssid.ContainsKey($bBssid)) { $script:stage1ByBssid[$bBssid] } else { "direct_bridge" }
                $stamp   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

                if ($vRes.Status -ne "OK" -and $vRes.Status -ne "SKIPPED") {
                    if ($vRes.Status -eq "STILL_BRIDGE") {
                        "$stamp | FAIL | chip=$activeChip | bssid=$bBssid | id=$chipId | src=$srcName | target=$targetFileName | verify=$($vRes.Status) | detail=$($vRes.Summary)" | Add-Content -LiteralPath $logFile
                        Write-Host "[FAIL] Post-flash verify failed ($($vRes.Status): $($vRes.Summary)). Check receiver manually." -ForegroundColor Red
                        Register-BssidFailure $bBssid "verify $($vRes.Status)"
                    } else {
                        "$stamp | WARN | chip=$activeChip | bssid=$bBssid | id=$chipId | src=$srcName | target=$targetFileName | verify=$($vRes.Status) | detail=$($vRes.Summary)" | Add-Content -LiteralPath $logFile
                        [void]$script:warnedBssids.Add($bBssid)
                        Write-Host "[WARN] Post-flash verify failed ($($vRes.Status): $($vRes.Summary)). Quarantined $bBssid for this session; inspect/unplug receiver or press 'M' to manually re-flash." -ForegroundColor Yellow
                    }
                    try { [console]::Beep(400, 450); [console]::Beep(300, 450) } catch {}
                    Start-Sleep -Seconds 2; continue
                }

                $doneCount++; Clear-BssidFailure $bBssid
                [void]$script:warnedBssids.Remove($bBssid)
                if ($bridgeNet.BSSID -and ($bridgeNet.BSSID -ne $bBssid)) { [void]$script:warnedBssids.Remove($bridgeNet.BSSID) }
                "$stamp | #$doneCount | OK | chip=$activeChip | bssid=$bBssid | id=$chipId | src=$srcName | target=$targetFileName | size=$binLen | md5=$targetMd5 | verify=$($vRes.Status) | post_ssid=$($vRes.Ssid) | info=$($vRes.Summary)" | Add-Content -LiteralPath $logFile
                if (-not $script:AllowReflash) { [void]$script:doneBssids.Add($bBssid); $bBssid | Add-Content -LiteralPath $bssidFile }
                else { $script:failTracker[$bBssid] = @{ Count = 0; CooldownUntil = [DateTime]::UtcNow.AddSeconds(45) } }

                $statusText = if ($vRes.Status -eq "OK") { "FLASHED & VERIFIED ALIVE" } else { "FLASHED (VERIFY SKIPPED)" }
                Write-Host "[DONE #$doneCount] $statusText ($activeChip / $bBssid / $chipId)! Safe to unplug." -ForegroundColor Green
                try { [console]::Beep(1000, 180); [console]::Beep(1500, 320) } catch {}
                Start-Sleep -Seconds 2; continue
            }

            # STAGE 1: Stock / remembered custom / manually picked Wi-Fi -> Bridge
            $isManual = ($null -ne $pendingManual); $manualPw = ""
            $srcNet = if ($isManual) { $n = $pendingManual.Network; $manualPw = $pendingManual.Password; $pendingManual = $null; $n }
                      else {
                          $nets | Where-Object {
                              ((($_.SSID -match $activeSourcePattern) -and ([string]::IsNullOrEmpty($IgnorePattern) -or ($_.SSID -notmatch $IgnorePattern))) -or
                               $sessionCustomStage1.ContainsKey($_.SSID)) -and (Test-BssidEligible $_.BSSID)
                          } | Select-Object -First 1
                      }

            if ($srcNet) {
                $emptyScans = 0; $sSsid = $srcNet.SSID; $sBssid = $srcNet.BSSID
                $pass = if ($srcNet.IsOpen) { "" } elseif ($isManual) { $manualPw } elseif ($sessionCustomStage1.ContainsKey($sSsid)) { $sessionCustomStage1[$sSsid] } else { $activeSourcePass }
                Write-Host ("`n[STAGE 1]{0} Found '$sSsid' ($sBssid, $($srcNet.Signal)%, open=$($srcNet.IsOpen)) -> connecting..." -f $(if ($isManual) { " [MANUAL]" } else { "" })) -ForegroundColor Cyan
                $s1Ok = $false

                try {
                    $conn = Connect-Ssid $sSsid $pass $activeStage1Ip 20
                    if (-not $conn.Connected) { Write-Host "[STAGE 1] Cannot reach ${activeStage1Ip}:80 on '$sSsid', retrying..." -ForegroundColor Red; if (-not $isManual) { Register-BssidFailure $sBssid "stage1 timeout" }; continue }
                    if ($conn.ActualBssid) {
                        $sBssid = $conn.ActualBssid
                        if ((-not $isManual) -and (-not (Test-BssidEligible $sBssid))) { Write-Host "[STAGE 1] Connected BSSID $sBssid already flashed/cooldown/warned, skipping..." -ForegroundColor DarkYellow; continue }
                    }
                    $script:stage1ByBssid[$sBssid] = $sSsid

                    Write-Host "[STAGE 1] Uploading $stage1BridgeName ($stage1BridgeLen B) to $sBssid..." -ForegroundColor Cyan
                    $upCall = Invoke-Native -FilePath "curl.exe" -Arguments @("-sS", "-w", "`nHTTP:%{http_code}", "--connect-timeout", "10", "--max-time", "60", "-H", "Expect:", "-H", "X-FileSize: $stage1BridgeLen", "-F", "upload=@$stage1BridgeName", "http://${activeStage1Ip}/update") -WorkingDirectory $curlStageDir
                    Write-Host $upCall.Output.Trim()

                    $p = Parse-CurlResponse $upCall.StdOut
                    $s1Res = Get-Stage1UploadResult -Parsed $p -ExitCode $upCall.ExitCode

                    if ($s1Res -eq "mismatch") {
                        Write-Host "[STAGE 1] Target mismatch -> confirming /forceupdate..." -ForegroundColor Yellow
                        $fCall = Invoke-Native -FilePath "curl.exe" -Arguments @("-sS", "-w", "`nHTTP:%{http_code}", "--connect-timeout", "10", "--max-time", "25", "-H", "Expect:", "-d", "action=confirm", "http://${activeStage1Ip}/forceupdate")
                        Write-Host $fCall.Output.Trim()
                        $s1Ok = Test-Stage1ForceUpdateOk -Parsed (Parse-CurlResponse $fCall.StdOut) -ExitCode $fCall.ExitCode
                    } elseif ($s1Res -eq "ok") { $s1Ok = $true }
                } finally { Disconnect-Wlan; Remove-WlanProfile $sSsid }

                if ($s1Ok) {
                    Clear-BssidFailure $sBssid
                    if ($isManual) {
                        $sessionCustomStage1[$sSsid] = $pass
                        if ($script:doneBssids.Contains($sBssid)) { [void]$script:doneBssids.Remove($sBssid) }
                        [void]$script:warnedBssids.Remove($sBssid)
                        if ($srcNet.BSSID -and ($srcNet.BSSID -ne $sBssid)) { [void]$script:warnedBssids.Remove($srcNet.BSSID) }
                        Write-Host "[INFO] Saved '$sSsid' for automatic Stage 1 matching in this session." -ForegroundColor Gray
                    }
                    Write-Host "[STAGE 1] OK! Waiting ${activeStage1WaitSec}s for reboot -> ${BridgePrefix}_XXXXXX (KEEP POWER ON)..." -ForegroundColor Cyan
                    Start-Sleep -Seconds $activeStage1WaitSec
                } else {
                    Write-Host "[STAGE 1] Failed for $sBssid." -ForegroundColor Red
                    if (-not $isManual) { Register-BssidFailure $sBssid "stage1 upload failed" }
                    try { [console]::Beep(400, 350) } catch {}
                    Start-Sleep -Seconds 2
                }
                continue
            }

            $emptyScans++
            $triggerManual = (-not $NoManualPrompt) -and ($nets.Count -gt 0) -and ((Test-Hotkey ([ConsoleKey]::M)) -or ((-not $silentAuto) -and ($PromptAfterScans -gt 0) -and ($emptyScans -ge $PromptAfterScans)))
            if ($triggerManual) {
                $emptyScans = 0
                $choice = Select-ManualStage1Network $nets $script:doneBssids $activeSourcePass $activeSourcePattern
                if ($choice.Action -eq "Connect") { $pendingManual = $choice; continue }
                elseif ($choice.Action -eq "AutoOnly") { $silentAuto = $true; Write-Host "[INFO] Auto-scanning silently (press 'M' anytime to pick Wi-Fi)." -ForegroundColor Gray }
                continue
            }

            Write-Host -NoNewline "."
            Start-Sleep -Seconds 1
        }
    } finally {
        if ($curlStageDir -and (Test-Path -LiteralPath $curlStageDir)) { Remove-Item -LiteralPath $curlStageDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main
}
