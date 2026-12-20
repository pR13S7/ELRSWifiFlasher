param(
    [string]$TargetSource       = "",
    [string]$BridgeFirmware     = "",
    [string]$SourcePattern      = "^(ExpressLRS|MILELRS)",
    [string]$IgnorePattern      = "",
    [string]$SourcePassword     = "expresslrs",
    [string]$BridgePrefix       = "RX_OTA_BRIDGE",
    [string]$Stage1Ip           = "10.0.0.1",
    [string]$Stage2Ip           = "192.168.4.1",
    [string]$Interface          = "",
    [string]$WorkDir            = "",
    [int]$EbootWaitSec          = 18,
    [int]$Stage1WaitSec         = 9,
    [int]$MaxRetries            = 3,
    [int]$FailureCooldownSec    = 45,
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

public class WlanConnectionInfo {
    public string Ssid;
    public string Bssid;
    public Guid InterfaceGuid;
}

public static class WlanApiHelper {
    private const int WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
    private const int WLAN_INTERFACE_STATE_CONNECTED = 1;

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint clientVer, IntPtr reserved, out uint negVer, out IntPtr handle);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanScan(IntPtr handle, ref Guid guid, IntPtr ssid, IntPtr ie, IntPtr reserved);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanGetAvailableNetworkList(IntPtr handle, ref Guid guid, uint flags, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanQueryInterface(IntPtr handle, ref Guid guid, int opcode, IntPtr reserved, out uint dataSize, out IntPtr data, IntPtr valueType);
    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr mem);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);

    private static List<Guid> EnumGuids(IntPtr handle, Guid? filterGuid) {
        var result = new List<Guid>();
        IntPtr list = IntPtr.Zero;
        if (WlanEnumInterfaces(handle, IntPtr.Zero, out list) == 0 && list != IntPtr.Zero) {
            try {
                int count = Marshal.ReadInt32(list, 0);
                for (int i = 0; i < count; i++) {
                    byte[] gBytes = new byte[16];
                    Marshal.Copy(IntPtr.Add(list, 8 + i * 532), gBytes, 0, 16);
                    Guid g = new Guid(gBytes);
                    if (!filterGuid.HasValue || filterGuid.Value == g) {
                        result.Add(g);
                    }
                }
            } finally {
                WlanFreeMemory(list);
            }
        }
        return result;
    }

    public static void TriggerScan(string interfaceGuidStr) {
        Guid? filter = null;
        Guid parsed;
        if (!string.IsNullOrEmpty(interfaceGuidStr) && Guid.TryParse(interfaceGuidStr, out parsed)) {
            filter = parsed;
        }
        uint ver;
        IntPtr handle = IntPtr.Zero;
        if (WlanOpenHandle(2, IntPtr.Zero, out ver, out handle) != 0) return;
        try {
            foreach (Guid g in EnumGuids(handle, filter)) {
                Guid copy = g;
                WlanScan(handle, ref copy, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            }
        } finally {
            WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    public static Dictionary<string, bool> GetSsidSecurityMap(string interfaceGuidStr) {
        var map = new Dictionary<string, bool>(StringComparer.Ordinal);
        Guid? filter = null;
        Guid parsed;
        if (!string.IsNullOrEmpty(interfaceGuidStr) && Guid.TryParse(interfaceGuidStr, out parsed)) {
            filter = parsed;
        }
        uint ver;
        IntPtr handle = IntPtr.Zero;
        if (WlanOpenHandle(2, IntPtr.Zero, out ver, out handle) != 0) return map;
        try {
            foreach (Guid g in EnumGuids(handle, filter)) {
                Guid copy = g;
                IntPtr netList = IntPtr.Zero;
                if (WlanGetAvailableNetworkList(handle, ref copy, 0, IntPtr.Zero, out netList) == 0 && netList != IntPtr.Zero) {
                    try {
                        int count = Marshal.ReadInt32(netList, 0);
                        for (int i = 0; i < count; i++) {
                            IntPtr item = IntPtr.Add(netList, 8 + i * 628);
                            int ssidLen = Marshal.ReadInt32(item, 512);
                            if (ssidLen <= 0 || ssidLen > 32) continue;
                            byte[] ssidBytes = new byte[ssidLen];
                            Marshal.Copy(IntPtr.Add(item, 516), ssidBytes, 0, ssidLen);
                            string ssid = Encoding.UTF8.GetString(ssidBytes);
                            bool secEnabled = Marshal.ReadInt32(item, 608) != 0;
                            if (!map.ContainsKey(ssid)) {
                                map[ssid] = secEnabled;
                            }
                        }
                    } finally {
                        WlanFreeMemory(netList);
                    }
                }
            }
        } finally {
            WlanCloseHandle(handle, IntPtr.Zero);
        }
        return map;
    }

    public static WlanConnectionInfo GetCurrentConnection(string interfaceGuidStr) {
        Guid? filter = null;
        Guid parsed;
        if (!string.IsNullOrEmpty(interfaceGuidStr) && Guid.TryParse(interfaceGuidStr, out parsed)) {
            filter = parsed;
        }
        uint ver;
        IntPtr handle = IntPtr.Zero;
        if (WlanOpenHandle(2, IntPtr.Zero, out ver, out handle) != 0) return null;
        try {
            foreach (Guid g in EnumGuids(handle, filter)) {
                Guid copy = g;
                uint dataSize;
                IntPtr data = IntPtr.Zero;
                if (WlanQueryInterface(handle, ref copy, WLAN_INTF_OPCODE_CURRENT_CONNECTION, IntPtr.Zero, out dataSize, out data, IntPtr.Zero) == 0 && data != IntPtr.Zero) {
                    try {
                        if (dataSize >= 566) {
                            int state = Marshal.ReadInt32(data, 0);
                            if (state == WLAN_INTERFACE_STATE_CONNECTED) {
                                int ssidLen = Marshal.ReadInt32(data, 520);
                                string ssid = "";
                                if (ssidLen > 0 && ssidLen <= 32) {
                                    byte[] ssidBytes = new byte[ssidLen];
                                    Marshal.Copy(IntPtr.Add(data, 524), ssidBytes, 0, ssidLen);
                                    ssid = Encoding.UTF8.GetString(ssidBytes);
                                }
                                byte[] bssidBytes = new byte[6];
                                Marshal.Copy(IntPtr.Add(data, 560), bssidBytes, 0, 6);
                                string bssid = string.Format("{0:x2}:{1:x2}:{2:x2}:{3:x2}:{4:x2}:{5:x2}",
                                    bssidBytes[0], bssidBytes[1], bssidBytes[2], bssidBytes[3], bssidBytes[4], bssidBytes[5]);
                                return new WlanConnectionInfo { Ssid = ssid, Bssid = bssid, InterfaceGuid = copy };
                            }
                        }
                    } finally {
                        WlanFreeMemory(data);
                    }
                }
            }
        } finally {
            WlanCloseHandle(handle, IntPtr.Zero);
        }
        return null;
    }
}
"@
}

# 2. Safe command & utility helpers
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = ""
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $pushed = $false
    try {
        if ($WorkingDirectory) {
            Push-Location -LiteralPath $WorkingDirectory
            $pushed = $true
        }
        $lines = & $FilePath @Arguments 2>&1 | ForEach-Object { "$_" }
        $exitCode = $LASTEXITCODE
        return [PSCustomObject]@{
            ExitCode = $exitCode
            Lines    = @($lines)
            Output   = ($lines -join "`n")
        }
    } finally {
        if ($pushed) { Pop-Location }
        $ErrorActionPreference = $prevPref
    }
}

function Normalize-UserPath([string]$rawPath) {
    if ([string]::IsNullOrWhiteSpace($rawPath)) { return "" }
    return $rawPath.Trim().Trim('"').Trim("'")
}

function Open-FirmwareFileDialog([string]$title, [string]$filter) {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = $title
        $dlg.Filter = $filter
        $dlg.CheckFileExists = $true
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dlg.FileName
        }
    } catch {
        Write-Host "[WARN] File picker dialog unavailable in this session; please paste the path." -ForegroundColor DarkYellow
    }
    return ""
}

function Compress-GzipFile([string]$sourcePath, [string]$destPath) {
    $tmpPath = "$destPath.tmp"
    $raw = [IO.File]::ReadAllBytes($sourcePath)
    $fs = $null
    $gs = $null
    try {
        $fs = [IO.File]::Create($tmpPath)
        $gs = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionLevel]::Optimal)
        $gs.Write($raw, 0, $raw.Length)
    } finally {
        if ($gs) { $gs.Dispose() }
        if ($fs) { $fs.Dispose() }
    }
    Move-Item -LiteralPath $tmpPath -Destination $destPath -Force
}

function Find-PlatformIoCli {
    foreach ($cmd in @("pio", "platformio")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found) { return $found.Source }
    }
    $candidates = @()
    if ($env:PLATFORMIO_CORE_DIR) {
        $candidates += (Join-Path $env:PLATFORMIO_CORE_DIR "penv\Scripts\pio.exe")
    }
    if ($env:USERPROFILE) {
        $candidates += (Join-Path $env:USERPROFILE ".platformio\penv\Scripts\pio.exe")
    }
    foreach ($p in $candidates) {
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
    }
    return $null
}

function Get-WifiAdapters {
    $adapters = @()
    try {
        $all = Get-NetAdapter -ErrorAction Stop | Where-Object {
            ($_.NdisPhysicalMedium -eq 9) -or ($_.InterfaceDescription -match 'Wi-?Fi|Wireless|802\.11|WLAN')
        }
        foreach ($a in $all) {
            $adapters += [PSCustomObject]@{
                Name        = $a.Name
                Description = $a.InterfaceDescription
                Status      = $a.Status
                Guid        = ($a.InterfaceGuid -replace '[{}]', '')
            }
        }
    } catch {
        # Fallback silently if NetAdapter CIM cmdlet is unavailable
    }
    return $adapters
}

function Resolve-TargetFirmwarePath([string]$explicitPath, [string]$cachedPath) {
    if (-not [string]::IsNullOrWhiteSpace($explicitPath)) {
        $clean = Normalize-UserPath $explicitPath
        if (-not (Test-Path -LiteralPath $clean -PathType Leaf)) {
            throw "Target firmware file not found: $clean"
        }
        return (Resolve-Path -LiteralPath $clean).Path
    }

    $hasCache = Test-Path -LiteralPath $cachedPath -PathType Leaf
    Write-Host ""
    Write-Host "=== Target Receiver Firmware Selection ===" -ForegroundColor Cyan
    if ($hasCache) {
        $cLen = (Get-Item -LiteralPath $cachedPath).Length
        $cMd5 = (Get-FileHash -LiteralPath $cachedPath -Algorithm MD5).Hash.ToLower()
        Write-Host "Previously used target firmware is cached:" -ForegroundColor Gray
        Write-Host "  $cachedPath ($cLen B, MD5=$cMd5)" -ForegroundColor Gray
    }

    while ($true) {
        $prompt = if ($hasCache) {
            "Path to target ESP8285 .bin [Enter = reuse cached, 'B' = browse]"
        } else {
            "Path to target ESP8285 .bin [drag-and-drop path, or 'B' = browse]"
        }
        $answer = Read-Host $prompt
        if ([string]::IsNullOrWhiteSpace($answer)) {
            if ($hasCache) { return $cachedPath }
            Write-Host "A target .bin firmware path is required." -ForegroundColor Yellow
            continue
        }
        if ($answer.Trim().ToUpperInvariant() -eq "B") {
            $picked = Open-FirmwareFileDialog "Select target ESP8285 receiver firmware (.bin)" "ESP8266/ESP8285 Firmware (*.bin)|*.bin|All Files (*.*)|*.*"
            if ($picked -and (Test-Path -LiteralPath $picked -PathType Leaf)) {
                return (Resolve-Path -LiteralPath $picked).Path
            }
            continue
        }
        $clean = Normalize-UserPath $answer
        if (Test-Path -LiteralPath $clean -PathType Leaf) {
            return (Resolve-Path -LiteralPath $clean).Path
        }
        Write-Host "File not found: $clean" -ForegroundColor Red
    }
}

# 3. Preflight checks
if (-not (Get-Command "netsh.exe" -ErrorAction SilentlyContinue)) {
    throw "netsh.exe not found. Windows WLAN tools are required."
}
if (-not $ScanOnly -and -not (Get-Command "curl.exe" -ErrorAction SilentlyContinue)) {
    throw "curl.exe not found in PATH. Install curl or use Windows 10/11 built-in curl.exe."
}

if ([string]::IsNullOrWhiteSpace($WorkDir)) {
    $baseDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [IO.Path]::GetTempPath() }
    $WorkDir = Join-Path $baseDir "ota_bridge"
}
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

$bridgeGz  = Join-Path $WorkDir "ota_bridge.bin.gz"
$targetBin = Join-Path $WorkDir "target_rx.bin"
$logFile   = Join-Path $WorkDir "flashed_log.txt"
$bssidFile = Join-Path $WorkDir "flashed_bssids.txt"

# Optional Wi-Fi interface resolution (for multi-adapter setups)
$wifiAdapters = @(Get-WifiAdapters)
$selectedGuid = ""

if (-not [string]::IsNullOrWhiteSpace($Interface)) {
    $matched = $wifiAdapters | Where-Object { $_.Name -eq $Interface } | Select-Object -First 1
    if ($matched) {
        $selectedGuid = $matched.Guid
    } elseif ($wifiAdapters.Count -gt 0) {
        Write-Host "[WARN] Interface '$Interface' not found among detected Wi-Fi adapters. Passing to netsh as-is." -ForegroundColor DarkYellow
    }
} elseif ($wifiAdapters.Count -gt 1 -and [string]::IsNullOrWhiteSpace($TargetSource)) {
    Write-Host ""
    Write-Host "Multiple Wi-Fi adapters detected:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $wifiAdapters.Count; $i++) {
        $a = $wifiAdapters[$i]
        Write-Host ("  [{0}] {1} ({2}) - {3}" -f ($i + 1), $a.Name, $a.Description, $a.Status) -ForegroundColor Gray
    }
    $pick = Read-Host "Select Wi-Fi adapter number [Enter = Windows default]"
    if ($pick -match '^\d+$') {
        $idx = [int]$pick - 1
        if ($idx -ge 0 -and $idx -lt $wifiAdapters.Count) {
            $Interface = $wifiAdapters[$idx].Name
            $selectedGuid = $wifiAdapters[$idx].Guid
        }
    }
} elseif ($wifiAdapters.Count -eq 1) {
    $selectedGuid = $wifiAdapters[0].Guid
}

# 4. Prepare Stage 1 bridge firmware (unless -ScanOnly)
$gzLen = 0
$binLen = 0
$fmName = ""
$targetMd5 = ""

if (-not $ScanOnly) {
    $pioDir = if (Test-Path -LiteralPath (Join-Path $PSScriptRoot "platformio.ini")) {
        $PSScriptRoot
    } elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot "ota_bridge\platformio.ini")) {
        Join-Path $PSScriptRoot "ota_bridge"
    } else {
        $null
    }

    if (-not [string]::IsNullOrWhiteSpace($BridgeFirmware)) {
        $cleanBridge = Normalize-UserPath $BridgeFirmware
        if (-not (Test-Path -LiteralPath $cleanBridge -PathType Leaf)) {
            throw "Bridge firmware file not found: $cleanBridge"
        }
        $bBytes = [IO.File]::ReadAllBytes($cleanBridge)
        if ($bBytes.Length -lt 4) { throw "Bridge firmware file is too small: $cleanBridge" }
        if ($bBytes[0] -eq 0x1F -and $bBytes[1] -eq 0x8B) {
            if ((Resolve-Path -LiteralPath $cleanBridge).Path -ne (Resolve-Path -LiteralPath $bridgeGz -ErrorAction SilentlyContinue).Path) {
                Copy-Item -LiteralPath $cleanBridge -Destination $bridgeGz -Force
            }
        } elseif ($bBytes[0] -eq 0xE9) {
            if ($bBytes.Length -gt 360000) {
                throw "Uncompressed bridge firmware is too large ($($bBytes.Length) B > 360000 B)."
            }
            Write-Host "[PREP] Compressing $cleanBridge -> $bridgeGz" -ForegroundColor Cyan
            Compress-GzipFile $cleanBridge $bridgeGz
        } else {
            throw "Invalid bridge firmware header in $cleanBridge (expected raw 0xE9 .bin or gzip .bin.gz)."
        }
    } elseif ($pioDir) {
        $bridgeBin = Join-Path $pioDir ".pio\build\esp8285_ota_bridge\firmware.bin"
        $needBuild = -not (Test-Path -LiteralPath $bridgeBin -PathType Leaf)
        if (-not $needBuild) {
            $binTime = (Get-Item -LiteralPath $bridgeBin).LastWriteTimeUtc
            $watchFiles = @()
            $iniPath = Join-Path $pioDir "platformio.ini"
            if (Test-Path -LiteralPath $iniPath) { $watchFiles += (Get-Item -LiteralPath $iniPath) }
            foreach ($sub in @("src", "include")) {
                $subDir = Join-Path $pioDir $sub
                if (Test-Path -LiteralPath $subDir) {
                    $watchFiles += Get-ChildItem -LiteralPath $subDir -File -Recurse
                }
            }
            foreach ($wf in $watchFiles) {
                if ($wf.LastWriteTimeUtc -gt $binTime) {
                    $needBuild = $true
                    break
                }
            }
        }

        if ($needBuild) {
            $pio = Find-PlatformIoCli
            if (-not $pio) {
                throw "PlatformIO CLI ('pio') not found in PATH or standard install locations. Install PlatformIO or pass -BridgeFirmware."
            }
            Write-Host "[PREP] Building ota_bridge via PlatformIO ($pio)..." -ForegroundColor Cyan
            $buildRes = Invoke-Native -FilePath $pio -Arguments @("run") -WorkingDirectory $pioDir
            if ($buildRes.Output) { Write-Host $buildRes.Output }
            if ($buildRes.ExitCode -ne 0) {
                throw "PlatformIO build failed (exit $($buildRes.ExitCode))."
            }
        }

        if (-not (Test-Path -LiteralPath $bridgeBin -PathType Leaf)) {
            throw "Expected built firmware not found at $bridgeBin"
        }

        $rawBridgeLen = (Get-Item -LiteralPath $bridgeBin).Length
        if ($rawBridgeLen -gt 360000) {
            throw "Uncompressed bridge firmware is too large ($rawBridgeLen B > 360000 B) for ESP8285 1 MB OTA headroom."
        }

        $needGz = (-not (Test-Path -LiteralPath $bridgeGz -PathType Leaf)) -or
                  ((Get-Item -LiteralPath $bridgeBin).LastWriteTimeUtc -gt (Get-Item -LiteralPath $bridgeGz).LastWriteTimeUtc)
        if ($needGz) {
            Write-Host "[PREP] Compressing bridge firmware ($rawBridgeLen B) -> $bridgeGz" -ForegroundColor Cyan
            Compress-GzipFile $bridgeBin $bridgeGz
        }
    } elseif (-not (Test-Path -LiteralPath $bridgeGz -PathType Leaf)) {
        throw "Bridge firmware not found. Run from the ota_bridge project folder or pass -BridgeFirmware."
    }

    # 5. Resolve & validate Stage 2 target firmware
    $interactiveMode = [string]::IsNullOrWhiteSpace($TargetSource)
    $foundTarget = Resolve-TargetFirmwarePath $TargetSource $targetBin

    if ($interactiveMode) {
        $pwPrompt = Read-Host "Stage 1 Wi-Fi password [Enter = '$SourcePassword']"
        if (-not [string]::IsNullOrEmpty($pwPrompt)) {
            $SourcePassword = $pwPrompt
        }
    }

    $existingTargetPath = if (Test-Path -LiteralPath $targetBin -PathType Leaf) {
        (Resolve-Path -LiteralPath $targetBin).Path
    } else {
        ""
    }
    if ($foundTarget -ne $existingTargetPath) {
        Copy-Item -LiteralPath $foundTarget -Destination $targetBin -Force
    }

    $gzLen  = (Get-Item -LiteralPath $bridgeGz).Length
    $binLen = (Get-Item -LiteralPath $targetBin).Length
    if ($gzLen -gt 280000) { throw "ota_bridge.bin.gz is too large ($gzLen bytes > 280000 bytes)!" }
    if ($binLen -gt 700000) { throw "target_rx.bin is too large for ESP8285 OTA ($binLen bytes > 700000 bytes)!" }

    $targetBytes = [IO.File]::ReadAllBytes($targetBin)
    if ($targetBytes.Length -lt 4) {
        throw "target_rx.bin is too small ($($targetBytes.Length) bytes) to be a valid ESP8266/ESP8285 image."
    }
    if ($targetBytes[0] -ne 0xE9) {
        throw ("target_rx.bin has invalid ESP8266 magic byte: 0x{0:X2} (expected 0xE9). Pass a raw .bin, not a .gz." -f $targetBytes[0])
    }

    $flashModeNames = @{ 0 = "QIO"; 1 = "QOUT"; 2 = "DIO"; 3 = "DOUT" }
    $fmByte = [int]$targetBytes[2]
    $fmName = if ($flashModeNames.ContainsKey($fmByte)) { $flashModeNames[$fmByte] } else { "UNKNOWN" }
    $targetMd5 = (Get-FileHash -LiteralPath $targetBin -Algorithm MD5).Hash.ToLower()

    if ($fmByte -ne 3) {
        $msg = ("target_rx.bin flash mode is 0x{0:X2} ({1}), not DOUT (0x03). Flashing a non-DOUT image onto an ESP8285 can brick it." -f $fmByte, $fmName)
        if (-not $ForceNonDout) {
            throw "$msg Recompile for DOUT, or re-run with -ForceNonDout if you are sure your hardware requires $fmName."
        }
        Write-Host "[WARN] $msg Proceeding due to -ForceNonDout." -ForegroundColor Red
    }
}

# Load already-flashed BSSIDs
$doneBssids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
if (-not $AllowReflash -and (Test-Path -LiteralPath $bssidFile -PathType Leaf)) {
    Get-Content -LiteralPath $bssidFile | ForEach-Object {
        $v = $_.Trim()
        if ($v) { [void]$doneBssids.Add($v) }
    }
}

$stage1ByBssid = @{}
$failTracker   = @{}

function Test-BssidEligible([string]$bssid) {
    if (-not $AllowReflash -and $doneBssids.Contains($bssid)) {
        return $false
    }
    if ($failTracker.ContainsKey($bssid)) {
        $entry = $failTracker[$bssid]
        if ($entry.CooldownUntil -gt [DateTime]::UtcNow) {
            return $false
        }
    }
    return $true
}

function Register-BssidFailure([string]$bssid, [string]$reason) {
    if (-not $failTracker.ContainsKey($bssid)) {
        $failTracker[$bssid] = @{ Count = 0; CooldownUntil = [DateTime]::MinValue }
    }
    $entry = $failTracker[$bssid]
    $entry.Count++
    if ($entry.Count -ge $MaxRetries) {
        $entry.CooldownUntil = [DateTime]::UtcNow.AddSeconds($FailureCooldownSec)
        $entry.Count = 0
        Write-Host "[COOLDOWN] $bssid failed $MaxRetries times ($reason) -> skipping for ${FailureCooldownSec}s so other receivers can proceed." -ForegroundColor DarkYellow
    }
}

function Clear-BssidFailure([string]$bssid) {
    if ($failTracker.ContainsKey($bssid)) {
        $failTracker.Remove($bssid)
    }
}

# 6. Wi-Fi & HTTP helpers
function Ensure-WlanProfile([string]$ssid, [string]$pass) {
    $xmlPath = Join-Path $WorkDir ("tmp_profile_{0}.xml" -f $PID)
    $eSsid = [Security.SecurityElement]::Escape($ssid)
    $ePass = [Security.SecurityElement]::Escape($pass)

    if ([string]::IsNullOrEmpty($pass)) {
        $sec = "<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>"
    } else {
        $sec = "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>$ePass</keyMaterial></sharedKey>"
    }

    $xml = @"
<?xml version="1.0" encoding="UTF-8"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>$eSsid</name>
  <SSIDConfig><SSID><name>$eSsid</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM><security>$sec</security></MSM>
</WLANProfile>
"@
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    try {
        [IO.File]::WriteAllText($xmlPath, $xml, $utf8NoBom)
        $args = @("wlan", "add", "profile", "filename=$xmlPath", "user=current")
        if ($Interface) { $args += "interface=$Interface" }
        $res = Invoke-Native -FilePath "netsh.exe" -Arguments $args
        if ($res.ExitCode -ne 0) {
            Write-Host "[WIFI] Failed to add profile for '$ssid': $($res.Output.Trim())" -ForegroundColor Red
            return $false
        }
        return $true
    } finally {
        if (Test-Path -LiteralPath $xmlPath) {
            Remove-Item -LiteralPath $xmlPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Disconnect-Wlan {
    $args = @("wlan", "disconnect")
    if ($Interface) { $args += "interface=$Interface" }
    [void](Invoke-Native -FilePath "netsh.exe" -Arguments $args)
}

function Remove-WlanProfile([string]$ssid) {
    $args = @("wlan", "delete", "profile", "name=$ssid")
    if ($Interface) { $args += "interface=$Interface" }
    [void](Invoke-Native -FilePath "netsh.exe" -Arguments $args)
}

function Test-Port80([string]$ip) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($ip, 80, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(600, $false) -and $c.Connected) {
            $c.EndConnect($ar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $c.Close()
    }
}

function Connect-Ssid([string]$ssid, [string]$pass, [string]$ip, [int]$timeoutSec = 20) {
    if (-not (Ensure-WlanProfile $ssid $pass)) {
        return [PSCustomObject]@{ Connected = $false; ActualBssid = "" }
    }

    $args = @("wlan", "connect", "name=$ssid", "ssid=$ssid")
    if ($Interface) { $args += "interface=$Interface" }
    $connRes = Invoke-Native -FilePath "netsh.exe" -Arguments $args
    if ($connRes.ExitCode -ne 0) {
        Write-Host "[WIFI] netsh connect failed for '$ssid': $($connRes.Output.Trim())" -ForegroundColor Red
        return [PSCustomObject]@{ Connected = $false; ActualBssid = "" }
    }

    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        $cur = $null
        try { $cur = [WlanApiHelper]::GetCurrentConnection($selectedGuid) } catch {}

        $ssidMatched = ($null -ne $cur) -and ($cur.Ssid -eq $ssid)
        if ($ssidMatched -and (Test-Port80 $ip)) {
            return [PSCustomObject]@{ Connected = $true; ActualBssid = $cur.Bssid }
        }
        Start-Sleep -Milliseconds 350
    }
    return [PSCustomObject]@{ Connected = $false; ActualBssid = "" }
}

function Get-VisibleNetworks {
    try { [WlanApiHelper]::TriggerScan($selectedGuid) } catch {}
    Start-Sleep -Milliseconds 1500

    $secMap = $null
    try { $secMap = [WlanApiHelper]::GetSsidSecurityMap($selectedGuid) } catch {}

    $args = @("wlan", "show", "networks", "mode=bssid")
    if ($Interface) { $args += "interface=$Interface" }
    $res = Invoke-Native -FilePath "netsh.exe" -Arguments $args
    if ($res.ExitCode -ne 0) { return @() }

    $nets = @()
    $curSsid = $null
    $curOpen = $false
    $curBssid = $null
    $curSignal = 0

    $openRegex = ':\s*(Open|Відкрита|Открытая|Offen|Otwarte|Ouvert|Abierta|Aperta|Openbaar|Öppen|Åben|Åpen|Avoin)\s*$'

    foreach ($line in $res.Lines) {
        if ($line -match '^\s*SSID\s+\d+\s*:\s*(.*)$') {
            if ($curSsid -and $curBssid) {
                $isOpenFinal = if ($secMap -and $secMap.ContainsKey($curSsid)) { -not $secMap[$curSsid] } else { $curOpen }
                $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $isOpenFinal; Signal = $curSignal }
            }
            $curSsid = $Matches[1].Trim()
            $curOpen = $false
            $curBssid = $null
            $curSignal = 0
        } elseif ($line -match $openRegex) {
            $curOpen = $true
        } elseif ($line -match '^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})') {
            if ($curSsid -and $curBssid) {
                $isOpenFinal = if ($secMap -and $secMap.ContainsKey($curSsid)) { -not $secMap[$curSsid] } else { $curOpen }
                $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $isOpenFinal; Signal = $curSignal }
            }
            $curBssid = $Matches[1].ToLower()
            $curSignal = 0
        } elseif ($line -match ':\s*(\d+)%\s*$') {
            $curSignal = [int]$Matches[1]
        }
    }
    if ($curSsid -and $curBssid) {
        $isOpenFinal = if ($secMap -and $secMap.ContainsKey($curSsid)) { -not $secMap[$curSsid] } else { $curOpen }
        $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $isOpenFinal; Signal = $curSignal }
    }

    return @($nets | Where-Object { $_.SSID } | Sort-Object Signal -Descending)
}

function Parse-CurlResponse([string]$raw) {
    $httpCode = 0
    $body = $raw
    if ($raw -match '(?s)^(.*?)\r?\nHTTP:(\d{3})\s*$') {
        $body = $Matches[1].Trim()
        $httpCode = [int]$Matches[2]
    }
    return [PSCustomObject]@{
        HttpCode = $httpCode
        Body     = $body
    }
}

# 7. Conveyor loop
$doneCount = 0

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  ESP8285 Wi-Fi OTA Conveyor (Ctrl+C to stop)" -ForegroundColor Cyan
Write-Host "  WorkDir  : $WorkDir" -ForegroundColor Gray
if ($Interface) {
    Write-Host "  Adapter  : $Interface" -ForegroundColor Gray
}
if ($ScanOnly) {
    Write-Host "  Mode     : SCAN ONLY (no connections or flashing)" -ForegroundColor Yellow
} else {
    Write-Host "  Bridge   : $bridgeGz ($gzLen B)" -ForegroundColor Gray
    Write-Host "  Target   : $targetBin ($binLen B, mode=$fmName)" -ForegroundColor Gray
    Write-Host "  MD5      : $targetMd5" -ForegroundColor Gray
    Write-Host "  Pattern  : $SourcePattern" -ForegroundColor Gray
    Write-Host "  Skip DB  : $($doneBssids.Count) already flashed BSSIDs" -ForegroundColor Gray
}
Write-Host "==========================================================" -ForegroundColor Cyan

while ($true) {
    $nets = @(Get-VisibleNetworks)

    if ($ScanOnly) {
        $matches = @($nets | Where-Object {
            ($_.SSID -match "^$([regex]::Escape($BridgePrefix))") -or
            (($_.SSID -match $SourcePattern) -and ([string]::IsNullOrEmpty($IgnorePattern) -or ($_.SSID -notmatch $IgnorePattern)))
        })
        if ($matches.Count -gt 0) {
            Write-Host ""
            foreach ($m in $matches) {
                $stageTag = if ($m.SSID -match "^$([regex]::Escape($BridgePrefix))") { "STAGE2" } else { "STAGE1" }
                $skipTag  = if (-not $AllowReflash -and $doneBssids.Contains($m.BSSID)) { " [SKIPPED]" } else { "" }
                Write-Host ("[{0}] SSID='{1}' BSSID={2} Signal={3}% Open={4}{5}" -f $stageTag, $m.SSID, $m.BSSID, $m.Signal, $m.IsOpen, $skipTag) -ForegroundColor Cyan
            }
        } else {
            Write-Host -NoNewline "."
        }
        Start-Sleep -Seconds 2
        continue
    }

    # STAGE 2 (priority): RX_OTA_BRIDGE* -> Final target firmware
    $bridgeNet = $nets | Where-Object {
        ($_.SSID -match "^$([regex]::Escape($BridgePrefix))") -and
        (Test-BssidEligible $_.BSSID)
    } | Select-Object -First 1

    if ($bridgeNet) {
        $bSsid  = $bridgeNet.SSID
        $bBssid = $bridgeNet.BSSID
        Write-Host "`n[STAGE 2] Found '$bSsid' ($bBssid, $($bridgeNet.Signal)%) -> connecting..." -ForegroundColor Yellow

        $uploadSucceeded = $false
        $chipId = "unknown"

        try {
            $conn = Connect-Ssid $bSsid "" $Stage2Ip 20
            if (-not $conn.Connected) {
                Write-Host "[STAGE 2] Cannot reach ${Stage2Ip}:80 on '$bSsid' (move receiver closer), retrying..." -ForegroundColor Red
                Register-BssidFailure $bBssid "connect timeout"
                continue
            }
            if ($conn.ActualBssid) { $bBssid = $conn.ActualBssid }

            # Pre-check bridge /info (chipId + free OTA space)
            $infoCall = Invoke-Native -FilePath "curl.exe" -Arguments @(
                "-sS", "--connect-timeout", "5", "--max-time", "8", "http://${Stage2Ip}/info"
            )
            if ($infoCall.ExitCode -ne 0) {
                Write-Host "[STAGE 2] /info request failed: $($infoCall.Output.Trim())" -ForegroundColor Red
                Register-BssidFailure $bBssid "/info failed"
                continue
            }

            try {
                $info = $infoCall.Output | ConvertFrom-Json
            } catch {
                Write-Host "[STAGE 2] /info returned invalid JSON: $($infoCall.Output.Trim())" -ForegroundColor Red
                Register-BssidFailure $bBssid "invalid /info JSON"
                continue
            }

            $chipId = if ($info.chipId) { "$($info.chipId)" } else { "unknown" }
            $availSpace = if ($null -ne $info.maxOtaSpace) { [int]$info.maxOtaSpace } else { [int]$info.freeSketchSpace }
            Write-Host "[STAGE 2] Bridge ChipID=$chipId | AvailableOTA=$availSpace B | Need=$binLen B" -ForegroundColor Gray

            if ($availSpace -lt $binLen) {
                Write-Host "[STAGE 2] ABORT: Not enough free OTA space on ESP8285 ($availSpace B < $binLen B)!" -ForegroundColor Red
                Register-BssidFailure $bBssid "insufficient OTA space"
                continue
            }

            Write-Host "[STAGE 2] Uploading target_rx.bin ($binLen B, MD5=$targetMd5)..." -ForegroundColor Yellow
            $curlArgs = @(
                "-sS", "-w", "`nHTTP:%{http_code}",
                "--connect-timeout", "10", "--max-time", "60",
                "-H", "Expect:",
                "-H", "X-FileSize: $binLen",
                "-H", "X-MD5: $targetMd5"
            )
            if ($ForceNonDout) {
                $curlArgs += @("-H", "X-Allow-Non-Dout: 1")
            }
            $curlArgs += @("-F", "firmware=@target_rx.bin", "http://${Stage2Ip}/update")

            $upCall = Invoke-Native -FilePath "curl.exe" -Arguments $curlArgs -WorkingDirectory $WorkDir
            Write-Host $upCall.Output.Trim()

            $parsed = Parse-CurlResponse $upCall.Output
            if ($upCall.ExitCode -eq 0 -and $parsed.HttpCode -eq 200 -and $parsed.Body -match "^OK$") {
                $uploadSucceeded = $true
            } else {
                Write-Host "[STAGE 2] Upload/MD5 failed (curl=$($upCall.ExitCode), HTTP=$($parsed.HttpCode)) — bridge stays alive." -ForegroundColor Red
                Register-BssidFailure $bBssid "stage2 upload failed"
                try { [console]::Beep(400, 400) } catch {}
            }
        } finally {
            Disconnect-Wlan
            Remove-WlanProfile $bSsid
        }

        if ($uploadSucceeded) {
            $kbSize = [math]::Round($binLen / 1024)
            Write-Host "`n[WAIT] DO NOT UNPLUG POWER! eboot is writing ~${kbSize} KB to flash..." -ForegroundColor Red -BackgroundColor Black
            for ($sec = $EbootWaitSec; $sec -gt 0; $sec--) {
                Write-Host -NoNewline "`r[WAIT] Flash copy in progress... ${sec}s remaining (KEEP POWER ON!)   " -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
            Write-Host ""

            # Verify bridge AP disappeared (confirms reboot out of bridge firmware)
            $postNets = @(Get-VisibleNetworks)
            $stillBridge = $postNets | Where-Object { $_.SSID -eq $bSsid -and $_.BSSID -eq $bBssid } | Select-Object -First 1
            if ($stillBridge) {
                Write-Host "[WARN] Bridge AP '$bSsid' ($bBssid) is still broadcasting after eboot wait! Not marking as flashed." -ForegroundColor Red
                Register-BssidFailure $bBssid "bridge still present after flash"
                try { [console]::Beep(400, 500) } catch {}
                Start-Sleep -Seconds 2
                continue
            }

            $doneCount++
            Clear-BssidFailure $bBssid
            $srcName = if ($stage1ByBssid.ContainsKey($bBssid)) { $stage1ByBssid[$bBssid] } else { "direct_bridge" }
            $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            "$stamp | #$doneCount | OK | bssid=$bBssid | chip=$chipId | src=$srcName | size=$binLen | md5=$targetMd5" | Add-Content -LiteralPath $logFile

            if (-not $AllowReflash) {
                [void]$doneBssids.Add($bBssid)
                $bBssid | Add-Content -LiteralPath $bssidFile
            }

            Write-Host "[DONE #$doneCount] FLASHED & VERIFIED ($bBssid / $chipId)! Safe to unplug this receiver." -ForegroundColor Green
            try { [console]::Beep(1000, 180); [console]::Beep(1500, 320) } catch {}
            Start-Sleep -Seconds 2
        } else {
            Start-Sleep -Seconds 2
        }
        continue
    }

    # STAGE 1: Stock ExpressLRS / MILELRS -> ota_bridge.bin.gz
    $srcNet = $nets | Where-Object {
        ($_.SSID -match $SourcePattern) -and
        ([string]::IsNullOrEmpty($IgnorePattern) -or ($_.SSID -notmatch $IgnorePattern)) -and
        (Test-BssidEligible $_.BSSID)
    } | Select-Object -First 1

    if ($srcNet) {
        $sSsid  = $srcNet.SSID
        $sBssid = $srcNet.BSSID
        $pass   = if ($srcNet.IsOpen) { "" } else { $SourcePassword }

        Write-Host "`n[STAGE 1] Found '$sSsid' ($sBssid, $($srcNet.Signal)%, open=$($srcNet.IsOpen)) -> connecting..." -ForegroundColor Cyan
        $stage1Ok = $false

        try {
            $conn = Connect-Ssid $sSsid $pass $Stage1Ip 20
            if (-not $conn.Connected) {
                Write-Host "[STAGE 1] Cannot reach ${Stage1Ip}:80 on '$sSsid', retrying..." -ForegroundColor Red
                Register-BssidFailure $sBssid "stage1 connect timeout"
                continue
            }
            if ($conn.ActualBssid) {
                $sBssid = $conn.ActualBssid
                if (-not (Test-BssidEligible $sBssid)) {
                    Write-Host "[STAGE 1] Connected BSSID $sBssid is already flashed or on cooldown, skipping..." -ForegroundColor DarkYellow
                    continue
                }
            }
            $stage1ByBssid[$sBssid] = $sSsid

            Write-Host "[STAGE 1] Uploading ota_bridge.bin.gz ($gzLen B) to $sBssid..." -ForegroundColor Cyan
            $upCall = Invoke-Native -FilePath "curl.exe" -Arguments @(
                "-sS", "-w", "`nHTTP:%{http_code}",
                "--connect-timeout", "10", "--max-time", "60",
                "-H", "Expect:",
                "-H", "X-FileSize: $gzLen",
                "-F", "upload=@ota_bridge.bin.gz",
                "http://${Stage1Ip}/update"
            ) -WorkingDirectory $WorkDir
            Write-Host $upCall.Output.Trim()

            $parsed = Parse-CurlResponse $upCall.Output
            $jsonStatus = ""
            try {
                $j = $parsed.Body | ConvertFrom-Json -ErrorAction Stop
                if ($j.status) { $jsonStatus = "$($j.status)".ToLower() }
            } catch {}

            $isMismatch = ($jsonStatus -eq "mismatch") -or ($parsed.Body -match "mismatch")
            $isError    = ($jsonStatus -eq "error") -or ($jsonStatus -eq "fail")

            if ($upCall.ExitCode -eq 0 -and $parsed.HttpCode -eq 200 -and $isMismatch) {
                Write-Host "[STAGE 1] Target mismatch -> confirming /forceupdate..." -ForegroundColor Yellow
                $forceCall = Invoke-Native -FilePath "curl.exe" -Arguments @(
                    "-sS", "-w", "`nHTTP:%{http_code}",
                    "--connect-timeout", "10", "--max-time", "25",
                    "-H", "Expect:",
                    "-d", "action=confirm",
                    "http://${Stage1Ip}/forceupdate"
                )
                Write-Host $forceCall.Output.Trim()
                $forceParsed = Parse-CurlResponse $forceCall.Output
                $stage1Ok = ($forceCall.ExitCode -eq 0 -and $forceParsed.HttpCode -eq 200)
            } elseif ($upCall.ExitCode -eq 0 -and $parsed.HttpCode -eq 200 -and (-not $isError)) {
                $stage1Ok = $true
            }
        } finally {
            Disconnect-Wlan
            Remove-WlanProfile $sSsid
        }

        if ($stage1Ok) {
            Clear-BssidFailure $sBssid
            Write-Host "[STAGE 1] OK! Waiting ${Stage1WaitSec}s for eboot -> ${BridgePrefix}_XXXXXX (KEEP POWER ON)..." -ForegroundColor Cyan
            Start-Sleep -Seconds $Stage1WaitSec
        } else {
            Write-Host "[STAGE 1] Failed for $sBssid, retrying..." -ForegroundColor Red
            Register-BssidFailure $sBssid "stage1 upload failed"
            try { [console]::Beep(400, 350) } catch {}
            Start-Sleep -Seconds 2
        }
        continue
    }

    Write-Host -NoNewline "."
    Start-Sleep -Seconds 1
}
