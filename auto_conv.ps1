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

function Open-FirmwareFileDialog([string]$title, [string]$filter, [string]$initialDir = "") {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = $title
        $dlg.Filter = $filter
        $dlg.CheckFileExists = $true
        if ($initialDir -and (Test-Path -LiteralPath $initialDir -PathType Container)) {
            $dlg.InitialDirectory = $initialDir
        }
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

function Load-ChipCatalog([string]$projectRoot) {
    $catalogPath = Join-Path $projectRoot "chips.json"
    if (Test-Path -LiteralPath $catalogPath -PathType Leaf) {
        return (Get-Content -LiteralPath $catalogPath -Raw | ConvertFrom-Json)
    }
    return [PSCustomObject]@{
        defaultChip = "esp8285"
        chips       = [PSCustomObject]@{
            esp8285 = [PSCustomObject]@{
                label             = "ESP8285 (1 MB internal DOUT flash)"
                pioEnv            = "esp8285"
                requireDout       = $true
                stage1Format      = "gz"
                maxBridgeRawBytes = 360000
                maxBridgeGzBytes  = 280000
                maxTargetBytes    = 700000
                stage1WaitSec     = 9
                ebootWaitSec      = 18
                sourcePattern     = "^(ExpressLRS|MILELRS)"
                stage1Ip          = "10.0.0.1"
                stage2Ip          = "192.168.4.1"
            }
        }
    }
}

function Get-FlashModeName([byte]$fmByte) {
    switch ([int]$fmByte) {
        0 { return "QIO" }
        1 { return "QOUT" }
        2 { return "DIO" }
        3 { return "DOUT" }
        default { return "UNKNOWN" }
    }
}

function Select-ChipProfile($catalog, [string]$explicitChip, [string]$firmwareRoot, [bool]$interactive) {
    $chipNames = @($catalog.chips.PSObject.Properties | ForEach-Object { $_.Name })
    if ($chipNames.Count -eq 0) { throw "No chip profiles defined in chips.json." }

    if (-not [string]::IsNullOrWhiteSpace($explicitChip)) {
        $match = $chipNames | Where-Object { $_ -ieq $explicitChip.Trim() } | Select-Object -First 1
        if (-not $match) {
            throw "Unknown chip '$explicitChip'. Available chips: $($chipNames -join ', ')"
        }
        return $match
    }

    $defaultChip = if ($catalog.defaultChip -and ($chipNames -contains $catalog.defaultChip)) {
        $catalog.defaultChip
    } else {
        $chipNames[0]
    }

    if (-not $interactive -or $chipNames.Count -eq 1) {
        return $defaultChip
    }

    Write-Host ""
    Write-Host "=== Target Chip / Board Selection ===" -ForegroundColor Cyan
    for ($i = 0; $i -lt $chipNames.Count; $i++) {
        $name = $chipNames[$i]
        $cfg = $catalog.chips.$name
        $tDir = Join-Path (Join-Path $firmwareRoot $name) "targets"
        $bDir = Join-Path (Join-Path $firmwareRoot $name) "bridge"
        $tCount = if (Test-Path -LiteralPath $tDir) { @(Get-ChildItem -LiteralPath $tDir -Filter "*.bin" -File).Count } else { 0 }
        $hasBridge = (Test-Path -LiteralPath (Join-Path $bDir "ota_bridge.bin")) -or (Test-Path -LiteralPath (Join-Path $bDir "ota_bridge.bin.gz"))
        $defMark = if ($name -eq $defaultChip) { " (default)" } else { "" }
        $statusStr = "bridge={0}, targets={1}" -f ($(if ($hasBridge) { "ready" } else { "build" }), $tCount)
        Write-Host ("  [{0}] {1,-8} - {2}{3} [{4}]" -f ($i + 1), $name, $cfg.label, $defMark, $statusStr) -ForegroundColor Gray
    }

    while ($true) {
        $pick = Read-Host "Select chip number or name [Enter = '$defaultChip']"
        if ([string]::IsNullOrWhiteSpace($pick)) {
            return $defaultChip
        }
        if ($pick -match '^\d+$') {
            $idx = [int]$pick - 1
            if ($idx -ge 0 -and $idx -lt $chipNames.Count) {
                return $chipNames[$idx]
            }
        }
        $byName = $chipNames | Where-Object { $_ -ieq $pick.Trim() } | Select-Object -First 1
        if ($byName) { return $byName }
        Write-Host "Invalid selection. Enter a number 1-$($chipNames.Count) or chip name." -ForegroundColor Yellow
    }
}

function Resolve-TargetFirmwarePath([string]$explicitPath, [string]$targetsDir, [string]$chipName) {
    if (-not [string]::IsNullOrWhiteSpace($explicitPath)) {
        $clean = Normalize-UserPath $explicitPath
        if (-not (Test-Path -LiteralPath $clean -PathType Leaf)) {
            throw "Target firmware file not found: $clean"
        }
        return (Resolve-Path -LiteralPath $clean).Path
    }

    $localBins = @()
    if (Test-Path -LiteralPath $targetsDir -PathType Container) {
        $localBins = @(Get-ChildItem -LiteralPath $targetsDir -Filter "*.bin" -File | Sort-Object LastWriteTimeUtc -Descending)
    }

    Write-Host ""
    Write-Host "=== Target Firmware Selection ($chipName) ===" -ForegroundColor Cyan
    Write-Host "Drop .bin files in: $targetsDir" -ForegroundColor DarkGray

    if ($localBins.Count -gt 0) {
        for ($i = 0; $i -lt $localBins.Count; $i++) {
            $f = $localBins[$i]
            $hdr = [byte[]](Get-Content -LiteralPath $f.FullName -Encoding Byte -TotalCount 4 -ErrorAction SilentlyContinue)
            $modeInfo = if ($hdr.Length -ge 3 -and $hdr[0] -eq 0xE9) { Get-FlashModeName $hdr[2] } else { "non-0xE9" }
            $kb = [math]::Round($f.Length / 1024, 1)
            Write-Host ("  [{0}] {1} ({2} KB, {3})" -f ($i + 1), $f.Name, $kb, $modeInfo) -ForegroundColor Gray
        }
    } else {
        Write-Host "  (No .bin files found in $targetsDir yet)" -ForegroundColor DarkYellow
    }

    while ($true) {
        $prompt = if ($localBins.Count -eq 1) {
            "Select [1] (Enter = '$($localBins[0].Name)'), paste a .bin path, or 'B' to browse"
        } elseif ($localBins.Count -gt 1) {
            "Select [1-$($localBins.Count)], paste a .bin path, or 'B' to browse"
        } else {
            "Paste/drag-and-drop target .bin path, or type 'B' to browse"
        }

        $answer = Read-Host $prompt
        if ([string]::IsNullOrWhiteSpace($answer)) {
            if ($localBins.Count -eq 1) { return $localBins[0].FullName }
            Write-Host "Please select a firmware number, paste a path, or type 'B'." -ForegroundColor Yellow
            continue
        }
        if ($answer.Trim().ToUpperInvariant() -eq "B") {
            $picked = Open-FirmwareFileDialog "Select target $chipName firmware (.bin)" "Firmware Binary (*.bin)|*.bin|All Files (*.*)|*.*" $targetsDir
            if ($picked -and (Test-Path -LiteralPath $picked -PathType Leaf)) {
                return (Resolve-Path -LiteralPath $picked).Path
            }
            continue
        }
        if ($answer -match '^\d+$' -and $localBins.Count -gt 0) {
            $idx = [int]$answer - 1
            if ($idx -ge 0 -and $idx -lt $localBins.Count) {
                return $localBins[$idx].FullName
            }
        }
        $clean = Normalize-UserPath $answer
        if (Test-Path -LiteralPath $clean -PathType Leaf) {
            return (Resolve-Path -LiteralPath $clean).Path
        }
        Write-Host "File not found: $clean" -ForegroundColor Red
    }
}

# 3. Preflight checks & project paths
if (-not (Get-Command "netsh.exe" -ErrorAction SilentlyContinue)) {
    throw "netsh.exe not found. Windows WLAN tools are required."
}
if (-not $ScanOnly -and -not (Get-Command "curl.exe" -ErrorAction SilentlyContinue)) {
    throw "curl.exe not found in PATH. Install curl or use Windows 10/11 built-in curl.exe."
}

$projectRoot = if (Test-Path -LiteralPath (Join-Path $PSScriptRoot "platformio.ini")) {
    $PSScriptRoot
} elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot "ota_bridge\platformio.ini")) {
    Join-Path $PSScriptRoot "ota_bridge"
} else {
    $PSScriptRoot
}

$hasPioProject = Test-Path -LiteralPath (Join-Path $projectRoot "platformio.ini") -PathType Leaf
$firmwareRoot  = Join-Path $projectRoot "firmware"
$catalog       = Load-ChipCatalog $projectRoot

$interactiveMode = (-not $ScanOnly) -and [string]::IsNullOrWhiteSpace($TargetSource)
$Chip            = Select-ChipProfile $catalog $Chip $firmwareRoot $interactiveMode
$chipCfg         = $catalog.chips.$Chip

# Apply chip profile defaults unless explicitly overridden by CLI parameters
if (-not $PSBoundParameters.ContainsKey("SourcePattern") -or [string]::IsNullOrWhiteSpace($SourcePattern)) {
    $SourcePattern = [string]$chipCfg.sourcePattern
}
if (-not $PSBoundParameters.ContainsKey("Stage1Ip") -or [string]::IsNullOrWhiteSpace($Stage1Ip)) {
    $Stage1Ip = [string]$chipCfg.stage1Ip
}
if (-not $PSBoundParameters.ContainsKey("Stage2Ip") -or [string]::IsNullOrWhiteSpace($Stage2Ip)) {
    $Stage2Ip = [string]$chipCfg.stage2Ip
}
if (-not $PSBoundParameters.ContainsKey("VerifyIp") -or [string]::IsNullOrWhiteSpace($VerifyIp)) {
    $VerifyIp = $Stage1Ip
}
if (-not $PSBoundParameters.ContainsKey("Stage1WaitSec") -or $Stage1WaitSec -le 0) {
    $Stage1WaitSec = [int]$chipCfg.stage1WaitSec
}
if (-not $PSBoundParameters.ContainsKey("EbootWaitSec") -or $EbootWaitSec -le 0) {
    $EbootWaitSec = [int]$chipCfg.ebootWaitSec
}

$chipFirmwareDir = Join-Path $firmwareRoot $Chip
$bridgeDir       = Join-Path $chipFirmwareDir "bridge"
$targetsDir      = Join-Path $chipFirmwareDir "targets"
if ([string]::IsNullOrWhiteSpace($LogsDir)) {
    $LogsDir = Join-Path (Join-Path $projectRoot "logs") $Chip
}

New-Item -ItemType Directory -Path $bridgeDir -Force | Out-Null
New-Item -ItemType Directory -Path $targetsDir -Force | Out-Null
New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null

$bridgeBinLocal = Join-Path $bridgeDir "ota_bridge.bin"
$bridgeGzLocal  = Join-Path $bridgeDir "ota_bridge.bin.gz"
$logFile        = Join-Path $LogsDir "flashed_log.txt"
$bssidFile      = Join-Path $LogsDir "flashed_bssids.txt"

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
} elseif ($wifiAdapters.Count -gt 1 -and $interactiveMode) {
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

# 4. Prepare Stage 1 bridge firmware (inside project firmware/<chip>/bridge/)
$stage1Format     = [string]$chipCfg.stage1Format
$stage1BridgePath = ""
$stage1BridgeName = ""
$stage1BridgeLen  = 0
$targetPath       = ""
$targetFileName   = ""
$binLen           = 0
$fmName           = ""
$targetMd5        = ""
$curlStageDir     = ""

if (-not $ScanOnly) {
    $pioEnv = [string]$chipCfg.pioEnv
    $curlStageDir = Join-Path ([IO.Path]::GetTempPath()) ("ota_bridge_stage_{0}" -f $PID)
    $stage1BridgeName = if ($stage1Format -eq "gz") { "ota_bridge.bin.gz" } else { "ota_bridge.bin" }

    if (-not [string]::IsNullOrWhiteSpace($BridgeFirmware)) {
        $cleanBridge = Normalize-UserPath $BridgeFirmware
        if (-not (Test-Path -LiteralPath $cleanBridge -PathType Leaf)) {
            throw "Bridge firmware file not found: $cleanBridge"
        }
        $cleanBridge = (Resolve-Path -LiteralPath $cleanBridge).Path
        $bBytes = [IO.File]::ReadAllBytes($cleanBridge)
        if ($bBytes.Length -lt 4) { throw "Bridge firmware file is too small: $cleanBridge" }

        $isGz = ($bBytes[0] -eq 0x1F -and $bBytes[1] -eq 0x8B)
        $isBin = ($bBytes[0] -eq 0xE9)
        if (-not $isGz -and -not $isBin) {
            throw "Invalid bridge firmware header in $cleanBridge (expected raw 0xE9 .bin or gzip .bin.gz)."
        }
        if ($stage1Format -eq "gz") {
            if ($isGz) {
                $stage1BridgePath = $cleanBridge
            } else {
                if ($bBytes.Length -gt [int]$chipCfg.maxBridgeRawBytes) {
                    throw "Uncompressed bridge firmware is too large ($($bBytes.Length) B > $($chipCfg.maxBridgeRawBytes) B)."
                }
                New-Item -ItemType Directory -Path $curlStageDir -Force | Out-Null
                $stage1BridgePath = Join-Path $curlStageDir $stage1BridgeName
                Write-Host "[PREP] Compressing $cleanBridge -> $stage1BridgePath" -ForegroundColor Cyan
                Compress-GzipFile $cleanBridge $stage1BridgePath
            }
        } else {
            if ($isGz) {
                throw "Chip '$Chip' expects an uncompressed .bin bridge image for Stage 1, not a .gz file."
            }
            $stage1BridgePath = $cleanBridge
        }
    } else {
        if ($hasPioProject) {
            $pioBuildBin = Join-Path $projectRoot ".pio\build\$pioEnv\firmware.bin"
            $expectedExport = if ($stage1Format -eq "gz") { $bridgeGzLocal } else { $bridgeBinLocal }

            $needBuild = (-not (Test-Path -LiteralPath $expectedExport -PathType Leaf))
            if (-not $needBuild) {
                $exportTime = (Get-Item -LiteralPath $expectedExport).LastWriteTimeUtc
                $watchFiles = @()
                foreach ($rel in @("platformio.ini", "chips.json", "scripts\export_firmware.py")) {
                    $p = Join-Path $projectRoot $rel
                    if (Test-Path -LiteralPath $p -PathType Leaf) { $watchFiles += (Get-Item -LiteralPath $p) }
                }
                foreach ($sub in @("src", "include")) {
                    $subDir = Join-Path $projectRoot $sub
                    if (Test-Path -LiteralPath $subDir -PathType Container) {
                        $watchFiles += Get-ChildItem -LiteralPath $subDir -File -Recurse
                    }
                }
                foreach ($wf in $watchFiles) {
                    if ($wf.LastWriteTimeUtc -gt $exportTime) {
                        $needBuild = $true
                        break
                    }
                }
            }

            if ($needBuild) {
                $pio = Find-PlatformIoCli
                if (-not $pio) {
                    if (Test-Path -LiteralPath $expectedExport -PathType Leaf) {
                        Write-Host "[WARN] PlatformIO CLI not found; reusing existing bridge binary at $expectedExport" -ForegroundColor DarkYellow
                    } else {
                        throw "PlatformIO CLI ('pio') not found and no prebuilt bridge found at $expectedExport. Install PlatformIO or pass -BridgeFirmware."
                    }
                } else {
                    Write-Host "[PREP] Building '$pioEnv' bridge firmware via PlatformIO..." -ForegroundColor Cyan
                    $buildRes = Invoke-Native -FilePath $pio -Arguments @("run", "-e", $pioEnv) -WorkingDirectory $projectRoot
                    if ($buildRes.Output) { Write-Host $buildRes.Output }
                    if ($buildRes.ExitCode -ne 0) {
                        throw "PlatformIO build failed for environment '$pioEnv' (exit $($buildRes.ExitCode))."
                    }
                }
            }

            # Fallback export if pio built firmware.bin without post-script
            if ((-not (Test-Path -LiteralPath $expectedExport -PathType Leaf)) -and (Test-Path -LiteralPath $pioBuildBin -PathType Leaf)) {
                Copy-Item -LiteralPath $pioBuildBin -Destination $bridgeBinLocal -Force
                Compress-GzipFile $bridgeBinLocal $bridgeGzLocal
            }
        }

        $stage1BridgePath = if ($stage1Format -eq "gz") { $bridgeGzLocal } else { $bridgeBinLocal }

        if (Test-Path -LiteralPath $bridgeBinLocal -PathType Leaf) {
            $rawBridgeLen = (Get-Item -LiteralPath $bridgeBinLocal).Length
            if ($rawBridgeLen -gt [int]$chipCfg.maxBridgeRawBytes) {
                throw "Uncompressed bridge firmware is too large for $Chip ($rawBridgeLen B > $($chipCfg.maxBridgeRawBytes) B)."
            }
        }
    }

    if (-not (Test-Path -LiteralPath $stage1BridgePath -PathType Leaf)) {
        throw "Bridge firmware not found at $stage1BridgePath. Build with 'pio run -e $pioEnv' or pass -BridgeFirmware."
    }

    $stage1BridgeLen = (Get-Item -LiteralPath $stage1BridgePath).Length
    $maxStage1Len = if ($stage1Format -eq "gz") { [int]$chipCfg.maxBridgeGzBytes } else { [int]$chipCfg.maxBridgeRawBytes }
    if ($stage1BridgeLen -gt $maxStage1Len) {
        throw "$stage1BridgeName is too large for $Chip ($stage1BridgeLen B > $maxStage1Len B)!"
    }

    # 5. Resolve & validate Stage 2 target firmware
    $targetPath = Resolve-TargetFirmwarePath $TargetSource $targetsDir $Chip
    $targetFileName = Split-Path -Leaf $targetPath

    if ($interactiveMode) {
        $pwPrompt = Read-Host "Stage 1 Wi-Fi password [Enter = '$SourcePassword']"
        if (-not [string]::IsNullOrEmpty($pwPrompt)) {
            $SourcePassword = $pwPrompt
        }
    }

    $binLen = (Get-Item -LiteralPath $targetPath).Length
    if ($binLen -gt [int]$chipCfg.maxTargetBytes) {
        throw "Target firmware '$targetFileName' is too large for $Chip OTA ($binLen B > $($chipCfg.maxTargetBytes) B)!"
    }

    $targetBytes = [IO.File]::ReadAllBytes($targetPath)
    if ($targetBytes.Length -lt 4) {
        throw "Target firmware '$targetFileName' is too small ($($targetBytes.Length) B) to be a valid ESP image."
    }
    if ($targetBytes[0] -ne 0xE9) {
        throw ("Target firmware '$targetFileName' has invalid ESP magic byte: 0x{0:X2} (expected 0xE9). Pass a raw .bin, not a .gz." -f $targetBytes[0])
    }

    $fmByte = [byte]$targetBytes[2]
    $fmName = Get-FlashModeName $fmByte
    $targetMd5 = (Get-FileHash -LiteralPath $targetPath -Algorithm MD5).Hash.ToLower()

    if ([bool]$chipCfg.requireDout -and $fmByte -ne 3) {
        $msg = ("Target '$targetFileName' flash mode is 0x{0:X2} ({1}), not DOUT (0x03). Flashing a non-DOUT image onto $Chip can brick it." -f $fmByte, $fmName)
        if (-not $ForceNonDout) {
            throw "$msg Recompile for DOUT, or re-run with -ForceNonDout if you are sure your hardware requires $fmName."
        }
        Write-Host "[WARN] $msg Proceeding due to -ForceNonDout." -ForegroundColor Red
    }

    # Stage clean ASCII filenames in temp for curl.exe (avoids spaces/non-ASCII issues in any user filename)
    New-Item -ItemType Directory -Path $curlStageDir -Force | Out-Null
    $stagedBridge = Join-Path $curlStageDir $stage1BridgeName
    if ($stage1BridgePath -ne $stagedBridge) {
        Copy-Item -LiteralPath $stage1BridgePath -Destination $stagedBridge -Force
    }
    Copy-Item -LiteralPath $targetPath -Destination (Join-Path $curlStageDir "target_rx.bin") -Force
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
        if ($failTracker[$bssid].CooldownUntil -gt [DateTime]::UtcNow) {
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
    # Delete any pre-existing profile (user or all-users scope) to avoid scope overwrite errors
    Remove-WlanProfile $ssid

    # Keep transient netsh XML in system temp (avoids non-ASCII project path issues with netsh)
    $xmlPath = Join-Path ([IO.Path]::GetTempPath()) ("ota_bridge_profile_{0}.xml" -f $PID)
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
            # Fallback to default profile scope if current-user scope is blocked
            $fallbackArgs = @("wlan", "add", "profile", "filename=$xmlPath")
            if ($Interface) { $fallbackArgs += "interface=$Interface" }
            $res = Invoke-Native -FilePath "netsh.exe" -Arguments $fallbackArgs
        }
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

    $openRegex = ':\s*(Open|\u0412\u0456\u0434\u043A\u0440\u0438\u0442\u0430|\u041E\u0442\u043A\u0440\u044B\u0442\u0430\u044F|Offen|Otwarte|Ouvert|Abierta|Aperta|Openbaar|\u00D6ppen|\u00C5ben|\u00C5pen|Avoin)\s*$'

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

function Select-ManualStage1Network {
    param(
        [object[]]$Networks,
        $DoneBssids,
        [string]$DefaultPassword,
        [string]$SourcePattern
    )

    $displayList = @($Networks | Select-Object -First 20)
    Write-Host ""
    Write-Host "No stock Wi-Fi matched '$SourcePattern'." -ForegroundColor Yellow
    Write-Host "=== Visible Wi-Fi Networks ===" -ForegroundColor Cyan
    for ($i = 0; $i -lt $displayList.Count; $i++) {
        $n = $displayList[$i]
        $secText = if ($n.IsOpen) { "Open" } else { "Secured" }
        $doneTag = if ($DoneBssids.Contains($n.BSSID)) { " [FLASHED]" } else { "" }
        Write-Host ("  [{0,2}] {1,-32} ({2}, {3,3}%, {4}){5}" -f ($i + 1), $n.SSID, $n.BSSID, $n.Signal, $secText, $doneTag) -ForegroundColor Gray
    }
    if ($Networks.Count -gt $displayList.Count) {
        Write-Host ("  ... showing top {0} of {1} networks by signal" -f $displayList.Count, $Networks.Count) -ForegroundColor DarkGray
    }

    while ($true) {
        $choice = Read-Host "Select Wi-Fi [1-$($displayList.Count)] to flash as Stage 1, [Enter/R] rescan, [A] auto-scan silently"
        if ([string]::IsNullOrWhiteSpace($choice) -or $choice.Trim().ToUpperInvariant() -eq "R") {
            return [PSCustomObject]@{ Action = "Rescan"; Network = $null; Password = "" }
        }
        if ($choice.Trim().ToUpperInvariant() -eq "A") {
            return [PSCustomObject]@{ Action = "AutoOnly"; Network = $null; Password = "" }
        }
        if ($choice -match '^\d+$') {
            $idx = [int]$choice - 1
            if ($idx -ge 0 -and $idx -lt $displayList.Count) {
                $picked = $displayList[$idx]
                $pass = ""
                if (-not $picked.IsOpen) {
                    $pwInput = Read-Host "Password for '$($picked.SSID)' [Enter = '$DefaultPassword']"
                    $pass = if ([string]::IsNullOrEmpty($pwInput)) { $DefaultPassword } else { $pwInput }
                } else {
                    Write-Host "[MANUAL] '$($picked.SSID)' is an open network (no password needed)." -ForegroundColor Gray
                }
                return [PSCustomObject]@{ Action = "Connect"; Network = $picked; Password = $pass }
            }
        }
        Write-Host "Invalid choice. Enter 1-$($displayList.Count), R to rescan, or A for silent auto-scan." -ForegroundColor Yellow
    }
}

function Test-Hotkey([ConsoleKey]$targetKey) {
    try {
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq $targetKey) { return $true }
        }
    } catch {}
    return $false
}

function Test-ElrsBoardAlive([string]$ip) {
    # 1. Try ELRS /config JSON endpoint first
    $cfgCall = Invoke-Native -FilePath "curl.exe" -Arguments @(
        "-sS", "-w", "`nHTTP:%{http_code}",
        "--connect-timeout", "5", "--max-time", "8",
        "http://${ip}/config"
    )
    $cfgParsed = Parse-CurlResponse $cfgCall.Output
    if ($cfgCall.ExitCode -eq 0 -and $cfgParsed.HttpCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($cfgParsed.Body)) {
        $parts = @()
        try {
            $j = $cfgParsed.Body | ConvertFrom-Json -ErrorAction Stop
            $containers = @($j)
            if ($j.settings) { $containers += $j.settings }
            if ($j.config)   { $containers += $j.config }
            foreach ($key in @("product_name", "target", "version", "reg_domain", "domain")) {
                foreach ($obj in $containers) {
                    if ($obj -and ($obj.PSObject.Properties.Name -contains $key)) {
                        $val = "$($obj.$key)".Trim()
                        if ($val) {
                            $parts += "$key=$val"
                            break
                        }
                    }
                }
            }
        } catch {}
        $summary = if ($parts.Count -gt 0) { $parts -join ", " } else { "/config HTTP 200 ($($cfgParsed.Body.Length) B)" }
        return [PSCustomObject]@{ Alive = $true; Endpoint = "/config"; HttpCode = 200; Summary = $summary }
    }

    # 2. Fallback to root web UI (/) for firmware variants without /config
    $rootCall = Invoke-Native -FilePath "curl.exe" -Arguments @(
        "-sS", "-w", "`nHTTP:%{http_code}",
        "--connect-timeout", "5", "--max-time", "8",
        "http://${ip}/"
    )
    $rootParsed = Parse-CurlResponse $rootCall.Output
    if ($rootCall.ExitCode -eq 0 -and $rootParsed.HttpCode -eq 200 -and -not [string]::IsNullOrWhiteSpace($rootParsed.Body)) {
        $summary = if ($rootParsed.Body -match '(?is)<title>\s*(.*?)\s*</title>') {
            "title='$($Matches[1].Trim())'"
        } else {
            "/ HTTP 200 ($($rootParsed.Body.Length) B)"
        }
        return [PSCustomObject]@{ Alive = $true; Endpoint = "/"; HttpCode = 200; Summary = $summary }
    }

    $errText = if ($rootCall.ExitCode -ne 0) {
        $rootCall.Output.Trim()
    } else {
        "HTTP $($rootParsed.HttpCode)"
    }
    return [PSCustomObject]@{ Alive = $false; Endpoint = "/"; HttpCode = $rootParsed.HttpCode; Summary = $errText }
}

function Invoke-PostFlashVerify {
    param(
        [string]$BridgeSsid,
        [string]$ExpectedBssid,
        [string]$BridgeIp,
        [string]$VerifyIp,
        [ref]$VerifyPasswordRef,
        [int]$TimeoutSec,
        [bool]$AllowPrompt
    )

    Write-Host "[VERIFY] Waiting up to ${TimeoutSec}s for flashed receiver ($ExpectedBssid) to boot Wi-Fi and answer HTTP ${VerifyIp} (press 'S' to skip)..." -ForegroundColor Cyan
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $sawBridge = $false
    $lastSsid = ""
    $promptedPassword = $false
    $connectFails = 0

    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if (Test-Hotkey ([ConsoleKey]::S)) {
            Write-Host "`n[VERIFY] Skipped by user." -ForegroundColor DarkYellow
            return [PSCustomObject]@{ Status = "SKIPPED"; Ssid = ""; Summary = "skipped by user" }
        }

        $scanNets = @(Get-VisibleNetworks)

        # Prefer any non-bridge AP on the same BSSID (Windows keeps old bridge AP in BSS cache for 30-60s)
        $bootedNet = $scanNets | Where-Object { $_.BSSID -eq $ExpectedBssid -and $_.SSID -ne $BridgeSsid } | Select-Object -First 1
        $stillBridge = $scanNets | Where-Object { $_.SSID -eq $BridgeSsid -and $_.BSSID -eq $ExpectedBssid } | Select-Object -First 1
        if ($stillBridge) { $sawBridge = $true }

        if ($bootedNet) {
            $vSsid = $bootedNet.SSID
            $lastSsid = $vSsid
            $vPass = if ($bootedNet.IsOpen) { "" } else { $VerifyPasswordRef.Value }
            $elapsed = [int]$sw.Elapsed.TotalSeconds
            Write-Host "`n[VERIFY] Trying booted AP '$vSsid' ($ExpectedBssid, $($bootedNet.Signal)%, open=$($bootedNet.IsOpen)) at ${elapsed}s..." -ForegroundColor Cyan

            try {
                $conn = Connect-Ssid $vSsid $vPass $VerifyIp 12
                if ($conn.Connected) {
                    $alive = Test-ElrsBoardAlive $VerifyIp
                    if ($alive.Alive) {
                        Write-Host "[VERIFY] ELRS ALIVE! AP='$vSsid' | $($alive.Endpoint) HTTP $($alive.HttpCode) | $($alive.Summary)" -ForegroundColor Green
                        return [PSCustomObject]@{ Status = "OK"; Ssid = $vSsid; Summary = $alive.Summary }
                    }
                    Write-Host "[VERIFY] Connected to '$vSsid' but HTTP check failed ($($alive.Summary)); retrying..." -ForegroundColor DarkYellow
                } else {
                    $connectFails++
                    Write-Host "[VERIFY] '$vSsid' not reachable yet (stale cache or still booting)..." -ForegroundColor DarkGray
                    if ((-not $bootedNet.IsOpen) -and $AllowPrompt -and (-not $promptedPassword) -and ($connectFails -ge 2)) {
                        $promptedPassword = $true
                        Write-Host "[VERIFY] Still cannot connect to '$vSsid' with current password." -ForegroundColor Yellow
                        $newPw = Read-Host "Enter Wi-Fi password for flashed AP '$vSsid' [Enter = keep retrying current password]"
                        if (-not [string]::IsNullOrEmpty($newPw)) {
                            $VerifyPasswordRef.Value = $newPw
                        }
                    }
                }
            } finally {
                Disconnect-Wlan
                Remove-WlanProfile $vSsid
            }
        } else {
            $elapsed = [int]$sw.Elapsed.TotalSeconds
            Write-Host -NoNewline "`r[VERIFY] Waiting for receiver Wi-Fi ($ExpectedBssid)... ${elapsed}s / ${TimeoutSec}s   " -ForegroundColor Gray
        }

        Start-Sleep -Seconds 2
    }
    Write-Host ""

    # Only after timeout, actively probe bridge AP to confirm if it is genuinely still alive (not stale cache)
    if ($sawBridge) {
        Write-Host "[VERIFY] Probing '$BridgeSsid' at ${BridgeIp}:80 to check if bridge is still active..." -ForegroundColor DarkYellow
        try {
            $bConn = Connect-Ssid $BridgeSsid "" $BridgeIp 10
            if ($bConn.Connected) {
                Write-Host "[VERIFY] FAIL: Bridge AP '$BridgeSsid' ($ExpectedBssid) is still alive after flash!" -ForegroundColor Red
                return [PSCustomObject]@{ Status = "STILL_BRIDGE"; Ssid = $BridgeSsid; Summary = "bridge still active after flash" }
            }
        } finally {
            Disconnect-Wlan
            Remove-WlanProfile $BridgeSsid
        }
    }

    if ($lastSsid) {
        Write-Host "[VERIFY] TIMEOUT: Saw '$lastSsid' ($ExpectedBssid) but could not reach HTTP ${VerifyIp} within ${TimeoutSec}s." -ForegroundColor Red
        return [PSCustomObject]@{ Status = "CONNECT_FAIL"; Ssid = $lastSsid; Summary = "could not reach HTTP ${VerifyIp} within ${TimeoutSec}s" }
    }

    Write-Host "[VERIFY] TIMEOUT: Receiver ($ExpectedBssid) Wi-Fi AP did not appear within ${TimeoutSec}s." -ForegroundColor Red
    return [PSCustomObject]@{ Status = "TIMEOUT"; Ssid = ""; Summary = "no Wi-Fi AP within ${TimeoutSec}s" }
}

# 7. Conveyor loop
$doneCount           = 0
$emptyScans          = 0
$silentAutoScan      = $false
$sessionCustomStage1 = @{}
$pendingManual       = $null

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Wi-Fi OTA Bridge Conveyor (Ctrl+C to stop)" -ForegroundColor Cyan
Write-Host "  Chip     : $Chip ($($chipCfg.label))" -ForegroundColor Gray
Write-Host "  LogsDir  : $LogsDir" -ForegroundColor Gray
if ($Interface) {
    Write-Host "  Adapter  : $Interface" -ForegroundColor Gray
}
if ($ScanOnly) {
    Write-Host "  Mode     : SCAN ONLY (no connections or flashing)" -ForegroundColor Yellow
} else {
    Write-Host "  Bridge   : $stage1BridgePath ($stage1BridgeLen B)" -ForegroundColor Gray
    Write-Host "  Target   : $targetPath ($binLen B, mode=$fmName)" -ForegroundColor Gray
    Write-Host "  MD5      : $targetMd5" -ForegroundColor Gray
    Write-Host "  Pattern  : $SourcePattern" -ForegroundColor Gray
    Write-Host "  Skip DB  : $($doneBssids.Count) already flashed BSSIDs" -ForegroundColor Gray
    Write-Host "  Verify   : $(if ($SkipVerify) { 'DISABLED (-SkipVerify)' } else { "ENABLED (wait up to ${VerifyTimeoutSec}s, HTTP ${VerifyIp})" })" -ForegroundColor Gray
    if (-not $NoManualPrompt) {
        Write-Host "  Manual   : Press 'M' anytime (or wait $PromptAfterScans scans) to pick Wi-Fi manually" -ForegroundColor DarkGray
    }
}
Write-Host "==========================================================" -ForegroundColor Cyan

$activeVerifyPass = if (-not [string]::IsNullOrEmpty($VerifyPassword)) { $VerifyPassword } else { $SourcePassword }

try {
    while ($true) {
        $nets = @()
        if ($null -eq $pendingManual) {
            $nets = @(Get-VisibleNetworks)
        }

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
        $bridgeNet = if ($null -eq $pendingManual) {
            $nets | Where-Object {
                ($_.SSID -match "^$([regex]::Escape($BridgePrefix))") -and
                (Test-BssidEligible $_.BSSID)
            } | Select-Object -First 1
        } else {
            $null
        }

        if ($bridgeNet) {
            $emptyScans = 0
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

                # Pre-check bridge /info (chip match + chipId + free OTA space)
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

                if ($info.chip -and ($info.chip -ine $Chip)) {
                    Write-Host "[STAGE 2] ABORT: Bridge reports chip '$($info.chip)', but conveyor is configured for '$Chip'!" -ForegroundColor Red
                    Register-BssidFailure $bBssid "chip mismatch ($($info.chip) != $Chip)"
                    continue
                }

                $chipId = if ($info.chipId) { "$($info.chipId)" } else { "unknown" }
                $availSpace = if ($null -ne $info.maxOtaSpace) { [int]$info.maxOtaSpace } else { [int]$info.freeSketchSpace }
                Write-Host "[STAGE 2] Bridge Chip=$($info.chip) ID=$chipId | AvailableOTA=$availSpace B | Need=$binLen B" -ForegroundColor Gray

                if ($availSpace -lt $binLen) {
                    Write-Host "[STAGE 2] ABORT: Not enough free OTA space ($availSpace B < $binLen B)!" -ForegroundColor Red
                    Register-BssidFailure $bBssid "insufficient OTA space"
                    continue
                }

                Write-Host "[STAGE 2] Uploading $targetFileName ($binLen B, MD5=$targetMd5)..." -ForegroundColor Yellow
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

                $upCall = Invoke-Native -FilePath "curl.exe" -Arguments $curlArgs -WorkingDirectory $curlStageDir
                Write-Host $upCall.Output.Trim()

                $parsed = Parse-CurlResponse $upCall.Output
                if ($upCall.ExitCode -eq 0 -and $parsed.HttpCode -eq 200 -and $parsed.Body -match "^OK$") {
                    $uploadSucceeded = $true
                } else {
                    Write-Host "[STAGE 2] Upload/MD5 failed (curl=$($upCall.ExitCode), HTTP=$($parsed.HttpCode)) - bridge stays alive." -ForegroundColor Red
                    Register-BssidFailure $bBssid "stage2 upload failed"
                    try { [console]::Beep(400, 400) } catch {}
                }
            } finally {
                Disconnect-Wlan
                Remove-WlanProfile $bSsid
            }

            if ($uploadSucceeded) {
                $kbSize = [math]::Round($binLen / 1024)
                Write-Host "`n[WAIT] DO NOT UNPLUG POWER! Flashing ~${kbSize} KB..." -ForegroundColor Red -BackgroundColor Black
                for ($sec = $EbootWaitSec; $sec -gt 0; $sec--) {
                    Write-Host -NoNewline "`r[WAIT] Flash copy in progress... ${sec}s remaining (KEEP POWER ON!)   " -ForegroundColor Red
                    Start-Sleep -Seconds 1
                }
                Write-Host ""

                # STAGE 3: Post-flash alive verification (connect to newly booted ELRS AP & check HTTP)
                $verifyResult = $null
                if ($SkipVerify) {
                    $verifyResult = [PSCustomObject]@{ Status = "SKIPPED"; Ssid = ""; Summary = "verify skipped" }
                } else {
                    $verifyResult = Invoke-PostFlashVerify `
                        -BridgeSsid $bSsid `
                        -ExpectedBssid $bBssid `
                        -BridgeIp $Stage2Ip `
                        -VerifyIp $VerifyIp `
                        -VerifyPasswordRef ([ref]$activeVerifyPass) `
                        -TimeoutSec $VerifyTimeoutSec `
                        -AllowPrompt (-not $NoManualPrompt)
                }

                $srcName = if ($stage1ByBssid.ContainsKey($bBssid)) { $stage1ByBssid[$bBssid] } else { "direct_bridge" }
                $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

                if ($verifyResult.Status -eq "STILL_BRIDGE") {
                    "$stamp | FAIL | chip=$Chip | bssid=$bBssid | id=$chipId | src=$srcName | target=$targetFileName | verify=STILL_BRIDGE" | Add-Content -LiteralPath $logFile
                    Register-BssidFailure $bBssid "bridge still present after flash"
                    try { [console]::Beep(400, 500) } catch {}
                    Start-Sleep -Seconds 2
                    continue
                }

                if ($verifyResult.Status -ne "OK" -and $verifyResult.Status -ne "SKIPPED") {
                    "$stamp | WARN | chip=$Chip | bssid=$bBssid | id=$chipId | src=$srcName | target=$targetFileName | verify=$($verifyResult.Status) | detail=$($verifyResult.Summary)" | Add-Content -LiteralPath $logFile
                    Write-Host "[WARN] Flash uploaded OK, but post-flash alive check failed ($($verifyResult.Status): $($verifyResult.Summary)). Verify receiver manually before shipping." -ForegroundColor Red
                    Register-BssidFailure $bBssid "post-flash verify $($verifyResult.Status)"
                    try { [console]::Beep(400, 500); [console]::Beep(300, 500) } catch {}
                    Start-Sleep -Seconds 2
                    continue
                }

                $doneCount++
                Clear-BssidFailure $bBssid
                "$stamp | #$doneCount | OK | chip=$Chip | bssid=$bBssid | id=$chipId | src=$srcName | target=$targetFileName | size=$binLen | md5=$targetMd5 | verify=$($verifyResult.Status) | post_ssid=$($verifyResult.Ssid) | info=$($verifyResult.Summary)" | Add-Content -LiteralPath $logFile

                if (-not $AllowReflash) {
                    [void]$doneBssids.Add($bBssid)
                    $bBssid | Add-Content -LiteralPath $bssidFile
                } else {
                    # Brief cooldown so -AllowReflash does not immediately re-grab the freshly verified board before unplugging
                    $failTracker[$bBssid] = @{ Count = 0; CooldownUntil = [DateTime]::UtcNow.AddSeconds(20) }
                }

                $doneStatusText = if ($verifyResult.Status -eq "OK") { "FLASHED & VERIFIED ALIVE" } else { "FLASHED (VERIFY SKIPPED)" }
                Write-Host "[DONE #$doneCount] $doneStatusText ($Chip / $bBssid / $chipId)! Safe to unplug this receiver." -ForegroundColor Green
                try { [console]::Beep(1000, 180); [console]::Beep(1500, 320) } catch {}
                Start-Sleep -Seconds 2
            } else {
                Start-Sleep -Seconds 2
            }
            continue
        }

        # STAGE 1: Stock ExpressLRS / MILELRS (or manually selected Wi-Fi) -> bridge firmware
        $isManualPick = $false
        $manualPass   = ""
        $srcNet       = $null

        if ($null -ne $pendingManual) {
            $isManualPick  = $true
            $srcNet        = $pendingManual.Network
            $manualPass    = $pendingManual.Password
            $pendingManual = $null
        } else {
            $srcNet = $nets | Where-Object {
                (
                    (($_.SSID -match $SourcePattern) -and ([string]::IsNullOrEmpty($IgnorePattern) -or ($_.SSID -notmatch $IgnorePattern))) -or
                    $sessionCustomStage1.ContainsKey($_.SSID)
                ) -and
                (Test-BssidEligible $_.BSSID)
            } | Select-Object -First 1
        }

        if ($srcNet) {
            $emptyScans = 0
            $sSsid  = $srcNet.SSID
            $sBssid = $srcNet.BSSID
            $pass   = if ($srcNet.IsOpen) {
                ""
            } elseif ($isManualPick) {
                $manualPass
            } elseif ($sessionCustomStage1.ContainsKey($sSsid)) {
                $sessionCustomStage1[$sSsid]
            } else {
                $SourcePassword
            }

            $pickTag = if ($isManualPick) { " [MANUAL]" } else { "" }
            Write-Host "`n[STAGE 1]$pickTag Found '$sSsid' ($sBssid, $($srcNet.Signal)%, open=$($srcNet.IsOpen)) -> connecting..." -ForegroundColor Cyan
            $stage1Ok = $false

            try {
                $conn = Connect-Ssid $sSsid $pass $Stage1Ip 20
                if (-not $conn.Connected) {
                    Write-Host "[STAGE 1] Cannot reach ${Stage1Ip}:80 on '$sSsid' (wrong password or not a receiver AP), retrying..." -ForegroundColor Red
                    if (-not $isManualPick) { Register-BssidFailure $sBssid "stage1 connect timeout" }
                    continue
                }
                if ($conn.ActualBssid) {
                    $sBssid = $conn.ActualBssid
                    if ((-not $isManualPick) -and (-not (Test-BssidEligible $sBssid))) {
                        Write-Host "[STAGE 1] Connected BSSID $sBssid is already flashed or on cooldown, skipping..." -ForegroundColor DarkYellow
                        continue
                    }
                }
                $stage1ByBssid[$sBssid] = $sSsid

                Write-Host "[STAGE 1] Uploading $stage1BridgeName ($stage1BridgeLen B) to $sBssid..." -ForegroundColor Cyan
                $upCall = Invoke-Native -FilePath "curl.exe" -Arguments @(
                    "-sS", "-w", "`nHTTP:%{http_code}",
                    "--connect-timeout", "10", "--max-time", "60",
                    "-H", "Expect:",
                    "-H", "X-FileSize: $stage1BridgeLen",
                    "-F", "upload=@$stage1BridgeName",
                    "http://${Stage1Ip}/update"
                ) -WorkingDirectory $curlStageDir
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
                if ($isManualPick) {
                    $sessionCustomStage1[$sSsid] = $pass
                    # If user manually re-selected a previously flashed BSSID, temporarily allow its Stage 2 bridge too
                    if ($doneBssids.Contains($sBssid)) { [void]$doneBssids.Remove($sBssid) }
                    Write-Host "[INFO] Saved '$sSsid' for automatic Stage 1 matching in this session." -ForegroundColor Gray
                }
                Write-Host "[STAGE 1] OK! Waiting ${Stage1WaitSec}s for reboot -> ${BridgePrefix}_XXXXXX (KEEP POWER ON)..." -ForegroundColor Cyan
                Start-Sleep -Seconds $Stage1WaitSec
            } else {
                Write-Host "[STAGE 1] Failed for $sBssid." -ForegroundColor Red
                if (-not $isManualPick) { Register-BssidFailure $sBssid "stage1 upload failed" }
                try { [console]::Beep(400, 350) } catch {}
                Start-Sleep -Seconds 2
            }
            continue
        }

        $emptyScans++
        $hotkeyPressed = Test-Hotkey ([ConsoleKey]::M)
        $shouldPromptManual = (-not $NoManualPrompt) -and ($nets.Count -gt 0) -and (
            $hotkeyPressed -or
            ((-not $silentAutoScan) -and ($PromptAfterScans -gt 0) -and ($emptyScans -ge $PromptAfterScans))
        )

        if ($shouldPromptManual) {
            $emptyScans = 0
            $manualChoice = Select-ManualStage1Network -Networks $nets -DoneBssids $doneBssids -DefaultPassword $SourcePassword -SourcePattern $SourcePattern
            if ($manualChoice.Action -eq "Connect") {
                $pendingManual = $manualChoice
                continue
            } elseif ($manualChoice.Action -eq "AutoOnly") {
                $silentAutoScan = $true
                Write-Host "[INFO] Auto-scanning silently (press 'M' anytime to pick a Wi-Fi manually)." -ForegroundColor Gray
            }
            continue
        }

        Write-Host -NoNewline "."
        Start-Sleep -Seconds 1
    }
} finally {
    if ($curlStageDir -and (Test-Path -LiteralPath $curlStageDir)) {
        Remove-Item -LiteralPath $curlStageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
