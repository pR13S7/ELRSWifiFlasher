param(
    [string]$SourcePattern  = "^(MILELRS|ExpressLRS)",
    [string]$IgnorePattern  = "",
    [string]$SourcePassword = "expresslrs",
    [string]$BridgePrefix   = "RX_OTA_BRIDGE",
    [string]$WorkDir        = "C:\ota_bridge",
    [string]$TargetSource   = "",
    [int]$EbootWaitSec      = 18,
    [switch]$AllowReflash
)

$ErrorActionPreference = "Stop"

# 1. Force live Windows Wi-Fi scan (avoids stale netsh cache)
if (-not ("WlanScanner" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class WlanScanner {
    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint clientVer, IntPtr reserved, out uint negVer, out IntPtr handle);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanScan(IntPtr handle, ref Guid guid, IntPtr ssid, IntPtr ie, IntPtr reserved);
    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr mem);
    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);

    public static void TriggerScan() {
        uint ver;
        IntPtr handle = IntPtr.Zero;
        if (WlanOpenHandle(2, IntPtr.Zero, out ver, out handle) != 0) return;
        try {
            IntPtr list = IntPtr.Zero;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out list) == 0 && list != IntPtr.Zero) {
                try {
                    int count = Marshal.ReadInt32(list, 0);
                    for (int i = 0; i < count; i++) {
                        byte[] gBytes = new byte[16];
                        Marshal.Copy(IntPtr.Add(list, 8 + i * 532), gBytes, 0, 16);
                        Guid g = new Guid(gBytes);
                        WlanScan(handle, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    }
                } finally {
                    WlanFreeMemory(list);
                }
            }
        } finally {
            WlanCloseHandle(handle, IntPtr.Zero);
        }
    }
}
"@
}

# 2. Auto-prepare C:\ota_bridge (auto-rebuild PIO if src/ini changed)
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$bridgeGz   = Join-Path $WorkDir "ota_bridge.bin.gz"
$targetBin  = Join-Path $WorkDir "target_rx.bin"
$logFile    = Join-Path $WorkDir "flashed_log.txt"
$bssidFile  = Join-Path $WorkDir "flashed_bssids.txt"

$pioDir = if (Test-Path (Join-Path $PSScriptRoot "platformio.ini")) {
    $PSScriptRoot
} elseif (Test-Path (Join-Path $PSScriptRoot "ota_bridge\platformio.ini")) {
    Join-Path $PSScriptRoot "ota_bridge"
} else {
    $null
}

$bridgeBin = if ($pioDir) {
    Join-Path $pioDir ".pio\build\esp8285_ota_bridge\firmware.bin"
} else {
    $null
}

if ($pioDir) {
    $needBuild = -not (Test-Path $bridgeBin)
    if (-not $needBuild) {
        $binTime = (Get-Item $bridgeBin).LastWriteTimeUtc
        $srcFiles = @(
            (Join-Path $pioDir "platformio.ini"),
            (Join-Path $pioDir "src\main.cpp")
        ) | Where-Object { Test-Path $_ }
        foreach ($sf in $srcFiles) {
            if ((Get-Item $sf).LastWriteTimeUtc -gt $binTime) { $needBuild = $true }
        }
    }
    if ($needBuild) {
        $pio = Join-Path $env:USERPROFILE ".platformio\penv\Scripts\pio.exe"
        if (-not (Test-Path $pio)) { throw "PlatformIO not found at $pio" }
        Write-Host "[PREP] Building ota_bridge via PlatformIO..." -ForegroundColor Cyan
        Push-Location $pioDir
        try {
            & $pio run
            if ($LASTEXITCODE -ne 0) { throw "PlatformIO build failed (exit $LASTEXITCODE)" }
        } finally {
            Pop-Location
        }
    }
}

if ($bridgeBin -and (Test-Path $bridgeBin)) {
    Write-Host "[PREP] Compressing $bridgeBin -> $bridgeGz" -ForegroundColor Cyan
    $raw = [IO.File]::ReadAllBytes($bridgeBin)
    $fs = [IO.File]::Create($bridgeGz)
    $gs = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionLevel]::Optimal)
    $gs.Write($raw, 0, $raw.Length)
    $gs.Close(); $fs.Close()
} elseif (-not (Test-Path $bridgeGz)) {
    throw "Bridge firmware not found. Put this script inside ota_bridge folder or create $bridgeGz."
}

$targetCandidates = @()
if ($TargetSource) { $targetCandidates += $TargetSource }
$targetCandidates += @(
    (Join-Path $PSScriptRoot "..\firmwares\firmware_patched_encrypted_unknown_termal_rx_long_arm.bin"),
    (Join-Path $PSScriptRoot "firmwares\firmware_patched_encrypted_unknown_termal_rx_long_arm.bin"),
    $targetBin
)
$foundTarget = $targetCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $foundTarget) {
    throw "Target RX .bin not found. Copy it to $targetBin or pass -TargetSource."
}
if ((Resolve-Path $foundTarget).Path -ne (Resolve-Path $targetBin -ErrorAction SilentlyContinue).Path) {
    Copy-Item $foundTarget $targetBin -Force
}

$gzLen  = (Get-Item $bridgeGz).Length
$binLen = (Get-Item $targetBin).Length
if ($gzLen -gt 280000) { throw "ota_bridge.bin.gz is too large ($gzLen bytes)!" }
if ($binLen -gt 700000) { throw "target_rx.bin is too large for ESP8285 OTA ($binLen bytes)!" }

# Validate target ESP8285 binary header & compute MD5
$targetBytes = [IO.File]::ReadAllBytes($targetBin)
if ($targetBytes[0] -ne 0xE9) {
    throw ("target_rx.bin has invalid ESP8266 magic byte: 0x{0:X2} (expected 0xE9). Are you passing a .gz instead of .bin?" -f $targetBytes[0])
}
$flashModeNames = @{ 0 = "QIO"; 1 = "QOUT"; 2 = "DIO"; 3 = "DOUT" }
$fmByte = $targetBytes[2]
$fmName = if ($flashModeNames.ContainsKey([int]$fmByte)) { $flashModeNames[[int]$fmByte] } else { "UNKNOWN" }
$targetMd5 = (Get-FileHash -Path $targetBin -Algorithm MD5).Hash.ToLower()

if ($fmByte -ne 3) {
    Write-Host "[WARN] target_rx.bin flash mode is 0x0$fmByte ($fmName), not DOUT (0x03)!" -ForegroundColor Red
}

# Load already-flashed BSSIDs
$doneBssids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
if (-not $AllowReflash -and (Test-Path $bssidFile)) {
    Get-Content $bssidFile | ForEach-Object {
        $v = $_.Trim()
        if ($v) { [void]$doneBssids.Add($v) }
    }
}
$stage1ByBssid = @{}

# 3. Wi-Fi & HTTP helpers
function Ensure-WlanProfile([string]$ssid, [string]$pass) {
    $xmlPath = Join-Path $WorkDir "tmp_profile.xml"
    $eSsid = [Security.SecurityElement]::Escape($ssid)
    $ePass = [Security.SecurityElement]::Escape($pass)

    if ([string]::IsNullOrEmpty($pass)) {
        $sec = "<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>"
    } else {
        $sec = "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>$ePass</keyMaterial></sharedKey>"
    }

    $xml = @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>$eSsid</name>
  <SSIDConfig><SSID><name>$eSsid</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM><security>$sec</security></MSM>
</WLANProfile>
"@
    [IO.File]::WriteAllText($xmlPath, $xml, [Text.Encoding]::ASCII)
    netsh wlan add profile filename="$xmlPath" user=current | Out-Null
}

function Remove-WlanProfile([string]$ssid) {
    try { netsh wlan delete profile name="$ssid" | Out-Null } catch {}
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
    Ensure-WlanProfile $ssid $pass
    netsh wlan connect name="$ssid" ssid="$ssid" | Out-Null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        if (Test-Port80 $ip) { return $true }
        Start-Sleep -Milliseconds 350
    }
    return $false
}

function Get-VisibleNetworks {
    try { [WlanScanner]::TriggerScan() } catch {}
    Start-Sleep -Milliseconds 1500
    $lines = netsh wlan show networks mode=bssid

    $nets = @()
    $curSsid = $null
    $curOpen = $false
    $curBssid = $null
    $curSignal = 0

    foreach ($line in $lines) {
        if ($line -match '^\s*SSID\s+\d+\s*:\s*(.*)$') {
            if ($curSsid -and $curBssid) {
                $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $curOpen; Signal = $curSignal }
            }
            $curSsid = $Matches[1].Trim()
            $curOpen = $false
            $curBssid = $null
            $curSignal = 0
        } elseif ($line -match ':\s*(Open|\u0412\u0456\u0434\u043A\u0440\u0438\u0442\u0430|\u041E\u0442\u043A\u0440\u044B\u0442\u0430\u044F)\s*$') {
            $curOpen = $true
        } elseif ($line -match '^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})') {
            if ($curSsid -and $curBssid) {
                $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $curOpen; Signal = $curSignal }
            }
            $curBssid = $Matches[1].ToLower()
            $curSignal = 0
        } elseif ($line -match ':\s*(\d+)%\s*$') {
            $curSignal = [int]$Matches[1]
        }
    }
    if ($curSsid -and $curBssid) {
        $nets += [PSCustomObject]@{ SSID = $curSsid; BSSID = $curBssid; IsOpen = $curOpen; Signal = $curSignal }
    }

    return $nets | Where-Object { $_.SSID } | Sort-Object Signal -Descending
}

# 4. Conveyor loop
$doneCount = 0

Write-Host "===================================================" -ForegroundColor Cyan
Write-Host "  ESP8285 Wi-Fi OTA Conveyor v2 (Ctrl+C to stop)" -ForegroundColor Cyan
Write-Host "  Bridge : $bridgeGz ($gzLen B)" -ForegroundColor Gray
Write-Host "  Target : $targetBin ($binLen B, mode=$fmName)" -ForegroundColor Gray
Write-Host "  MD5    : $targetMd5" -ForegroundColor Gray
Write-Host "  Skip DB: $($doneBssids.Count) already flashed BSSIDs" -ForegroundColor Gray
Write-Host "===================================================" -ForegroundColor Cyan

while ($true) {
    $nets = @(Get-VisibleNetworks)

    # STAGE 2 (priority): RX_OTA_BRIDGE* -> Final MILELRS firmware
    $bridgeNet = $nets | Where-Object {
        ($_.SSID -match "^$([regex]::Escape($BridgePrefix))") -and
        ($AllowReflash -or (-not $doneBssids.Contains($_.BSSID)))
    } | Select-Object -First 1

    if ($bridgeNet) {
        $bSsid  = $bridgeNet.SSID
        $bBssid = $bridgeNet.BSSID
        Write-Host "`n[STAGE 2] Found '$bSsid' ($bBssid, $($bridgeNet.Signal)%) -> connecting..." -ForegroundColor Yellow

        if (-not (Connect-Ssid $bSsid "" "192.168.4.1" 20)) {
            Write-Host "[STAGE 2] Cannot reach 192.168.4.1:80 (move drone closer to laptop), retrying..." -ForegroundColor Red
            netsh wlan disconnect | Out-Null
            Remove-WlanProfile $bSsid
            continue
        }

        # Pre-check bridge /info (chipId + free flash space)
        $chipId = "unknown"
        try {
            $infoRaw = (& curl.exe -sS --connect-timeout 5 --max-time 8 "http://192.168.4.1/info" 2>&1) | Out-String
            $info = $infoRaw | ConvertFrom-Json
            $chipId = $info.chipId
            Write-Host "[STAGE 2] Bridge ChipID=$chipId | FreeOTA=$($info.freeSketchSpace) B | Need=$binLen B" -ForegroundColor Gray
            if ([int]$info.freeSketchSpace -lt $binLen) {
                throw "Not enough free OTA space on ESP8285 ($($info.freeSketchSpace) < $binLen)!"
            }
        } catch {
            Write-Host "[STAGE 2] /info check warning: $_" -ForegroundColor DarkYellow
        }

        Write-Host "[STAGE 2] Uploading target_rx.bin ($binLen B, MD5=$targetMd5)..." -ForegroundColor Yellow
        $resp = (& curl.exe -sS -w "`nHTTP:%{http_code}" --connect-timeout 10 --max-time 60 `
            -H "Expect:" `
            -H "X-FileSize: $binLen" `
            -H "X-MD5: $targetMd5" `
            -F "firmware=@$targetBin" "http://192.168.4.1/update" 2>&1) | Out-String
        Write-Host $resp.Trim()

        netsh wlan disconnect | Out-Null
        Remove-WlanProfile $bSsid

        if (($resp -match "HTTP:200") -and ($resp -match "(?m)^OK\s*$")) {
            Write-Host "`n[WAIT] DO NOT UNPLUG POWER! eboot is writing 630 KB to flash..." -ForegroundColor Red -BackgroundColor Black
            for ($sec = $EbootWaitSec; $sec -gt 0; $sec--) {
                Write-Host -NoNewline "`r[WAIT] Flash copy in progress... ${sec}s remaining (KEEP POWER ON!)   " -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
            Write-Host ""

            $doneCount++
            $srcName = if ($stage1ByBssid.ContainsKey($bBssid)) { $stage1ByBssid[$bBssid] } else { "direct_bridge" }
            $stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            "$stamp | #$doneCount | OK | bssid=$bBssid | chip=$chipId | src=$srcName | md5=$targetMd5" | Add-Content -Path $logFile

            if (-not $AllowReflash) {
                [void]$doneBssids.Add($bBssid)
                $bBssid | Add-Content -Path $bssidFile
            }

            Write-Host "[DONE #$doneCount] FLASHED & VERIFIED ($bBssid / $chipId)! Safe to unplug this drone." -ForegroundColor Green
            try { [console]::Beep(1000, 180); [console]::Beep(1500, 320) } catch {}
            Start-Sleep -Seconds 2
        } else {
            Write-Host "[STAGE 2] Upload/MD5 failed - bridge stays alive, retrying..." -ForegroundColor Red
            try { [console]::Beep(400, 400) } catch {}
            Start-Sleep -Seconds 2
        }
        continue
    }

    # STAGE 1: Stock MILELRS / ExpressLRS -> ota_bridge.bin.gz
    $srcNet = $nets | Where-Object {
        ($_.SSID -match $SourcePattern) -and
        ([string]::IsNullOrEmpty($IgnorePattern) -or ($_.SSID -notmatch $IgnorePattern)) -and
        ($AllowReflash -or (-not $doneBssids.Contains($_.BSSID)))
    } | Select-Object -First 1

    if ($srcNet) {
        $sSsid  = $srcNet.SSID
        $sBssid = $srcNet.BSSID
        $pass   = if ($srcNet.IsOpen) { "" } elseif ($sSsid -match "ExpressLRS") { "expresslrs" } else { $SourcePassword }

        $stage1ByBssid[$sBssid] = $sSsid
        Write-Host "`n[STAGE 1] Found '$sSsid' ($sBssid, $($srcNet.Signal)%, open=$($srcNet.IsOpen)) -> connecting..." -ForegroundColor Cyan

        if (-not (Connect-Ssid $sSsid $pass "10.0.0.1" 20)) {
            Write-Host "[STAGE 1] Cannot reach 10.0.0.1:80, retrying..." -ForegroundColor Red
            netsh wlan disconnect | Out-Null
            Remove-WlanProfile $sSsid
            continue
        }

        Write-Host "[STAGE 1] Uploading ota_bridge.bin.gz ($gzLen B)..." -ForegroundColor Cyan
        $resp = (& curl.exe -sS -w "`nHTTP:%{http_code}" --connect-timeout 10 --max-time 60 `
            -H "Expect:" `
            -H "X-FileSize: $gzLen" `
            -F "upload=@$bridgeGz" "http://10.0.0.1/update" 2>&1) | Out-String
        Write-Host $resp.Trim()

        $stage1Ok = ($resp -match "HTTP:200") -and ($resp -notmatch "mismatch")
        if ($resp -match "mismatch") {
            Write-Host "[STAGE 1] Target mismatch -> confirming /forceupdate..." -ForegroundColor Yellow
            $forceResp = (& curl.exe -sS -w "`nHTTP:%{http_code}" --connect-timeout 10 --max-time 25 `
                -H "Expect:" -d "action=confirm" "http://10.0.0.1/forceupdate" 2>&1) | Out-String
            Write-Host $forceResp.Trim()
            $stage1Ok = ($forceResp -match "HTTP:200")
        }

        netsh wlan disconnect | Out-Null
        Remove-WlanProfile $sSsid

        if ($stage1Ok) {
            Write-Host "[STAGE 1] OK! Waiting 9s for eboot -> ${BridgePrefix}_XXXX (KEEP POWER ON)..." -ForegroundColor Cyan
            Start-Sleep -Seconds 9
        } else {
            Write-Host "[STAGE 1] Failed, retrying..." -ForegroundColor Red
            try { [console]::Beep(400, 350) } catch {}
            Start-Sleep -Seconds 2
        }
        continue
    }

    Write-Host -NoNewline "."
    Start-Sleep -Seconds 1
}