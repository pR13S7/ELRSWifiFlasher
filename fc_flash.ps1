<#
.SYNOPSIS
    Flash a Betaflight flight controller that is in STM32/AT32 DFU boot mode, restore a
    Betaflight dump, apply OSD CLI commands and calibrate the accelerometer.

.DESCRIPTION
    Flow:
      1. Resolve firmware (.hex/.bin), dump (.txt) and OSD CLI (.txt) files (params or file dialogs).
      2. Wait for a DFU device (0483:df11 STM32, 2e3c:df11 AT32) through dfu-util.
      3. Convert Intel HEX to raw .bin segments in an ASCII temp folder and flash them
         (full chip erase by default, use -NoFullErase to disable).
      4. Wait for the Betaflight USB VCP COM port (verify it is not stuck in STM32/AT32 DFU
         bootloader mode and can actually be opened; if not, prompt to unplug and re-plug the
         USB cable), replay the dump through the CLI, save.
      5. Replay the OSD CLI commands, save.
      6. Calibrate the accelerometer over MSP v1 (MSP_ACC_CALIBRATION) and verify attitude.

    Requires: dfu-util (scoop install dfu-util) and a WinUSB driver for the STM32 BOOTLOADER device.
    Close Betaflight Configurator before running.

.EXAMPLE
    .\fc_flash.ps1 -Firmware "C:\fw\betaflight_4.5.4_STM32H743_MATEKH743.hex" -Dump ".\dump.txt" -OsdCli ".\osd.txt"

.EXAMPLE
    .\fc_flash.ps1 -Loop

.EXAMPLE
    .\fc_flash.ps1 -Firmware fw.hex -DryRun -NoDialogs
#>
param(
    # Paths can be pre-configured in fc_flash.cfg (next to this script) or passed here.
    # Anything left undefined is picked via a file dialog. Precedence: CLI > fc_flash.cfg > dialog.
    [string]$Config            = "",           # Config file; empty = fc_flash.cfg next to script (if present), 'none' = ignore
    [string]$Firmware          = "",           # .hex or .bin firmware file
    [string]$Dump              = "",           # Betaflight dump / diff all .txt (Cancel in dialog = skip)
    [string]$OsdCli            = "",           # OSD CLI commands .txt (Cancel in dialog = skip)
    [string]$DfuUtil           = "",           # Optional explicit path to dfu-util.exe
    [string]$BinAddress        = "0x08000000", # Start flash address for raw .bin input
    [string]$ComPort           = "",           # Optional explicit COM port (e.g. COM7); empty = auto-detect
    [int]$DfuWaitSec           = 120,          # Seconds to wait for the STM32/AT32 DFU device
    [int]$PortWaitSec          = 35,           # Seconds to wait for the Betaflight USB VCP COM port
    [int]$ReplugWaitSec        = 120,          # Seconds to wait for the user to unplug and re-plug the USB cable when needed
    [int]$CmdTimeoutMs         = 3000,         # Per CLI line timeout in ms
    [int]$AccSettleSec         = 2,            # Seconds to wait after reboot before acc calibration
    [int]$AccCalibWaitMs       = 2500,         # Ms to wait for acc calibration sampling + EEPROM save
    [string]$LogsDir           = "",           # Default: .\logs next to this script
    [switch]$NoFullErase,                      # Disable the default full chip erase (:mass-erase:force)
    [switch]$SkipFlash,                        # Skip DFU flash; run dump / OSD / acc calibration on a connected FC
    [switch]$SkipAccCalib,                     # Skip MSP accelerometer calibration
    [switch]$PromptBeforeCalib,                # Pause and ask before calibrating the accelerometer
    [switch]$NoDialogs,                        # Never open file dialogs; empty optional paths are skipped
    [switch]$Loop,                             # Repeat for several FCs in a row
    [switch]$DryRun                            # Parse inputs and print the plan without touching hardware
)

$ErrorActionPreference = "Stop"

# Remember which parameters were given on the command line (CLI always beats the config file).
$script:CliBound = @{}
foreach ($k in $PSBoundParameters.Keys) { $script:CliBound[$k] = $true }

$script:LogFile  = ""
$script:LastPort = ""
$script:Root     = $PSScriptRoot
if (-not $script:Root) { $script:Root = (Get-Location).Path }

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')
    if ($script:LogFile) {
        try { [System.IO.File]::AppendAllText($script:LogFile, "$ts [$Level] $Message`r`n") } catch { }
    }
    if ($Level -eq 'RAW') { return }
    $color = 'Gray'
    switch ($Level) {
        'OK'    { $color = 'Green' }
        'WARN'  { $color = 'Yellow' }
        'ERROR' { $color = 'Red' }
        'STEP'  { $color = 'Cyan' }
    }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}

# ---------------------------------------------------------------------------
# File selection
# ---------------------------------------------------------------------------
function Open-InputFileDialog {
    param([string]$Title, [string]$Filter, [string]$InitialDir = "")
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = $Title
        $dlg.Filter = $Filter
        $dlg.CheckFileExists = $true
        if ($InitialDir -and (Test-Path -LiteralPath $InitialDir -PathType Container)) { $dlg.InitialDirectory = $InitialDir }
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.FileName }
    } catch {
        Write-Host "[WARN] File picker unavailable; pass the path with a parameter instead." -ForegroundColor DarkYellow
    }
    return ""
}

function Resolve-InputPath {
    param([string]$Value, [string]$Title, [string]$Filter, [string[]]$DirHints = @(),
          [string]$BaseDir = "", [bool]$AllowSkipKeyword = $false)
    if ($Value -and $Value.Trim().Length -gt 0) {
        $v = $Value.Trim().Trim('"')
        if ($AllowSkipKeyword -and ($v -match '^(none|skip)$')) { return "" }
        if (Test-Path -LiteralPath $v -PathType Leaf) { return (Resolve-Path -LiteralPath $v).Path }
        if ($BaseDir) {
            $alt0 = Join-Path $BaseDir $v
            if (Test-Path -LiteralPath $alt0 -PathType Leaf) { return (Resolve-Path -LiteralPath $alt0).Path }
        }
        $alt = Join-Path $script:Root $v
        if (Test-Path -LiteralPath $alt -PathType Leaf) { return (Resolve-Path -LiteralPath $alt).Path }
        throw "File not found: $Value"
    }
    if ($NoDialogs) { return "" }
    $initial = ""
    foreach ($d in $DirHints) { if ($d -and (Test-Path -LiteralPath $d -PathType Container)) { $initial = $d; break } }
    return (Open-InputFileDialog -Title $Title -Filter $Filter -InitialDir $initial)
}

# ---------------------------------------------------------------------------
# Config file (fc_flash.cfg)
# ---------------------------------------------------------------------------
$script:CfgStringKeys = @('Firmware', 'Dump', 'OsdCli', 'DfuUtil', 'BinAddress', 'ComPort', 'LogsDir')
$script:CfgIntKeys    = @('DfuWaitSec', 'PortWaitSec', 'ReplugWaitSec', 'CmdTimeoutMs', 'AccSettleSec', 'AccCalibWaitMs')
$script:CfgBoolKeys   = @('NoFullErase', 'SkipFlash', 'SkipAccCalib', 'PromptBeforeCalib', 'NoDialogs', 'Loop', 'DryRun')

function ConvertTo-ConfigBool {
    param([string]$Value, [string]$KeyName = "")
    switch -Regex ($Value.Trim().ToLowerInvariant()) {
        '^(true|1|yes|on)$'  { return $true }
        '^(false|0|no|off)$' { return $false }
    }
    throw "Config: invalid boolean '$Value' for '$KeyName' (use true/false, yes/no, 1/0, on/off)"
}

function Read-FlashConfig {
    param([string]$Path)
    $values = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $unknown = New-Object 'System.Collections.Generic.List[string]'
    $known = @($script:CfgStringKeys) + @($script:CfgIntKeys) + @($script:CfgBoolKeys)
    $lines = [System.IO.File]::ReadAllLines($Path, [System.Text.Encoding]::UTF8)
    $lineNo = 0
    foreach ($raw in $lines) {
        $lineNo++
        $t = $raw.Trim()
        if ($t.Length -eq 0 -or $t.StartsWith('#') -or $t.StartsWith(';')) { continue }
        $eq = $t.IndexOf('=')
        if ($eq -lt 1) { throw "Config line ${lineNo}: expected 'Key = value'" }
        $key = $t.Substring(0, $eq).Trim()
        $val = $t.Substring($eq + 1).Trim()
        if ($val.Length -ge 2 -and (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'")))) {
            $val = $val.Substring(1, $val.Length - 2).Trim()
        }
        if ($val.Length -eq 0) { continue }
        if ($known -notcontains $key) { $unknown.Add($key); continue }
        $values[$key] = $val
    }
    return [PSCustomObject]@{ Values = $values; UnknownKeys = $unknown.ToArray(); BaseDir = (Split-Path -Parent $Path) }
}

function Resolve-ConfigPath {
    param([string]$ExplicitConfig = "", [string]$ScriptRoot = "")
    if ($ExplicitConfig) {
        $c = $ExplicitConfig.Trim().Trim('"')
        if ($c -match '^(none|skip)$') { return "" }
        if (Test-Path -LiteralPath $c -PathType Leaf) { return (Resolve-Path -LiteralPath $c).Path }
        $alt = Join-Path $ScriptRoot $c
        if (Test-Path -LiteralPath $alt -PathType Leaf) { return (Resolve-Path -LiteralPath $alt).Path }
        throw "Config file not found: $ExplicitConfig"
    }
    $def = Join-Path $ScriptRoot 'fc_flash.cfg'
    if (Test-Path -LiteralPath $def -PathType Leaf) { return (Resolve-Path -LiteralPath $def).Path }
    return ""
}

function Apply-FlashConfig {
    param([hashtable]$CfgValues, [hashtable]$CliBound)
    $applied = New-Object 'System.Collections.Generic.List[string]'
    $overridden = New-Object 'System.Collections.Generic.List[string]'
    foreach ($key in @($CfgValues.Keys)) {
        $name = $null
        foreach ($k in (@($script:CfgStringKeys) + @($script:CfgIntKeys) + @($script:CfgBoolKeys))) {
            if ($k -ieq $key) { $name = $k; break }
        }
        if (-not $name) { continue }
        if ($CliBound.ContainsKey($name)) { $overridden.Add($name); continue }
        $raw = [string]$CfgValues[$key]
        if ($script:CfgIntKeys -contains $name) {
            $n = 0
            if (-not [int]::TryParse($raw, [ref]$n)) { throw "Config: '$name' must be an integer, got '$raw'" }
            Set-Variable -Name $name -Value $n -Scope Script
        } elseif ($script:CfgBoolKeys -contains $name) {
            Set-Variable -Name $name -Value ([bool](ConvertTo-ConfigBool -Value $raw -KeyName $name)) -Scope Script
        } else {
            Set-Variable -Name $name -Value $raw -Scope Script
        }
        $applied.Add($name)
    }
    return [PSCustomObject]@{ Applied = $applied.ToArray(); Overridden = $overridden.ToArray() }
}

function Resolve-LogsDir {
    param([string]$LogsDirValue, [string]$ScriptRoot, [string]$CfgBase = "", [bool]$FromCli = $false)
    if (-not $LogsDirValue) { return (Join-Path $ScriptRoot 'logs') }
    if ($CfgBase -and (-not $FromCli) -and (-not [System.IO.Path]::IsPathRooted($LogsDirValue))) {
        return (Join-Path $CfgBase $LogsDirValue)
    }
    return $LogsDirValue
}

function Find-DfuUtil {
    param([string]$ExplicitPath = "", [string]$ScriptRoot = "")
    if ($ExplicitPath) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) { return (Resolve-Path -LiteralPath $ExplicitPath).Path }
        throw "dfu-util not found at: $ExplicitPath"
    }
    $cands = @()
    if ($ScriptRoot) {
        $cands += (Join-Path $ScriptRoot 'dfu-util.exe')
        $cands += (Join-Path $ScriptRoot 'tools\dfu-util.exe')
        $cands += (Join-Path $ScriptRoot 'tools\dfu-util\dfu-util.exe')
    }
    foreach ($c in $cands) { if (Test-Path -LiteralPath $c -PathType Leaf) { return $c } }
    $cmd = Get-Command dfu-util -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($env:USERPROFILE) {
        foreach ($c in @(
            (Join-Path $env:USERPROFILE 'scoop\shims\dfu-util.exe'),
            (Join-Path $env:USERPROFILE 'scoop\apps\dfu-util\current\bin\dfu-util.exe')
        )) { if (Test-Path -LiteralPath $c -PathType Leaf) { return $c } }
    }
    throw "dfu-util.exe not found. Install it with: scoop install dfu-util"
}

# ---------------------------------------------------------------------------
# Firmware parsing
# ---------------------------------------------------------------------------
function New-Segment {
    param([uint64]$Address, [byte[]]$Data)
    return [PSCustomObject]@{
        Address    = [uint64]$Address
        AddressHex = ("0x{0:X8}" -f [uint64]$Address)
        Data       = $Data
        Length     = $Data.Length
    }
}

function Read-IntelHex {
    param([string]$Path, [int]$MaxGapFillBytes = 4096)
    $lines  = [System.IO.File]::ReadAllLines($Path)
    $chunks = New-Object 'System.Collections.Generic.List[object]'
    $upper  = [uint64]0
    $lineNo = 0
    foreach ($raw in $lines) {
        $lineNo++
        $line = $raw.Trim()
        if ($line.Length -eq 0) { continue }
        if ($line[0] -ne ':') { throw "Intel HEX line ${lineNo}: missing ':' start code" }
        if ($line.Length -lt 11 -or ((($line.Length - 1) % 2) -ne 0)) { throw "Intel HEX line ${lineNo}: bad record length" }
        $n = [int](($line.Length - 1) / 2)
        $b = New-Object byte[] $n
        try {
            for ($i = 0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($line.Substring(1 + 2 * $i, 2), 16) }
        } catch { throw "Intel HEX line ${lineNo}: invalid hex digits" }
        $sum = 0
        foreach ($x in $b) { $sum += [int]$x }
        if (($sum -band 0xFF) -ne 0) { throw "Intel HEX line ${lineNo}: checksum mismatch" }
        $len = [int]$b[0]
        if ($n -ne ($len + 5)) { throw "Intel HEX line ${lineNo}: byte count does not match record length" }
        $addr16 = (([int]$b[1]) -shl 8) -bor ([int]$b[2])
        $type = [int]$b[3]
        if ($type -eq 0) {
            $data = New-Object byte[] $len
            [Array]::Copy($b, 4, $data, 0, $len)
            $chunks.Add([PSCustomObject]@{ Address = ([uint64]$upper + [uint64]$addr16); Data = $data })
        } elseif ($type -eq 1) {
            break
        } elseif ($type -eq 2) {
            if ($len -ne 2) { throw "Intel HEX line ${lineNo}: record type 2 must have 2 data bytes (got $len)" }
            $seg16 = (([int]$b[4]) -shl 8) -bor ([int]$b[5])
            $upper = [uint64]$seg16 * [uint64]16
        } elseif ($type -eq 4) {
            if ($len -ne 2) { throw "Intel HEX line ${lineNo}: record type 4 must have 2 data bytes (got $len)" }
            $lin16 = (([int]$b[4]) -shl 8) -bor ([int]$b[5])
            $upper = [uint64]$lin16 * [uint64]65536
        } elseif ($type -eq 3 -or $type -eq 5) {
            # start address records are irrelevant for DFU
        } else {
            throw "Intel HEX line ${lineNo}: unsupported record type $type"
        }
    }
    if ($chunks.Count -eq 0) { throw "Intel HEX file has no data records: $Path" }

    $sorted = @($chunks | Sort-Object Address)
    $segs   = New-Object 'System.Collections.Generic.List[object]'
    $buf    = $null
    $curStart = [uint64]0
    $curEnd   = [uint64]0
    foreach ($c in $sorted) {
        if ($null -eq $buf) {
            $buf = New-Object 'System.Collections.Generic.List[byte]'
            $curStart = [uint64]$c.Address
        } else {
            if ([uint64]$c.Address -lt $curEnd) { throw ("Intel HEX has overlapping data at 0x{0:X8}" -f [uint64]$c.Address) }
            $gap = [uint64]([uint64]$c.Address - $curEnd)
            if ($gap -le [uint64]$MaxGapFillBytes) {
                if ($gap -gt 0) {
                    $fill = New-Object byte[] ([int]$gap)
                    for ($k = 0; $k -lt $fill.Length; $k++) { $fill[$k] = 0xFF }
                    $buf.AddRange($fill)
                }
            } else {
                $segs.Add((New-Segment -Address $curStart -Data $buf.ToArray()))
                $buf = New-Object 'System.Collections.Generic.List[byte]'
                $curStart = [uint64]$c.Address
            }
        }
        $buf.AddRange([byte[]]$c.Data)
        $curEnd = [uint64]$c.Address + [uint64]$c.Data.Length
    }
    if ($null -ne $buf) { $segs.Add((New-Segment -Address $curStart -Data $buf.ToArray())) }
    return $segs.ToArray()
}

function Prepare-FirmwareSegments {
    param([string]$FirmwarePath, [string]$BinAddress = "0x08000000")
    $ext = [System.IO.Path]::GetExtension($FirmwarePath).ToLowerInvariant()
    if ($ext -eq '.hex') {
        return (Read-IntelHex -Path $FirmwarePath)
    } elseif ($ext -eq '.bin') {
        $bytes = [System.IO.File]::ReadAllBytes($FirmwarePath)
        if ($bytes.Length -eq 0) { throw "Firmware .bin file is empty: $FirmwarePath" }
        $addr = [Convert]::ToUInt64($BinAddress.Trim().Replace('0x', '').Replace('0X', ''), 16)
        return (New-Segment -Address $addr -Data $bytes)
    }
    throw "Unsupported firmware extension '$ext' (use .hex or .bin)"
}

function Write-TempSegments {
    param([object[]]$Segments)
    $dir = Join-Path $env:TEMP ("fc_flash_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $files = New-Object 'System.Collections.Generic.List[object]'
    $idx = 0
    foreach ($s in $Segments) {
        $p = Join-Path $dir ("seg_{0:D2}_{1}.bin" -f $idx, $s.AddressHex)
        [System.IO.File]::WriteAllBytes($p, [byte[]]$s.Data)
        $files.Add([PSCustomObject]@{ Segment = $s; Path = $p })
        $idx++
    }
    return [PSCustomObject]@{ TempDir = $dir; Files = $files.ToArray() }
}

# ---------------------------------------------------------------------------
# DFU
# ---------------------------------------------------------------------------
function Parse-DfuList {
    param([string[]]$Lines)
    $res = New-Object 'System.Collections.Generic.List[object]'
    foreach ($l in $Lines) {
        $m = [regex]::Match([string]$l, 'Found DFU:\s*\[([0-9A-Fa-f]{4}:[0-9A-Fa-f]{4})\].*?\balt=(\d+),\s*name="([^"]*)"')
        if (-not $m.Success) { continue }
        $vp = $m.Groups[1].Value.ToLowerInvariant()
        if ($vp -ne '0483:df11' -and $vp -ne '2e3c:df11') { continue }
        $base = $null
        $bm = [regex]::Match($m.Groups[3].Value, '/0x([0-9A-Fa-f]+)/')
        if ($bm.Success) { $base = [Convert]::ToUInt64($bm.Groups[1].Value, 16) }
        $serial = ""
        $sm = [regex]::Match([string]$l, 'serial="([^"]*)"')
        if ($sm.Success) { $serial = $sm.Groups[1].Value }
        $res.Add([PSCustomObject]@{
            VidPid      = $vp
            Alt         = [int]$m.Groups[2].Value
            Name        = $m.Groups[3].Value
            BaseAddress = $base
            Serial      = $serial
        })
    }
    return $res.ToArray()
}

function Select-AltForAddress {
    param([object[]]$AltEntries, [uint64]$Address)
    $best = $null
    foreach ($e in $AltEntries) {
        if ($null -eq $e.BaseAddress) { continue }
        if ([uint64]$e.BaseAddress -le $Address) {
            if ($null -eq $best -or [uint64]$e.BaseAddress -gt [uint64]$best.BaseAddress) { $best = $e }
        }
    }
    if ($null -eq $best) {
        foreach ($e in $AltEntries) { if ($e.Alt -eq 0) { $best = $e; break } }
        if ($null -eq $best) { $best = $AltEntries[0] }
        Write-Log ("No DFU alt covers address 0x{0:X8}; falling back to alt {1}" -f $Address, $best.Alt) 'WARN'
    }
    return $best
}

function Get-DfuFlashArgs {
    param([string]$VidPid, [object[]]$SegmentFiles, [object[]]$AltEntries, [bool]$FullErase)
    $erased = New-Object 'System.Collections.Generic.HashSet[int]'
    $out = New-Object 'System.Collections.Generic.List[object]'
    $count = @($SegmentFiles).Count
    for ($i = 0; $i -lt $count; $i++) {
        $item = $SegmentFiles[$i]
        $seg  = $item.Segment
        $alt  = [int](Select-AltForAddress -AltEntries $AltEntries -Address ([uint64]$seg.Address)).Alt
        $addr = [string]$seg.AddressHex
        if ($FullErase -and -not $erased.Contains($alt)) {
            $addr += ':mass-erase:force'
            [void]$erased.Add($alt)
        }
        $isLast = ($i -eq ($count - 1))
        if ($isLast) { $addr += ':leave' }
        $out.Add([PSCustomObject]@{
            Alt       = $alt
            DfuseAddr = $addr
            FilePath  = $item.Path
            IsLast    = $isLast
            Args      = @('-d', $VidPid, '-a', "$alt", '-s', $addr, '-D', $item.Path)
        })
    }
    return $out.ToArray()
}

function Wait-DfuDevice {
    param([string]$DfuUtilPath, [int]$TimeoutSec)
    Write-Log "Waiting for a flight controller in DFU boot mode (STM32 BOOTLOADER)..." 'STEP'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $warned = $false
    $prev = $ErrorActionPreference
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $lines = @()
        $ErrorActionPreference = 'Continue'
        try { $lines = @(& $DfuUtilPath -l 2>&1 | ForEach-Object { "$_" }) } catch { } finally { $ErrorActionPreference = $prev }
        $entries = @(Parse-DfuList -Lines $lines)
        if ($entries.Count -gt 0) {
            Start-Sleep -Milliseconds 500
            Write-Log ("DFU device found: {0} ({1} alt setting(s))" -f $entries[0].VidPid, $entries.Count) 'OK'
            return $entries
        }
        if (-not $warned -and $sw.Elapsed.TotalSeconds -gt 5) {
            $warned = $true
            if (Test-DfuDevicePresent) {
                Write-Log "Windows sees the DFU device but dfu-util cannot open it. Install the WinUSB driver (Zadig / ImpulseRC Driver Fixer) and close Betaflight Configurator." 'WARN'
            }
            Write-Log "Still waiting... hold the BOOT button, then plug in USB." 'INFO'
        }
        Start-Sleep -Milliseconds 750
    }
    throw "Timed out after $TimeoutSec s waiting for a DFU device."
}

function Invoke-DfuFlash {
    param([string]$DfuUtilPath, [object[]]$PlanItems)
    foreach ($item in $PlanItems) {
        Write-Log ("dfu-util " + ($item.Args -join ' ')) 'STEP'
        $lines = New-Object 'System.Collections.Generic.List[string]'
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $code = 0
        try {
            & $DfuUtilPath @($item.Args) 2>&1 | ForEach-Object {
                $t = "$_"
                $lines.Add($t)
                Write-Log $t 'RAW'
                Write-Host $t
            }
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $prev }
        $all = ($lines -join "`n")
        $doneOk = ($all -match 'Download done\.|File downloaded successfully')
        if ($code -eq 0) { continue }
        if ($item.IsLast -and $doneOk) {
            Write-Log "dfu-util exit code $code after :leave is expected (MCU reset); download completed." 'INFO'
            continue
        }
        throw "dfu-util failed (exit code $code) for segment $($item.DfuseAddr)"
    }
    Write-Log "Firmware flashed." 'OK'
}

# ---------------------------------------------------------------------------
# COM port handling
# ---------------------------------------------------------------------------
function Get-SerialPortNames {
    return @([System.IO.Ports.SerialPort]::GetPortNames())
}

function Test-DfuDevicePresent {
    try {
        $pnp = @(Get-CimInstance -ClassName Win32_PnPEntity `
            -Filter "PNPDeviceID LIKE '%VID_0483&PID_DF11%' OR PNPDeviceID LIKE '%VID_2E3C&PID_DF11%'" `
            -ErrorAction Stop |
            Where-Object { $_.PNPDeviceID -match 'VID_0483&PID_DF11|VID_2E3C&PID_DF11' })
        return ($pnp.Count -gt 0)
    } catch {
        return $false
    }
}

function Get-VcpPortNames {
    $names = New-Object 'System.Collections.Generic.List[string]'
    try {
        $devs = @(Get-CimInstance -ClassName Win32_PnPEntity `
            -Filter "PNPDeviceID LIKE '%VID_0483&PID_5740%' OR PNPDeviceID LIKE '%VID_2E3C%'" `
            -ErrorAction Stop |
            Where-Object {
                $_.PNPDeviceID -match 'VID_0483&PID_5740|VID_2E3C' -and
                $_.PNPDeviceID -notmatch 'PID_DF11' -and
                ($null -eq $_.Status -or $_.Status -eq 'OK')
            })
        foreach ($d in $devs) {
            $m = [regex]::Match([string]$d.Name, '\((COM\d+)\)')
            if ($m.Success) { $names.Add($m.Groups[1].Value) }
        }
    } catch { }
    return $names.ToArray()
}

function Test-SerialPortOpenable {
    param([string]$PortName)
    $p = New-Object System.IO.Ports.SerialPort $PortName, 115200, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
    $p.DtrEnable = $true
    $p.RtsEnable = $false
    $p.ReadTimeout = 200
    $p.WriteTimeout = 500
    $p.Encoding = [System.Text.Encoding]::ASCII
    try {
        $p.Open()
        return [PSCustomObject]@{ Ok = $true; Error = "" }
    } catch {
        return [PSCustomObject]@{ Ok = $false; Error = $_.Exception.Message }
    } finally {
        try { if ($p.IsOpen) { $p.Close() } } catch { }
        try { $p.Dispose() } catch { }
    }
}

function Select-BetaflightPortCandidate {
    param(
        [string]$ExplicitPort = "",
        [string[]]$PresentPorts = @(),
        [string[]]$VcpPorts = @(),
        [string[]]$BaselinePorts = @(),
        [bool]$AfterFlash = $false,
        [bool]$WaitForDisconnectFirst = $false,
        [string]$LastPort = ""
    )
    if ($ExplicitPort) {
        if ($PresentPorts -contains $ExplicitPort) { return $ExplicitPort }
        return ""
    }
    if ($PresentPorts.Count -eq 0) { return "" }

    $presentVcp = @($VcpPorts | Where-Object { $PresentPorts -contains $_ })
    $effectiveBaseline = if ($WaitForDisconnectFirst -and $LastPort) {
        @($BaselinePorts | Where-Object { $_ -ne $LastPort })
    } else {
        @($BaselinePorts)
    }
    $newVcp = @($presentVcp | Where-Object { $effectiveBaseline -notcontains $_ })
    $newAny = @($PresentPorts | Where-Object { $effectiveBaseline -notcontains $_ })

    if ($AfterFlash -or $WaitForDisconnectFirst) {
        if ($newVcp.Count -gt 0) { return $newVcp[0] }
        if ($newAny.Count -gt 0) { return $newAny[0] }
        return ""
    }

    if ($presentVcp.Count -eq 1) { return $presentVcp[0] }
    if ($presentVcp.Count -gt 1) {
        throw ("Multiple Betaflight/STM32 VCP COM ports detected ({0}). Specify -ComPort <COMx> to select the target flight controller." -f ($presentVcp -join ', '))
    }
    if ($newVcp.Count -gt 0) { return $newVcp[0] }
    if ($newAny.Count -gt 0) { return $newAny[0] }
    return ""
}

function Wait-BetaflightPort {
    param(
        [string]$ExplicitPort = "",
        [string[]]$BaselinePorts = @(),
        [int]$TimeoutSec = 35,
        [int]$ReplugTimeoutSec = 120,
        [bool]$WaitForDisconnectFirst = $false,
        [bool]$AfterFlash = $false,
        [int]$PollMs = 400,
        [int]$SettleMs = 800,
        [int]$ReleaseMs = 300,
        [int]$OpenRetriesBeforeReplug = 5,
        [double]$DfuPromptDelaySec = 3.0,
        [double]$NoPortPromptDelaySec = 6.0,
        [int]$ReprobeIntervalMs = 500,
        [double]$StillWaitingHintSec = 10.0
    )
    if ($WaitForDisconnectFirst) {
        Start-Sleep -Milliseconds 1500
        if ($script:LastPort) {
            $dsw = [System.Diagnostics.Stopwatch]::StartNew()
            while ($dsw.Elapsed.TotalSeconds -lt 6) {
                $present = @(Get-SerialPortNames)
                if ($present -notcontains $script:LastPort) { break }
                Start-Sleep -Milliseconds 200
            }
        }
    }
    Write-Log "Waiting for the Betaflight USB COM port..." 'STEP'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $deadlineSec     = [double]$TimeoutSec
    $replugState     = 'none'   # none | wait_disconnect | wait_reconnect
    $stuckPort       = ""
    $stuckDfu        = $false
    $portFailName    = ""
    $portFailCount   = 0
    $lastOpenErr     = ""
    $dfuSeenAt       = $null
    $promptedNoPort  = $false
    $replugCount     = 0
    $replugEnteredAt = $null
    $lastHintAt      = $null
    $lastReprobeAtMs = -1

    while ($sw.Elapsed.TotalSeconds -lt $deadlineSec) {
        $present = @(Get-SerialPortNames)

        if ($replugState -eq 'wait_disconnect') {
            $portGone   = (-not $stuckPort) -or ($present -notcontains $stuckPort)
            $dfuPresent = if ($stuckDfu) { [bool](Test-DfuDevicePresent) } else { $false }
            $dfuGone    = (-not $stuckDfu) -or (-not $dfuPresent)
            if ($portGone -and $dfuGone) {
                Write-Log "USB cable disconnected. Plug the flight controller back in (do NOT hold BOOT)..." 'INFO'
                $replugState     = 'wait_reconnect'
                $stuckPort       = ""
                $stuckDfu        = $false
                $portFailName    = ""
                $portFailCount   = 0
                $dfuSeenAt       = $null
                $replugCount++
                $replugEnteredAt = $sw.Elapsed.TotalSeconds
                $lastHintAt      = $null
                $lastReprobeAtMs = -1
                Start-Sleep -Milliseconds ([Math]::Min($PollMs, 150))
                continue
            }
            if ($stuckPort -and ($present -contains $stuckPort) -and (-not $dfuPresent)) {
                if ($lastReprobeAtMs -lt 0 -or ($sw.ElapsedMilliseconds - $lastReprobeAtMs) -ge $ReprobeIntervalMs) {
                    $lastReprobeAtMs = $sw.ElapsedMilliseconds
                    $probe = Test-SerialPortOpenable -PortName $stuckPort
                    if ($probe.Ok) {
                        if ($ReleaseMs -gt 0) { Start-Sleep -Milliseconds $ReleaseMs }
                        $script:LastPort = $stuckPort
                        Write-Log "Betaflight flight controller ready on $stuckPort" 'OK'
                        return $stuckPort
                    }
                    $lastOpenErr = [string]$probe.Error
                    if ($lastOpenErr -match 'does not exist') {
                        Write-Log "USB cable disconnected. Plug the flight controller back in (do NOT hold BOOT)..." 'INFO'
                        $replugState     = 'wait_reconnect'
                        $stuckPort       = ""
                        $stuckDfu        = $false
                        $portFailName    = ""
                        $portFailCount   = 0
                        $dfuSeenAt       = $null
                        $replugCount++
                        $replugEnteredAt = $sw.Elapsed.TotalSeconds
                        $lastHintAt      = $null
                        $lastReprobeAtMs = -1
                        Start-Sleep -Milliseconds ([Math]::Min($PollMs, 150))
                        continue
                    }
                }
            }
            if ($null -ne $replugEnteredAt) {
                $waitElapsed = $sw.Elapsed.TotalSeconds - $replugEnteredAt
                $sinceHint   = if ($null -eq $lastHintAt) { $waitElapsed } else { $sw.Elapsed.TotalSeconds - $lastHintAt }
                if ($waitElapsed -ge $StillWaitingHintSec -and $sinceHint -ge $StillWaitingHintSec) {
                    $lastHintAt = $sw.Elapsed.TotalSeconds
                    if ($stuckPort -and ($present -contains $stuckPort)) {
                        Write-Log "$stuckPort is still present and cannot be opened ($lastOpenErr). Unplug the USB cable for 2+ seconds and plug back in; if it stays stuck after unplugging, another process or background tab (Betaflight Configurator/WebSerial, VS Code/PlatformIO, slicer, etc.) may still hold $stuckPort open." 'WARN'
                    } elseif ($stuckDfu) {
                        Write-Log "STM32/AT32 BOOTLOADER (DFU) device is still connected. Unplug the USB cable and plug it back in without holding BOOT." 'INFO'
                    }
                }
            }
            Start-Sleep -Milliseconds ([Math]::Min($PollMs, 150))
            continue
        }

        $vcp = if (-not $ExplicitPort -and $present.Count -gt 0) { @(Get-VcpPortNames) } else { @() }
        $found = Select-BetaflightPortCandidate -ExplicitPort $ExplicitPort -PresentPorts $present -VcpPorts $vcp `
            -BaselinePorts $BaselinePorts -AfterFlash $AfterFlash -WaitForDisconnectFirst $WaitForDisconnectFirst -LastPort $script:LastPort

        $dfuPresent = if (-not $found) { [bool](Test-DfuDevicePresent) } else { $false }

        if ($replugState -eq 'wait_reconnect' -and $dfuPresent -and -not $found) {
            Write-Log "Flight controller reconnected in STM32/AT32 BOOTLOADER (DFU) mode instead of regular Betaflight mode. Unplug and re-plug again WITHOUT holding BOOT..." 'WARN'
            $stuckDfu        = $true
            $stuckPort       = ""
            $replugState     = 'wait_disconnect'
            $replugEnteredAt = $sw.Elapsed.TotalSeconds
            $lastHintAt      = $null
            $lastReprobeAtMs = -1
            $deadlineSec     = [Math]::Max($deadlineSec, $sw.Elapsed.TotalSeconds + $ReplugTimeoutSec)
            Start-Sleep -Milliseconds $PollMs
            continue
        }

        if ($found) {
            if ($found -ne $portFailName) {
                if ($SettleMs -gt 0) { Start-Sleep -Milliseconds $SettleMs }
                $portFailName  = $found
                $portFailCount = 0
            }
            $probe = Test-SerialPortOpenable -PortName $found
            if ($probe.Ok) {
                if ($ReleaseMs -gt 0) { Start-Sleep -Milliseconds $ReleaseMs }
                $script:LastPort = $found
                Write-Log "Betaflight flight controller ready on $found" 'OK'
                return $found
            }
            $portFailCount++
            $lastOpenErr = [string]$probe.Error
            if ($portFailCount -ge $OpenRetriesBeforeReplug) {
                Write-Log "$found is detected but cannot be opened ($lastOpenErr)." 'WARN'
                if ($replugCount -gt 0) {
                    Write-Log "Still cannot open $found after replug (make sure Betaflight Configurator or another terminal is not using it). Unplug and re-plug the USB cable (do NOT hold BOOT)..." 'STEP'
                } else {
                    Write-Log "Unplug and re-plug the USB cable (do NOT hold BOOT) so the FC boots as a regular Betaflight device..." 'STEP'
                }
                $stuckPort       = $found
                $stuckDfu        = $false
                $replugState     = 'wait_disconnect'
                $replugEnteredAt = $sw.Elapsed.TotalSeconds
                $lastHintAt      = $null
                $lastReprobeAtMs = $sw.ElapsedMilliseconds
                $deadlineSec     = [Math]::Max($deadlineSec, $sw.Elapsed.TotalSeconds + $ReplugTimeoutSec)
            }
            Start-Sleep -Milliseconds $PollMs
            continue
        }

        if ($replugState -eq 'none') {
            if ($dfuPresent) {
                if ($null -eq $dfuSeenAt) { $dfuSeenAt = $sw.Elapsed.TotalSeconds }
                $dfuDelay = if ($AfterFlash) { $DfuPromptDelaySec } else { 0.0 }
                if (($sw.Elapsed.TotalSeconds - $dfuSeenAt) -ge $dfuDelay) {
                    Write-Log "Flight controller is in STM32/AT32 BOOTLOADER (DFU) mode instead of regular Betaflight mode." 'WARN'
                    Write-Log "Unplug and re-plug the USB cable (do NOT hold BOOT) so the FC boots as a regular Betaflight device..." 'STEP'
                    $stuckDfu        = $true
                    $stuckPort       = ""
                    $replugState     = 'wait_disconnect'
                    $replugEnteredAt = $sw.Elapsed.TotalSeconds
                    $lastHintAt      = $null
                    $lastReprobeAtMs = -1
                    $deadlineSec     = [Math]::Max($deadlineSec, $sw.Elapsed.TotalSeconds + $ReplugTimeoutSec)
                }
            } else {
                $dfuSeenAt = $null
                if (-not $promptedNoPort -and $sw.Elapsed.TotalSeconds -ge $NoPortPromptDelaySec) {
                    $promptedNoPort  = $true
                    Write-Log "Betaflight COM port has not appeared yet. Unplug and re-plug the USB cable (do NOT hold BOOT) so the FC boots as a regular Betaflight device..." 'STEP'
                    $replugState     = 'wait_reconnect'
                    $replugEnteredAt = $sw.Elapsed.TotalSeconds
                    $lastHintAt      = $null
                    $deadlineSec     = [Math]::Max($deadlineSec, $sw.Elapsed.TotalSeconds + $ReplugTimeoutSec)
                }
            }
        }
        Start-Sleep -Milliseconds $PollMs
    }

    if ($replugState -eq 'wait_disconnect') {
        $extra = if ($lastOpenErr) { " Last open error: $lastOpenErr" } else { "" }
        if ($stuckPort) {
            throw "Timed out waiting for $stuckPort to disconnect or become available.$extra"
        }
        throw "Timed out waiting for the USB cable to be unplugged.$extra"
    }
    if ($replugState -eq 'wait_reconnect') {
        $extra = if ($lastOpenErr) { " Last open error: $lastOpenErr" } else { "" }
        throw "Timed out waiting for the flight controller to reconnect as a regular Betaflight COM port.$extra"
    }
    $extra = if ($lastOpenErr) { " Last open error: $lastOpenErr" } else { "" }
    throw "Timed out after $TimeoutSec s waiting for the Betaflight COM port.$extra"
}

function Open-SerialPortWithRetry {
    param([string]$PortName, [int]$Retries = 5)
    $lastErr = $null
    for ($a = 1; $a -le $Retries; $a++) {
        $p = New-Object System.IO.Ports.SerialPort $PortName, 115200, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
        $p.DtrEnable = $true
        $p.RtsEnable = $false
        $p.ReadTimeout = 200
        $p.WriteTimeout = 2000
        $p.Encoding = [System.Text.Encoding]::ASCII
        try {
            $p.Open()
            return $p
        } catch {
            $lastErr = $_
            try { $p.Dispose() } catch { }
            Start-Sleep -Milliseconds 500
        }
    }
    throw "Cannot open $PortName (try unplugging and re-plugging the USB cable, and make sure Betaflight Configurator or another terminal is not using it): $($lastErr.Exception.Message)"
}

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
function Get-DumpHeader {
    param([string[]]$RawLines)
    foreach ($l in $RawLines) {
        $m = [regex]::Match([string]$l, '^\s*#\s*Betaflight\s*/\s*(.+)$')
        if ($m.Success) { return $m.Groups[1].Value.Trim() }
    }
    return ""
}

function Get-BfVersionInfo {
    param([string]$Text)
    $m = [regex]::Match($Text, '(\S+)\s*\((\w+)\)\s*(\d+\.\d+\.\d+)')
    if ($m.Success) {
        return [PSCustomObject]@{ Mcu = $m.Groups[1].Value; Target = $m.Groups[2].Value; Version = $m.Groups[3].Value }
    }
    return $null
}

function Get-CliCommands {
    param([string[]]$RawLines)
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($l in $RawLines) {
        $t = ([string]$l).Trim()
        if ($t.Length -eq 0) { continue }
        if ($t.StartsWith('#')) { continue }
        if ($t -match '^(save|exit)(\s*#.*)?$') { continue }
        $out.Add($t)
    }
    return $out.ToArray()
}

function Read-CliResponse {
    param($Port, [int]$TimeoutMs, [bool]$WaitPrompt = $true)
    $sb = New-Object System.Text.StringBuilder
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $timedOut = $true
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if (($Port.PSObject.Properties.Name -contains 'IsOpen') -and (-not $Port.IsOpen)) {
            throw (New-Object System.IO.IOException "Serial port is closed")
        }
        $s = ""
        try {
            $s = $Port.ReadExisting()
        } catch [System.TimeoutException] {
            $s = ""
        }
        if ($s -and $s.Length -gt 0) {
            [void]$sb.Append($s)
        } else {
            if ($WaitPrompt -and $sb.Length -ge 2) {
                $cur = $sb.ToString()
                if ($cur -eq '# ' -or $cur.EndsWith("`n# ") -or $cur.EndsWith("`r# ")) {
                    Start-Sleep -Milliseconds 40
                    if ($Port.BytesToRead -eq 0) { $timedOut = $false; break }
                }
            }
            Start-Sleep -Milliseconds 15
        }
    }
    return [PSCustomObject]@{ Text = $sb.ToString(); TimedOut = $timedOut }
}

function Open-CliSession {
    param([string]$PortName)
    $port = Open-SerialPortWithRetry -PortName $PortName
    try {
        for ($a = 1; $a -le 3; $a++) {
            $port.DiscardInBuffer()
            $port.Write("#`r`n")
            $r = Read-CliResponse -Port $port -TimeoutMs 2500
            if (-not $r.TimedOut) { return $port }
        }
    } catch {
        try { $port.Dispose() } catch { }
        throw
    }
    try { $port.Dispose() } catch { }
    throw "Betaflight CLI did not respond on $PortName"
}

function Invoke-CliLine {
    param($Port, [string]$Command, [int]$TimeoutMs = 3000)
    $to = $TimeoutMs
    if ($Command -match '^(defaults|batch\s+end)') { $to = [Math]::Max($TimeoutMs, 10000) }
    $Port.DiscardInBuffer()
    $Port.Write($Command + "`r`n")
    $r = Read-CliResponse -Port $Port -TimeoutMs $to
    $hasErr = ($r.Text -match '###ERROR|Invalid name|Invalid value|Unknown command|Parse error')
    return [PSCustomObject]@{ Command = $Command; Response = $r.Text; HasError = $hasErr; TimedOut = $r.TimedOut }
}

function Invoke-CliScript {
    param([string]$PortName, [string[]]$Commands, [string]$DumpHeader = "", [string]$Label = "CLI", [int]$TimeoutMs = 3000)
    Write-Log "${Label}: applying $($Commands.Count) CLI command(s) on $PortName" 'STEP'
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $timeouts = New-Object 'System.Collections.Generic.List[string]'
    $sent = 0
    $fcVersion = ""
    $port = Open-CliSession -PortName $PortName
    try {
        $v = Invoke-CliLine -Port $port -Command 'version' -TimeoutMs $TimeoutMs
        Write-Log $v.Response 'RAW'
        $fcInfo = Get-BfVersionInfo -Text $v.Response
        if ($fcInfo) {
            $fcVersion = "{0} ({1}) {2}" -f $fcInfo.Mcu, $fcInfo.Target, $fcInfo.Version
            Write-Log "FC reports: $fcVersion" 'INFO'
            if ($DumpHeader) {
                $dInfo = Get-BfVersionInfo -Text $DumpHeader
                if ($dInfo -and ($dInfo.Target -ne $fcInfo.Target -or $dInfo.Version -ne $fcInfo.Version)) {
                    Write-Log ("Dump was taken from {0} ({1}) {2} but FC runs {3}; some lines may fail." -f $dInfo.Mcu, $dInfo.Target, $dInfo.Version, $fcVersion) 'WARN'
                }
            }
        }
        $total = $Commands.Count
        foreach ($cmd in $Commands) {
            $r = $null
            try {
                $r = Invoke-CliLine -Port $port -Command $cmd -TimeoutMs $TimeoutMs
            } catch {
                $errors.Add("$cmd => connection lost: $($_.Exception.Message)")
                Write-Log "Connection lost while sending '$cmd': $($_.Exception.Message)" 'ERROR'
                throw
            }
            $sent++
            Write-Log ("> " + $cmd + "`r`n" + $r.Response) 'RAW'
            if ($r.HasError) {
                $errors.Add("$cmd => " + ($r.Response -replace '\s+', ' ').Trim())
                Write-Log "CLI error on '$cmd': $(($r.Response -replace '\s+', ' ').Trim())" 'WARN'
            } elseif ($r.TimedOut) {
                $timeouts.Add($cmd)
                Write-Log "No prompt after '$cmd' (timeout)" 'WARN'
            }
            if (($sent % 25) -eq 0) { Write-Log "$Label progress: $sent / $total" 'INFO' }
        }
        try {
            $port.Write("save`r`n")
            Write-Log "Sent 'save'; FC is rebooting." 'OK'
            [void](Read-CliResponse -Port $port -TimeoutMs 1500 -WaitPrompt $false)
        } catch { }
    } finally {
        try { $port.Dispose() } catch { }
    }
    Write-Log ("{0}: {1} sent, {2} error(s), {3} timeout(s)" -f $Label, $sent, $errors.Count, $timeouts.Count) 'INFO'
    return [PSCustomObject]@{ Sent = $sent; Errors = $errors.ToArray(); TimedOut = $timeouts.ToArray(); FcVersion = $fcVersion }
}

# ---------------------------------------------------------------------------
# MSP v1 and accelerometer calibration
# ---------------------------------------------------------------------------
function New-MspV1Frame {
    param([byte]$CommandId, [byte[]]$Payload = @())
    $len = 0
    if ($Payload) { $len = $Payload.Length }
    $frame = New-Object 'System.Collections.Generic.List[byte]'
    $frame.Add(0x24); $frame.Add(0x4D); $frame.Add(0x3C)
    $frame.Add([byte]$len)
    $frame.Add($CommandId)
    $ck = $len -bxor [int]$CommandId
    if ($len -gt 0) {
        foreach ($p in $Payload) { $frame.Add($p); $ck = $ck -bxor [int]$p }
    }
    $frame.Add([byte]($ck -band 0xFF))
    return $frame.ToArray()
}

function Parse-MspV1Response {
    param([byte[]]$Buffer)
    if ($null -eq $Buffer) { return $null }
    $total = $Buffer.Length
    $sawIncomplete = $false
    for ($i = 0; $i -le ($total - 6); $i++) {
        if ($Buffer[$i] -ne 0x24 -or $Buffer[$i + 1] -ne 0x4D) { continue }
        $dir = [int]$Buffer[$i + 2]
        if ($dir -ne 0x3E -and $dir -ne 0x21) { continue }
        $len = [int]$Buffer[$i + 3]
        if ($total -lt ($i + 6 + $len)) {
            $sawIncomplete = $true
            continue
        }
        $cmd = [int]$Buffer[$i + 4]
        $payload = New-Object byte[] $len
        if ($len -gt 0) { [Array]::Copy($Buffer, $i + 5, $payload, 0, $len) }
        $ck = $len -bxor $cmd
        foreach ($p in $payload) { $ck = $ck -bxor [int]$p }
        $valid = ((($ck -band 0xFF) -eq [int]$Buffer[$i + 5 + $len]))
        if ($sawIncomplete -and (-not $valid)) { continue }
        return [PSCustomObject]@{
            IsError       = ($dir -eq 0x21)
            CommandId     = [byte]$cmd
            Payload       = $payload
            ChecksumValid = $valid
            ConsumedBytes = ($i + 6 + $len)
            HeaderOffset  = $i
        }
    }
    return $null
}

function Invoke-MspRequest {
    param($Port, [byte]$CommandId, [byte[]]$Payload = @(), [int]$TimeoutMs = 2000)
    $Port.DiscardInBuffer()
    $frame = [byte[]](New-MspV1Frame -CommandId $CommandId -Payload $Payload)
    $Port.Write($frame, 0, $frame.Length)
    $buf = New-Object 'System.Collections.Generic.List[byte]'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $n = $Port.BytesToRead
        if ($n -gt 0) {
            $chunk = New-Object byte[] $n
            $read = $Port.Read($chunk, 0, $n)
            if ($read -eq $n) {
                $buf.AddRange($chunk)
            } elseif ($read -gt 0) {
                $part = New-Object byte[] $read
                [Array]::Copy($chunk, 0, $part, 0, $read)
                $buf.AddRange($part)
            }
            while ($buf.Count -ge 6) {
                $resp = Parse-MspV1Response -Buffer $buf.ToArray()
                if ($null -eq $resp) { break }
                if (-not $resp.ChecksumValid) {
                    $drop = [Math]::Min($resp.HeaderOffset + 1, $buf.Count)
                    $buf.RemoveRange(0, $drop)
                    continue
                }
                if ([int]$resp.CommandId -eq [int]$CommandId) { return $resp }
                $buf.RemoveRange(0, [Math]::Min($resp.ConsumedBytes, $buf.Count))
            }
        } else {
            Start-Sleep -Milliseconds 15
        }
    }
    return $null
}

function Parse-MspStatusPayload {
    param([byte[]]$Payload)
    if ($null -eq $Payload -or $Payload.Length -lt 10) { return $null }
    $sensors = [int][BitConverter]::ToUInt16($Payload, 4)
    $flags   = [uint32][BitConverter]::ToUInt32($Payload, 6)
    return [PSCustomObject]@{
        ActiveSensors = $sensors
        HasAcc        = (($sensors -band 1) -ne 0)
        IsArmed       = (($flags -band 1) -ne 0)
    }
}

function Parse-MspAttitudePayload {
    param([byte[]]$Payload)
    if ($null -eq $Payload -or $Payload.Length -lt 6) { return $null }
    return [PSCustomObject]@{
        RollDeg  = ([double][BitConverter]::ToInt16($Payload, 0)) / 10.0
        PitchDeg = ([double][BitConverter]::ToInt16($Payload, 2)) / 10.0
        YawDeg   = [int][BitConverter]::ToInt16($Payload, 4)
    }
}

function Invoke-AccCalibration {
    param([string]$PortName, [int]$SettleSec = 2, [int]$CalibWaitMs = 2500, [bool]$PromptBeforeCalib = $false)
    $result = [PSCustomObject]@{ Status = 'failed'; RollDeg = $null; PitchDeg = $null; Message = '' }
    if ($PromptBeforeCalib) {
        $ans = Read-Host "Place the FC flat and still, press Enter to calibrate (or 's' to skip)"
        if ($ans -match '^\s*s') { $result.Status = 'skipped'; $result.Message = 'skipped by user'; return $result }
    } else {
        Write-Log "Starting automatic accelerometer calibration (keep the FC flat and still)..." 'STEP'
    }
    if ($SettleSec -gt 0) { Start-Sleep -Seconds $SettleSec }
    $port = Open-SerialPortWithRetry -PortName $PortName
    try {
        $st = Invoke-MspRequest -Port $port -CommandId 101 -TimeoutMs 2000
        if ($null -eq $st -or $st.IsError -or -not $st.ChecksumValid) {
            Write-Log "No valid MSP_STATUS reply; trying calibration anyway." 'WARN'
        } else {
            $info = Parse-MspStatusPayload -Payload $st.Payload
            if ($info) {
                if (-not $info.HasAcc) {
                    Write-Log "Accelerometer not present or disabled (acc_hardware = NONE); skipping calibration." 'WARN'
                    $result.Status = 'skipped'; $result.Message = 'no accelerometer'
                    return $result
                }
                if ($info.IsArmed) {
                    Write-Log "FC reports ARMED; skipping calibration." 'WARN'
                    $result.Status = 'skipped'; $result.Message = 'armed'
                    return $result
                }
            }
        }
        $cal = Invoke-MspRequest -Port $port -CommandId 205 -TimeoutMs 2000
        if ($null -eq $cal -or $cal.IsError -or -not $cal.ChecksumValid) {
            $result.Message = 'MSP_ACC_CALIBRATION was not acknowledged'
            Write-Log $result.Message 'ERROR'
            return $result
        }
        Write-Log "Calibration command acknowledged; waiting $CalibWaitMs ms for sampling and save..." 'INFO'
        Start-Sleep -Milliseconds $CalibWaitMs
        $at = Invoke-MspRequest -Port $port -CommandId 108 -TimeoutMs 2000
        $result.Status = 'ok'
        if ($null -ne $at -and $at.ChecksumValid -and -not $at.IsError) {
            $att = Parse-MspAttitudePayload -Payload $at.Payload
            if ($att) {
                $result.RollDeg = $att.RollDeg
                $result.PitchDeg = $att.PitchDeg
                Write-Log ("Attitude after calibration: roll {0:N1} deg, pitch {1:N1} deg, yaw {2} deg" -f $att.RollDeg, $att.PitchDeg, $att.YawDeg) 'OK'
                if ([Math]::Abs($att.RollDeg) -gt 5.0 -or [Math]::Abs($att.PitchDeg) -gt 5.0) {
                    Write-Log "Roll/pitch is not near level; the FC may not have been flat during calibration." 'WARN'
                }
            }
        } else {
            Write-Log "Could not read attitude after calibration." 'WARN'
        }
        Write-Log "Accelerometer calibrated." 'OK'
    } finally {
        try { $port.Dispose() } catch { }
    }
    return $result
}

# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
function Invoke-FcRun {
    param([string]$DfuPath, [object]$Temp, [string]$FirmwareName, [string[]]$DumpCmds, [string]$DumpHeader,
          [string]$DumpName, [string[]]$OsdCmds, [string]$OsdName)
    $baseline = @(Get-SerialPortNames)
    $sum = [ordered]@{ Firmware = $FirmwareName; Dump = $null; Osd = $null; Acc = $null }

    if (-not $SkipFlash) {
        $alts = @(Wait-DfuDevice -DfuUtilPath $DfuPath -TimeoutSec $DfuWaitSec)
        $baseline = @(Get-SerialPortNames)
        $plan = @(Get-DfuFlashArgs -VidPid $alts[0].VidPid -SegmentFiles $Temp.Files -AltEntries $alts -FullErase (-not $NoFullErase))
        Invoke-DfuFlash -DfuUtilPath $DfuPath -PlanItems $plan
    }
    $port = Wait-BetaflightPort -ExplicitPort $ComPort -BaselinePorts $baseline -TimeoutSec $PortWaitSec -ReplugTimeoutSec $ReplugWaitSec -WaitForDisconnectFirst $false -AfterFlash (-not $SkipFlash)

    $needAcc = (-not $SkipAccCalib)
    if ($DumpCmds.Count -gt 0) {
        $sum.Dump = Invoke-CliScript -PortName $port -Commands $DumpCmds -DumpHeader $DumpHeader -Label "Dump" -TimeoutMs $CmdTimeoutMs
        if ($OsdCmds.Count -gt 0 -or $needAcc) {
            $port = Wait-BetaflightPort -ExplicitPort $ComPort -BaselinePorts $baseline -TimeoutSec $PortWaitSec -ReplugTimeoutSec $ReplugWaitSec -WaitForDisconnectFirst $true
        }
    }
    if ($OsdCmds.Count -gt 0) {
        $sum.Osd = Invoke-CliScript -PortName $port -Commands $OsdCmds -DumpHeader "" -Label "OSD" -TimeoutMs $CmdTimeoutMs
        if ($needAcc) {
            $port = Wait-BetaflightPort -ExplicitPort $ComPort -BaselinePorts $baseline -TimeoutSec $PortWaitSec -ReplugTimeoutSec $ReplugWaitSec -WaitForDisconnectFirst $true
        }
    }
    if ($needAcc) {
        $sum.Acc = Invoke-AccCalibration -PortName $port -SettleSec $AccSettleSec -CalibWaitMs $AccCalibWaitMs -PromptBeforeCalib ([bool]$PromptBeforeCalib)
    }
    return $sum
}

function Get-FcRunFailures {
    param($Sum)
    $failures = New-Object 'System.Collections.Generic.List[string]'
    if ($null -eq $Sum) { return $failures.ToArray() }
    if ($Sum.Dump) {
        if (@($Sum.Dump.Errors).Count -gt 0) { $failures.Add("Dump had $(@($Sum.Dump.Errors).Count) CLI error(s)") }
        if (@($Sum.Dump.TimedOut).Count -gt 0) { $failures.Add("Dump had $(@($Sum.Dump.TimedOut).Count) CLI timeout(s)") }
    }
    if ($Sum.Osd) {
        if (@($Sum.Osd.Errors).Count -gt 0) { $failures.Add("OSD had $(@($Sum.Osd.Errors).Count) CLI error(s)") }
        if (@($Sum.Osd.TimedOut).Count -gt 0) { $failures.Add("OSD had $(@($Sum.Osd.TimedOut).Count) CLI timeout(s)") }
    }
    if ($Sum.Acc -and $Sum.Acc.Status -eq 'failed') {
        $msg = if ($Sum.Acc.Message) { "Accelerometer calibration failed: $($Sum.Acc.Message)" } else { "Accelerometer calibration failed" }
        $failures.Add($msg)
    }
    return $failures.ToArray()
}

function Write-Summary {
    param($Sum)
    Write-Log "================ SUMMARY ================" 'STEP'
    if ($Sum.Firmware) { Write-Log "Firmware : $($Sum.Firmware)" 'INFO' }
    if ($Sum.Dump) { Write-Log ("Dump     : {0} sent, {1} error(s), {2} timeout(s)" -f $Sum.Dump.Sent, $Sum.Dump.Errors.Count, $Sum.Dump.TimedOut.Count) 'INFO' }
    if ($Sum.Osd)  { Write-Log ("OSD      : {0} sent, {1} error(s), {2} timeout(s)" -f $Sum.Osd.Sent, $Sum.Osd.Errors.Count, $Sum.Osd.TimedOut.Count) 'INFO' }
    foreach ($s in @($Sum.Dump, $Sum.Osd)) {
        if ($s) { foreach ($e in $s.Errors) { Write-Log "  ERR: $e" 'WARN' } }
    }
    if ($Sum.Acc) {
        $m = "Acc calib: $($Sum.Acc.Status)"
        if ($null -ne $Sum.Acc.RollDeg) { $m += (" (roll {0:N1}, pitch {1:N1})" -f $Sum.Acc.RollDeg, $Sum.Acc.PitchDeg) }
        if ($Sum.Acc.Message) { $m += " - $($Sum.Acc.Message)" }
        Write-Log $m 'INFO'
    } else {
        Write-Log "Acc calib: not run" 'INFO'
    }
    if ($script:LogFile) { Write-Log "Log file : $script:LogFile" 'INFO' }
}

function Invoke-Main {
    $cfgPath = Resolve-ConfigPath -ExplicitConfig $Config -ScriptRoot $script:Root
    $cfgBase = ""
    $cfgInfo = $null
    $cfgApply = $null
    if ($cfgPath) {
        $cfgInfo = Read-FlashConfig -Path $cfgPath
        $cfgBase = $cfgInfo.BaseDir
        $cfgApply = Apply-FlashConfig -CfgValues $cfgInfo.Values -CliBound $script:CliBound
    }

    $logDir = Resolve-LogsDir -LogsDirValue $LogsDir -ScriptRoot $script:Root -CfgBase $cfgBase -FromCli $script:CliBound.ContainsKey('LogsDir')
    if ($DryRun) {
        $script:LogFile = ""
        Write-Log "fc_flash started (dry-run, no log file)." 'INFO'
    } else {
        [void](New-Item -ItemType Directory -Path $logDir -Force)
        $script:LogFile = Join-Path $logDir ("fc_flash_{0}.log" -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
        Write-Log "fc_flash started. Log: $script:LogFile" 'INFO'
    }
    if ($cfgPath) {
        Write-Log "Config: $cfgPath" 'INFO'
        if ($cfgApply.Applied.Count -gt 0) { Write-Log ("  from config: " + ($cfgApply.Applied -join ', ')) 'INFO' }
        if ($cfgApply.Overridden.Count -gt 0) { Write-Log ("  overridden on command line: " + ($cfgApply.Overridden -join ', ')) 'INFO' }
        foreach ($u in $cfgInfo.UnknownKeys) { Write-Log "  unknown config key ignored: $u" 'WARN' }
    } else {
        Write-Log "Config: (none)" 'INFO'
    }

    $dirHints = @(@($cfgBase, (Join-Path $script:Root '..'), $script:Root) | Where-Object { $_ })
    $fwPath = ""
    if (-not $SkipFlash) {
        $fwPath = Resolve-InputPath -Value $Firmware -Title "Select firmware (.hex / .bin)" `
            -Filter "Firmware (*.hex;*.bin)|*.hex;*.bin|All Files (*.*)|*.*" `
            -DirHints $dirHints `
            -BaseDir $cfgBase
        if (-not $fwPath) { throw "No firmware selected. Pass -Firmware or use -SkipFlash." }
    }
    $dumpPath = Resolve-InputPath -Value $Dump -Title "Select Betaflight dump (Cancel = skip)" `
        -Filter "Text (*.txt)|*.txt|All Files (*.*)|*.*" -DirHints $dirHints -BaseDir $cfgBase -AllowSkipKeyword $true
    $osdPath = Resolve-InputPath -Value $OsdCli -Title "Select OSD CLI commands (Cancel = skip)" `
        -Filter "Text (*.txt)|*.txt|All Files (*.*)|*.*" -DirHints $dirHints -BaseDir $cfgBase -AllowSkipKeyword $true

    $dumpCmds = @(); $dumpHeader = ""
    if ($dumpPath) {
        $raw = @([System.IO.File]::ReadAllLines($dumpPath, [System.Text.Encoding]::UTF8))
        $dumpHeader = Get-DumpHeader -RawLines $raw
        $dumpCmds = @(Get-CliCommands -RawLines $raw)
    }
    $osdCmds = @()
    if ($osdPath) { $osdCmds = @(Get-CliCommands -RawLines @([System.IO.File]::ReadAllLines($osdPath, [System.Text.Encoding]::UTF8))) }

    $dfuPath = ""
    if (-not $SkipFlash) {
        $dfuExplicit = $DfuUtil
        if ($dfuExplicit -and $cfgBase -and -not (Test-Path -LiteralPath $dfuExplicit -PathType Leaf)) {
            $dfuAlt = Join-Path $cfgBase $dfuExplicit
            if (Test-Path -LiteralPath $dfuAlt -PathType Leaf) { $dfuExplicit = $dfuAlt }
        }
        try { $dfuPath = Find-DfuUtil -ExplicitPath $dfuExplicit -ScriptRoot $script:Root }
        catch { if ($DryRun) { Write-Log $_.Exception.Message 'WARN'; $dfuPath = 'dfu-util' } else { throw } }
    }

    $temp = $null
    try {
        $segs = @()
        if (-not $SkipFlash) {
            $segs = @(Prepare-FirmwareSegments -FirmwarePath $fwPath -BinAddress $BinAddress)
            $temp = Write-TempSegments -Segments $segs
        }

        if ($DryRun) {
            Write-Log "DRY RUN - no hardware will be touched." 'STEP'
            Write-Log "Config file   : $(if ($cfgPath) { $cfgPath } else { '(none)' })" 'INFO'
            Write-Log "dfu-util      : $dfuPath" 'INFO'
            Write-Log "Firmware      : $fwPath" 'INFO'
            foreach ($s in $segs) { Write-Log ("  segment {0}  {1} bytes" -f $s.AddressHex, $s.Length) 'INFO' }
            if (-not $SkipFlash) {
                $synth = @([PSCustomObject]@{ VidPid = '0483:df11'; Alt = 0; Name = '@Internal Flash /0x08000000/'; BaseAddress = [uint64]0x08000000; Serial = '' })
                foreach ($s in $segs) {
                    if ([uint64]$s.Address -ge [uint64]0x90000000L) {
                        $synth += [PSCustomObject]@{ VidPid = '0483:df11'; Alt = 1; Name = '@External Flash /0x90000000/'; BaseAddress = [uint64]0x90000000L; Serial = '' }
                        break
                    }
                }
                $plan = @(Get-DfuFlashArgs -VidPid '0483:df11' -SegmentFiles $temp.Files -AltEntries $synth -FullErase (-not $NoFullErase))
                foreach ($p in $plan) { Write-Log ("dfu-util " + ($p.Args -join ' ')) 'INFO' }
            } else {
                Write-Log "Flash         : skipped (-SkipFlash)" 'INFO'
            }
            Write-Log "Dump file     : $(if ($dumpPath) { $dumpPath } else { '(none)' })" 'INFO'
            if ($dumpPath) { Write-Log "  header: $dumpHeader ; $($dumpCmds.Count) CLI command(s)" 'INFO' }
            Write-Log "OSD CLI file  : $(if ($osdPath) { $osdPath } else { '(none)' })" 'INFO'
            if ($osdPath) { Write-Log "  $($osdCmds.Count) CLI command(s)" 'INFO' }
            $accMode = 'auto'
            if ($SkipAccCalib) { $accMode = 'skipped' } elseif ($PromptBeforeCalib) { $accMode = 'prompt' }
            Write-Log "Acc calibration: $accMode" 'INFO'
            return
        }

        $fwName = ""
        if ($fwPath) { $fwName = [System.IO.Path]::GetFileName($fwPath) }
        while ($true) {
            try {
                $sum = Invoke-FcRun -DfuPath $dfuPath -Temp $temp -FirmwareName $fwName -DumpCmds $dumpCmds -DumpHeader $dumpHeader `
                    -DumpName $dumpPath -OsdCmds $osdCmds -OsdName $osdPath
                Write-Summary -Sum $sum
                $runFailures = @(Get-FcRunFailures -Sum $sum)
                if ($runFailures.Count -gt 0) {
                    throw ("Run completed with failures: " + ($runFailures -join '; '))
                }
            } catch {
                Write-Log "FC run failed: $($_.Exception.Message)" 'ERROR'
                if (-not $Loop) { throw }
            }
            if (-not $Loop) { break }
            $ans = Read-Host "Connect the next FC (DFU mode when flashing) and press Enter, or Q to quit"
            if ($ans -match '^\s*q') { break }
        }
    } finally {
        if ($temp -and (Test-Path -LiteralPath $temp.TempDir)) {
            try { Remove-Item -LiteralPath $temp.TempDir -Recurse -Force } catch { }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-Main
    } catch {
        Write-Log "FAILED: $($_.Exception.Message)" 'ERROR'
        exit 1
    }
}
