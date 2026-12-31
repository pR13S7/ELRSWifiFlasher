$repoRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $repoRoot "fc_flash.ps1"

. $scriptPath

function New-HexRecord {
    param([int]$Addr16, [int]$Type, [byte[]]$Data = @())
    $len = $Data.Length
    $bytes = New-Object 'System.Collections.Generic.List[byte]'
    $bytes.Add([byte]$len)
    $bytes.Add([byte](($Addr16 -shr 8) -band 0xFF))
    $bytes.Add([byte]($Addr16 -band 0xFF))
    $bytes.Add([byte]$Type)
    foreach ($d in $Data) { $bytes.Add($d) }
    $sum = 0
    foreach ($x in $bytes) { $sum += [int]$x }
    $ck = (256 - ($sum -band 0xFF)) -band 0xFF
    $bytes.Add([byte]$ck)
    $hex = ($bytes | ForEach-Object { "{0:X2}" -f $_ }) -join ""
    return ":$hex"
}

function New-MspResponseBytes {
    param([byte]$CommandId, [byte[]]$Payload = @(), [byte]$Direction = 0x3E, [switch]$CorruptChecksum)
    $len = $Payload.Length
    $list = New-Object 'System.Collections.Generic.List[byte]'
    $list.Add(0x24); $list.Add(0x4D); $list.Add($Direction)
    $list.Add([byte]$len)
    $list.Add($CommandId)
    $ck = $len -bxor [int]$CommandId
    foreach ($p in $Payload) { $list.Add($p); $ck = $ck -bxor [int]$p }
    if ($CorruptChecksum) { $ck = $ck -bxor 0xFF }
    $list.Add([byte]($ck -band 0xFF))
    return $list.ToArray()
}

function New-MockMspPort {
    param([object[]]$Chunks)
    $q = New-Object 'System.Collections.Generic.Queue[byte[]]'
    foreach ($c in $Chunks) { $q.Enqueue([byte[]]$c) }
    $port = [PSCustomObject]@{
        Queue   = $q
        Current = [byte[]]@()
        Offset  = 0
    }
    $port | Add-Member -MemberType ScriptMethod -Name DiscardInBuffer -Value { }
    $port | Add-Member -MemberType ScriptMethod -Name Write -Value { param($b, $o, $c) }
    $port | Add-Member -MemberType ScriptProperty -Name BytesToRead -Value {
        if ($this.Offset -ge $this.Current.Length -and $this.Queue.Count -gt 0) {
            $this.Current = $this.Queue.Dequeue()
            $this.Offset = 0
        }
        return ($this.Current.Length - $this.Offset)
    }
    $port | Add-Member -MemberType ScriptMethod -Name Read -Value {
        param([byte[]]$buf, [int]$off, [int]$count)
        $avail = $this.Current.Length - $this.Offset
        $take = [Math]::Min($avail, $count)
        if ($take -gt 0) {
            [Array]::Copy($this.Current, $this.Offset, $buf, $off, $take)
            $this.Offset += $take
        }
        return $take
    }
    return $port
}

function New-MockCliPort {
    param([string[]]$Responses, [bool]$ThrowOnEmpty = $false, [bool]$CloseAfterFirst = $false)
    $q = New-Object 'System.Collections.Generic.Queue[string]'
    foreach ($r in $Responses) { $q.Enqueue($r) }
    $port = [PSCustomObject]@{
        Queue           = $q
        IsOpen          = $true
        ThrowOnEmpty    = $ThrowOnEmpty
        CloseAfterFirst = $CloseAfterFirst
        ReadCalls       = 0
    }
    $port | Add-Member -MemberType ScriptProperty -Name BytesToRead -Value {
        return $this.Queue.Count
    }
    $port | Add-Member -MemberType ScriptMethod -Name ReadExisting -Value {
        $this.ReadCalls++
        if ($this.Queue.Count -gt 0) {
            $val = $this.Queue.Dequeue()
            if ($this.CloseAfterFirst) { $this.IsOpen = $false }
            return $val
        }
        if ($this.ThrowOnEmpty) {
            throw (New-Object System.IO.IOException "Device disconnected")
        }
        return ""
    }
    return $port
}

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("fc_flash_tests_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
[void](New-Item -ItemType Directory -Path $tmpDir -Force)

try {
    Describe "fc_flash.ps1 Syntax and Encoding" {
        It "is pure ASCII and parses cleanly in CP1251 PowerShell 5.1" {
            $bytes = [IO.File]::ReadAllBytes($scriptPath)
            $nonAscii = @($bytes | Where-Object { $_ -gt 127 })
            Assert-Equal 0 $nonAscii.Count "Non-ASCII bytes found"
            $text = [Text.Encoding]::GetEncoding(1251).GetString($bytes)
            $errors = $null; $tokens = $null
            [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
            Assert-Equal 0 $errors.Count "Parser errors found"
            Assert-True ($tokens.Count -gt 100)
        }
    }

    Describe "Intel HEX and BIN Firmware Parsing" {
        It "parses record types 0, 1, 4 and fills small gaps with 0xFF" {
            $hexPath = Join-Path $tmpDir "gap_fill.hex"
            $lines = @(
                (New-HexRecord -Addr16 0 -Type 4 -Data ([byte[]]@(0x08, 0x00))),
                (New-HexRecord -Addr16 0x0000 -Type 0 -Data ([byte[]]@(0x11, 0x22))),
                (New-HexRecord -Addr16 0x0004 -Type 0 -Data ([byte[]]@(0x33, 0x44))),
                (New-HexRecord -Addr16 0 -Type 1 -Data ([byte[]]@()))
            )
            [IO.File]::WriteAllLines($hexPath, $lines)
            $segs = @(Read-IntelHex -Path $hexPath -MaxGapFillBytes 16)
            Assert-Equal 1 $segs.Count
            Assert-Equal "0x08000000" $segs[0].AddressHex
            Assert-Equal 6 $segs[0].Length
            Assert-Equal 0x11 $segs[0].Data[0]
            Assert-Equal 0xFF $segs[0].Data[2]
            Assert-Equal 0xFF $segs[0].Data[3]
            Assert-Equal 0x44 $segs[0].Data[5]
        }

        It "splits segments when gap exceeds MaxGapFillBytes and supports type 2" {
            $hexPath = Join-Path $tmpDir "split_type2.hex"
            $lines = @(
                (New-HexRecord -Addr16 0 -Type 2 -Data ([byte[]]@(0x10, 0x00))),
                (New-HexRecord -Addr16 0x0000 -Type 0 -Data ([byte[]]@(0xAA, 0xBB))),
                (New-HexRecord -Addr16 0 -Type 4 -Data ([byte[]]@(0x90, 0x00))),
                (New-HexRecord -Addr16 0x0000 -Type 0 -Data ([byte[]]@(0xCC, 0xDD))),
                (New-HexRecord -Addr16 0 -Type 1 -Data ([byte[]]@()))
            )
            [IO.File]::WriteAllLines($hexPath, $lines)
            $segs = @(Read-IntelHex -Path $hexPath -MaxGapFillBytes 64)
            Assert-Equal 2 $segs.Count
            Assert-Equal "0x00010000" $segs[0].AddressHex
            Assert-Equal "0x90000000" $segs[1].AddressHex
        }

        It "throws on overlapping Intel HEX data" {
            $hexPath = Join-Path $tmpDir "overlap.hex"
            $lines = @(
                (New-HexRecord -Addr16 0x0000 -Type 0 -Data ([byte[]]@(0x01, 0x02, 0x03))),
                (New-HexRecord -Addr16 0x0002 -Type 0 -Data ([byte[]]@(0x04, 0x05))),
                (New-HexRecord -Addr16 0 -Type 1 -Data ([byte[]]@()))
            )
            [IO.File]::WriteAllLines($hexPath, $lines)
            Assert-Throws { Read-IntelHex -Path $hexPath } "overlapping"
        }

        It "throws on bad checksum" {
            $hexPath = Join-Path $tmpDir "bad_ck.hex"
            [IO.File]::WriteAllLines($hexPath, @(":02000000112200", ":00000001FF"))
            Assert-Throws { Read-IntelHex -Path $hexPath } "checksum"
        }

        It "throws on invalid record type 2 and type 4 length" {
            $hex2 = Join-Path $tmpDir "bad_type2.hex"
            [IO.File]::WriteAllLines($hex2, @(
                (New-HexRecord -Addr16 0 -Type 2 -Data ([byte[]]@(0x10))),
                (New-HexRecord -Addr16 0 -Type 1 -Data ([byte[]]@()))
            ))
            Assert-Throws { Read-IntelHex -Path $hex2 } "record type 2 must have 2 data bytes"

            $hex4 = Join-Path $tmpDir "bad_type4.hex"
            [IO.File]::WriteAllLines($hex4, @(
                (New-HexRecord -Addr16 0 -Type 4 -Data ([byte[]]@(0x08, 0x00, 0x01))),
                (New-HexRecord -Addr16 0 -Type 1 -Data ([byte[]]@()))
            ))
            Assert-Throws { Read-IntelHex -Path $hex4 } "record type 4 must have 2 data bytes"
        }

        It "validates .bin files with custom BinAddress, rejects 0-byte .bin and bad extensions" {
            $binPath = Join-Path $tmpDir "good.bin"
            [IO.File]::WriteAllBytes($binPath, ([byte[]]@(0xDE, 0xAD, 0xBE, 0xEF)))
            $segs = @(Prepare-FirmwareSegments -FirmwarePath $binPath -BinAddress "0x08020000")
            Assert-Equal 1 $segs.Count
            Assert-Equal "0x08020000" $segs[0].AddressHex
            Assert-Equal 4 $segs[0].Length

            $emptyBin = Join-Path $tmpDir "empty.bin"
            [IO.File]::WriteAllBytes($emptyBin, ([byte[]]@()))
            Assert-Throws { Prepare-FirmwareSegments -FirmwarePath $emptyBin } "empty"

            $badExt = Join-Path $tmpDir "bad.txt"
            [IO.File]::WriteAllText($badExt, "hello")
            Assert-Throws { Prepare-FirmwareSegments -FirmwarePath $badExt } "Unsupported firmware extension"
        }
    }

    Describe "DFU List, Alt Selection, and Args Builder" {
        It "parses STM32/AT32 DFU entries and builds mass-erase once per alt and leave on last segment" {
            $dfuLines = @(
                'Found DFU: [0483:df11] ver=0200, devnum=5, cfg=1, intf=0, path="1-2", alt=0, name="@Internal Flash  /0x08000000/04*016Kg", serial="ABC123"',
                'Found DFU: [0483:df11] ver=0200, devnum=5, cfg=1, intf=0, path="1-2", alt=1, name="@External Flash  /0x90000000/16*064Kg", serial="ABC123"',
                'Found DFU: [1234:5678] ver=0100, alt=0, name="@Other /0x00000000/"'
            )
            $alts = @(Parse-DfuList -Lines $dfuLines)
            Assert-Equal 2 $alts.Count
            Assert-Equal 0 $alts[0].Alt
            Assert-Equal ([uint64]0x08000000) $alts[0].BaseAddress
            Assert-Equal 1 $alts[1].Alt
            Assert-Equal ([uint64]0x90000000L) $alts[1].BaseAddress

            $segFiles = @(
                [PSCustomObject]@{ Segment = (New-Segment -Address 0x08000000L -Data ([byte[]]@(1))); Path = "s0.bin" },
                [PSCustomObject]@{ Segment = (New-Segment -Address 0x08010000L -Data ([byte[]]@(2))); Path = "s1.bin" },
                [PSCustomObject]@{ Segment = (New-Segment -Address 0x90000000L -Data ([byte[]]@(3))); Path = "s2.bin" }
            )
            $plan = @(Get-DfuFlashArgs -VidPid "0483:df11" -SegmentFiles $segFiles -AltEntries $alts -FullErase $true)
            Assert-Equal 3 $plan.Count
            Assert-Equal 0 $plan[0].Alt
            Assert-Equal "0x08000000:mass-erase:force" $plan[0].DfuseAddr
            Assert-False $plan[0].IsLast
            Assert-Equal 0 $plan[1].Alt
            Assert-Equal "0x08010000" $plan[1].DfuseAddr
            Assert-False $plan[1].IsLast
            Assert-Equal 1 $plan[2].Alt
            Assert-Equal "0x90000000:mass-erase:force:leave" $plan[2].DfuseAddr
            Assert-True $plan[2].IsLast
        }
    }

    Describe "Config Parser, Precedence, and Relative LogsDir" {
        It "parses config, enforces CLI precedence, and resolves relative LogsDir only from config" {
            $cfgDir = Join-Path $tmpDir "cfgsub"
            [void](New-Item -ItemType Directory -Path $cfgDir -Force)
            $cfgPath = Join-Path $cfgDir "fc_flash.cfg"
            [IO.File]::WriteAllLines($cfgPath, @(
                "# comment",
                "; semicolon comment",
                "LogsDir = mylogs",
                "PortWaitSec = 55",
                "SkipAccCalib = yes",
                "UnknownSetting = 123"
            ))
            $parsed = Read-FlashConfig -Path $cfgPath
            Assert-Equal "mylogs" $parsed.Values["LogsDir"]
            Assert-Equal "55" $parsed.Values["PortWaitSec"]
            Assert-Equal 1 $parsed.UnknownKeys.Count
            Assert-Equal "UnknownSetting" $parsed.UnknownKeys[0]

            $cliBound = @{ PortWaitSec = $true }
            $apply = Apply-FlashConfig -CfgValues $parsed.Values -CliBound $cliBound
            Assert-True ($apply.Applied -contains "LogsDir")
            Assert-True ($apply.Applied -contains "SkipAccCalib")
            Assert-True ($apply.Overridden -contains "PortWaitSec")
            Assert-True $script:SkipAccCalib

            $fromCfg = Resolve-LogsDir -LogsDirValue "mylogs" -ScriptRoot $tmpDir -CfgBase $cfgDir -FromCli $false
            Assert-Equal (Join-Path $cfgDir "mylogs") $fromCfg

            $fromCli = Resolve-LogsDir -LogsDirValue "mylogs" -ScriptRoot $tmpDir -CfgBase $cfgDir -FromCli $true
            Assert-Equal "mylogs" $fromCli

            $defLogs = Resolve-LogsDir -LogsDirValue "" -ScriptRoot $tmpDir -CfgBase $cfgDir -FromCli $false
            Assert-Equal (Join-Path $tmpDir "logs") $defLogs
        }

        It "keeps fc_flash.cfg.example pure ASCII and in sync with all fc_flash.ps1 config keys" {
            $examplePath = Join-Path $repoRoot "fc_flash.cfg.example"
            Assert-True (Test-Path -LiteralPath $examplePath -PathType Leaf) "fc_flash.cfg.example missing"

            $bytes = [IO.File]::ReadAllBytes($examplePath)
            $nonAscii = @($bytes | Where-Object { $_ -gt 127 })
            Assert-Equal 0 $nonAscii.Count "fc_flash.cfg.example contains non-ASCII bytes"

            $uncommented = New-Object 'System.Collections.Generic.List[string]'
            foreach ($line in [IO.File]::ReadAllLines($examplePath, [Text.Encoding]::UTF8)) {
                $m = [regex]::Match($line, '^# ([A-Za-z][A-Za-z0-9_]*\s*=\s*.+)$')
                if ($m.Success) { $uncommented.Add($m.Groups[1].Value) }
            }
            $tmpCfg = Join-Path $tmpDir "uncommented_example.cfg"
            [IO.File]::WriteAllLines($tmpCfg, $uncommented.ToArray(), [Text.Encoding]::UTF8)

            $parsed = Read-FlashConfig -Path $tmpCfg
            Assert-Equal 0 $parsed.UnknownKeys.Count ("Unknown keys in fc_flash.cfg.example: " + ($parsed.UnknownKeys -join ', '))

            $expectedKeys = @($script:CfgStringKeys) + @($script:CfgIntKeys) + @($script:CfgBoolKeys)
            Assert-Equal $expectedKeys.Count $parsed.Values.Count "fc_flash.cfg.example key count mismatch"
            foreach ($k in $expectedKeys) {
                Assert-True ($parsed.Values.ContainsKey($k)) "fc_flash.cfg.example is missing key '$k'"
            }
            foreach ($k in $script:CfgIntKeys) {
                $n = 0
                Assert-True ([int]::TryParse([string]$parsed.Values[$k], [ref]$n)) "fc_flash.cfg.example int key '$k' has non-integer value '$($parsed.Values[$k])'"
            }
            foreach ($k in $script:CfgBoolKeys) {
                $b = ConvertTo-ConfigBool -Value ([string]$parsed.Values[$k]) -KeyName $k
                Assert-True ($b -is [bool]) "fc_flash.cfg.example bool key '$k' failed boolean conversion"
            }
        }
    }

    Describe "CLI Replay Helpers and Failure Summary" {
        It "filters blank lines, comments, save, exit, and save/exit with trailing comments" {
            $cmds = @(Get-CliCommands -RawLines @(
                "",
                "# Betaflight / STM32H743",
                "set motor_pwm_protocol = DSHOT600",
                "save",
                "save # trailing comment",
                "exit",
                "exit   # done",
                "feature OSD"
            ))
            Assert-Equal 2 $cmds.Count
            Assert-Equal "set motor_pwm_protocol = DSHOT600" $cmds[0]
            Assert-Equal "feature OSD" $cmds[1]
        }

        It "matches line-boundary prompts, ignores mid-line '# ', and propagates disconnect errors" {
            $pStart = New-MockCliPort -Responses @("# ")
            $r1 = Read-CliResponse -Port $pStart -TimeoutMs 300 -WaitPrompt $true
            Assert-False $r1.TimedOut
            Assert-Equal "# " $r1.Text

            $pNewline = New-MockCliPort -Responses @("version`r`nBetaflight 4.5.4`n# ")
            $r2 = Read-CliResponse -Port $pNewline -TimeoutMs 300 -WaitPrompt $true
            Assert-False $r2.TimedOut

            $pMid = New-MockCliPort -Responses @("set craft_name = quad # ")
            $r3 = Read-CliResponse -Port $pMid -TimeoutMs 120 -WaitPrompt $true
            Assert-True $r3.TimedOut

            $pDisc = New-MockCliPort -Responses @("partial") -ThrowOnEmpty $true
            Assert-Throws { Read-CliResponse -Port $pDisc -TimeoutMs 300 -WaitPrompt $true } "disconnected"

            $pClosed = New-MockCliPort -Responses @("partial") -CloseAfterFirst $true
            Assert-Throws { Read-CliResponse -Port $pClosed -TimeoutMs 300 -WaitPrompt $true } "closed"
        }

        It "reports failures from Dump, OSD, and Acc calibration in Get-FcRunFailures" {
            $okSum = [ordered]@{
                Dump = [PSCustomObject]@{ Errors = @(); TimedOut = @() }
                Osd  = [PSCustomObject]@{ Errors = @(); TimedOut = @() }
                Acc  = [PSCustomObject]@{ Status = 'ok'; Message = '' }
            }
            Assert-Equal 0 (@(Get-FcRunFailures -Sum $okSum)).Count

            $badSum = [ordered]@{
                Dump = [PSCustomObject]@{ Errors = @("bad line"); TimedOut = @("cmd1") }
                Osd  = [PSCustomObject]@{ Errors = @(); TimedOut = @("osd1") }
                Acc  = [PSCustomObject]@{ Status = 'failed'; Message = 'no ack' }
            }
            $fails = @(Get-FcRunFailures -Sum $badSum)
            Assert-Equal 4 $fails.Count
            Assert-Match ($fails -join "; ") "Dump had 1 CLI error"
            Assert-Match ($fails -join "; ") "OSD had 1 CLI timeout"
            Assert-Match ($fails -join "; ") "Accelerometer calibration failed: no ack"
        }
    }

    Describe "MSP v1 Framing, Parsing, and Resync" {
        It "builds valid MSP v1 request frames and parses responses" {
            $req = [byte[]](New-MspV1Frame -CommandId 101 -Payload ([byte[]]@(1, 2)))
            Assert-Equal 8 $req.Length
            Assert-Equal 0x24 $req[0]
            Assert-Equal 0x4D $req[1]
            Assert-Equal 0x3C $req[2]
            Assert-Equal 2 $req[3]
            Assert-Equal 101 $req[4]
            Assert-Equal (2 -bxor 101 -bxor 1 -bxor 2) $req[7]

            $raw = New-MspResponseBytes -CommandId 108 -Payload ([byte[]]@(0x0A, 0x00, 0xF6, 0xFF, 0x5A, 0x00))
            $resp = Parse-MspV1Response -Buffer $raw
            Assert-True $resp.ChecksumValid
            Assert-False $resp.IsError
            Assert-Equal 108 ([int]$resp.CommandId)
            Assert-Equal 0 $resp.HeaderOffset
            Assert-Equal 12 $resp.ConsumedBytes
            $att = Parse-MspAttitudePayload -Payload $resp.Payload
            Assert-Equal 1.0 $att.RollDeg
            Assert-Equal (-1.0) $att.PitchDeg
            Assert-Equal 90 $att.YawDeg
        }

        It "drains multiple frames arriving in a single chunk" {
            $f1 = New-MspResponseBytes -CommandId 100 -Payload ([byte[]]@(0x01))
            $f2 = New-MspResponseBytes -CommandId 101 -Payload ([byte[]]@(0xAA, 0xBB))
            $combined = New-Object byte[] ($f1.Length + $f2.Length)
            [Array]::Copy($f1, 0, $combined, 0, $f1.Length)
            [Array]::Copy($f2, 0, $combined, $f1.Length, $f2.Length)
            $port = New-MockMspPort -Chunks @(,$combined)
            $res = Invoke-MspRequest -Port $port -CommandId 101 -TimeoutMs 500
            Assert-True ($null -ne $res)
            Assert-True $res.ChecksumValid
            Assert-Equal 101 ([int]$res.CommandId)
            Assert-Equal 2 $res.Payload.Length
            Assert-Equal 0xAA $res.Payload[0]
        }

        It 'resyncs past bogus $M> + 0xFF prefix to find valid frame' {
            $bogus = [byte[]]@(0x24, 0x4D, 0x3E, 0xFF, 0x01, 0x02)
            $valid = New-MspResponseBytes -CommandId 205 -Payload ([byte[]]@())
            $combined = New-Object byte[] ($bogus.Length + $valid.Length)
            [Array]::Copy($bogus, 0, $combined, 0, $bogus.Length)
            [Array]::Copy($valid, 0, $combined, $bogus.Length, $valid.Length)
            $parsed = Parse-MspV1Response -Buffer $combined
            Assert-True ($null -ne $parsed)
            Assert-True $parsed.ChecksumValid
            Assert-Equal 205 ([int]$parsed.CommandId)
            Assert-Equal 6 $parsed.HeaderOffset
        }

        It "returns null when incomplete header is followed only by bad-checksum bogus header" {
            $inc = [byte[]]@(0x24, 0x4D, 0x3E, 0x20, 0x65)
            $bad = New-MspResponseBytes -CommandId 101 -Payload ([byte[]]@()) -CorruptChecksum
            $combined = New-Object byte[] ($inc.Length + $bad.Length)
            [Array]::Copy($inc, 0, $combined, 0, $inc.Length)
            [Array]::Copy($bad, 0, $combined, $inc.Length, $bad.Length)
            $parsed = Parse-MspV1Response -Buffer $combined
            Assert-True ($null -eq $parsed)
        }

        It "resyncs past corrupt-checksum frame with same CommandId to return subsequent valid frame" {
            $bad = New-MspResponseBytes -CommandId 205 -Payload ([byte[]]@(0x99)) -CorruptChecksum
            $good = New-MspResponseBytes -CommandId 205 -Payload ([byte[]]@(0x42))
            $combined = New-Object byte[] ($bad.Length + $good.Length)
            [Array]::Copy($bad, 0, $combined, 0, $bad.Length)
            [Array]::Copy($good, 0, $combined, $bad.Length, $good.Length)
            $port = New-MockMspPort -Chunks @(,$combined)
            $res = Invoke-MspRequest -Port $port -CommandId 205 -TimeoutMs 500
            Assert-True ($null -ne $res)
            Assert-True $res.ChecksumValid
            Assert-Equal 205 ([int]$res.CommandId)
            Assert-Equal 0x42 $res.Payload[0]
        }
    }

    Describe "Betaflight Port Candidate Selection" {
        It "requires newly appearing port when AfterFlash is true (ignores pre-existing VCP)" {
            $c1 = Select-BetaflightPortCandidate -PresentPorts @("COM3") -VcpPorts @("COM3") -BaselinePorts @("COM3") -AfterFlash $true
            Assert-Equal "" $c1

            $c2 = Select-BetaflightPortCandidate -PresentPorts @("COM3", "COM7") -VcpPorts @("COM3", "COM7") -BaselinePorts @("COM3") -AfterFlash $true
            Assert-Equal "COM7" $c2
        }

        It "allows LastPort to reappear when WaitForDisconnectFirst is true while ignoring other baseline VCPs" {
            $c1 = Select-BetaflightPortCandidate -PresentPorts @("COM3") -VcpPorts @("COM3") -BaselinePorts @("COM3", "COM7") -WaitForDisconnectFirst $true -LastPort "COM7"
            Assert-Equal "" $c1

            $c2 = Select-BetaflightPortCandidate -PresentPorts @("COM3", "COM7") -VcpPorts @("COM3", "COM7") -BaselinePorts @("COM3", "COM7") -WaitForDisconnectFirst $true -LastPort "COM7"
            Assert-Equal "COM7" $c2
        }

        It "handles SkipFlash mode with 0, 1, and >1 VCP ports" {
            $c0Existing = Select-BetaflightPortCandidate -PresentPorts @("COM1") -VcpPorts @() -BaselinePorts @("COM1") -AfterFlash $false -WaitForDisconnectFirst $false
            Assert-Equal "" $c0Existing

            $c0New = Select-BetaflightPortCandidate -PresentPorts @("COM1", "COM9") -VcpPorts @() -BaselinePorts @("COM1") -AfterFlash $false -WaitForDisconnectFirst $false
            Assert-Equal "COM9" $c0New

            $c1 = Select-BetaflightPortCandidate -PresentPorts @("COM1", "COM7") -VcpPorts @("COM7") -BaselinePorts @("COM1", "COM7") -AfterFlash $false -WaitForDisconnectFirst $false
            Assert-Equal "COM7" $c1

            Assert-Throws {
                Select-BetaflightPortCandidate -PresentPorts @("COM3", "COM7") -VcpPorts @("COM3", "COM7") -BaselinePorts @("COM3", "COM7") -AfterFlash $false -WaitForDisconnectFirst $false
            } "Multiple Betaflight/STM32 VCP COM ports"
        }
    }

    Describe "DryRun End-to-End Subprocess Smoke Check" {
        It "exits 0 in -DryRun -NoDialogs -Config none mode without creating a log file" {
            $dryLogs = Join-Path $tmpDir "dry_logs"
            $dryHex = Join-Path $tmpDir "smoke.hex"
            [IO.File]::WriteAllLines($dryHex, @(
                (New-HexRecord -Addr16 0 -Type 4 -Data ([byte[]]@(0x08, 0x00))),
                (New-HexRecord -Addr16 0 -Type 0 -Data ([byte[]]@(0x01, 0x02, 0x03, 0x04))),
                (New-HexRecord -Addr16 0 -Type 1 -Data ([byte[]]@()))
            ))
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath -Firmware $dryHex -LogsDir $dryLogs -DryRun -NoDialogs -Config none 2>&1
            $code = $LASTEXITCODE
            Assert-Equal 0 $code ("DryRun exited $code. Output: " + ($out -join "`n"))
            Assert-False (Test-Path -LiteralPath $dryLogs) "DryRun should not create LogsDir or log files"
            Assert-Match ($out -join "`n") "dry-run, no log file"
        }
    }
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
