$repoRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $repoRoot "auto_conv.ps1"

. $scriptPath

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("auto_conv_tests_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
[void](New-Item -ItemType Directory -Path $tmpDir -Force)

try {
    Describe "auto_conv.ps1 Syntax and Encoding" {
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

    Describe "Core Utility Helpers" {
        It "normalizes quoted and whitespace paths" {
            Assert-Equal "" (Normalize-Path "")
            Assert-Equal "" (Normalize-Path "   ")
            Assert-Equal "C:\fw\rx.bin" (Normalize-Path '  "C:\fw\rx.bin"  ')
            Assert-Equal "C:\fw\rx.bin" (Normalize-Path "'C:\fw\rx.bin'")
        }

        It "maps ESP flash mode bytes to names" {
            Assert-Equal "QIO" (Get-FlashModeName 0)
            Assert-Equal "QOUT" (Get-FlashModeName 1)
            Assert-Equal "DIO" (Get-FlashModeName 2)
            Assert-Equal "DOUT" (Get-FlashModeName 3)
            Assert-Equal "UNKNOWN" (Get-FlashModeName 99)
        }

        It "parses curl body and trailing HTTP status code" {
            $p1 = Parse-CurlResponse "OK`nHTTP:200"
            Assert-Equal 200 $p1.HttpCode
            Assert-Equal "OK" $p1.Body

            $p2 = Parse-CurlResponse "{`"status`":`"mismatch`"}`r`nHTTP:200`r`n"
            Assert-Equal 200 $p2.HttpCode
            Assert-Equal '{"status":"mismatch"}' $p2.Body

            $p3 = Parse-CurlResponse "curl: (7) Failed to connect"
            Assert-Equal 0 $p3.HttpCode
            Assert-Equal "curl: (7) Failed to connect" $p3.Body
        }

        It "separates StdOut and StdErr as [string] in Invoke-Native" {
            $res = Invoke-Native -FilePath "cmd.exe" -Arguments @("/c", "echo OUT_LINE1& echo ERR_LINE1 1>&2& echo OUT_LINE2")
            Assert-Equal 0 $res.ExitCode
            Assert-True ($res.StdOut -is [string]) "StdOut must be [string]"
            Assert-True ($res.StdErr -is [string]) "StdErr must be [string]"
            Assert-True ($res.Output -is [string]) "Output must be [string]"
            Assert-Match $res.StdOut "OUT_LINE1"
            Assert-Match $res.StdOut "OUT_LINE2"
            Assert-False ($res.StdOut -match "ERR_LINE1") "StdOut should not contain stderr"
            Assert-Match $res.StdErr "ERR_LINE1"
            Assert-False ($res.StdErr -match "OUT_LINE1") "StdErr should not contain stdout"
            Assert-Match $res.Output "OUT_LINE1"
            Assert-Match $res.Output "ERR_LINE1"
        }
    }

    Describe "Chip Catalog and Gzip/Target Image Helpers" {
        It "loads chips.json with all expected chips" {
            $cat = Load-ChipCatalog $repoRoot
            Assert-Equal "esp8285" $cat.defaultChip
            $names = @($cat.chips.PSObject.Properties | ForEach-Object { $_.Name })
            Assert-True ($names -contains "esp8285")
            Assert-True ($names -contains "esp32")
            Assert-True ($names -contains "esp32c3")
            Assert-True ($names -contains "esp32s3")
            Assert-True ([bool]$cat.chips.esp8285.requireDout)
            Assert-False ([bool]$cat.chips.esp32.requireDout)
        }

        It "round-trips raw firmware through Compress-GzipFile and Read-TargetImage" {
            $rawBytes = [byte[]]@(0xE9, 0x03, 0x03, 0x20, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
            $rawPath = Join-Path $tmpDir "target.bin"
            $gzPath  = Join-Path $tmpDir "target.bin.gz"
            [IO.File]::WriteAllBytes($rawPath, $rawBytes)

            $imgRaw = Read-TargetImage $rawPath
            Assert-False $imgRaw.WasGzipped
            Assert-Equal $rawBytes.Length $imgRaw.Bytes.Length
            Assert-Equal 0xE9 $imgRaw.Bytes[0]

            Compress-GzipFile $rawPath $gzPath
            Assert-True (Test-Path -LiteralPath $gzPath -PathType Leaf)
            $imgGz = Read-TargetImage $gzPath
            Assert-True $imgGz.WasGzipped
            Assert-Equal $rawBytes.Length $imgGz.Bytes.Length
            for ($i = 0; $i -lt $rawBytes.Length; $i++) {
                Assert-Equal $rawBytes[$i] $imgGz.Bytes[$i]
            }
        }
    }

    Describe "ConvertFrom-NetshNetworks" {
        It "parses Windows 10 netsh output and sorts by signal descending" {
            $lines = @(
                "SSID 1 : ExpressLRS RX",
                "    Network type            : Infrastructure",
                "    Authentication          : WPA2-Personal",
                "    Encryption              : CCMP",
                "    BSSID 1                 : aa:bb:cc:dd:ee:01",
                "         Signal             : 72%",
                "         Radio type         : 802.11n",
                "SSID 2 : RX_OTA_BRIDGE_123456",
                "    Network type            : Infrastructure",
                "    Authentication          : Open",
                "    Encryption              : None",
                "    BSSID 1                 : aa:bb:cc:dd:ee:02",
                "         Signal             : 95%"
            )
            $nets = @(ConvertFrom-NetshNetworks -Lines $lines)
            Assert-Equal 2 $nets.Count
            Assert-Equal "RX_OTA_BRIDGE_123456" $nets[0].SSID
            Assert-Equal 95 $nets[0].Signal
            Assert-True $nets[0].IsOpen
            Assert-Equal "ExpressLRS RX" $nets[1].SSID
            Assert-Equal 72 $nets[1].Signal
            Assert-False $nets[1].IsOpen
        }

        It "does not let Windows 11 Channel Utilization overwrite Signal" {
            $lines = @(
                "SSID 1 : RX_OTA_BRIDGE_ABCDEF",
                "    Authentication          : Open",
                "    BSSID 1                 : 11:22:33:44:55:66",
                "         Signal             : 88%",
                "         Radio type         : 802.11n",
                "         Band               : 2.4 GHz",
                "         Channel            : 6",
                "         QoS MSCS Configured : 0",
                "         Channel Utilization: 12%",
                "         Medium Available   : 5%"
            )
            $nets = @(ConvertFrom-NetshNetworks -Lines $lines)
            Assert-Equal 1 $nets.Count
            Assert-Equal 88 $nets[0].Signal
            Assert-True $nets[0].IsOpen
        }

        It "parses multiple BSSIDs under one SSID and localized Open authentication" {
            $ukrOpen = ((@(0x0412, 0x0456, 0x0434, 0x043A, 0x0440, 0x0438, 0x0442, 0x0430) | ForEach-Object { [char]$_ }) -join "")
            $lines = @(
                "SSID 1 : MultiAP",
                "    Authentication          : $ukrOpen",
                "    BSSID 1                 : AA:BB:CC:00:00:01",
                "         Signal             : 60%",
                "         Channel Utilization: 10%",
                "    BSSID 2                 : AA:BB:CC:00:00:02",
                "         Signal             : 82%",
                "         Channel Utilization: 15%"
            )
            $nets = @(ConvertFrom-NetshNetworks -Lines $lines)
            Assert-Equal 2 $nets.Count
            Assert-Equal "aa:bb:cc:00:00:02" $nets[0].BSSID
            Assert-Equal 82 $nets[0].Signal
            Assert-True $nets[0].IsOpen
            Assert-Equal "aa:bb:cc:00:00:01" $nets[1].BSSID
            Assert-Equal 60 $nets[1].Signal
            Assert-True $nets[1].IsOpen
        }

        It "respects SecurityMap override when provided" {
            $lines = @(
                "SSID 1 : CustomAP",
                "    Authentication          : Open",
                "    BSSID 1                 : 10:20:30:40:50:60",
                "         Signal             : 77%"
            )
            $secMap = New-Object 'System.Collections.Generic.Dictionary[string,bool]'
            $secMap["CustomAP"] = $true
            $nets = @(ConvertFrom-NetshNetworks -Lines $lines -SecurityMap $secMap)
            Assert-Equal 1 $nets.Count
            Assert-False $nets[0].IsOpen
        }
    }

    Describe "Stage 1 Response Validation" {
        It "classifies JSON ok, success, mismatch, error, fail, and unknown statuses" {
            Assert-Equal "ok" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"ok"}' }) -ExitCode 0)
            Assert-Equal "ok" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"SUCCESS"}' }) -ExitCode 0)
            Assert-Equal "mismatch" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"mismatch","msg":"wrong target"}' }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"error"}' }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"fail"}' }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"weird"}' }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"msg":"no status field"}' }) -ExitCode 0)
        }

        It "classifies plain-text OK, Update Complete, Rebooting, mismatch, and rejects HTML or arbitrary text" {
            Assert-Equal "ok" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "OK" }) -ExitCode 0)
            Assert-Equal "ok" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "Update Complete!" }) -ExitCode 0)
            Assert-Equal "ok" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "Update Succeeded" }) -ExitCode 0)
            Assert-Equal "ok" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "Rebooting..." }) -ExitCode 0)
            Assert-Equal "mismatch" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "Target mismatch detected" }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "<!DOCTYPE html><html><body>Captive Portal</body></html>" }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "<html><body>mismatch</body></html>" }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "Something unexpected" }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 500; Body = "OK" }) -ExitCode 0)
            Assert-Equal "error" (Get-Stage1UploadResult -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "OK" }) -ExitCode 28)
        }

        It "validates /forceupdate responses strictly with Test-Stage1ForceUpdateOk" {
            Assert-True (Test-Stage1ForceUpdateOk -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"ok"}' }) -ExitCode 0)
            Assert-True (Test-Stage1ForceUpdateOk -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "Update Success" }) -ExitCode 0)
            Assert-False (Test-Stage1ForceUpdateOk -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = '{"status":"error"}' }) -ExitCode 0)
            Assert-False (Test-Stage1ForceUpdateOk -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "<html>Login</html>" }) -ExitCode 0)
            Assert-False (Test-Stage1ForceUpdateOk -Parsed ([PSCustomObject]@{ HttpCode = 200; Body = "ERR: aborted" }) -ExitCode 0)
            Assert-False (Test-Stage1ForceUpdateOk -Parsed ([PSCustomObject]@{ HttpCode = 400; Body = "OK" }) -ExitCode 0)
        }
    }

    Describe "BSSID Eligibility, Cooldown, and Stage 3 WARN Quarantine" {
        It "tracks failures, cooldown, clear, doneBssids, and warnedBssids quarantine" {
            $script:doneBssids.Clear()
            $script:warnedBssids.Clear()
            $script:failTracker.Clear()
            $script:AllowReflash = $false
            $script:MaxRetries = 2
            $script:FailureCooldownSec = 60

            $b1 = "aa:bb:cc:11:22:33"
            Assert-True (Test-BssidEligible $b1)

            Register-BssidFailure $b1 "err1"
            Assert-True (Test-BssidEligible $b1)
            Register-BssidFailure $b1 "err2"
            Assert-False (Test-BssidEligible $b1)

            Clear-BssidFailure $b1
            Assert-True (Test-BssidEligible $b1)

            [void]$script:doneBssids.Add($b1)
            Assert-False (Test-BssidEligible $b1)
            $script:AllowReflash = $true
            Assert-True (Test-BssidEligible $b1)
            $script:AllowReflash = $false
            [void]$script:doneBssids.Remove($b1)

            # Stage 3 WARN session quarantine
            $b2 = "aa:bb:cc:44:55:66"
            Assert-True (Test-BssidEligible $b2)
            [void]$script:warnedBssids.Add($b2)
            Assert-False (Test-BssidEligible $b2)

            # AllowReflash bypasses WARN quarantine
            $script:AllowReflash = $true
            Assert-True (Test-BssidEligible $b2)
            $script:AllowReflash = $false

            # Clearing warnedBssids (as on manual Stage 1 or Stage 3 OK) restores eligibility
            [void]$script:warnedBssids.Remove($b2)
            Assert-True (Test-BssidEligible $b2)
        }
    }
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
