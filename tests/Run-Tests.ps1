param(
    [string]$Filter = "*.Tests.ps1"
)

$ErrorActionPreference = "Stop"

$TestRunnerState = [PSCustomObject]@{
    Total           = 0
    Passed          = 0
    Failed          = 0
    CurrentDescribe = ""
    Failures        = (New-Object 'System.Collections.Generic.List[object]')
}

function Describe {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Body
    )
    $prev = $TestRunnerState.CurrentDescribe
    $TestRunnerState.CurrentDescribe = $Name
    Write-Host "`n[$Name]" -ForegroundColor Cyan
    try {
        & $Body
    } finally {
        $TestRunnerState.CurrentDescribe = $prev
    }
}

function It {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Body
    )
    $TestRunnerState.Total++
    try {
        & $Body
        $TestRunnerState.Passed++
        Write-Host "  [PASS] $Name" -ForegroundColor Green
    } catch {
        $TestRunnerState.Failed++
        $msg = $_.Exception.Message
        $TestRunnerState.Failures.Add([PSCustomObject]@{
            Describe = $TestRunnerState.CurrentDescribe
            Name     = $Name
            Message  = $msg
        })
        Write-Host "  [FAIL] $Name - $msg" -ForegroundColor Red
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Message = "")
    if ($Expected -ne $Actual) {
        $prefix = if ($Message) { "${Message}: " } else { "" }
        throw "${prefix}Expected '$Expected' but got '$Actual'"
    }
}

function Assert-True {
    param($Condition, [string]$Message = "")
    if (-not [bool]$Condition) {
        $msg = if ($Message) { $Message } else { "Expected condition to be true, got '$Condition'" }
        throw $msg
    }
}

function Assert-False {
    param($Condition, [string]$Message = "")
    if ([bool]$Condition) {
        $msg = if ($Message) { $Message } else { "Expected condition to be false, got '$Condition'" }
        throw $msg
    }
}

function Assert-Match {
    param([string]$Actual, [string]$Pattern, [string]$Message = "")
    if ($Actual -notmatch $Pattern) {
        $prefix = if ($Message) { "${Message}: " } else { "" }
        throw "${prefix}Expected '$Actual' to match /$Pattern/"
    }
}

function Assert-Throws {
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [string]$ExpectedPattern = "",
        [string]$Message = ""
    )
    $threw = $false
    $errMsg = ""
    try {
        & $ScriptBlock
    } catch {
        $threw = $true
        $errMsg = $_.Exception.Message
    }
    if (-not $threw) {
        $prefix = if ($Message) { "${Message}: " } else { "" }
        throw "${prefix}Expected an exception to be thrown, but none was thrown"
    }
    if ($ExpectedPattern -and ($errMsg -notmatch $ExpectedPattern)) {
        $prefix = if ($Message) { "${Message}: " } else { "" }
        throw "${prefix}Exception message '$errMsg' did not match /$ExpectedPattern/"
    }
}

$testsDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$testFiles = @(Get-ChildItem -LiteralPath $testsDir -Filter $Filter -File | Sort-Object Name)

foreach ($tf in $testFiles) {
    Write-Host "=== Running $($tf.Name) ===" -ForegroundColor Yellow
    try {
        & $tf.FullName
    } catch {
        $TestRunnerState.Total++
        $TestRunnerState.Failed++
        $TestRunnerState.Failures.Add([PSCustomObject]@{
            Describe = $tf.Name
            Name     = "<file load/execution>"
            Message  = $_.Exception.Message
        })
        Write-Host "  [FAIL] $($tf.Name) threw unhandled error: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host ("Total: {0} | Passed: {1} | Failed: {2}" -f $TestRunnerState.Total, $TestRunnerState.Passed, $TestRunnerState.Failed) -ForegroundColor Cyan
if ($TestRunnerState.Failures.Count -gt 0) {
    Write-Host "Failures:" -ForegroundColor Red
    foreach ($f in $TestRunnerState.Failures) {
        Write-Host ("  - [{0}] {1}: {2}" -f $f.Describe, $f.Name, $f.Message) -ForegroundColor Red
    }
}
Write-Host "========================================" -ForegroundColor Cyan

if ($TestRunnerState.Failed -gt 0 -or $TestRunnerState.Total -eq 0) {
    exit 1
}
exit 0
