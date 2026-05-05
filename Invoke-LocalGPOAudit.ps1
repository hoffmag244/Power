#Requires -Version 5.1
<#
    Local Group Policy & Security Auditor - CSC-443 Final Project
    Author : Gretchen Hoffman

   
.DESCRIPTION
    Audits local Group Policy and security settings on a standalone Windows machine.
    Does NOT require Active Directory or RSAT.
    Prints all findings colour-coded to the terminal.

    Checks:
      1. Password policy        (min length, complexity, max age, history)
      2. Account lockout policy (threshold, duration)
      3. Audit policy           (which events are being logged)
      4. Guest account status
      5. Windows Firewall       (all three profiles)
      6. gpresult snapshot      (saved as HTML alongside script)

    
  
#>

# ─────────────────────────────────────────────
#  REQUIRE ADMINISTRATOR
# ─────────────────────────────────────────────
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]"Administrator")) {
    Write-Error "Please run this script as Administrator."
    exit 1
}

# ─────────────────────────────────────────────
#  CONFIGURATION (My Settings)
# ─────────────────────────────────────────────
$OutputFolder       = "$PSScriptRoot\LocalGPO_Audit_Reports"
$ReportDate         = Get-Date -Format 'yyyy-MM-dd_HHmm'
$MinPasswordLength  = 8    # flag if shorter than this
$MaxPasswordAgeDays = 90   # flag if longer than this
$LockoutThreshold   = 5    # flag if more attempts than this (0 = disabled = always flagged)

# ─────────────────────────────────────────────
#  SETUP OUTPUT FOLDER (for gpresult only)
# ─────────────────────────────────────────────
if (-not (Test-Path $OutputFolder)) {
    New-Item -ItemType Directory -Path $OutputFolder | Out-Null
}

# All findings accumulate here
$AllFindings = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-Finding {
    param(
        [string]$Category,
        [string]$Setting,
        [string]$CurrentValue,
        [string]$Expected,
        [string]$Status,
        [string]$Detail
    )
    $AllFindings.Add([PSCustomObject]@{
        Category     = $Category
        Setting      = $Setting
        CurrentValue = $CurrentValue
        Expected     = $Expected
        Status       = $Status
        Detail       = $Detail
    })
}

# ─────────────────────────────────────────────
#  STEP 1 — EXPORT SECEDIT SETTINGS
# ─────────────────────────────────────────────
Write-Host "[*] Exporting local security policy..." -ForegroundColor Magenta
$SeceditCfg = "$env:TEMP\secedit_export_$ReportDate.cfg"
secedit /export /cfg $SeceditCfg /quiet

if (-not (Test-Path $SeceditCfg)) {
    Write-Error "secedit export failed. Ensure you are running as Administrator."
    exit 1
}

$SeceditData = @{}
Get-Content $SeceditCfg | ForEach-Object {
    if ($_ -match '^\s*(.+?)\s*=\s*(.+)$') {
        $SeceditData[$Matches[1].Trim()] = $Matches[2].Trim()
    }
}

# ─────────────────────────────────────────────
#  STEP 2 — PASSWORD POLICY
# ─────────────────────────────────────────────
Write-Host "[*] Auditing password policy..." -ForegroundColor Magenta

$MinLen     = if ($SeceditData['MinimumPasswordLength']) { [int]$SeceditData['MinimumPasswordLength'] } else { 0 }
$MaxAge     = if ($SeceditData['MaximumPasswordAge'])    { [int]$SeceditData['MaximumPasswordAge'] }    else { 0 }
$History    = if ($SeceditData['PasswordHistorySize'])   { [int]$SeceditData['PasswordHistorySize'] }   else { 0 }
$Complexity = if ($SeceditData['PasswordComplexity'])    { $SeceditData['PasswordComplexity'] }         else { '0' }

Add-Finding -Category "Password Policy" -Setting "Minimum password length" `
    -CurrentValue "$MinLen characters" -Expected ">= $MinPasswordLength characters" `
    -Status $(if ($MinLen -ge $MinPasswordLength) { "OK" } else { "RISK" }) `
    -Detail $(if ($MinLen -lt $MinPasswordLength) {
        "Passwords shorter than $MinPasswordLength chars are easier to brute-force."
    } else { "Meets minimum requirement." })

Add-Finding -Category "Password Policy" -Setting "Password complexity required" `
    -CurrentValue $(if ($Complexity -eq '1') { "Enabled" } else { "Disabled" }) `
    -Expected "Enabled" `
    -Status $(if ($Complexity -eq '1') { "OK" } else { "WARNING" }) `
    -Detail $(if ($Complexity -ne '1') {
        "Complexity rules (uppercase, number, symbol) are not enforced."
    } else { "Complexity enforced." })

Add-Finding -Category "Password Policy" -Setting "Maximum password age" `
    -CurrentValue "$MaxAge days" -Expected "<= $MaxPasswordAgeDays days" `
    -Status $(if ($MaxAge -eq 0 -or $MaxAge -le $MaxPasswordAgeDays) { "OK" } else { "WARNING" }) `
    -Detail $(if ($MaxAge -gt $MaxPasswordAgeDays) {
        "Passwords older than $MaxPasswordAgeDays days increase breach risk."
    } else { "Acceptable." })

Add-Finding -Category "Password Policy" -Setting "Password history size" `
    -CurrentValue "$History passwords remembered" -Expected ">= 5" `
    -Status $(if ($History -ge 5) { "OK" } else { "WARNING" }) `
    -Detail $(if ($History -lt 5) {
        "Low history allows users to quickly recycle old passwords."
    } else { "Good history depth." })

# ─────────────────────────────────────────────
#  STEP 3 — ACCOUNT LOCKOUT POLICY
# ─────────────────────────────────────────────
Write-Host "[*] Auditing account lockout policy..." -ForegroundColor Magenta

$LockThreshold = if ($SeceditData['LockoutBadCount']) { [int]$SeceditData['LockoutBadCount'] } else { 0 }
$LockDuration  = if ($SeceditData['LockoutDuration'])  { [int]$SeceditData['LockoutDuration'] }  else { 0 }

Add-Finding -Category "Lockout Policy" -Setting "Lockout threshold" `
    -CurrentValue $(if ($LockThreshold -eq 0) { "Disabled" } else { "$LockThreshold bad attempts" }) `
    -Expected "<= $LockoutThreshold attempts" `
    -Status $(if ($LockThreshold -eq 0) { "RISK" } `
             elseif ($LockThreshold -le $LockoutThreshold) { "OK" } `
             else { "WARNING" }) `
    -Detail $(if ($LockThreshold -eq 0) {
        "Lockout is disabled — accounts are vulnerable to brute-force attacks."
    } else { "Lockout is active." })

Add-Finding -Category "Lockout Policy" -Setting "Lockout duration" `
    -CurrentValue "$LockDuration minutes" -Expected ">= 15 minutes" `
    -Status $(if ($LockThreshold -eq 0) { "RISK" } `
             elseif ($LockDuration -ge 15) { "OK" } `
             else { "WARNING" }) `
    -Detail $(if ($LockDuration -lt 15 -and $LockThreshold -gt 0) {
        "Short lockout duration reduces protection against automated attacks."
    } else { "Duration acceptable." })

# ─────────────────────────────────────────────
#  STEP 4 — AUDIT POLICY
# ─────────────────────────────────────────────
Write-Host "[*] Auditing event log / audit policy..." -ForegroundColor Magenta

$AuditRaw = auditpol /get /category:* 2>$null

$AuditChecks = @(
    @{ Name = "Logon/Logoff — Logon";        Keyword = "Logon " },
    @{ Name = "Account Management";          Keyword = "User Account Management" },
    @{ Name = "Sensitive Privilege Use";     Keyword = "Sensitive Privilege Use" },
    @{ Name = "Audit Policy Change";         Keyword = "Audit Policy Change" },
    @{ Name = "Object Access — File System"; Keyword = "File System" }
)

foreach ($Check in $AuditChecks) {
    $Line = $AuditRaw | Where-Object { $_ -match [regex]::Escape($Check.Keyword) } | Select-Object -First 1
    if ($Line) {
        $Value  = ($Line -split '\s{2,}')[-1].Trim()
        $Active = $Value -ne "No Auditing"
        Add-Finding -Category "Audit Policy" -Setting $Check.Name `
            -CurrentValue $Value -Expected "Success and Failure" `
            -Status $(if ($Active) { "OK" } else { "WARNING" }) `
            -Detail $(if (-not $Active) {
                "No auditing configured — these events won't appear in the Security log."
            } else { "Auditing is active." })
    }
}

# ─────────────────────────────────────────────
#  STEP 5 — GUEST ACCOUNT
# ─────────────────────────────────────────────
Write-Host "[*] Checking guest account..." -ForegroundColor Magenta

$Guest = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
if ($Guest) {
    Add-Finding -Category "User Accounts" -Setting "Guest account" `
        -CurrentValue $(if ($Guest.Enabled) { "Enabled" } else { "Disabled" }) `
        -Expected "Disabled" `
        -Status $(if ($Guest.Enabled) { "RISK" } else { "OK" }) `
        -Detail $(if ($Guest.Enabled) {
            "The Guest account is enabled — a common attack vector. Disable it."
        } else { "Guest account is disabled. Good." })
}

# ─────────────────────────────────────────────
#  STEP 6 — WINDOWS FIREWALL
# ─────────────────────────────────────────────
Write-Host "[*] Checking Windows Firewall profiles..." -ForegroundColor Magenta

$FWProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
foreach ($P in $FWProfiles) {
    Add-Finding -Category "Firewall" -Setting "$($P.Name) profile" `
        -CurrentValue $(if ($P.Enabled) { "Enabled" } else { "Disabled" }) `
        -Expected "Enabled" `
        -Status $(if ($P.Enabled) { "OK" } else { "RISK" }) `
        -Detail $(if (-not $P.Enabled) {
            "Firewall is OFF for the $($P.Name) profile. Machine is exposed on this network type."
        } else { "Firewall active." })
}

# ─────────────────────────────────────────────
#  STEP 7 — GPRESULT SNAPSHOT (saved to file)
# ─────────────────────────────────────────────
Write-Host "[*] Running gpresult snapshot..." -ForegroundColor Magenta
$GpresultPath = "$OutputFolder\gpresult_$ReportDate.html"
gpresult /H $GpresultPath /F 2>$null
if (Test-Path $GpresultPath) {
    Write-Host "[+] Full policy snapshot saved: $GpresultPath" -ForegroundColor Magenta
}

# ─────────────────────────────────────────────
#  STEP 8 — PRINT FULL REPORT TO TERMINAL
# ─────────────────────────────────────────────
$OkCount   = ($AllFindings | Where-Object { $_.Status -eq "OK" }).Count
$WarnCount = ($AllFindings | Where-Object { $_.Status -eq "WARNING" }).Count
$RiskCount = ($AllFindings | Where-Object { $_.Status -eq "RISK" }).Count
$Div       = "=" * 64
$Div2      = "-" * 60

Write-Host ""
Write-Host $Div -ForegroundColor Magenta
Write-Host "  LOCAL GROUP POLICY AUDIT REPORT" -ForegroundColor Magenta
Write-Host "  Host: $env:COMPUTERNAME   |   User: $env:USERNAME" -ForegroundColor Magenta
Write-Host "  $(Get-Date -Format 'Pink-MM-dd HH:mm')" -ForegroundColor Magenta
Write-Host $Div -ForegroundColor Magenta
Write-Host ("  {0,-10}{1,-10}{2,-10}{3}" -f "Passed","Warnings","Risks","Total")
Write-Host ("  {0,-10}{1,-10}{2,-10}{3}" -f $OkCount, $WarnCount, $RiskCount, $AllFindings.Count)
Write-Host $Div -ForegroundColor Magenta

# Print every finding, grouped by category
$Categories = $AllFindings | Select-Object -ExpandProperty Category -Unique

foreach ($Cat in $Categories) {
    Write-Host ""
    Write-Host "  [ $($Cat.ToUpper()) ]" -ForegroundColor Magenta
    Write-Host ("  " + $Div2) -ForegroundColor DarkGray

    $AllFindings | Where-Object { $_.Category -eq $Cat } | ForEach-Object {

        $Color = switch ($_.Status) {
            "OK"      { "Green"  }
            "WARNING" { "Yellow" }
            "RISK"    { "Red"    }
        }
        $Icon = switch ($_.Status) {
            "OK"      { " OK  " }
            "WARNING" { " !!  " }
            "RISK"    { " XX  " }
        }

        Write-Host ("  [{0}] {1}" -f $Icon.Trim(), $_.Setting) -ForegroundColor $Color
        Write-Host ("         Value   : {0}" -f $_.CurrentValue) -ForegroundColor White
        Write-Host ("         Expected: {0}" -f $_.Expected) -ForegroundColor DarkGray
        if ($_.Status -ne "OK") {
            Write-Host ("         Detail  : {0}" -f $_.Detail) -ForegroundColor $Color
        }
        Write-Host ""
    }
}

# Action-required summary at the bottom
if ($RiskCount -gt 0 -or $WarnCount -gt 0) {
    Write-Host $Div -ForegroundColor Yellow
    Write-Host "  ACTION REQUIRED — FIX THESE ITEMS" -ForegroundColor Yellow
    Write-Host $Div -ForegroundColor Yellow
    Write-Host ""

    $AllFindings | Where-Object { $_.Status -eq "RISK" } | ForEach-Object {
        Write-Host ("  [RISK] {0} > {1}" -f $_.Category, $_.Setting) -ForegroundColor Red
        Write-Host ("         $($_.Detail)") -ForegroundColor Red
        Write-Host ""
    }
    $AllFindings | Where-Object { $_.Status -eq "WARNING" } | ForEach-Object {
        Write-Host ("  [WARN] {0} > {1}" -f $_.Category, $_.Setting) -ForegroundColor Yellow
        Write-Host ("         $($_.Detail)") -ForegroundColor Yellow
        Write-Host ""
    }
}

Write-Host $Div -ForegroundColor Magenta
Write-Host "  Audit complete." -ForegroundColor Magenta
Write-Host $Div -ForegroundColor Magenta
Write-Host ""

# Cleanup temp secedit file
Remove-Item $SeceditCfg -ErrorAction SilentlyContinue