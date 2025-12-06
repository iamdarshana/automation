
Write-Host "Offensive Windows Registry Recon" -ForegroundColor Red
Write-Host "    Requires elevated PowerShell" -ForegroundColor Blue

$ErrorActionPreference = "SilentlyContinue"

$RunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
)

Write-Host "Suspicious Run/RunOnce entries (non-Microsoft)" -ForegroundColor Yellow
foreach ($key in $RunKeys) {
    Get-ItemProperty $key | 
        Select-Object -Property * -ExcludeProperty PS* | 
        Where-Object { $_ -match "\\Windows\\|Microsoft" -eq $false } |
        Format-Table -AutoSize
}

Write-Host "Less common persistence locations" -ForegroundColor Red
$Uncommon = @(
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute"
)
foreach ($path in $Uncommon) {
    $val = (Get-ItemProperty -Path $path -ErrorAction SilentlyContinue).PSObject.Properties | 
           Where-Object { $_.Name -notmatch "PS|Shell|Userinit" }
    if ($val) { Write-Host "  → $path = $($val.Value)" }
}

Write-Host "Loaded registry hives (possible offline credential access)" -ForegroundColor Blue
reg query "HKLM\SYSTEM\CurrentControlSet\Control\hivelist" | Select-String -Pattern "SAM|SYSTEM|SECURITY"

Write-Host "Registry offensive recon completed!" -ForegroundColor Green