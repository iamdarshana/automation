
Write-Host "LSASS & Active Directory Offensive Recon" -ForegroundColor Blue

Write-Host "LSASS Process Analysis" -ForegroundColor Yellow
$lsass = Get-Process -Id (Get-Process -Name lsass).Id -IncludeUserName
$lsass | Format-List Id, ProcessName, StartTime, 
     @{Label="Memory MB";Expression={[math]::Round($_.PrivateMemorySize64/1MB,2)}},
     Path, CommandLine, UserName

if ($lsass.PrivateMemorySize64 -gt 150MB) {
    Write-Host "HIGH memory usage - possible dumping activity!" -ForegroundColor Red
}

Write-Host "LSA Protection / Credential Guard Status" -ForegroundColor Yellow
$cg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
if ($cg.SecurityServicesRunning -contains 1) {
    Write-Host "  Credential Guard is ENABLED - Mimikatz will fail" -ForegroundColor Red
} else {
    Write-Host "  Credential Guard is NOT running - LSASS dumping possible" -ForegroundColor Green
}

if ((Get-WmiObject Win32_ComputerSystem).PartOfDomain) {
    Write-Host "Domain joined - Quick AD recon" -ForegroundColor Yellow
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    Write-Host "  Domain Admins:"
    Get-ADGroupMember "Domain Admins" | Select Name, SamAccountName | Format-Table -AutoSize
    
    Write-Host "  Users with 'admin' in name:"
    Get-ADUser -Filter 'Name -like "*admin*"' -Properties Name,Enabled | 
        Select Name,Enabled,LastLogonDate | Format-Table -AutoSize
} else {
    Write-Host "  Not domain-joined."
}

Write-Host "LSASS & AD recon complete!" -ForegroundColor Green