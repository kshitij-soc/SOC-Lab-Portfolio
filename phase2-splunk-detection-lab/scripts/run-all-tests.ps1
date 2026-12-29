# SOC Capstone v2 - runs all 5 attack simulations in order
# Run in an Administrator PowerShell window. Nothing here needs editing.

Write-Host "=== Test 1: Encoded PowerShell (T1059.001) ===" -ForegroundColor Cyan
powershell -EncodedCommand dwBoAG8AYQBtAGkA

Write-Host "`n=== Test 2: New Local User (T1136.001) ===" -ForegroundColor Cyan
net user socv2test "S0c!Lab#2026x" /add
net user socv2test /delete

Write-Host "`n=== Test 3: Scheduled Task (T1053.005) ===" -ForegroundColor Cyan
schtasks /create /tn socv2task /tr "cmd.exe /c whoami" /sc once /st 23:59
schtasks /delete /tn socv2task /f

Write-Host "`n=== Test 4: Run Key Persistence (T1547.001) ===" -ForegroundColor Cyan
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v socv2run /d "cmd.exe /c whoami" /f
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v socv2run /f

Write-Host "`n=== Test 5: Brute Force Failed Logons (T1110) ===" -ForegroundColor Cyan
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$pc = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine')
1..8 | ForEach-Object { $pc.ValidateCredentials('socv2fake', "AllTests$_") }

Write-Host "`n=== All 5 tests fired. Wait 7 minutes, then check Triggered Alerts in Splunk. ===" -ForegroundColor Green
