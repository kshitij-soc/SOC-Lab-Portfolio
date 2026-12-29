# Microsoft Sentinel (KQL) versions

The same five detections written for Microsoft Sentinel and Defender tables. **Not tested.** I have no Sentinel workspace, so these are translations of the Splunk and Sigma rules, checked by reading against the table schemas. Table and column names can differ if Sysmon is collected through a custom connector.

## 1. Encoded PowerShell (T1059.001)

```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s[-/]e(c|n[a-z]*)?\s+[A-Za-z0-9+/=]{16,}"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

## 2. New local user (T1136.001)

```kql
SecurityEvent
| where EventID == 4720
| project TimeGenerated, Computer, SubjectUserName, TargetUserName
```

## 3. Scheduled task created (T1053.005)

```kql
DeviceProcessEvents
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has "/create"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

## 4. Run key persistence (T1547.001)

```kql
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey has @"\CurrentVersion\Run"
| where not (InitiatingProcessFileName =~ "msedge.exe" and RegistryValueName startswith "MicrosoftEdgeAutoLaunch_")
| project Timestamp, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData
```

## 5. Brute force failed logons (T1110)

```kql
SecurityEvent
| where EventID == 4625
| summarize Failures = count() by TargetUserName, bin(TimeGenerated, 5m)
| where Failures >= 5
```
