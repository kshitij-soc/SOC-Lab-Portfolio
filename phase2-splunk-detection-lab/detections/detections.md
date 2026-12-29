# Detection rules

All five rules run as scheduled Splunk alerts with the same settings:

| Setting | Value |
|---|---|
| Schedule | Cron `*/5 * * * *` |
| Time range | earliest `-6m@m`, latest `-1m@m` |
| Trigger | Number of results > 0 |
| Action | Add to Triggered Alerts |

The one-minute gap at the end of the window gives Windows time to write the event and Splunk time to index it before the search looks at it.

---

## 1. T1059.001 - Encoded PowerShell (severity Medium)

Looks for powershell.exe or pwsh.exe started with a Base64 argument. The pattern also catches the short forms `-e` and `-enc`.

```spl
index=win source="*Sysmon*" EventCode=1
| rex "(?m)^Image:\s+(?<Image>.+)$"
| rex "(?m)^CommandLine:\s+(?<CommandLine>.+)$"
| regex Image="(?i)(powershell|pwsh)\.exe"
| regex CommandLine="(?i)\s[-/]e(c|n[a-z]*)?\s+[A-Za-z0-9+/=]{16,}"
| table _time Image CommandLine
```

## 2. T1136.001 - New Local User (severity High)

Windows Security event 4720 is written whenever a local account is created.

```spl
index=win source="WinEventLog:Security" EventCode=4720
| rex "(?s)New Account:.*?Account Name:\s+(?<NewUser>\S+)"
| table _time NewUser
```

## 3. T1053.005 - Scheduled Task Created (severity Medium)

Sysmon process creation for schtasks.exe with `/create` in the command line.

```spl
index=win source="*Sysmon*" EventCode=1 "schtasks"
| rex "(?m)^Image:\s+(?<Image>.+)$"
| rex "(?m)^CommandLine:\s+(?<CommandLine>.+)$"
| regex Image="(?i)schtasks\.exe"
| regex CommandLine="(?i)/create"
| table _time Image CommandLine
```

## 4. T1547.001 - Run Key Persistence (severity Medium)

Sysmon registry value set (event 13) under a `CurrentVersion\Run` key. Edge registers its own auto-launch entry there, so that one entry is excluded. See the tuning note in the triage report.

```spl
index=win source="*Sysmon*" EventCode=13
| rex "(?m)^Image:\s+(?<Image>.+)$"
| rex "(?m)^TargetObject:\s+(?<TargetObject>.+)$"
| rex "(?m)^Details:\s+(?<Details>.+)$"
| regex TargetObject="(?i)\\\\CurrentVersion\\\\Run"
| where NOT (match(Image,"(?i)\\\\Microsoft\\\\Edge\\\\Application\\\\msedge\.exe") AND match(TargetObject,"\\\\Run\\\\MicrosoftEdgeAutoLaunch_"))
| table _time Image TargetObject Details
```

## 5. T1110 - Brute Force Failed Logons (severity High)

Five or more failed logons (event 4625) against the same account inside the search window.

```spl
index=win source="WinEventLog:Security" EventCode=4625
| rex "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<TargetUser>\S+)"
| stats count by TargetUser
| where count>=5
```

---

## Dashboard searches

```spl
index=_internal sourcetype=scheduler savedsearch_name="T1*" result_count>0 | stats count AS times_fired by savedsearch_name
index=_internal sourcetype=scheduler savedsearch_name="T1*" result_count>0 | sort - _time | table _time savedsearch_name result_count
index=win | stats count by source
```
