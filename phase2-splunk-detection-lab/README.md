# SOC Capstone v2: Detection Engineering and Incident Investigation with Splunk

A home SOC lab that turns Windows and Sysmon logs into working Splunk alerts, a dashboard, and a written incident investigation. It upgrades my earlier capstone, "SOC Alert Monitoring and Log Correlation", by adding a real SIEM, MITRE ATT&CK mapped detections, false-positive tuning and an analyst-style incident report.

**What it shows:** log collection, detection writing in SPL, alert tuning, correlation of separate events into one incident, and triage with written reasoning.

## Contents

```
phase2-splunk-detection-lab/
├── detections/
│   ├── detections.md          the 5 Splunk searches and alert settings
│   ├── sigma/                 the same rules as Sigma, with tests
│   └── kql/                   Microsoft Sentinel versions (untested)
├── dashboard/
│   └── soc-capstone-v2-dashboard.xml
├── scripts/
│   └── run-all-tests.ps1      harmless simulations for all 5 detections
├── runbooks/
│   └── runbooks.md            what Tier 1 does for each alert
├── reports/
│   ├── incident-report-IR-001.md
│   └── triage-report.md
└── screenshots/
```

## Lab setup

| Part | Detail |
|---|---|
| Host | One Windows laptop. Splunk runs on the same machine as the logs, so there is no forwarder. |
| Endpoint telemetry | Sysmon v15.21 with a community config |
| Other logs | Windows Security, PowerShell Operational |
| SIEM | Splunk Enterprise, index `win`, local event log collection |
| Extra Windows logging | Process creation auditing, command-line logging, PowerShell script block logging, failed-logon auditing |

```
Windows events + Sysmon  ->  Splunk (index win)  ->  5 scheduled alerts  ->  dashboard + triage
```

## Phase 1: original capstone

Built in a VMware lab with Windows 11 and Kali Linux machines, using Sysmon logs, Wireshark and a custom Python tool (the SOC Incident Analyzer) to correlate events by hand-built rules. It is in [`../phase1-endpoint-correlation-lab`](../phase1-endpoint-correlation-lab/README.md). Its "future improvements" list named a SIEM and a dashboard. Phase 2 delivers both.

## Phase 2: Splunk detections

Each rule was tested with a harmless simulation, then saved as an alert. All five fired.

| Alert | ATT&CK | Log source | How it was tested |
|---|---|---|---|
| Encoded PowerShell | T1059.001 | Sysmon event 1 | `powershell -EncodedCommand` running `whoami` |
| New Local User | T1136.001 | Security event 4720 | Created and deleted a test account |
| Scheduled Task Created | T1053.005 | Sysmon event 1 | `schtasks /create` running `whoami` |
| Run Key Persistence | T1547.001 | Sysmon event 13 | Added and removed a Run key value |
| Brute Force Failed Logons | T1110 | Security event 4625 | 8 wrong-password attempts on a fake account |

All alerts run every 5 minutes over a window of the last 6 minutes to 1 minute ago, and trigger on one or more results. Full searches are in [detections.md](detections/detections.md). In my tests, encoded PowerShell was alerted 2 to 4.5 minutes after the command ran, and the Run key test about 2.4 minutes after.

### Tuning example

The first version of the Run key rule also matched Microsoft Edge registering its own auto-launch entry. I excluded that one entry, which took the test results from 1 false positive to 0, while the simulated persistence entry still alerted.

### Dashboard

Three panels: alerts fired by detection, alert history, and events by log source. Import steps are below.

![Dashboard](screenshots/16-dashboard.png)

## Detections as code and runbooks

- **Sigma:** the five rules rewritten as Sigma and compiled to Splunk SPL with pySigma. 14 tests run them against real events from my lab, including events that must not match. See [`detections/sigma`](detections/sigma/README.md).
- **KQL:** the same logic for Microsoft Sentinel, marked untested because I have no Sentinel workspace. See [`detections/kql`](detections/kql/sentinel-queries.md).
- **Runbooks:** for each alert, what to check, when it is a false positive, when to escalate and how to contain. See [runbooks.md](runbooks/runbooks.md).

## Incident investigation

I ran all five behaviours as one chain and built a single Splunk timeline from it: encoded PowerShell, a new account, a scheduled task, a Run key, then eight failed logons, all within about 27 seconds. The write-up covers the timeline, how the events link together, indicators and the response I would take on a real host. It also includes a real alert I triaged and closed as benign: an early-morning failed logon traced to ASUS Software Manager through its process, signature and vendor.

- [Incident report IR-001](reports/incident-report-IR-001.md)
- [Attack timeline screenshot](screenshots/18-attack-timeline.png)

## AI-assisted triage

For each alert I used Claude to draft a triage note from the collected events: what happened, verdict, severity, ATT&CK technique and recommended response. See [triage-report.md](reports/triage-report.md). The drafts are a starting point. The verdicts come from the logs, and I can explain each one.

## Reproduce it

1. Install Sysmon with a config file: `Sysmon64.exe -accepteula -i config.xml`
2. Turn on extra logging (Administrator PowerShell):
   ```
   auditpol /set /subcategory:"Process Creation" /success:enable
   auditpol /set /subcategory:"Logon" /failure:enable
   reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
   reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
   ```
3. In `inputs.conf`, collect `Security`, `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-PowerShell/Operational` into an index named `win`, then restart Splunk.
4. Save each search in `detections.md` as a scheduled alert.
5. Run `scripts/run-all-tests.ps1` in an Administrator PowerShell window (if scripts are blocked: `powershell -ep bypass -File .\scripts\run-all-tests.ps1`). It only runs `whoami` and removes what it creates.
6. Dashboards, Create New Dashboard (Classic), then Source, and paste `soc-capstone-v2-dashboard.xml`.

Run the tests only on a machine you own.

## Limitations

- One host and simulated attacks, so there is no real adversary traffic and no network telemetry.
- Alerts can lag by up to about 6 minutes because of the schedule and the search window.
- Brute force is counted per account, not per source address, so slow guessing spread across many accounts would be missed.
- Cleanup actions, such as deleting an account or task, are logged but not alerted.
- Tuning was done on one false positive. A longer run would turn up more.

## Skills shown

Splunk SPL and scheduled alerts, Sysmon and Windows event analysis, MITRE ATT&CK mapping, detection tuning, event correlation, incident reporting, PowerShell, Windows logging configuration.

## Screenshots

**Detections and alerts:** [06 encoded PowerShell](screenshots/06-encoded-powershell.png) · [20 encoded PowerShell rule](screenshots/20-encoded-powershell-rule.png) · [07 alert triggered](screenshots/07-alert-triggered.png) · [08 alert results](screenshots/08-alert-results.png) · [09 new user](screenshots/09-new-user.png) · [10 scheduled task](screenshots/10-scheduled-task.png) · [11 three alerts](screenshots/11-three-alerts-fired.png) · [14 four alerts](screenshots/14-four-alerts-fired.png) · [19 all five alerts on the chain](screenshots/19-chain-alerts.png)

**Dashboard and investigation:** [16 dashboard](screenshots/16-dashboard.png) · [18 attack timeline](screenshots/18-attack-timeline.png) · [26 ASUS signature check](screenshots/26-asus-signature-check.png)

**Test runs:** [21 encoded PowerShell](screenshots/21-test-encoded-powershell-run.png) · [22 scheduled task](screenshots/22-test-scheduled-task-run.png) · [23 Run key](screenshots/23-test-run-key-run.png) · [24 brute force](screenshots/24-test-brute-force-run.png) · [25 full chain](screenshots/25-chain-run-powershell.png)
