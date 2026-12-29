# Incident Report IR-001: Simulated intrusion chain on host KSHITIJ

**Date:** 28 Dec 2026 (all times IST, as shown in Splunk)
**Analyst:** Kshitij
**Status:** Closed. Controlled lab simulation, no real compromise.
**Severity (if real):** High

## 1. Summary

At 10:15 the Splunk SOC Capstone v2 lab recorded five suspicious behaviours on the Windows host KSHITIJ inside about 27 seconds: an encoded PowerShell command, creation of a local user, creation of a scheduled task, a Run key written for persistence, and eight failed logons against one account. Taken one by one each looks small. Together they follow a familiar intrusion pattern: run code, set up several ways to stay on the machine, then try to get credentials.

The activity was a planned test using harmless commands (`whoami`). This report treats it as a real incident to show how the events connect and how an analyst would respond.

## 2. Environment

| Item | Detail |
|---|---|
| Host | KSHITIJ, Windows laptop (also runs Splunk) |
| Log sources | Sysmon Operational, Windows Security, PowerShell Operational |
| SIEM | Splunk Enterprise, index `win`, local event log collection |
| Detections | 5 scheduled alerts, run every 5 minutes (see `detections.md`) |

## 3. Timeline

| Time | Source | What happened | ATT&CK |
|---|---|---|---|
| 10:15:34.965 | Sysmon 1 | `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA`. The Base64 decodes to `whoami`. | T1059.001 |
| 10:15:35.432 | Security 4720 | Local account `socv2test` created | T1136.001 |
| 10:15:35.590 | Sysmon 1 | `schtasks /create /tn socv2task /tr "cmd.exe /c whoami" /sc once /st 23:59` | T1053.005 |
| 10:15:35.657 | Sysmon 1 | `schtasks /delete /tn socv2task /f` (task removed) | cleanup |
| 10:15:35.722 | Sysmon 13 | Registry value `...\CurrentVersion\Run\socv2run` set (user hive, SID shortened) | T1547.001 |
| 10:15:35.793 | Security 4625 | Failed logon, account `socv2fake` | T1110 |
| 10:15:50 to 10:16:02 | Security 4625 | Seven more failed logons for `socv2fake`, about 2 seconds apart | T1110 |

## 3a. Detection results

All five alerts caught this chain on the same scheduled run at 10:20:01, about 4 minutes after the last event (10:16:02) and 4.5 minutes after the first (10:15:34).

| Alert | Fired at | Results |
|---|---|---|
| T1059.001 Encoded PowerShell | 10:20:01 | 1 |
| T1136.001 New Local User | 10:20:01 | 1 |
| T1053.005 Scheduled Task Created | 10:20:01 | 1 |
| T1547.001 Run Key Persistence | 10:20:01 | 1 |
| T1110 Brute Force Failed Logons | 10:20:01 | 1 |

Evidence: [19 all five alerts on the chain](../screenshots/19-chain-alerts.png) and [18 attack timeline](../screenshots/18-attack-timeline.png).

## 4. Analysis

**The order matters.** The first five events happened within one second of each other. That speed points to a script, not a person typing. The encoded PowerShell command comes first, which is how an attacker would hide a payload from casual review.

**Three persistence methods at once.** A new local account, a scheduled task and a Run key each let an attacker return after a reboot or after one method is found and removed. Seeing all three together is a stronger signal than any one alone.

**Cleanup was attempted.** The scheduled task was deleted straight after creation. That removal was visible only because Sysmon logs every `schtasks.exe` launch.

**Credential guessing came last.** Eight failures against a single account in 27 seconds, with a different password each time, is a password-guessing pattern. The account name `socv2fake` does not exist on the machine.

## 5. Indicators

| Type | Value |
|---|---|
| Command line | `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` |
| Local account | `socv2test` (created) |
| Scheduled task | `socv2task`, action `cmd.exe /c whoami` |
| Registry value | `HKU\<user SID>\Software\Microsoft\Windows\CurrentVersion\Run\socv2run` |
| Failed logon target | `socv2fake` (8 failures) |

## 6. Response if this were real

1. **Contain:** disconnect the host from the network. Disable `socv2test` and any other new account.
2. **Investigate:** find the parent process of the PowerShell command and decode the Base64 in full. Check what ran as the scheduled task and what the Run value points at. Look for any successful logon after the failures.
3. **Eradicate:** remove the account, task and registry value. Check for other persistence such as services and startup folders.
4. **Recover and prevent:** reset credentials used on the host, review how the first command got in, and keep the five rules running.

## 7. Related finding: alert triaged as benign

A failed logon (event 4625) at 04:08:40, hours before any testing, did not match this chain.

| Check | Result |
|---|---|
| Who asked for the logon | Local SYSTEM account (`KSHITIJ$`), Logon Type 2 |
| Network source | None. Source address and workstation were empty. |
| Account tried | `-` (empty credentials) |
| Process | `AsusSoftwareManager.exe` in the Windows DriverStore |
| File signature | Valid, Microsoft Windows Hardware Compatibility Publisher |
| File details | Company ASUSTeK COMPUTER INC., product ASUS Software Manager |

**Verdict:** false positive, closed. One event never reaches the brute-force threshold of 5 failures on an account. If this kind of event repeated 5 times in 5 minutes it would fire, and the rule should then exclude the `-` account name.

## 8. Gaps found

- **Cleanup is not alerted.** The task deletion and account deletion happen without any alert. A future rule could watch `schtasks /delete` and event 4726.
- **Brute force is counted per account, not per source.** A guesser spreading attempts across many accounts would not reach 5 on any one.
- **Alerts lag by up to about 6 minutes** because of the 5-minute schedule and the one-minute buffer in the search window.
- **One host only.** There is no network or cloud telemetry in this lab.

## 9. Lessons

- Single events can look harmless. Linking them by time is what shows the pattern.
- Checking a suspicious event against the process, the signature and the vendor settled the 04:08 event with evidence instead of a guess.
