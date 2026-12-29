# Triage Report: SOC Capstone v2 alerts

**Date:** 28 Dec 2026 (times IST, as shown in Splunk)
**Host:** KSHITIJ
**Method:** AI-assisted. I gave Claude the events each alert returned and had it draft the triage note. The verdicts rest on the log evidence, and I can explain each one.

## How each alert was triaged

For every alert I asked the same five questions:

1. What exactly fired, and when?
2. What does the raw event show?
3. Is this expected on this machine?
4. How bad would it be if it were real?
5. What would I do next?

All five alerts came from my own planned tests, so each one is marked true positive (planned test). The "if real" parts show how I would handle the same event on a live host.

## Summary

| Alert | Fired at | Results | Alert severity | Verdict |
|---|---|---|---|---|
| T1059.001 Encoded PowerShell | 08:30:00 | 3 | Medium | True positive (planned test) |
| T1136.001 New Local User | 09:30:01 | 1 | High | True positive (planned test) |
| T1053.005 Scheduled Task Created | 09:30:01, 09:35:01 | 1 each | Medium | True positive (planned test) |
| T1547.001 Run Key Persistence | 09:35:01, 09:40:01 | 1, 2 | Medium | True positive (planned test) |
| T1110 Brute Force Failed Logons | 09:55:02, 10:00:03 | 1 each | High | True positive (planned test) |
| Failed logon at 04:08:40 (no alert) | n/a | 1 event | n/a | False positive, closed |

Overview: [11 three alerts fired](../screenshots/11-three-alerts-fired.png), [14 four alerts fired](../screenshots/14-four-alerts-fired.png), [16 dashboard](../screenshots/16-dashboard.png)

---

## 1. T1059.001: Encoded PowerShell

**Evidence:** Sysmon event 1 at 08:25:29, 08:26:28 and 08:28:03: `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA`. The alert at 08:30:00 returned all 3.

**Screenshots:** [06 the events](../screenshots/06-encoded-powershell.png), [07 alert triggered](../screenshots/07-alert-triggered.png), [08 alert results](../screenshots/08-alert-results.png)

**Reading it:** The Base64 string decodes to `whoami`. Encoded commands are used to hide what a script does, so even a short one deserves a look.

**Verdict:** True positive, planned test.

**If real:** Decode the full Base64 first. Then check the parent process, since PowerShell started by Word or a browser is far worse than PowerShell started by an admin. Review PowerShell script block logs for what actually ran.

**Tuning idea:** Some admin tools use encoded commands legitimately. If that shows up, exclude by parent process, not by switching the rule off.

## 2. T1136.001: New Local User

**Evidence:** Security event 4720 at 09:25:47: account `socv2test` created. The alert at 09:30:01 returned 1 result.

**Screenshot:** [09 new user](../screenshots/09-new-user.png)

**Reading it:** A new local account is a common way to keep access to a machine. On a personal laptop almost nobody should be creating accounts, so any hit matters.

**Verdict:** True positive, planned test.

**If real:** Find who created the account and from which session. Check whether it was added to the Administrators group (event 4732), disable it, and look for logons by it.

## 3. T1053.005: Scheduled Task Created

**Evidence:** Sysmon event 1: `schtasks /create /tn socv2task /tr "cmd.exe /c whoami" /sc once /st 23:59`, at 09:26:13 and again at 09:29:19. The 09:30:01 alert caught the first and the 09:35:01 alert caught the second.

**Screenshot:** [10 scheduled task](../screenshots/10-scheduled-task.png)

**Reading it:** The task is set to run `cmd.exe` later in the day. A task that launches a command shell is a typical persistence or delayed execution trick. Each task was deleted a few seconds after creation, which shows in the logs as `schtasks /delete`.

**Verdict:** True positive, planned test.

**If real:** Look at the task's action and run time, find the parent process that created it, and check whether the program it launches is signed and expected.

## 4. T1547.001: Run Key Persistence

**Evidence:** Sysmon event 13 at 09:32:39: `reg.exe` set `Run\socv2run` to `cmd.exe /c whoami`. Later tests at 09:34:50 and 09:35:45. The 09:35:01 alert returned 1 and the 09:40:01 alert returned 2.

**Reading it:** Anything under a Run key starts whenever the user logs on. The rule first also matched Microsoft Edge registering its own auto-launch entry. I excluded that one entry, which took the results from 1 false positive to 0.

**Verdict:** True positive, planned test.

**If real:** Check what file the value points to, whether it is signed, and when that file first appeared. Remove the value only after saving a copy as evidence.

**Tuning idea:** Other apps (updaters, chat tools) also write Run keys. Add exclusions one at a time and keep a note of why.

## 5. T1110: Brute Force Failed Logons

**Evidence:** Security event 4625, eight failures for account `socv2fake` in each test, each with a different password. Alerts at 09:55:02 and 10:00:03 each returned one account over the threshold of 5 failures.

**Screenshot:** [19 all alerts fired, including T1110](../screenshots/19-chain-alerts.png)

**Reading it:** The account does not exist, so a real person would not be mistyping it. Windows logged one failure per run when I reused the same wrong password, and every attempt when the password changed. Detection depends on how a tool guesses.

**Verdict:** True positive, planned test.

**If real:** Find where the attempts came from (source address and logon type). Check whether any logon succeeded afterward (event 4624 for the same account). Lock out or block the source.

**Tuning idea:** Count by source address as well as by account, so slow guessing across many accounts is caught.

---

## Closed as benign: failed logon at 04:08:40

No alert fired for this one. I found it while building the incident timeline, and it needed explaining before I could trust the timeline.

| Check | Result |
|---|---|
| Requested by | Local SYSTEM account (`KSHITIJ$`), Logon Type 2 |
| Network source | None, source address and workstation empty |
| Account tried | `-` (empty credentials) |
| Process | `AsusSoftwareManager.exe` in the Windows DriverStore |
| File signature | Valid, Microsoft Windows Hardware Compatibility Publisher |
| File details | Company ASUSTeK COMPUTER INC., product ASUS Software Manager |

**Verdict:** False positive, closed. One event does not reach the 5-failure threshold. If it repeated, the rule should exclude the `-` account name.

---

## What I learned from the triage

- The same raw event can mean very different things depending on its parent process, signer and timing.
- A rule needs tuning only after it meets real noise. The Edge entry and the ASUS event both came from normal system behaviour.
- Writing down the next step for each alert is what turns a detection into something an analyst can act on.
