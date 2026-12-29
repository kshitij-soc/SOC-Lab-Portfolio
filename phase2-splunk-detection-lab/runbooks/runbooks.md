# SOC runbooks for the five alerts

What a Tier 1 analyst does when each alert fires: what to check, how to decide, and when to hand it on. Searches are Splunk searches for the `win` index. Replace `<host>`, `<user>` and times with the values from the alert.

## Handling any alert

1. Open the alert and note the time, host and account.
2. Pull the raw event and read the fields, not just the alert name.
3. Check the context: is this account or process normal for this host?
4. Decide: false positive, true positive, or unsure.
5. Write the case note (template at the end) and close or escalate.

Escalate to Tier 2 when you see any of these: the activity is not explained by an approved change, more than one alert fires for the same host within 30 minutes, a successful logon follows failures, or the process comes from a user-writable folder such as Temp, Downloads or AppData.

---

## 1. T1059.001 Encoded PowerShell (Medium)

**Check**
- Decode the Base64. In PowerShell: `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("<string>"))`
- Find the parent process: search Sysmon event 1 for the same time and read `ParentImage`.
- Look at PowerShell script block logs (event 4104) around the same time.

**False positive if:** the decoded command is a known admin or software deployment task and the parent is an expected tool.
**Escalate if:** it downloads or runs something from the internet, hides its window, or the parent is Word, Excel, a browser or a script host.
**Contain:** isolate the host if it is malicious. Keep the decoded command as evidence.

## 2. T1136.001 New local user (High)

**Check**
- Who created it: event 4720 `Subject` account name.
- Was it added to a group: search event 4732 for the same account.
- Has it logged on: search event 4624 for the new account name.

**False positive if:** a change ticket or an administrator confirms the account.
**Escalate if:** nobody can explain it, it was added to Administrators, or it has already logged on.
**Contain:** disable the account (do not delete it yet), reset the creator's credentials if it was not them, and check for other persistence.

## 3. T1053.005 Scheduled task created (Medium)

**Check**
- Read the full command line: task name (`/tn`), program (`/tr`), schedule (`/sc`).
- Check the program path and whether it is signed: `Get-AuthenticodeSignature <path>`.
- Find the parent process that ran `schtasks.exe`.

**False positive if:** the task belongs to installed software or a known admin job.
**Escalate if:** the program is in a user-writable folder, is a script interpreter (cmd, PowerShell, wscript), or runs as SYSTEM without explanation.
**Contain:** delete the task after saving its definition (`schtasks /query /tn <name> /xml`). Look for other tasks created by the same process.

## 4. T1547.001 Run key persistence (Medium)

**Check**
- Read `TargetObject` (which key and value) and `Details` (what will run).
- Check the file the value points to: path, signature, creation time.
- Check `Image`: the process that wrote the value.

**False positive if:** a known application registered its own startup entry. If it repeats, add a narrow exclusion, as was done for Microsoft Edge.
**Escalate if:** the target file is unsigned, new, or in Temp, AppData or ProgramData.
**Contain:** save the registry value, remove it, and scan the file it pointed to.

## 5. T1110 Brute force failed logons (High)

**Check**
- Which account, how many failures, over what time.
- Source: `Source Network Address` and `Logon Type` in event 4625. Type 3 is network, type 10 is remote desktop.
- Did a success follow: search event 4624 for the same account right after the failures.

**False positive if:** one person mistyped a password, a service has an old saved password, or failures come from a known scanner.
**Escalate if:** failures are followed by a success, the account is privileged, or one source tries many accounts.
**Contain:** block the source address, lock or reset the account, and review recent activity by that account.

---

## Case note template

```
Alert:            <name>, fired <time>
Host / account:   <host> / <account>
What I saw:       <two sentences, with the key fields>
Checked:          <what you looked at>
Verdict:          False positive / True positive / Escalated
Reason:           <one or two sentences>
Action taken:     <closed, contained, escalated to whom>
```
