# Phase 3: Automation and triage

Phase 1 built an analyzer. Phase 2 built a SIEM with alerts. Phase 3 connects them and adds the other half of Tier 1 work, email triage.

| Folder | What it does |
|---|---|
| [`splunk-to-analyzer/`](splunk-to-analyzer/README.md) | Turns events exported from Splunk into the analyzer's format, so alerts from the SIEM become scored, ATT&CK-mapped incidents and a written report. |
| [`phishing-triage/`](phishing-triage/README.md) | Reads a suspicious `.eml` file and runs the checks an analyst does by hand: authentication results, sender mismatches, look-alike links, attachments. |

```
Windows + Sysmon logs -> Splunk alerts -> CSV export -> converter -> SOC Incident Analyzer -> incident report
```

Both tools use only the Python standard library.
