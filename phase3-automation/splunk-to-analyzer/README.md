# Splunk to analyzer pipeline

Takes events exported from Splunk, keeps the ones the five detections care about, and hands them to the Phase 1 SOC Incident Analyzer. The analyzer then maps them to MITRE ATT&CK, scores risk and writes an incident report.

```bash
python splunk_to_analyzer.py sample_splunk_export.csv --analyze --report output/incident_report.txt
```

## What it does

1. Reads the CSV (`_time` and `_raw` columns).
2. Applies the same logic as the Splunk alerts: encoded PowerShell, `schtasks /create`, Run key writes (Edge excluded), new local users, and failed logons with a real account name.
3. Drops everything else and says how many events it dropped.
4. Writes the analyzer's text format and, with `--analyze`, runs the analyzer in batch mode.

## Result on the included sample

| | |
|---|---|
| Events read | 16 |
| Kept | 12 |
| Dropped | 4: the early-morning ASUS logon failure (empty account), the Edge Run key entry, `whoami.exe`, and `schtasks /delete` |
| Incidents | 5, one per technique: T1059.001, T1136.001, T1053.005, T1547.001, T1110 |
| Risk score | 60/100 (HIGH) |

Output files: [`output/analyzer_events.txt`](output/analyzer_events.txt) and [`output/incident_report.txt`](output/incident_report.txt).

## About the sample data

`sample_splunk_export.csv` is built from my real 10:15 test run on 28 Dec 2026. The times, command lines and account names are real. The surrounding Windows message text is rebuilt in the standard layout so the converter can be shown without my Splunk. The ASUS and Edge rows are the two real events I triaged as benign.

## Run it on your own data

1. In Splunk, set the time range and run:
   ```
   index=win ((source="*Sysmon*" (EventCode=1 OR EventCode=13)) OR (source="WinEventLog:Security" (EventCode=4720 OR EventCode=4625)))
   | table _time source _raw
   ```
2. Click **Export**, choose **CSV**, and save the file.
3. Run `python splunk_to_analyzer.py yourfile.csv --analyze`.

## Limits

- It reads the plain-text event layout (Splunk `renderXml = false`). XML-rendered events are not supported.
- It re-implements the alert logic in Python, so the two can drift if one is changed and the other is not.
- The analyzer scores each technique from the events it is given. It does not see events that were dropped.
