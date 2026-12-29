# Detections as code

The five Splunk detections written as [Sigma](https://github.com/SigmaHQ/sigma) rules, so the logic is not tied to one SIEM. Each rule is tested against real events from my lab run.

| Folder or file | What it is |
|---|---|
| `rules/` | One Sigma rule per detection. Brute force is a base rule plus a correlation rule (5 failures in 5 minutes per account). |
| `converted-splunk.txt` | The rules compiled to Splunk SPL with pySigma. If a rule would not convert, it would not be valid Sigma. |
| `tests/test_events.json` | 14 test cases: events that must match and events that must not, taken from the lab run. |
| `test_rules.py` | Runs every test case against its rule. |
| `convert_rules.py` | Regenerates `converted-splunk.txt`. |
| `../kql/sentinel-queries.md` | KQL translations for Microsoft Sentinel (untested). |

```bash
pip install pyyaml pysigma pysigma-backend-splunk pysigma-pipeline-sysmon pysigma-pipeline-windows
python test_rules.py       # expect 14/14 passed
python convert_rules.py    # rewrites converted-splunk.txt
```

`test_rules.py` uses a small evaluator I wrote for the part of Sigma these rules use (contains, endswith, startswith, regex, and/or/not, event count over time). It is not a full Sigma engine.

The converted SPL uses standard field names such as `TargetUserName`. My Splunk alerts extract fields with `rex` instead, because I did not install the Windows add-on, so the live searches in `../detections.md` look different from the converted ones. They test for the same behaviour.
