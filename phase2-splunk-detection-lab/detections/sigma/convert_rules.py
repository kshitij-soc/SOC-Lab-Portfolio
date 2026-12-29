"""Convert the Sigma rules in ./rules to Splunk SPL with pySigma.

    pip install pysigma pysigma-backend-splunk pysigma-pipeline-sysmon pysigma-pipeline-windows pyyaml
    python convert_rules.py

Writes converted-splunk.txt next to this file. Used as a compile check:
a rule that pySigma cannot convert is not a valid Sigma rule.
"""
import pathlib
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline

here = pathlib.Path(__file__).parent
backend = SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline())
out = []
for f in sorted((here / "rules").glob("*.yml")):
    rules = SigmaCollection.from_yaml(f.read_text())
    for q in backend.convert(rules):
        out.append(f"# {f.name}\n{q}\n")
(here / "converted-splunk.txt").write_text("\n".join(out))
print(f"converted {len(out)} queries -> converted-splunk.txt")
