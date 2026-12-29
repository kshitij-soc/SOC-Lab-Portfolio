"""Turn a Splunk CSV export into events the SOC Incident Analyzer can read.

    python splunk_to_analyzer.py export.csv                 # writes analyzer_events.txt
    python splunk_to_analyzer.py export.csv --analyze       # also runs the analyzer and writes a report

Input: a CSV exported from Splunk with at least the columns _time and _raw.
Only events that match one of the five detections are kept, using the same
logic as the Splunk alerts. Everything else (normal activity, the Edge
auto-launch entry, empty-account logon failures) is dropped and counted.
Standard library only.
"""
import argparse
import csv
import pathlib
import re
import subprocess
import sys

csv.field_size_limit(10_000_000)
HERE = pathlib.Path(__file__).resolve().parent
ANALYZER = HERE.parent.parent / "phase1-endpoint-correlation-lab" / "SOC_Incident_Analyzer" / "main.py"

ENC_RE = re.compile(r"(?i)\s[-/]e(c|n[a-z]*)?\s+[A-Za-z0-9+/=]{16,}")


def grab(pattern, raw, flags=re.M):
    m = re.search(pattern, raw, flags)
    return m.group(1).strip() if m else "-"


def clean(value):
    """Keep a value safe for the analyzer's Key:Value|Key:Value format."""
    return (value or "-").replace("|", "/").replace("\r", " ").replace("\n", " ").strip() or "-"


def timestamp(value):
    m = re.search(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", value)
    return f"{m.group(1)} {m.group(2)}" if m else None


def convert_row(raw):
    """Return an analyzer record (dict) for a detection match, or None."""
    code = grab(r"^EventCode=(\d+)", raw)
    if code == "1":
        image = grab(r"^Image:\s+(.+)$", raw)
        cmd = grab(r"^CommandLine:\s+(.+)$", raw)
        user = grab(r"^User:\s+(.+)$", raw)
        low = image.lower()
        encoded = re.search(r"(powershell|pwsh)\.exe$", low) and ENC_RE.search(cmd)
        task = low.endswith("schtasks.exe") and "/create" in cmd.lower()
        if encoded or task:
            return dict(EventID="1", Image=image, User=user, CommandLine=cmd, Account=user)
    elif code == "13":
        image = grab(r"^Image:\s+(.+)$", raw)
        target = grab(r"^TargetObject:\s+(.+)$", raw)
        details = grab(r"^Details:\s+(.+)$", raw)
        user = grab(r"^User:\s+(.+)$", raw)
        is_run = re.search(r"(?i)\\CurrentVersion\\Run", target)
        is_edge = re.search(r"(?i)\\Microsoft\\Edge\\Application\\msedge\.exe$", image) and "\\Run\\MicrosoftEdgeAutoLaunch_" in target
        if is_run and not is_edge:
            return dict(EventID="13", Image=image, User=user, CommandLine=f"{target} = {details}", Account=user)
    elif code == "4720":
        creator = grab(r"Subject:.*?Account Name:\s+(\S+)", raw, re.S)
        new = grab(r"New Account:.*?Account Name:\s+(\S+)", raw, re.S)
        return dict(EventID="4720", User=creator, Account=new, Status="Success")
    elif code == "4625":
        target = grab(r"Account For Which Logon Failed:.*?Account Name:\s+(\S+)", raw, re.S)
        subject = grab(r"Subject:.*?Account Name:\s+(\S+)", raw, re.S)
        src = grab(r"Source Network Address:\s+(\S+)", raw)
        if target not in ("-", ""):
            return dict(EventID="4625", User=subject, Account=target, SourceIP=src, Status="Failure")
    return None


def to_line(ts, rec):
    fields = ["EventID", "Image", "User", "CommandLine", "SourceIP", "DestinationIP", "Account", "Status"]
    parts = [f"Timestamp:{ts}"] + [f"{k}:{clean(rec.get(k))}" for k in fields]
    return "|".join(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("export", help="CSV exported from Splunk (columns _time, _raw)")
    ap.add_argument("-o", "--output", default="analyzer_events.txt")
    ap.add_argument("--analyze", action="store_true", help="run the SOC Incident Analyzer on the result")
    ap.add_argument("--report", default="incident_report.txt")
    args = ap.parse_args()

    kept, dropped, lines = 0, 0, []
    with open(args.export, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            ts, raw = timestamp(row.get("_time", "")), row.get("_raw", "")
            rec = convert_row(raw) if ts else None
            if rec is None:
                dropped += 1
                continue
            lines.append((ts, to_line(ts, rec)))
            kept += 1
    lines.sort(key=lambda x: x[0])
    pathlib.Path(args.output).write_text("\n".join(l for _, l in lines) + "\n", encoding="utf-8")
    print(f"read {kept + dropped} events: kept {kept}, dropped {dropped} (no detection matched)")
    print(f"wrote {args.output}")

    if args.analyze:
        cmd = [sys.executable, str(ANALYZER), "--input", args.output, "--report", args.report]
        sys.exit(subprocess.run(cmd).returncode)


if __name__ == "__main__":
    main()
