<div align="center">

# 🛡️ SOC Lab Portfolio

### From reading logs by hand to automated detection and triage

![Splunk](https://img.shields.io/badge/Splunk-Enterprise-111111)
![Sysmon](https://img.shields.io/badge/Sysmon-15.21-0078D6)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-7%20techniques-C0392B)
![Sigma](https://img.shields.io/badge/Sigma-5%20rules-E67E22)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/Status-Complete-2E8B57)

**Kshitij Rajesh Randhire** · SOC Analyst Aspirant
[GitHub](https://github.com/kshitij-soc) · [LinkedIn](https://www.linkedin.com/in/kshitij-r-750b97293/)

<table>
  <tr>
    <td align="center"><b>3</b><br>connected labs</td>
    <td align="center"><b>5</b><br>ATT&CK-mapped alerts</td>
    <td align="center"><b>~4.5 min</b><br>attack chain to alert</td>
    <td align="center"><b>14/14</b><br>rule tests passing</td>
    <td align="center"><b>1 → 0</b><br>false positives tuned</td>
  </tr>
</table>

</div>

---

## 🧭 The story in one paragraph

Three labs that follow how a SOC works. In **Phase 1** I read endpoint, network and logon data by hand and built a Python tool to correlate it. In **Phase 2** I put the logs into Splunk and wrote alerts that catch attacks automatically. In **Phase 3** I connected the two and added email triage.

```mermaid
flowchart LR
    subgraph P2["Phase 2 · Detect"]
        A["Windows + Sysmon logs"] --> B["Splunk alerts"]
    end
    subgraph P3["Phase 3 · Automate"]
        C["CSV export"] --> D["Converter"]
    end
    subgraph P1["Phase 1 · Analyze"]
        E["SOC Incident Analyzer"] --> F["Incident report"]
    end
    B --> C
    D --> E
```

## ⏱️ If you have two minutes

> [!TIP]
> Open these in order.

1. 🔎 **[Incident report IR-001](phase2-splunk-detection-lab/reports/incident-report-IR-001.md)**: a five-stage simulated intrusion pulled into one timeline, with indicators and response steps.
2. 🧪 **[Triage report](phase2-splunk-detection-lab/reports/triage-report.md)**: each alert triaged with evidence, verdict and next step, including a real event I investigated and closed as benign.
3. 📘 **[Runbooks](phase2-splunk-detection-lab/runbooks/runbooks.md)**: what Tier 1 does for each alert and when to escalate.
4. 🧩 **[Sigma rules and tests](phase2-splunk-detection-lab/detections/sigma/README.md)**: the detections written as code and checked against real events.
5. ⚙️ **[Pipeline output](phase3-automation/splunk-to-analyzer/output/incident_report.txt)**: what the Splunk-to-analyzer pipeline produces.
6. 🎓 **[Phase 1 capstone report and slides](phase1-endpoint-correlation-lab/docs/)**.

## 📸 See it working

<table>
  <tr>
    <td width="50%"><a href="phase2-splunk-detection-lab/screenshots/16-dashboard.png"><img src="phase2-splunk-detection-lab/screenshots/16-dashboard.png" alt="Splunk dashboard"></a><br><sub><b>Splunk dashboard:</b> alerts fired, alert history and log sources</sub></td>
    <td width="50%"><a href="phase2-splunk-detection-lab/screenshots/18-attack-timeline.png"><img src="phase2-splunk-detection-lab/screenshots/18-attack-timeline.png" alt="Attack timeline"></a><br><sub><b>Attack timeline:</b> five techniques in one Splunk search</sub></td>
  </tr>
  <tr>
    <td width="50%"><a href="phase2-splunk-detection-lab/screenshots/19-chain-alerts.png"><img src="phase2-splunk-detection-lab/screenshots/19-chain-alerts.png" alt="All five alerts fired"></a><br><sub><b>Proof of detection:</b> all five alerts fired on the attack chain</sub></td>
    <td width="50%"><a href="phase1-endpoint-correlation-lab/Screenshots/10_IncidentAnalyzer_Dashboard.jpeg"><img src="phase1-endpoint-correlation-lab/Screenshots/10_IncidentAnalyzer_Dashboard.jpeg" alt="Incident analyzer dashboard"></a><br><sub><b>Phase 1 analyzer:</b> risk score, incidents and ATT&CK mapping</sub></td>
  </tr>
</table>

## 🗺️ The three phases

| | 🔬 Phase 1: Log correlation | 🚨 Phase 2: Splunk detections | 🤖 Phase 3: Automation and triage |
|---|---|---|---|
| **Question** | What happened on this host? | Can the SIEM catch it for me? | Can alerts become triaged incidents? |
| **Built** | Python SOC Incident Analyzer on a VMware lab (Windows 11, Kali, Sysmon, Wireshark, Nmap) | 5 ATT&CK-mapped alerts, tuning, dashboard, Sigma and KQL versions, runbooks | Splunk-to-analyzer converter, phishing email triage script |
| **Result** | 9 incidents, 13 IOCs, risk 69/100 on the included sample | All 5 alerts fired. A 5-stage chain was caught about 4.5 minutes after it began. One false positive tuned out. 14 of 14 rule tests pass. | Splunk events become 5 scored incidents (risk 60/100). Phishing sample scores 20 (likely phishing), benign sample 0. |
| **Start here** | [README](phase1-endpoint-correlation-lab/README.md) | [README](phase2-splunk-detection-lab/README.md) | [README](phase3-automation/README.md) |

## 🎯 MITRE ATT&CK coverage

| Technique | Name | Phase 1 | Phase 2 |
|---|---|---|---|
| `T1046` | Network Service Discovery | ✅ Nmap scan detected | |
| `T1059.001` | PowerShell | ✅ Execution flagged | ✅ Encoded command alert |
| `T1110` | Brute Force | ✅ Failed logon bursts flagged | ✅ Failed logon alert |
| `T1136.001` | Create Account: Local Account | | ✅ New local user alert |
| `T1053.005` | Scheduled Task | | ✅ Scheduled task alert |
| `T1547.001` | Registry Run Keys | ✅ T1547 Run key flagged | ✅ Run key alert (tuned) |
| `T1071.001` | Web Protocols (C2) | ✅ Outbound callback flagged | |

An [ATT&CK Navigator layer](coverage/README.md) of this coverage is included.

## 🧰 Skills shown

| Area | What I did |
|---|---|
| **Detection and SIEM** | Splunk SPL, scheduled alerts, tuning, Sigma, KQL, ATT&CK mapping |
| **Analysis and response** | Log analysis (Sysmon, Windows Security, PowerShell), event correlation, IOC extraction, risk scoring, incident reports, runbooks, phishing email triage |
| **Automation** | Python tools, PowerShell test scripts, automatic checks with GitHub Actions |
| **Lab and tooling** | VMware, Windows audit configuration, Wireshark, Nmap |

## ⚠️ Scope and limits

> [!NOTE]
> Being clear about what this is, and is not.

- All labs use controlled simulations on machines I own. There is no real adversary traffic.
- The Phase 1 analyzer reads a simple text event format. Its included sample log has 17 lines.
- Phase 2 runs on one host, and alerts lag by up to about 6 minutes because of the schedule.
- The KQL queries are untested. The Sigma tests use a small evaluator I wrote for the part of Sigma these rules use.
- The Phase 3 sample export is rebuilt from my real test run, and the phishing emails are synthetic. Each README says so.

## 🤝 How I built this

I use AI tools as a study aid. For Phases 2 and 3 I used Claude to talk through log fields, draft searches and scripts, and review my write-ups. I ran every simulation in my own lab, took the screenshots and checked each result against the raw events. I can walk through any rule, event, script or finding in this repo.

<details>
<summary><b>📁 Folder map</b></summary>

```
SOC-Lab-Portfolio/
├── phase1-endpoint-correlation-lab/   VMware lab, Python analyzer, report and slides
├── phase2-splunk-detection-lab/       Splunk alerts, Sigma, runbooks, dashboard, reports
├── phase3-automation/                 Splunk-to-analyzer pipeline, phishing triage
├── coverage/                          ATT&CK Navigator layer
└── .github/workflows/                 automatic checks
```

</details>

<div align="center">

**Open to SOC analyst roles.** Feedback from people who work in a SOC is very welcome.

[LinkedIn](https://www.linkedin.com/in/kshitij-r-750b97293/) · [GitHub](https://github.com/kshitij-soc)

</div>
