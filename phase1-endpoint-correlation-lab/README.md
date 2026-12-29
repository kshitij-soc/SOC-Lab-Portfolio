# 🛡️ SOC Alert Monitoring & Log Correlation Capstone

**A hands-on SOC investigation simulation — endpoint, network, and authentication log correlation with automated analysis and reporting.**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-11-0078D6?style=flat-square&logo=windows&logoColor=white)
![Sysmon](https://img.shields.io/badge/Sysmon-Endpoint%20Telemetry-informational?style=flat-square)
![Wireshark](https://img.shields.io/badge/Wireshark-Network%20Analysis-1679A7?style=flat-square&logo=wireshark&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red?style=flat-square)
![VMware](https://img.shields.io/badge/VMware-Workstation%20Pro-607078?style=flat-square&logo=vmware&logoColor=white)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen?style=flat-square)

---

## 📌 Project Overview

This project simulates a **SOC (Security Operations Center) investigation workflow** in a controlled, isolated virtual lab. A Windows 11 endpoint was monitored using Sysmon and Windows Event Logs, while network traffic was captured and inspected with Wireshark. A separate Kali Linux machine was used to run controlled reconnaissance activity (Nmap) against the monitored endpoint.

All collected logs were processed using a custom-built **Python SOC Incident Analyzer**, which correlates activity across endpoint, network, and authentication log sources, extracts Indicators of Compromise (IOCs), maps observed behavior to the **MITRE ATT&CK** framework, and produces a risk-scored incident summary.

The goal of this project is to demonstrate a realistic, analyst-style approach to **log collection, correlation, and triage** — the core skill set of a Tier 1/2 SOC analyst — using open-source tooling and a fully self-contained lab environment.

A single log rarely tells the full story. The value in this project comes from connecting events across sources — for example, tying a process starting on the endpoint to a network connection that follows seconds later. That connection is what turns raw logs into an actual investigation.

---

## 🧭 Architecture / Workflow

```
┌─────────────────────┐         ┌──────────────────────┐
│   Kali Linux (VM)    │  Nmap   │   Windows 11 (VM)     │
│   Simulated Source   │───────▶│   Monitored Endpoint  │
│                       │  Scan   │                        │
└─────────────────────┘         └───────────┬───────────┘
                                             │
                     ┌───────────────────────┼───────────────────────┐
                     ▼                       ▼                       ▼
              ┌─────────────┐        ┌──────────────┐        ┌──────────────┐
              │   Sysmon    │        │ Windows Event│        │  Wireshark   │
              │ (Proc/Net)  │        │ Log (4624/25)│        │ (Packet Cap) │
              └──────┬──────┘        └──────┬───────┘        └──────┬───────┘
                     │                      │                       │
                     └──────────────┬───────┴───────────────────────┘
                                     ▼
                       ┌─────────────────────────────┐
                       │  Python SOC Incident Analyzer│
                       │  • Log Correlation            │
                       │  • Timeline Reconstruction     │
                       │  • IOC Extraction               │
                       │  • MITRE ATT&CK Mapping          │
                       │  • Risk Scoring                   │
                       └───────────────┬───────────────┘
                                       ▼
                         ┌───────────────────────────┐
                         │   SOC Incident Report      │
                         │   (Findings + Risk Score)  │
                         └───────────────────────────┘
```

---

## ✨ Features

- 🔍 Endpoint telemetry collection via Sysmon (process creation, network connections)
- 🪵 Windows Event Log analysis for authentication activity (Event ID 4624, 4625)
- 📡 Network traffic capture and inspection using Wireshark
- 🎯 Controlled reconnaissance simulation using Kali Linux and Nmap
- 🔗 Cross-source log correlation — endpoint, network, and authentication data combined into a single timeline to see how one event leads to the next
- 🧬 Automated extraction of Indicators of Compromise (IOCs) from correlated logs
- 🗺️ MITRE ATT&CK technique mapping for observed activity
- 📊 Weighted risk scoring based on detected findings
- 📄 Automated incident report generation
- 🧪 Fully isolated virtual lab with no external network exposure

---

## 🧰 Tools & Technologies

| Category | Tool | Purpose |
|---|---|---|
| Virtualization | VMware Workstation Pro | Isolated lab environment |
| Target OS | Windows 11 | Monitored endpoint |
| Source OS | Kali Linux | Controlled reconnaissance simulation |
| Endpoint Monitoring | Sysmon | Process and network telemetry |
| Log Source | Windows Event Viewer | Authentication event logging |
| Network Analysis | Wireshark | Packet capture and traffic inspection |
| Reconnaissance | Nmap | Port scanning / service discovery |
| Automation | Python 3 | Custom SOC Incident Analyzer |
| Detection Framework | MITRE ATT&CK | Technique mapping and classification |

---

## 📈 Project Results

| Metric | Result |
|---|---|
| **Incidents Detected** | 9 |
| **IOCs Extracted** | 13 |
| **Overall Risk Score** | 🔴 69 / 100 — **HIGH** |
| **Log Sources Correlated** | Sysmon, Windows Event Logs, Wireshark |

Findings included reconnaissance activity from network scanning, PowerShell script execution on the endpoint, repeated failed logon attempts, and suspicious outbound connection activity flagged during correlation. These findings were combined into a single weighted risk score reflecting overall incident severity.

None of these findings looked alarming on their own — a scan, a script, a failed login. What raised the risk score was the pattern: recon followed by execution, execution followed by an outbound connection, all on the same host within a short window. That sequence is why the score landed in the HIGH range.

---

## 🗺️ MITRE ATT&CK Mapping

| Technique ID | Technique Name | Observed Activity |
|---|---|---|
| T1046 | Network Service Discovery | Nmap scan activity against the monitored endpoint |
| T1059 | Command and Scripting Interpreter | PowerShell execution observed on the endpoint |
| T1110 | Brute Force | Repeated failed logon attempts (Event ID 4625) |
| Discovery Activity | Network Scanning | Port and service enumeration detected via Wireshark capture |

> Mappings are limited to activity directly observed in the collected logs. No persistence, command-and-control, or advanced exploitation techniques were confirmed in this project.

---

## 🕵️ SOC Attack Case Studies

Three example investigations from this lab, written the way an analyst would walk through them.

### Case 1 — Network Port Scan (Reconnaissance)

- **Source activity:** Kali Linux ran an Nmap TCP connect scan against the Windows 11 host.
- **Logs observed:** Wireshark showed repeated SYN packets from the same source IP hitting multiple ports (135, 139, 445) within seconds. Sysmon Event ID 3 logged the matching inbound connection attempts.
- **How it was detected:** One connection attempt isn't unusual. Many ports getting hit by the same source in a few seconds is. That pattern is what flagged it as a scan, not normal traffic.
- **MITRE ATT&CK:** T1046 – Network Service Discovery
- **Conclusion:** Confirmed reconnaissance scan against the endpoint. No follow-up exploitation was observed immediately after.

### Case 2 — Repeated Failed Logons

- **Source activity:** Multiple failed login attempts were made against the Windows 11 host in a short time span.
- **Logs observed:** Windows Event Viewer showed several Event ID 4625 (failed logon) entries back-to-back, followed by an Event ID 4624 (successful logon).
- **How it was detected:** A few failed logons happen normally. A burst of failed attempts immediately followed by a success is the pattern that stands out — it looks like guessing that eventually landed.
- **MITRE ATT&CK:** T1110 – Brute Force
- **Conclusion:** Flagged as suspicious logon behavior. Recommended reviewing account lockout policy and the account involved.

### Case 3 — PowerShell Execution Followed by Outbound Connection

- **Source activity:** A PowerShell process was launched on the endpoint, followed shortly after by an outbound network connection.
- **Logs observed:** Sysmon Event ID 1 logged `powershell.exe` process creation. Sysmon Event ID 3 and the Wireshark capture showed an outbound connection starting within seconds of that process launch.
- **How it was detected:** The process alone isn't suspicious — PowerShell runs constantly on Windows. What made it worth flagging was the timing: a script starting and then the host reaching out over the network right after, which isn't normal for routine admin activity.
- **MITRE ATT&CK:** T1059 – Command and Scripting Interpreter
- **Conclusion:** Flagged as suspicious outbound connection activity tied to script execution. This was the highest-severity finding in the investigation and is covered in the sample report below.

---

## 📄 Sample Incident Report Output

One incident record exactly as the analyzer writes it (menu option 9) when run on the included `sample_logs.txt`:

```
INC-0013  [CRITICAL]  2026-06-22 10:32:17
Technique   : T1071.001 – Web Protocols – C2 Callback
Tactic      : Command and Control
Confidence  : 100%
Risk Score  : 80/100
Status      : OPEN
Source IP   : 192.168.1.10
Dest IP     : 185.220.101.5
Username    : Administrator
Process     : powershell.exe

Description: PowerShell established a network connection. This is a
strong indicator of a C2 callback. Attackers often use PowerShell to
download payloads or beacon to C2 servers.
Rec: Block the destination IP immediately. Isolate the host. Acquire
memory and disk forensic image. Escalate to Tier-2 incident response.
```

---

## 🖼️ Screenshots

### Lab Setup & Reconnaissance

| Windows IP Configuration | Kali Nmap Scan |
|---|---|
| ![Windows IP Config](Screenshots/01_Windows_IP_Config.webp) | ![Kali Nmap Scan](Screenshots/02_Kali_Nmap_Scan.png) |

### Endpoint & Network Telemetry

| Sysmon — Process Creation (Event ID 1) | Sysmon — Network Connection (Event ID 3) |
|---|---|
| ![Sysmon Event ID 1](Screenshots/03_Sysmon_EventID1_Process_Creation.png) | ![Sysmon Event ID 3](Screenshots/04_Sysmon_EventID3_Network_Connection.webp) |

| Failed Logon (Event ID 4625) | Successful Logon (Event ID 4624) |
|---|---|
| ![Failed Logon](Screenshots/05_EventID4625_Failed_Logon.jpeg) | ![Successful Logon](Screenshots/06_EventID4624_Successful_Logon.jpeg) |

| Wireshark TCP Handshake |
|---|
| ![Wireshark TCP Handshake](Screenshots/07_Wireshark_TCP_Handshake.png) |

### SOC Incident Analyzer (Tool)

| Main Menu | Log Analysis |
|---|---|
| <img src="Screenshots/08_IncidentAnalyzer_Main_Menu.jpeg" width="500"> | ![Analyzer Log Analysis](Screenshots/09_IncidentAnalyzer_Log_Analysis.jpeg) |

| Dashboard | MITRE ATT&CK Mapping |
|---|---|
| ![Analyzer Dashboard](Screenshots/10_IncidentAnalyzer_Dashboard.jpeg) | ![Analyzer MITRE Mapping](Screenshots/11_IncidentAnalyzer_MITRE_Mapping.jpeg) |

### Generated Incident Report

| Executive Summary | Incident Summary |
|---|---|
| ![Report Executive Summary](Screenshots/12_Report_Executive_Summary.jpeg) | ![Report Incident Summary](Screenshots/13_Report_Incident_Summary.jpeg) |

| Indicators of Compromise | Conclusion |
|---|---|
| ![Report IOCs](Screenshots/14_Report_IOCs.jpeg) | ![Report Conclusion](Screenshots/15_Report_Conclusion.jpeg) |

---

## ⚙️ How to Run

The analyzer uses only the Python standard library (Python 3.9 or newer).

```bash
cd SOC_Incident_Analyzer
python main.py
```

1. Choose **1** (Analyze Logs). It reads `sample_logs.txt` and loads the ATT&CK definitions from `mitre_mapping.json`.
2. Explore the dashboard (2), incident cards (3), attack timeline (4), IOC panel (5) and evidence panel (6).
3. Choose **9** to write the incident report to `incident_report.txt`.

**Batch mode.** `python main.py --input events.txt --report report.txt` analyzes one file and writes the report without the menu.

After the capstone I added batch mode and three ATT&CK mappings (scheduled tasks, local account creation, Run key writes) so the analyzer can read output from Splunk. See [Phase 3](../phase3-automation/splunk-to-analyzer/README.md).

On the included sample (17 log lines, one deliberately malformed) it reports 9 incidents, 13 IOCs and a risk score of 69/100.

**Input format.** One event per line, `Key:Value` pairs separated by `|`:

```
Timestamp:2026-06-22 10:32:14|EventID:1|Image:powershell.exe|User:Administrator|CommandLine:powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcA|SourceIP:-|DestinationIP:-|Account:Administrator|Status:-
```

To analyze other events, put them in this format in `sample_logs.txt`, or change the path in `config.json`. Thresholds (brute force count, timeline window, risk bands) live in the same file.

**Scope.** The analyzer correlates endpoint and authentication events (Sysmon event IDs 1, 3, 7 and Windows Security 4624 and 4625). Wireshark captures in this project were inspected by hand in Wireshark and are not read by the tool.

---

## 🎓 Skills Demonstrated

- SOC Tier 1/2 investigation and triage workflow
- Endpoint monitoring and analysis using Sysmon
- Windows authentication log review
- Network traffic analysis and packet inspection
- Controlled attack simulation and log-based detection
- Multi-source log correlation and timeline reconstruction
- IOC identification and documentation
- MITRE ATT&CK framework application
- Risk-based incident prioritization
- Security automation using Python
- Technical incident report writing

---

## 🚀 Future Improvements

- SIEM integration for centralized log management: Splunk is done in [Phase 2](../phase2-splunk-detection-lab/README.md); Microsoft Sentinel is still open
- Real-time log ingestion instead of static/batch log analysis
- Sigma rule development for standardized detection logic
- YARA rule integration for file-based indicator matching
- Expanded log sources (firewall, proxy)
- Dashboard visualization: done in Phase 2 (Splunk dashboard)

---

## 👤 Author

**Kshitij Rajesh Randhire**  
SOC Analyst Aspirant | Cybersecurity Enthusiast  

📧 kshitij.randhire@gmail.com  
💻GitHub: [@kshitij-soc](https://github.com/kshitij-soc)

---

⭐ If you found this project useful, consider giving it a star.
