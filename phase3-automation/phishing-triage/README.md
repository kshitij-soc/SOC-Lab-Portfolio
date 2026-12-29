# Phishing triage helper

A script that runs the checks a Tier 1 analyst does when someone reports a suspicious email.

```bash
python phish_triage.py sample_phishing.eml
```

## What it checks

| Check | Why it matters |
|---|---|
| SPF, DKIM and DMARC results | Failures mean the sender is not proven to own the domain |
| From, Reply-To and Return-Path domains | Replies that go somewhere other than the sender are a classic sign |
| Brand look-alikes | A display name like "Microsoft 365 Support" on a domain like `micros0ft-secure` |
| Link text against link target | Text shows a trusted site while the link goes elsewhere |
| Links that are plain HTTP, bare IPs, shorteners or punycode | Common in phishing infrastructure |
| Attachments | Type, double extensions, and a SHA-256 to look up |
| Urgency wording | Pressure to act at once |

It prints a score and a verdict (LOW RISK, SUSPICIOUS, LIKELY PHISHING), defangs every link in its output, and never opens a link or runs an attachment.

## Included samples

Both emails are **synthetic**, written for this project with reserved `.example` domains.

| File | Report | Verdict |
|---|---|---|
| `sample_phishing.eml` (fake Microsoft password expiry with an HTML attachment) | [`sample_phishing_report.txt`](sample_phishing_report.txt) | LIKELY PHISHING, score 20 |
| `sample_benign.eml` (a normal newsletter that passes all checks) | [`sample_benign_report.txt`](sample_benign_report.txt) | LOW RISK, score 0 |

## Limits

- It is a helper for the first pass, not a mail gateway. It does not check sender reputation, detonate attachments or follow links.
- The score weights are my own judgment, not a standard.
- It reads one `.eml` file at a time.
