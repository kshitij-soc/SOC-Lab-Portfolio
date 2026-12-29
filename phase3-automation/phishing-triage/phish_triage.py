"""Phishing email triage helper.

    python phish_triage.py message.eml

Reads an .eml file and prints the checks a Tier 1 analyst runs by hand:
sender and reply-path mismatches, SPF/DKIM/DMARC results, brand look-alikes,
links whose visible text does not match where they go, risky attachments
(with SHA-256 for lookup), and urgency wording. Ends with a score and a
verdict. It never opens links or runs attachments. Standard library only.
"""
import email
import hashlib
import re
import sys
from email import policy
from html.parser import HTMLParser
from urllib.parse import urlparse

BRANDS = {
    "microsoft": ("microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"),
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.in"),
    "google": ("google.com", "gmail.com"),
    "apple": ("apple.com", "icloud.com"),
    "docusign": ("docusign.com", "docusign.net"),
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy"}
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".jar", ".iso", ".lnk", ".html", ".htm", ".docm", ".xlsm", ".zip", ".rar", ".img"}
URGENT = ("urgent", "immediately", "within 24 hours", "account suspended", "verify your", "password expires",
          "unusual sign-in", "action required", "final notice", "confirm your")


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def domain_of(addr):
    m = re.search(r"@([A-Za-z0-9.-]+)", addr or "")
    return m.group(1).lower() if m else ""


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def defang(url):
    return url.replace("http", "hxxp").replace(".", "[.]")


def normalize(text):
    return text.lower().translate(str.maketrans("0134", "oiea")).replace("rn", "m")


def main(path):
    msg = email.message_from_binary_file(open(path, "rb"), policy=policy.default)
    findings, score = [], 0

    def flag(points, text):
        nonlocal score
        score += points
        findings.append((points, text))

    frm, reply, ret = msg["From"] or "", msg["Reply-To"] or "", msg["Return-Path"] or ""
    from_dom, reply_dom, ret_dom = domain_of(frm), domain_of(reply), domain_of(ret)
    display = (msg["From"].addresses[0].display_name if msg["From"] and msg["From"].addresses else "").lower()

    print(f"File:        {path}")
    print(f"From:        {frm}")
    print(f"Reply-To:    {reply or '-'}")
    print(f"Return-Path: {ret or '-'}")
    print(f"Subject:     {msg['Subject']}")
    print(f"Date:        {msg['Date']}")

    # Authentication
    auth = " ".join(msg.get_all("Authentication-Results") or [])
    results = {k: (re.search(rf"{k}=(\w+)", auth).group(1).lower() if re.search(rf"{k}=(\w+)", auth) else "none") for k in ("spf", "dkim", "dmarc")}
    print(f"\nAuthentication: SPF={results['spf']}  DKIM={results['dkim']}  DMARC={results['dmarc']}")
    for k, v in results.items():
        if v in ("fail", "softfail", "none", "permerror"):
            flag(2 if v == "fail" else 1, f"{k.upper()} result is '{v}'")

    # Sender mismatches
    if reply_dom and reply_dom != from_dom:
        flag(2, f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom})")
    if ret_dom and ret_dom != from_dom:
        flag(1, f"Return-Path domain ({ret_dom}) differs from From domain ({from_dom})")

    # Brand look-alike
    for brand, official in BRANDS.items():
        if brand in display or brand in normalize(from_dom):
            if not any(from_dom == d or from_dom.endswith("." + d) for d in official):
                flag(3, f"Sender claims to be '{brand}' but the domain is {from_dom}")
            break

    # Links
    bodies = [p for p in msg.walk() if p.get_content_type() in ("text/plain", "text/html")]
    pairs, seen, host_flags = [], set(), set()
    for part in bodies:
        text = part.get_content()
        if part.get_content_type() == "text/html":
            lp = Links()
            lp.feed(text)
            pairs += lp.links
        pairs += [(u, "") for u in re.findall(r"https?://[^\s<>\"']+", text)]
    pairs.sort(key=lambda p: not p[1])  # links with visible text first, so a mismatch is not hidden by a plain copy
    print("\nLinks:")
    for href, shown in pairs:
        if not href or href in seen or not href.startswith("http"):
            continue
        seen.add(href)
        host = host_of(href)
        print(f"  {defang(href)}")
        if shown and shown.startswith("http") and host_of(shown) != host:
            flag(3, f"Link text shows {host_of(shown)} but goes to {defang(host)}")
        if host in host_flags:
            continue  # score each host's own problems once
        host_flags.add(host)
        if href.startswith("http://"):
            flag(1, f"Link {defang(host)} is not HTTPS")
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            flag(2, "Link points to a bare IP address")
        if host in SHORTENERS:
            flag(1, f"Link uses a URL shortener ({host})")
        if "xn--" in host:
            flag(2, f"Link host {host} uses punycode")
        for brand, official in BRANDS.items():
            if brand in normalize(host) and not any(host == d or host.endswith("." + d) for d in official):
                flag(2, f"Link host {defang(host)} imitates '{brand}'")
                break
    if not seen:
        print("  none")

    # Attachments
    print("\nAttachments:")
    count = 0
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        count += 1
        data = part.get_payload(decode=True) or b""
        ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
        print(f"  {name}  ({len(data)} bytes)  sha256={hashlib.sha256(data).hexdigest()}")
        if ext in RISKY_EXT:
            flag(2, f"Attachment {name} has a risky type ({ext})")
        if re.search(r"\.\w{2,4}\.\w{2,4}$", name):
            flag(2, f"Attachment {name} has a double extension")
    if not count:
        print("  none")

    # Wording
    body_text = " ".join((p.get_content() if p.get_content_type() == "text/plain" else "") for p in bodies).lower() + " " + (msg["Subject"] or "").lower()
    hits = [w for w in URGENT if w in body_text]
    if hits:
        flag(1, "Urgency wording: " + ", ".join(hits[:3]))

    # Verdict
    print("\nFindings:")
    for pts, text in findings:
        print(f"  +{pts}  {text}")
    if not findings:
        print("  none")
    verdict = "LIKELY PHISHING" if score >= 8 else "SUSPICIOUS" if score >= 4 else "LOW RISK"
    print(f"\nScore: {score}   Verdict: {verdict}")
    if score >= 4:
        print("\nNext steps: search all mailboxes for the same sender and subject, find who received and who clicked,")
        print("block the sender and link domains, look up the attachment hash, reset passwords for anyone who entered credentials.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python phish_triage.py message.eml")
    main(sys.argv[1])
