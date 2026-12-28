#!/usr/bin/env python3
"""
url-checker.py — Simple URL structure analyzer for security awareness.
No network requests are made. For educational purposes only.
"""

import sys
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update",
    "bank", "wallet", "crypto", "free", "gift", "bonus"
]

def analyze_url(url: str) -> list[str]:
    findings = []
    parsed = urlparse(url)

    if parsed.scheme != "https":
        findings.append("Not using HTTPS")

    if re.match(r"^\d+\.\d+\.\d+\.\d+$", parsed.hostname or ""):
        findings.append("Host is a raw IP address (often suspicious)")

    if parsed.hostname and len(parsed.hostname) > 40:
        findings.append("Very long hostname")

    if parsed.hostname and "-" in parsed.hostname:
        findings.append("Hyphen in hostname (check for typosquatting)")

    lower_url = url.lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in lower_url:
            findings.append(f"Suspicious keyword in URL: '{kw}'")

    if "@" in url:
        findings.append("'@' in URL (can hide real destination)")

    if parsed.port and parsed.port not in (80, 443):
        findings.append(f"Non-standard port: {parsed.port}")

    return findings

def main():
    if len(sys.argv) < 2:
        print("Usage: python url-checker.py <url>")
        sys.exit(1)

    url = sys.argv[1]
    findings = analyze_url(url)

    print(f"URL: {url}")
    if findings:
        print("Findings:")
        for f in findings:
            print(f"  - {f}")
    else:
        print("No obvious structural red flags found.")

if __name__ == "__main__":
    main()
