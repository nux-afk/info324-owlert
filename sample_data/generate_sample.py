#!/usr/bin/env python3
"""Generate sample_data/vulns_large.csv (~400 randomized rows). Stdlib only."""

from __future__ import annotations

import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

DIR = Path(__file__).resolve().parent
ROOT = DIR.parent
OUT = DIR / "vulns_large.csv"
KEV_PATH = ROOT / "kev_snapshot.json"

N_ROWS = 400
KEV_RATE = 0.08
RISING_RATE = 0.05
SEED = 42

OWNERS = [
    "Infra Team",
    "SOC Team",
    "AppSec",
    "Desktop Support",
    "Cloud Ops",
    "DBA Team",
]
UNITS = ["Finance", "Engineering", "HR", "Operations", "Sales"]

NON_KEV = [
    ("CVE-2020-0796", "Windows SMBv3 compression RCE"),
    ("CVE-2021-41773", "Apache HTTP Server path traversal"),
    ("CVE-2019-5418", "Ruby on Rails file content disclosure"),
    ("CVE-2016-10033", "PHPMailer remote code execution"),
    ("CVE-2017-5638", "Apache Struts2 remote code execution"),
    ("CVE-2015-1635", "HTTP.sys remote code execution"),
    ("CVE-2014-0160", "OpenSSL Heartbleed"),
    ("CVE-2018-7600", "Drupalgeddon2 remote code execution"),
    ("CVE-2022-0847", "Dirty Pipe privilege escalation"),
    ("CVE-2021-3156", "Sudo Baron Samedit"),
    ("CVE-2016-5195", "Dirty COW privilege escalation"),
    ("CVE-2022-22965", "Spring4Shell remote code execution"),
    ("CVE-2023-44487", "HTTP/2 Rapid Reset"),
    ("CVE-2021-4034", "Polkit PwnKit privilege escalation"),
    ("CVE-2017-0199", "Microsoft Office RTF RCE"),
]

KEV_TITLES = {
    "CVE-2021-44228": "Log4j remote code execution",
    "CVE-2017-0144": "EternalBlue SMBv1 remote code execution",
    "CVE-2021-34527": "PrintNightmare Windows Print Spooler RCE",
    "CVE-2023-23397": "Outlook Elevation of Privilege",
    "CVE-2019-19781": "Citrix ADC/NetScaler remote code execution",
    "CVE-2020-1472": "Zerologon Netlogon privilege escalation",
    "CVE-2021-26855": "Exchange Server SSRF (ProxyLogon)",
    "CVE-2022-30190": "Follina MSDT remote code execution",
    "CVE-2019-0708": "BlueKeep RDP remote code execution",
    "CVE-2021-21985": "VMware vCenter Server RCE",
    "CVE-2021-26084": "Atlassian Confluence OGNL injection",
    "CVE-2021-40539": "Zoho ManageEngine ADSelfService Plus RCE",
    "CVE-2021-45046": "Log4j incomplete fix remote code execution",
    "CVE-2022-26134": "Atlassian Confluence OGNL RCE",
    "CVE-2022-22954": "VMware Workspace ONE SSTI RCE",
    "CVE-2022-1388": "F5 BIG-IP iControl REST authentication bypass",
    "CVE-2021-34473": "Microsoft Exchange ProxyShell RCE",
    "CVE-2023-34362": "MOVEit Transfer SQL injection",
    "CVE-2023-27997": "Fortinet FortiOS heap overflow",
    "CVE-2023-3519": "Citrix NetScaler ADC/Gateway RCE",
    "CVE-2024-1709": "ConnectWise ScreenConnect auth bypass",
    "CVE-2024-21887": "Ivanti Connect Secure command injection",
    "CVE-2023-22515": "Atlassian Confluence privilege escalation",
    "CVE-2023-22518": "Atlassian Confluence improper authorization",
    "CVE-2020-5902": "F5 BIG-IP TMUI remote code execution",
    "CVE-2018-13379": "Fortinet FortiOS path traversal",
    "CVE-2023-0669": "Fortra GoAnywhere MFT RCE",
    "CVE-2024-3400": "Palo Alto PAN-OS command injection",
    "CVE-2024-4577": "PHP CGI argument injection",
    "CVE-2019-11510": "Pulse Secure VPN arbitrary file read",
    "CVE-2022-30525": "Zyxel firewall command injection",
    "CVE-2023-49103": "ownCloud graphapi sensitive information disclosure",
}

PREFIXES = [
    "web",
    "api",
    "db",
    "vpn",
    "mail",
    "jump",
    "ci",
    "app",
    "file",
    "dc",
    "ws",
    "gw",
]


def main() -> None:
    random.seed(SEED)
    with KEV_PATH.open(encoding="utf-8") as f:
        kev_ids = [str(x).strip().upper() for x in json.load(f)]
    kev_set = set(kev_ids)

    non_kev = [(c, t) for c, t in NON_KEV if c.upper() not in kev_set]

    rows = []
    for i in range(N_ROWS):
        use_kev = random.random() < KEV_RATE
        if use_kev:
            cve = random.choice(kev_ids)
            title = KEV_TITLES.get(cve, "Known exploited vulnerability")
            cvss = round(random.uniform(7.8, 10.0), 1)
            epss = round(random.uniform(0.25, 0.95), 4)
            crit = random.randint(3, 5)
            inet = random.choice(["true", "yes", "1"])
        else:
            cve, title = random.choice(non_kev)
            bucket = random.random()
            if bucket < 0.62:
                # High-CVSS noise: would look "actionable" to CVSS-only triage.
                cvss = round(random.uniform(7.0, 9.5), 1)
                epss = round(random.uniform(0.0, 0.10), 4)
                crit = random.randint(1, 3)
                inet = "false"
            elif bucket < 0.82:
                cvss = round(random.uniform(4.0, 6.9), 1)
                epss = round(random.uniform(0.0, 0.20), 4)
                crit = random.randint(1, 4)
                inet = random.choice(["true", "false"])
            else:
                cvss = round(random.uniform(1.0, 9.0), 1)
                epss = round(random.uniform(0.0, 0.45), 4)
                crit = random.randint(1, 5)
                inet = random.choice(["true", "false", "yes", "no"])

        owner = random.choice(OWNERS)
        unit = random.choice(UNITS)
        asset = f"{random.choice(PREFIXES)}-{unit.lower()[:3]}-{i:03d}"
        span = 59
        offset = round(span * (1 - (i / max(1, N_ROWS - 1))))
        first_seen = (date.today() - timedelta(days=offset)).isoformat()
        rows.append(
            {
                "cve_id": cve,
                "title": title,
                "cvss": cvss,
                "epss": epss,
                "epss_previous": "",
                "asset_name": asset,
                "asset_criticality": crit,
                "internet_facing": inet,
                "asset_owner": owner,
                "business_unit": unit,
                "first_seen": first_seen,
            }
        )

    n_rising = max(1, round(N_ROWS * RISING_RATE))
    candidates = [
        i
        for i, row in enumerate(rows)
        if row["cve_id"].upper() not in kev_set and row["epss"] != ""
    ]
    random.shuffle(candidates)
    for i in candidates[:n_rising]:
        epss = float(rows[i]["epss"])
        if epss < 0.12:
            epss = round(random.uniform(0.18, 0.42), 4)
            rows[i]["epss"] = epss
        span = min(0.35, epss)
        prev = round(max(0.0, epss - random.uniform(0.10, max(0.10, span))), 4)
        if epss - prev < 0.10:
            prev = round(max(0.0, epss - 0.10), 4)
        rows[i]["epss_previous"] = prev

    # A few extra non-rising trend rows so blanks aren't the only pattern.
    for i in candidates[n_rising : n_rising + 12]:
        epss = float(rows[i]["epss"])
        rows[i]["epss_previous"] = round(
            min(1.0, max(0.0, epss + random.uniform(-0.04, 0.04))), 4
        )

    fieldnames = [
        "cve_id",
        "title",
        "cvss",
        "epss",
        "epss_previous",
        "asset_name",
        "asset_criticality",
        "internet_facing",
        "asset_owner",
        "business_unit",
        "first_seen",
    ]
    with OUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
