# Threat Intelligence Reports

**Analyst:** Mohammed Uzair Shaikh
**Classification:** UNCLASSIFIED // TLP:WHITE — All reports in this repository are cleared for unrestricted public distribution under the [Traffic Light Protocol](https://www.first.org/tlp/).

Independent CTI research conducted as part of hands-on security practice, covering phishing infrastructure, PhaaS ecosystems, and social engineering campaigns. Each report follows a structured methodology incorporating the MITRE ATT&CK framework, Extended Diamond Model, STIX 2.1 compatible IOCs, and FIRST WEP/LCA confidence ratings.

---

## Report Index

| Report ID                                                   | Threat Actor / Kit                       | Threat Type                             | Date       | Status |
| ----------------------------------------------------------- | ---------------------------------------- | --------------------------------------- | ---------- | ------ |
| [CTI-2026-IG-001](./reports/CTI-2026-IG-001-WIXXI-TOOLS.md) | WIXXI TOOLS / SHARPLOGS (Alexander Paul) | PhaaS — Instagram credential harvesting | 2026-02-07 | CLOSED |

---

## Repository Structure

```
threat-intelligence/
│
├── README.md                       ← This file — report index
│
├── reports/                        ← Full investigation reports (Markdown)
│   └── CTI-2026-IG-001-WIXXI-TOOLS.md
│
├── iocs/                           ← Machine-readable IOC exports (CSV)
│   ├── README.md                   ← IOC usage and ingestion guide
│   └── CTI-2026-IG-001-iocs.csv
│
└── templates/
    └── report-template.md          ← Standardised report template
```

---

## Methodology

All investigations follow a consistent analytical framework:

| Framework            | Application                                                                       |
| -------------------- | --------------------------------------------------------------------------------- |
| **MITRE ATT&CK v19** | Tactic and technique mapping across the full kill chain                           |
| **Extended Diamond Model** | Adversary–Capability–Infrastructure–Victim relationship modelling                 |
| **STIX 2.1**         | Machine-readable IOC formatting for platform ingestion                            |
| **FIRST WEP/LCA**    | Source reliability and information credibility ratings for all attribution claims |
| **TLP:WHITE**        | All public reports cleared for unrestricted distribution                          |

---

## IOC Ingestion

Machine-readable IOC exports are available in `/iocs/` as CSV files compatible with:

- [AlienVault OTX](https://otx.alienvault.com)
- [MISP](https://www.misp-project.org)
- [OpenCTI](https://www.opencti.io)

See [`iocs/README.md`](./iocs/README.md) for ingestion instructions.

---

## Conventions

- All network indicators are **defanged** — brackets replace `.` in domains and `://` in URLs
- All victim personally identifiable information is **redacted** using designators (`[VICTIM-ALPHA]`, `[VICTIM-BRAVO]`, etc.)
- Report IDs follow the format: `CTI-[YEAR]-[PLATFORM/CATEGORY]-[SEQUENCE]`
- All attribution claims carry a **FIRST WEP/LCA** rating

---

## Disclaimer

All investigations documented in this repository were conducted on infrastructure that was publicly accessible or already compromised. No unauthorised access was performed. All victim data is redacted. IOCs are published for **defensive and detection purposes only** — to assist security teams, threat intelligence platforms, and the research community in identifying and blocking related infrastructure.

---

_Last updated: 2026-05-14_
