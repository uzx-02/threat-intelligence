# IOC Ingestion Guide

Machine-readable IOC exports for all reports in this repository.
All indicators are defanged. All files are TLP:WHITE — unrestricted distribution.

---

## File Naming Convention

```
CTI-[YEAR]-[CATEGORY]-[SEQUENCE]-iocs.csv
```

---

## CSV Schema

| Column       | Description                                                              |
| ------------ | ------------------------------------------------------------------------ |
| `report_id`  | Parent report identifier                                                 |
| `type`       | Indicator type (domain, ip, file-sha256, url, url-path, api-token, etc.) |
| `indicator`  | Defanged indicator value                                                 |
| `status`     | ACTIVE / DEPRECATED / REVOKED / ACTIVE REFERENCE / BLOCKED               |
| `confidence` | HIGH / MODERATE / LOW                                                    |
| `first_seen` | ISO 8601 date (YYYY-MM-DD)                                               |
| `last_seen`  | ISO 8601 date (YYYY-MM-DD)                                               |
| `notes`      | Analyst notes on the indicator                                           |

---

## Status Definitions

| Status             | Meaning                                    | Action                                                |
| ------------------ | ------------------------------------------ | ----------------------------------------------------- |
| `ACTIVE`           | Infrastructure currently live              | Suitable for blocking                                 |
| `DEPRECATED`       | Infrastructure burned or offline           | Retain for historical correlation only — do not block |
| `REVOKED`          | Credential/token revoked at provider level | Retain for correlation                                |
| `ACTIVE REFERENCE` | Not directly blockable                     | Use for detection rule development and threat hunting |
| `BLOCKED`          | Third-party blocked                        | Monitor for reactivation                              |

---

## Platform Ingestion

### AlienVault OTX

1. Navigate to **Threat Intelligence → Indicators**
2. Select **Import → CSV**
3. Map columns: `indicator` → Value, `type` → Type, `notes` → Description

### MISP

1. Navigate to **Event Actions → Import**
2. Select **CSV Import**
3. Map: `indicator` → value, `type` → type, `confidence` → to_ids flag

### OpenCTI

1. Use the **Data Import** module
2. Select CSV connector
3. Map schema fields accordingly

### Splunk / SIEM (Generic)

```spl
| inputlookup CTI-2026-IG-001-iocs.csv
| where status="ACTIVE" OR status="ACTIVE REFERENCE"
| table type, indicator, confidence, notes
```

---

## Defanging Convention

All indicators in these files follow standard defanging conventions:

- Domains: `example[.]com`
- URLs: `hxxps[://]example[.]com/path`
- IPs: `192[.]168[.]1[.]1`

Remove brackets before ingesting into blocking systems.
