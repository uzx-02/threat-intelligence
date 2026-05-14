# CYBER THREAT INTELLIGENCE REPORT

---

```
┌──────────────────────────────────────────────────────────────────────┐
│  TLP:[CLEAR/GREEN/AMBER/RED] — [Distribution statement]              │
│  FIRST Traffic Light Protocol v2.0 — first.org/tlp                   │
└──────────────────────────────────────────────────────────────────────┘
```

---

| Field              | Value                                                                              |
| ------------------ | ---------------------------------------------------------------------------------- |
| **Report ID**      | CTI-[YEAR]-[CATEGORY]-[SEQUENCE]                                                   |
| **Classification** | UNCLASSIFIED // TLP:[LEVEL] // [RELEASE]                                           |
| **Version**        | 1.0 (Draft / Final)                                                                |
| **Status**         | OPEN / CLOSED / ONGOING                                                            |
| **Published**      | [YYYY-MM-DD]                                                                       |
| **Analyst**        | Mohammed Uzair Shaikh                                                              |
| **Organisation**   | Independent Security Research                                                      |
| **Frameworks**     | MITRE ATT&CK v19 · Extended Diamond Model · STIX 2.1 · FIRST WEP/LCA · TLP:[LEVEL] |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Incident Overview](#2-incident-overview)
3. [Timeline of Events](#3-timeline-of-events)
4. [Technical Analysis](#4-technical-analysis)
5. [Extended Diamond Model Analysis](#5-extended-diamond-model-analysis)
6. [MITRE ATT&CK v19 Mapping](#6-mitre-attck-v19-mapping)
7. [Attribution Analysis](#7-attribution-analysis)
8. [Indicators of Compromise](#8-indicators-of-compromise)
9. [Threat Assessment](#9-threat-assessment)
10. [Recommendations](#10-recommendations)
11. [Evidence & Chain of Custody](#11-evidence--chain-of-custody)

---

## 1. Executive Summary

### 1.1 Bottom Line Up Front (BLUF)

> One paragraph. What happened, who did it, what was the impact, what is the status.
> Write this last. It should summarise the entire report in 5–8 sentences.

### 1.2 Key Findings

| Finding                    | Detail                                             |
| -------------------------- | -------------------------------------------------- |
| **Threat Type**            |                                                    |
| **Attack Vector**          |                                                    |
| **Infrastructure Scale**   |                                                    |
| **Attribution Confidence** | Developer: [WEP] / [LCA] · Operator: [WEP] / [LCA] |
| **Sophistication Level**   |                                                    |
| **C2 Channel**             |                                                    |
| **Investigation Status**   | OPEN / CLOSED                                      |

### 1.3 Incident Metadata

| Attribute                 | Value            |
| ------------------------- | ---------------- |
| **Incident ID**           |                  |
| **Initial Detection**     |                  |
| **Initial Vector**        |                  |
| **Primary Victim**        | `[VICTIM-ALPHA]` |
| **Suspected Actor**       |                  |
| **Infrastructure Status** |                  |

---

## 2. Incident Overview

### 2.1 Problem Statement

> Describe the threat in context. What makes this campaign notable?
> What gap in defences did it exploit? What community does it affect?

### 2.2 Affected Parties

| Designator       | Role | Platform | Status |
| ---------------- | ---- | -------- | ------ |
| `[VICTIM-ALPHA]` |      |          |        |
| `[VICTIM-BRAVO]` |      |          |        |

> **Designator Convention:**
>
> - `[VICTIM-ALPHA]` — Primary victim / incident reporter
> - `[VICTIM-BRAVO]` — Secondary victim / compromised account used in attack
> - `[VICTIM-BRAVO-NETWORK]` — Tertiary exposure (contacts of VICTIM-BRAVO)
> - Increment Greek alphabet for additional victims

### 2.3 Operational Kill Chain

```
[Attack flow diagram — use ASCII art or plaintext chain]

Step 1
  │
  ▼
Step 2
  │
  ▼
Step 3
```

---

## 3. Timeline of Events

| Date (UTC) | Event | Evidence Source |
| ---------- | ----- | --------------- |
|            |       |                 |

---

## 4. Technical Analysis

### 4.1 Confirmed Infrastructure

| Attribute            | Value |
| -------------------- | ----- |
| **Domain**           |       |
| **Hosting Provider** |       |
| **Framework**        |       |
| **Active Period**    |       |
| **Status**           |       |

### 4.2 Configuration Forensics

> Document recovered configuration, hardcoded values, API keys (revoked/burned),
> and what each field reveals about the operation.

```json
{
  "FIELD": "value — annotate what this does"
}
```

### 4.3 AiTM Session Token Interception

> Explain any AiTM mechanisms if present.

### 4.4 Anti-Detection & Evasion Architecture

| Component | Implementation | ATT&CK v19 Mapping | Purpose |
| --------- | -------------- | ------------------ | ------- |
|           |                |                    |         |

### 4.5 Correlated Infrastructure Cluster

| Domain | Status | Timeframe | Correlation Basis | Evidence Level                       |
| ------ | ------ | --------- | ----------------- | ------------------------------------ |
|        |        |           |                   | Confirmed / Pattern match / Assessed |

---

## 5. Extended Diamond Model Analysis

```
                     ┌──────────────────────────┐
                     │        ADVERSARY          │
                     │  Node 1: [Developer]      │
                     │  Node 2: [Operator]       │
                     └────────────┬─────────────┘
                                  │ RELATIONSHIP LAYER
                                  │ [Details]
                                  │
               ┌──────────────────┼──────────────────┐
               │                  │                  │
     ┌─────────▼──────┐           │        ┌─────────▼──────┐
     │   CAPABILITY   │           │        │ INFRASTRUCTURE  │
     │  [Capability 1]│◄──────────┼───────►│  [Infra 1]      │
     │  [Capability 2]│           │        │  [Infra 2]      │
     └────────────────┘           │        └────────────────┘
                                  │
                     ┌────────────▼────────────┐
                     │          VICTIM          │
                     │  [Target Profile]        │
                     └──────────────────────────┘
```

### 5.1 Relationship Layer — Ecosystem Dynamics

| Adversary Node | Identity | Role | Motivation |
| -------------- | -------- | ---- | ---------- |
|                |          |      |            |

### 5.2 Capability Analysis (TLCTC Framework)

| Mechanism        | Implementation |
| ---------------- | -------------- |
| **Deception**    |                |
| **Evasion**      |                |
| **Harvesting**   |                |
| **Exfiltration** |                |

### 5.3 Infrastructure–Victim Relationship

> How does the infrastructure serve the capability?
> What does infrastructure choice reveal about resources and risk tolerance?

---

## 6. MITRE ATT&CK v19 Mapping

**Framework:** MITRE ATT&CK v19 — [Enterprise / Mobile / ICS]

| Tactic | Technique ID | Technique Name | Implementation | Evidence |
| ------ | ------------ | -------------- | -------------- | -------- |
|        |              |                |                |          |

### 6.1 Kill Chain Phase Mapping

| Stage | ATT&CK v19 Tactic | Techniques | Objective |
| ----- | ----------------- | ---------- | --------- |
|       |                   |            |           |

---

## 7. Attribution Analysis

### 7.1 Confidence Framework — FIRST CTI SIG WEP/LCA Standards

**WEP Scale:**

| Term           | Probability Range |
| -------------- | ----------------- |
| Almost Certain | >95%              |
| Highly Likely  | 80–95%            |
| Likely         | 55–80%            |
| Even Chance    | 40–60%            |
| Unlikely       | 20–45%            |
| Remote         | <20%              |

**LCA Scale:** High / Moderate / Low — based on source quality, corroboration, and analytical confidence.

### 7.2 Source Reliability — Admiralty Scale (NATO STANAG 2511)

| Evidence Item | Source | Admiralty Rating | Significance |
| ------------- | ------ | ---------------- | ------------ |
|               |        |                  |              |

### 7.3 Formal Attribution Assessments

> State the attribution claim clearly.
> Separate developer attribution from operator attribution — these are distinct claims.

**Assessment 1 — [Primary Attribution Claim]**

_We assess it is **[WEP]** that [Actor] is the [Role]. We hold **[LCA] Confidence** in this assessment._

> Justify the confidence level with specific evidence items.

### 7.4 Analysis of Competing Hypotheses (ACH)

| Hypothesis | Assessment | Key Supporting Evidence | Key Contradicting Evidence |
| ---------- | ---------- | ----------------------- | -------------------------- |
|            |            |                         |                            |

### 7.5 Excluded Artefacts

| Information | Status   | Rationale                 |
| ----------- | -------- | ------------------------- |
|             | EXCLUDED | No technical verification |

---

## 8. Indicators of Compromise

> ⚠️ All network indicators must be defanged before publication.
> Replace `.` with `[.]` in domains. Replace `://` with `[://]` in URLs.

### 8.1 Confirmed IOCs

| Type          | Indicator | Status              | Notes |
| ------------- | --------- | ------------------- | ----- |
| Domain        |           | ACTIVE / DEPRECATED |       |
| IP Address    |           | ACTIVE / DEPRECATED |       |
| Hash (SHA256) |           | ACTIVE REFERENCE    |       |
| URL           |           | ACTIVE / DEPRECATED |       |
| Email         |           |                     |       |

> **Status definitions:**
>
> - `ACTIVE` — Infrastructure currently live; suitable for blocking
> - `DEPRECATED` — Infrastructure burned/offline; retain for historical correlation only
> - `ACTIVE REFERENCE` — Not blockable but valuable for detection rule development

### 8.2 Correlated IOCs

| Type | Indicator | Status | Correlation Basis                    |
| ---- | --------- | ------ | ------------------------------------ |
|      |           |        | Pattern match / Assessed / Confirmed |

### 8.3 STIX 2.1 Compatible Patterns

```stix
// [Indicator Description] — [Status]
[STIX Pattern]
Confidence: [HIGH/MEDIUM/LOW] | Labels: [labels]
Valid from: [YYYY-MM-DD] | Status: [Status]
```

### 8.4 Behavioural Detection Hypotheses

```
HYPOTHESIS-[XXX]: [Name]
  Detection Logic: [What to look for in telemetry]
  Risk: [HIGH/MEDIUM/LOW]
  ATT&CK v19: [Technique]
```

---

## 9. Threat Assessment

### 9.1 Actor Sophistication Profile

| Dimension                     | Rating                | Assessment |
| ----------------------------- | --------------------- | ---------- |
| **Operational Security**      | Low / Moderate / High |            |
| **Infrastructure Management** | Low / Moderate / High |            |
| **Evasion Architecture**      | Low / Moderate / High |            |
| **Victim Manipulation**       | Low / Moderate / High |            |
| **Platform Targeting**        | Low / Moderate / High |            |
| **AiTM Capability**           | Low / Moderate / High |            |

**Overall Assessment:** [One sentence summary of sophistication level and primary attack vector.]

### 9.2 Threat Landscape Context

| Gap | Impact | Status |
| --- | ------ | ------ |
|     |        |        |

### 9.3 Residual Risk

| Component | Status | Risk                  |
| --------- | ------ | --------------------- |
|           |        | LOW / MODERATE / HIGH |

---

## 10. Recommendations

### 10.1 Completed Actions

| Action | Status                                      | Priority                       |
| ------ | ------------------------------------------- | ------------------------------ |
|        | ✅ COMPLETED / ⏳ PENDING / ❌ NOT ACTIONED | Critical / High / Medium / Low |

### 10.2 Strategic Recommendations

## **For individuals:**

## **For security teams:**

## **For platforms:**

---

## 11. Evidence & Chain of Custody

### 11.1 Secured Evidence

| Evidence Item | Description | Storage | Integrity                              |
| ------------- | ----------- | ------- | -------------------------------------- |
|               |             |         | SHA256 verified / Timestamps preserved |

### 11.2 Chain of Custody

| Stage            | Detail |
| ---------------- | ------ |
| **Acquisition**  |        |
| **Storage**      |        |
| **Transmission** |        |
| **Retention**    |        |

---

```
┌──────────────────────────────────────────────────────────────────────┐
│  DOCUMENT CLASSIFICATION: UNCLASSIFIED // TLP:[LEVEL]                │
│  DISTRIBUTION: [Distribution statement]                              │
│  STATUS: [OPEN / CLOSED / ONGOING]                                   │
│                                                                      │
│  Published: [YYYY-MM-DD] | Version: [X.X]                            │
│  Analyst: Mohammed Uzair Shaikh                                      │
│  Report ID: CTI-[YEAR]-[CATEGORY]-[SEQUENCE]                         │
│  Frameworks: MITRE ATT&CK v19 · Extended Diamond Model · STIX 2.1   │
│              FIRST WEP/LCA · TLP:[LEVEL]                             │
│                                                                      │
│  All IOCs are defanged. Victim PII is redacted.                      │
└──────────────────────────────────────────────────────────────────────┘
```
