# CYBER THREAT INTELLIGENCE REPORT

---

```
┌──────────────────────────────────────────────────────────────────────┐
│  TLP:CLEAR — Unrestricted Distribution                               │
│  Recipients may share without restriction, subject to standard       │
│  copyright rules. FIRST Traffic Light Protocol v2.0 — first.org/tlp  │
└──────────────────────────────────────────────────────────────────────┘
```

---

| Field              | Value                                                                            |
| ------------------ | -------------------------------------------------------------------------------- |
| **Report ID**      | CTI-2026-IG-001                                                                  |
| **Classification** | UNCLASSIFIED // TLP:CLEAR // PUBLIC RELEASE                                      |
| **Version**        | 1.0 (Final)                                                                      |
| **Status**         | CLOSED — INFRASTRUCTURE NEUTRALIZED                                              |
| **Published**      | 2026-02-07                                                                       |
| **Analyst**        | Mohammed Uzair Shaikh                                                            |
| **Organisation**   | Independent Security Research                                                    |
| **Frameworks**     | MITRE ATT&CK v19 · Extended Diamond Model · STIX 2.1 · FIRST WEP/LCA · TLP:CLEAR |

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
12. [Appendix A — IOC Reference Tables](#appendix-a--ioc-reference-tables)
13. [Appendix B — Attribution Evidence Summary](#appendix-b--attribution-evidence-summary)

---

## 1. Executive Summary

### 1.1 Bottom Line Up Front (BLUF)

Between **July 2025 and February 2026**, a Phishing-as-a-Service (PhaaS) and Adversary-in-the-Middle (AiTM) kit designated **WIXXI TOOLS** conducted a sustained credential and session-token harvesting campaign targeting Instagram, Facebook, TikTok, and Google account holders. The campaign deployed a multi-stage social engineering methodology — using a fabricated fashion contest as a psychological commitment device — prior to credential harvest and MFA bypass via live session cookie interception.

Technical attribution links kit development to **Alexander Paul** (`learnwithalex`, Nigeria) via a forensically verified API credential overlap between a public GitHub repository and active production infrastructure retained across a 7-month operational window. The primary investigation was initiated on **2026-02-01** following a confirmed credential compromise with a breakout time of under ten minutes — consistent with 2026 eCrime adversary operational tempos. All primary infrastructure has been burned, identified victims have been secured, and the geolocation API token was revoked on **2026-02-07**.

### 1.2 Key Findings

| Finding                    | Detail                                                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **Threat Type**            | PhaaS / AiTM — credential and session-token harvesting; capable of bypassing traditional MFA                       |
| **Attack Vector**          | Compromised trusted peer account → lateral DM delivery → fabricated contest pretext → credential and token harvest |
| **Infrastructure Scale**   | 68 domains across a 7-month operational window (Jul 2025 – Feb 2026)                                               |
| **Attribution Confidence** | Developer: _Highly Likely_ / High Confidence · Operator: _Even Chance_ / Moderate Confidence                       |
| **Sophistication Level**   | Moderate overall; Moderate-High victim manipulation; High evasion architecture                                     |
| **C2 Channel**             | Telegram Bot API — zero-infrastructure-cost, real-time exfiltration                                                |
| **Geolocation Enrichment** | IPinfo API — victim IP profiling (city, region, ISP) at point of harvest                                           |
| **Anti-Detection Posture** | Aggressive meta-tag evasion targeting AI scrapers, automated URL sandboxes, and search engine crawlers             |
| **Investigation Status**   | CLOSED — No further updates planned                                                                                |

### 1.3 Incident Metadata

| Attribute                      | Value                                                                                          |
| ------------------------------ | ---------------------------------------------------------------------------------------------- |
| **Incident ID**                | CTI-2026-IG-001                                                                                |
| **Initial Detection**          | 2026-02-01 14:45 UTC                                                                           |
| **Initial Vector**             | Lateral spearphishing via compromised trusted Instagram account                                |
| **Primary Victim**             | `[VICTIM-ALPHA]` — SECURED (credentials reset, FIDO2 MFA enforced, sessions revoked)           |
| **Compromised Source Account** | `[VICTIM-BRAVO]` — SECURED (account permanently deleted, recovery email secured)               |
| **Suspected Kit Developer**    | Alexander Paul (`learnwithalex`, Nigeria) — WIXXI TOOLS / SHARPLOGS PhaaS                      |
| **Infrastructure Status**      | BURNED — Primary domain offline; API token revoked; Vercel and Telegram abuse reports actioned |

---

## 2. Incident Overview

### 2.1 Problem Statement

The WIXXI TOOLS PhaaS kit represents a commoditised, operator-ready AiTM platform engineered for the credential and session-token harvesting of high-value social media accounts. Its operational model mirrors documented 2026 PhaaS ecosystems — including Tycoon 2FA and Mamba 2FA — in which a developer engineers and maintains the core capability while affiliate operators deploy it against targets. This separation of labour dramatically reduces the technical barrier to entry for aspiring threat actors while concentrating advanced evasion and MFA-bypass expertise in a single, identifiable developer hub.

The campaign reflects a broader structural shift in the 2026 threat landscape: adversaries are no longer breaking in via complex exploits — they are logging in using stolen identities, with 82% of initial access detections now entirely malware-free. By abusing legitimate cloud infrastructure (Vercel, ImgBB, Telegram), the kit renders legacy domain-reputation engines and signature-based detection models obsolete.

The kit's distinguishing characteristic is its **multi-stage deception architecture**. An intermediate engagement layer — a fabricated fashion contest — establishes psychological investment before the credential harvest stage. By requiring the victim to interact with a benign-appearing contest before presenting a login prompt, the kit exploits the sunk-cost fallacy. The victim, having committed to the act of "voting," is significantly more likely to rationalise the subsequent credential prompt as a legitimate step. This maps directly to the newly introduced **MITRE ATT&CK v19 T1684 (Social Engineering)** technique.

### 2.2 Affected Parties

| Designator               | Role                                                      | Platform  | Status                                                            |
| ------------------------ | --------------------------------------------------------- | --------- | ----------------------------------------------------------------- |
| `[VICTIM-ALPHA]`         | Primary victim; incident reporter                         | Instagram | SECURED — password reset, FIDO2 MFA enabled, all sessions revoked |
| `[VICTIM-BRAVO]`         | Compromised account; lateral phishing delivery source     | Instagram | SECURED — account permanently deleted, Gmail secured              |
| `[VICTIM-BRAVO-NETWORK]` | Secondary exposure — `[VICTIM-BRAVO]`'s Instagram network | Instagram | NOTIFICATION COMPLETED                                            |

> **Secondary Victim Visibility Gap:** `[VICTIM-BRAVO]`'s account was deleted prior to DM history recovery. Full enumeration of secondary victims is not technically feasible. `[VICTIM-BRAVO]` confirmed out-of-band notification of high-risk contacts. This visibility gap highlights the critical importance of DM history preservation before account deletion in compromise scenarios.

### 2.3 Operational Kill Chain

The attack executed a strictly linear, highly automated six-stage kill chain optimised for machine-speed execution. Average eCrime breakout times in 2026 have fallen to under 29 minutes (CrowdStrike GTR 2026); the observed breakout time in this incident was **under ten minutes**.

```
[VICTIM-BRAVO] account compromised via recursive infection
        │
        ▼
Malicious DM delivered to [VICTIM-ALPHA]
Open Graph preview: "THE PEOPLE'S PICK: FASHION BRAND"
UTM tracking: utm_source=ig&utm_medium=social&utm_content=link_in_bio
        │
        ▼
Landing page — Next.js SSR anti-bot evaluation
Server-side rendering; malicious logic hidden from client-side scanners
Fake fashion contest renders with fabricated vote counts
        │
        ▼
Vote button click → /api/vote-click
Real-time Telegram C2 notification dispatched to attacker
        │
        ▼
Platform-specific login page (regex-matched from campaign ID)
PASSWORD_RETRY: 1 — first submission deliberately rejected
AiTM proxy intercepts authentication; captures session cookie
        │
        ▼
IPinfo API geolocation profiling (city, region, ISP, timezone)
        │
        ▼
Full data package → Telegram Bot 7522435686
(credentials + session token + geolocation + timestamps)
Victim redirected to benign page; interaction terminated
```

---

## 3. Timeline of Events

| Date (UTC)                  | Event                                                                                                                                                                                                                              | Evidence Source                                             |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| **2025-07-XX**              | GitHub repository `vote-ig-new-testtt` created by `learnwithalex`. Initial commit contains IPinfo token `373cceb2d26abd` and WIXXI TOOLS kit configuration.                                                                        | GitHub OSINT; repository analysis                           |
| **2025-07 – 2026-01**       | Historical infrastructure operational. 68 domains identified via URLScan image hash pivot sharing lure imagery and `vote-ig-new-*` URI naming patterns.                                                                            | URLScan image hash pivot; passive DNS correlation           |
| **2026-01-25 – 2026-02-01** | `[VICTIM-BRAVO]`'s Instagram account compromised via recursive infection from a previously compromised contact.                                                                                                                    | Victim retrospective interview                              |
| **2026-02-01 14:45**        | `[VICTIM-ALPHA]` receives phishing DM from `[VICTIM-BRAVO]`'s compromised account containing `votily[.]icu` link with Open Graph preview card.                                                                                     | Victim interview; device message logs                       |
| **2026-02-01 14:52**        | Kill chain fully executes. Contest engagement → `/api/vote-click` Telegram notification → forced password retry → AiTM session interception → IPinfo geolocation → full exfiltration to Telegram. Breakout time: under 10 minutes. | Victim testimony; proxy logs; recovered configuration files |
| **2026-02-01 15:02**        | Incident reported. Containment initiated: active sessions revoked, credentials reset.                                                                                                                                              | SOC analyst action logs                                     |
| **2026-02-01 15:10**        | Forensic acquisition of `votily[.]icu` static SSR files initiated before infrastructure burn.                                                                                                                                      | SOC incident tracking                                       |
| **2026-02-01 – 2026-02-02** | Static analysis completed. Full configuration extracted: IPinfo token, Telegram Chat ID, campaign ID, platform-targeting regex, anti-bot meta tags, expiration logic.                                                              | Recovered JavaScript artifacts; JSON configuration files    |
| **2026-02-02 23:59**        | Initial incident report compiled.                                                                                                                                                                                                  | Document metadata                                           |
| **2026-02-05**              | `votily[.]icu` confirmed offline (NXDOMAIN). Abuse reports submitted to Vercel and Telegram. 48-hour burn rate confirms deliberate infrastructure lifecycle management.                                                            | Domain monitoring; SOC tracking                             |
| **2026-02-06**              | IPinfo token `373cceb2d26abd` verified functional (HTTP 200). 68-domain cluster mapped. ImgBB lure image hosting documented.                                                                                                       | Automated verification scripts; TIP correlation             |
| **2026-02-07**              | IPinfo token confirmed revoked (HTTP 403 Forbidden). Investigation formally closed. `learnwithalex/vote-ig-new-testtt` archived for evidence. GitHub account flagged for platform review.                                          | API verification scripts; final analyst notes               |

---

## 4. Technical Analysis

### 4.1 Confirmed Infrastructure — `votily[.]icu`

| Attribute              | Value                                                                                                                                          |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| **Domain**             | `votily[.]icu`                                                                                                                                 |
| **Full Malicious URL** | `hxxps[://]www[.]votily[.]icu/instagram-286679?utm_source=ig&utm_medium=social&utm_content=link_in_bio&fbclid=[REDACTED]`                      |
| **Framework**          | Next.js (React) with Server-Side Rendering (SSR) — malicious logic executes server-side, presenting only rendered HTML to client-side scanners |
| **Hosting Provider**   | Vercel Inc (Anycast CDN) — obscures true origin IP; bypasses legacy reputation filters                                                         |
| **Hosting IP**         | `76[.]76[.]21[.]21` (California, US) — post-incident verified                                                                                  |
| **Asset Hosting**      | ImgBB (`i[.]ibb[.]co`) — external lure imagery decouples visual assets from primary server                                                     |
| **Active Period**      | 2026-02-01 to 2026-02-05                                                                                                                       |
| **Status**             | OFFLINE (NXDOMAIN) as of 2026-02-05                                                                                                            |
| **Takedown**           | Abuse reports submitted to Vercel and Telegram, 2026-02-05                                                                                     |

### 4.2 Configuration Forensics

Recovered from static analysis of `votily[.]icu` Next.js SSR build files:

```json
{
  "IPINFO_TOKEN": "373cceb2d26abd",
  "TELEGRAM_CHAT_ID": "7522435686",
  "DISPLAY_NAME": "aashii",
  "CAMPAIGN_ID": "instagram-286679",
  "PASSWORD_RETRY": 1,
  "LINK_TEMPLATE": "ig-password-retry",
  "main_image": "hxxps[://]i[.]ibb[.]co/7xGP4j5k/89c501adf4d6[.]jpg",
  "contest_data": {
    "contestants": [
      { "name": "[REDACTED]", "votes": 750, "status": "Leading" },
      { "name": "[REDACTED]", "votes": 375, "status": "2nd Place" },
      { "name": "[REDACTED]", "votes": 358, "status": "4th Place" }
    ],
    "main_contestant": {
      "name": "FASHION BRAND",
      "votes": 118,
      "position": "#3"
    }
  }
}
```

**Configuration Field Analysis:**

| Field              | Operational Function                                                                                                                                                                                                                                                           |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `IPINFO_TOKEN`     | Real-time victim IP geolocation (city, region, country, ISP, timezone) at point of credential submission. Critical for subsequent conditional access bypass — attacker spoofs victim location via VPN to evade anomalous travel alerts. Active 2026-02-06; revoked 2026-02-07. |
| `TELEGRAM_CHAT_ID` | C2 exfiltration endpoint. Telegram Bot API eliminates persistent database infrastructure; zero-cost, high-resilience delivery resistant to law enforcement takedown.                                                                                                           |
| `DISPLAY_NAME`     | Kit-generated placeholder identifier (`aashii`). No operational significance; no connection to victim identities or external entities.                                                                                                                                         |
| `CAMPAIGN_ID`      | Multi-tenant tracking identifier (`instagram-286679`). Triggers platform-specific login rendering and conversion analytics. Parameterised design indicates PhaaS affiliate architecture.                                                                                       |
| `PASSWORD_RETRY`   | Psychological manipulation. First valid submission deliberately rejected — filters typographical errors, ensures credential fidelity, and reinforces perceived portal legitimacy via simulated authentication failure.                                                         |
| `LINK_TEMPLATE`    | URI path structure (`ig-password-retry`) routing the password retry deception flow.                                                                                                                                                                                            |
| `main_image`       | Lure image hosted externally on ImgBB. SHA256: `5f5ee6cccae791f9cc3d34020422c5cb49dd9f20522e53e71955ce472aaf2f2e`. External hosting minimises primary server footprint and evades Vercel deployment size analysis.                                                             |
| `contest_data`     | Hardcoded fabricated contest with fake vote counts. Creates psychological urgency via competitive framing ("position #3 — can you win?"). Exploits sunk-cost fallacy before credential prompt.                                                                                 |

### 4.3 AiTM Session Token Interception

The transition from credential harvesting to live session-token theft is the defining characteristic of 2026-era PhaaS architecture. Traditional MFA is entirely ineffective against this mechanism.

When `[VICTIM-ALPHA]` submitted credentials into the WIXXI TOOLS portal, the server-side Next.js function did not merely log plaintext. It **silently proxied the authentication request** to the legitimate Instagram endpoint. If the platform issued an MFA challenge, the kit intercepted and forwarded it to the victim's browser. Once the victim satisfied the MFA requirement, the legitimate platform issued a session cookie — which the WIXXI TOOLS backend intercepted before it reached the victim's browser.

The complete exfiltration package — plaintext credentials, intercepted session token, IPinfo geolocation profile, campaign timestamps — was serialised as JSON and transmitted via HTTP POST to Telegram Bot `7522435686`. The attacker received real-time mobile notification, enabling immediate account takeover using the stolen session token. The original MFA protection was rendered entirely moot.

### 4.4 Anti-Detection & Evasion Architecture

MITRE ATT&CK v19 bifurcated legacy Defense Evasion into two distinct tactics: **Stealth (TA0005)** — blending in and avoiding detection — and **Defense Impairment (TA0112)** — actively breaking or degrading security controls. WIXXI TOOLS relies exclusively on **Stealth**. No attempt was made to impair or disable endpoint controls.

| Component                         | Implementation                                                                | ATT&CK v19 Mapping             | Purpose                                                                                                    |
| --------------------------------- | ----------------------------------------------------------------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| **Meta Tag Evasion**              | `noindex`, `nofollow`, `nocache`, `no-ai`, `no-scraping`                      | T1027.005 (Stealth)            | Blinds AI-driven threat intelligence scrapers and automated URL sandboxes; prevents search engine indexing |
| **Googlebot Restrictions**        | `noimageindex`, `nosnippet`, `max-video-preview:0`                            | T1027 (Stealth)                | Prevents Google from caching page content; limits retrospective OSINT discovery                            |
| **Open Graph Social Engineering** | `og:title`: "THE PEOPLE'S PICK: FASHION BRAND"; ImgBB lure image              | T1684 (Social Engineering)     | Generates convincing DM preview card; bypasses suspicion via trusted-account delivery                      |
| **Platform Detection**            | Regex: `/\big\b/i`, `/\bfb\b/i`, `/\btiktok\b/i`, `/\bgg\b/i`                 | T1684 (Social Engineering)     | Dynamic login page branding from a single codebase; tailored multi-platform deception                      |
| **Expiration Logic**              | `Date.now() - startTime > 36e5` + placeholder Telegram ID check (`123456789`) | T1497.003 (Time Based Evasion) | 1-hour payload window; redirects to `/expired` after window closes; limits analyst forensic access         |
| **UTM Conversion Tracking**       | `utm_source=ig`, `utm_medium=social`, `utm_content=link_in_bio`               | T1583.006                      | Campaign analytics; victim journey measurement from click to credential submission                         |

### 4.5 Correlated Infrastructure Cluster

68 domains identified via URLScan image hash pivot on SHA256 `5f5ee6cccae791f9cc3d34020422c5cb49dd9f20522e53e71955ce472aaf2f2e`. Temporal distribution aligns with repository creation (July 2025).

| Domain           | Status                | Timeframe  | Correlation Basis                                         | Evidence Level |
| ---------------- | --------------------- | ---------- | --------------------------------------------------------- | -------------- |
| `votily[.]icu`   | OFFLINE (NXDOMAIN)    | Feb 2026   | Forensic — hardcoded token + full configuration recovered | **Confirmed**  |
| `vote4me[.]sbs`  | OFFLINE (NXDOMAIN)    | 5–7 months | Lure image hash; naming convention                        | Pattern match  |
| `vot4us[.]sbs`   | OFFLINE (NXDOMAIN)    | 4–6 months | Lure image hash; naming convention                        | Pattern match  |
| `sslip[.]sbs`    | OFFLINE (NXDOMAIN)    | ~7 months  | Lure image hash; naming convention                        | Pattern match  |
| `pagently[.]icu` | ACTIVE (HTTP 200/404) | ~2 months  | Lure image hash; Cloudflare fronting                      | Pattern match  |
| `votag[.]xyz`    | ACTIVE (HTTP 200/404) | ~3 months  | Lure image hash; Cloudflare fronting                      | Pattern match  |
| `tikvot[.]cfd`   | BLOCKED (403)         | ~3 months  | Lure image hash                                           | Pattern match  |

> **Analyst Note:** Token presence is unverified across the correlated cluster due to offline status or sanitised content at time of analysis. Attribution to a common operator is based on overlapping TTPs (lure imagery, URI naming patterns, temporal alignment), not forensic confirmation. Caution is advised when actioning these IOCs for automated blocking.

---

## 5. Extended Diamond Model Analysis

To accurately profile the compartmentalised kill chains characteristic of 2026 PhaaS operations, this analysis applies the **Extended Diamond Model of Intrusion Analysis**, incorporating a fifth **Relationship Layer** to map the developer–operator handoff inherent to the PhaaS economy. The traditional four-vertex model (Adversary, Capability, Infrastructure, Victim) is insufficient for capturing this dynamic.

```
                     ┌──────────────────────────┐
                     │        ADVERSARY          │
                     │  Node 1: Alexander Paul   │
                     │  (learnwithalex) — Dev    │
                     │  Node 2: Affiliate Op     │
                     │  (unidentified)           │
                     └────────────┬─────────────┘
                                  │ RELATIONSHIP LAYER
                    API token retained 7 months
                    across dev + prod environments
                                  │
               ┌──────────────────┼──────────────────┐
               │                  │                  │
     ┌─────────▼──────┐           │        ┌─────────▼──────┐
     │   CAPABILITY   │           │        │ INFRASTRUCTURE  │
     │  WIXXI TOOLS   │           │        │ votily[.]icu    │
     │  PhaaS / AiTM  │◄──────────┼───────►│ 68 domains     │
     │  Next.js SSR   │           │        │ Telegram C2    │
     │  Telegram C2   │           │        │ ImgBB hosting  │
     │  IPinfo API    │           │        │ Vercel CDN     │
     └────────────────┘           │        └────────────────┘
                                  │
                     ┌────────────▼────────────┐
                     │          VICTIM          │
                     │  [VICTIM-ALPHA]          │
                     │  [VICTIM-BRAVO]          │
                     │  [VICTIM-BRAVO-NETWORK]  │
                     │  Instagram / Multi-platform│
                     └──────────────────────────┘
```

### 5.1 Relationship Layer — PhaaS Ecosystem Dynamics

| Adversary Node                  | Identity                         | Role                                                                                                  | Motivation                                        |
| ------------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| **Node 1 — Developer**          | Alexander Paul (`learnwithalex`) | Engineers, maintains, and distributes the WIXXI TOOLS kit                                             | Financial gain via kit sale or lease              |
| **Node 2 — Affiliate Operator** | Unidentified                     | Generates campaign instances, acquires ephemeral infrastructure, executes tactical social engineering | Financial gain via harvested account monetisation |

The critical forensic nexus between these nodes — the 7-month retention of an identical IPinfo API token across the developer's GitHub repository and the affiliate's production infrastructure — constitutes the primary attribution pivot in this investigation.

### 5.2 Capability Analysis (TLCTC Framework)

| Mechanism        | Implementation                                                                           |
| ---------------- | ---------------------------------------------------------------------------------------- |
| **Deception**    | Multi-stage dynamic HTML rendering via regex-based platform targeting                    |
| **Evasion**      | Server-side Next.js execution + aggressive `no-ai` meta-tagging + Googlebot restrictions |
| **Harvesting**   | AiTM intercepting proxy — forced password retry + live session cookie extraction         |
| **Exfiltration** | Asynchronous HTTP POST to Telegram Bot API via hardcoded authentication parameters       |

### 5.3 Infrastructure–Victim Relationship

Infrastructure was intentionally low-cost, disposable, and exclusively reliant on legitimate cloud providers. The 48-hour burn of `votily[.]icu` following analyst detection demonstrates deliberate infrastructure hygiene. By using Vercel, ImgBB, and Telegram, the adversary reduced attribution surface to near zero and bypassed all legacy domain-reputation controls — which implicitly trust traffic from major cloud providers.

The Victim node was not randomly selected. Targeting operated through **recursive exploitation of established social trust networks** — compromising `[VICTIM-BRAVO]` granted the affiliate operator access to a pre-validated network of secondary targets, significantly increasing social engineering conversion probability.

---

## 6. MITRE ATT&CK v19 Mapping

**Framework:** MITRE ATT&CK v19 — Enterprise (April 2026)

> **v19 Structural Note:** The April 2026 ATT&CK v19 release retired the legacy **Defense Evasion** tactic, bifurcating it into **Stealth (TA0005)** — adversary behaviours designed to blend in and avoid detection — and **Defense Impairment (TA0112)** — behaviours intended to actively break or degrade security controls. WIXXI TOOLS exhibits exclusively **Stealth** behaviours. Additionally, v19 introduced dedicated **Social Engineering** techniques, formally codifying complex trust-building methodologies under **T1684**.

| Tactic                           | Technique ID | Technique Name                                     | Implementation                                                                                                                                          | Evidence                                           |
| -------------------------------- | ------------ | -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| **Initial Access**               | T1566.002    | Phishing: Spearphishing Link                       | `votily[.]icu` URL delivered via Instagram DM with Open Graph preview card from compromised `[VICTIM-BRAVO]` account                                    | Victim interview; device message logs              |
| **Initial Access**               | T1586.001    | Compromise Accounts: Social Media                  | Recursive infection — `[VICTIM-BRAVO]` account weaponised as trusted delivery vector                                                                    | Victim timeline analysis                           |
| **Execution**                    | T1204.001    | User Execution: Malicious Link                     | Victim clicks phishing link, interacts with contest, submits credentials                                                                                | Victim testimony                                   |
| **Stealth (TA0005)** _(New v19)_ | T1684        | Social Engineering                                 | Multi-stage deception: fabricated fashion contest establishes psychological investment (sunk-cost) before credential harvest                            | Recovered configuration; victim testimony          |
| **Stealth (TA0005)** _(New v19)_ | T1027.005    | Obfuscated Files or Information: Indicator Removal | `no-ai`, `no-scraping`, `noindex`, `nocache` meta tags blind AI scrapers and automated URL sandboxes                                                    | Recovered Next.js SSR payload                      |
| **Stealth (TA0005)** _(New v19)_ | T1497.003    | Time Based Evasion                                 | 1-hour expiration window redirects analysts to benign `/expired` page after payload window closes                                                       | Recovered JavaScript expiration logic              |
| **Credential Access**            | T1056.001    | Input Capture: Web Portal Capture                  | AiTM credential form with `PASSWORD_RETRY: 1` — deliberate first-submission rejection for credential fidelity; simultaneous session cookie interception | Recovered configuration; attack flow analysis      |
| **Discovery**                    | T1016        | System Network Configuration Discovery             | IPinfo API real-time geolocation of victim IP (city, region, ISP, timezone) for conditional access bypass                                               | Recovered `IPINFO_TOKEN`; API verification logs    |
| **Exfiltration**                 | T1041        | Exfiltration Over C2 Channel                       | Credentials, session tokens, and geolocation transmitted via HTTP POST to Telegram Bot `7522435686`                                                     | Recovered `TELEGRAM_CHAT_ID`; attack flow analysis |
| **Resource Development**         | T1583.001    | Acquire Infrastructure: Domains                    | 68 domains registered across 7-month operational period                                                                                                 | URLScan image hash pivot                           |
| **Resource Development**         | T1583.003    | Acquire Infrastructure: Virtual Private Server     | ImgBB (`i[.]ibb[.]co`) for external lure image hosting — reduces server footprint                                                                       | Configuration; network analysis                    |
| **Resource Development**         | T1583.006    | Acquire Infrastructure: Web Services               | Vercel Anycast CDN — obscures origin IP; bypasses reputation-based perimeter defences                                                                   | DNS records; hosting verification                  |

### 6.1 Kill Chain Phase Mapping

| Stage                         | ATT&CK v19 Tactic | Techniques           | Objective                                                                     |
| ----------------------------- | ----------------- | -------------------- | ----------------------------------------------------------------------------- |
| 1. Delivery & Preview         | Initial Access    | T1566.002, T1586.001 | Trusted-account DM delivery; Open Graph preview bypasses suspicion            |
| 2. Landing & Evasion          | Stealth (TA0005)  | T1027.005, T1497.003 | Blinds automated scanners; time-limits analyst forensic window                |
| 3. Engagement & Tracking      | Stealth (TA0005)  | T1684                | Psychological commitment established; real-time Telegram C2 notification      |
| 4. Credential & Token Harvest | Credential Access | T1056.001            | Platform-specific AiTM credential capture; live session cookie interception   |
| 5. Data Enrichment            | Discovery         | T1016                | Victim IP geolocation for conditional access bypass in account takeover phase |
| 6. Exfiltration               | Exfiltration      | T1041                | Real-time delivery to attacker; immediate account takeover enabled            |

---

## 7. Attribution Analysis

### 7.1 Confidence Framework — FIRST CTI SIG WEP/LCA Standards

This section applies the **FIRST Cyber Threat Intelligence SIG** reporting standards, decoupling probability from evidence quality. **Words of Estimative Probability (WEP)** assess likelihood; **Levels of Confidence in Assessment (LCA)** communicate robustness of underlying intelligence.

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

| Evidence Item                 | Source                                                               | Admiralty Rating                             | Significance                                                                                    |
| ----------------------------- | -------------------------------------------------------------------- | -------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| IPinfo token `373cceb2d26abd` | GitHub `vote-ig-new-testtt` (Jul 2025) AND `votily[.]icu` (Feb 2026) | **A1** — Completely reliable / Confirmed     | Forensically verified identical token across development and production; 7-month retention span |
| Repository naming convention  | GitHub `learnwithalex`                                               | **A2** — Completely reliable / Probably true | `vote-ig-new-testtt` directly matches `/vote-ig-new-*/` URI paths across 68-domain cluster      |
| WIXXI TOOLS branding          | Recovered JSON configuration + GitHub repository content             | **A2** — Completely reliable / Probably true | Consistent kit identification labels across independent recovered artifacts                     |
| Temporal alignment            | Independently verifiable timestamps                                  | **A1** — Completely reliable / Confirmed     | 7-month alignment between repository creation (Jul 2025) and infrastructure operational window  |
| Contributor `wixxidevelop`    | GitHub commit history                                                | **B2** — Usually reliable / Probably true    | Collaborative development indicated; account deleted, preventing further analysis               |

### 7.3 Formal Attribution Assessments

**Assessment 1 — Kit Development Attribution**

_We assess it is **Highly Likely (>90%)** that Alexander Paul (`learnwithalex`, Nigeria) is the primary developer of the WIXXI TOOLS PhaaS kit. We hold **High Confidence** in this assessment._

The foundational forensic link is the 7-month retention of an identical IPinfo API token across the developer's GitHub repository and active production infrastructure. This constitutes a direct, technically verified bridge between development artefacts and operational capability. This conclusion is corroborated by consistent WIXXI TOOLS branding, matching URI naming conventions, temporal alignment of the 68-domain cluster with repository inception, and the presence of a collaborative contributor (`wixxidevelop`) whose account was subsequently deleted.

**Assessment 2 — Specific Instance Operation Attribution**

_We assess there is an **Even Chance (40–60%)** that Alexander Paul directly operated the `votily[.]icu` campaign instance, versus the alternative hypothesis that the kit was leased to an unaffiliated affiliate operator. We hold **Moderate Confidence** in this assessment._

### 7.4 Analysis of Competing Hypotheses (ACH)

| Hypothesis                                         | Assessment      | Key Supporting Evidence                                                                                                                                           | Key Contradicting Evidence                                                                                                                       |
| -------------------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| **(A) Developer directly operated `votily[.]icu`** | Plausible       | Developer's API token present in production; rapid 48-hour infrastructure burn consistent with experienced operator                                               | No direct communication or financial evidence linking developer to operation                                                                     |
| **(B) Kit leased to affiliate operator**           | Plausible       | Parameterised `CAMPAIGN_ID` and `PASSWORD_RETRY` fields indicate multi-tenant design; collaborative contributor `wixxidevelop` suggests distribution architecture | Token retention in affiliate infrastructure is atypical if developer had no operational involvement                                              |
| **(C) Unaffiliated adoption of public repository** | Low probability | Repository was public                                                                                                                                             | 7-month identical token retention across development and production is inconsistent with independent adoption; no evidence of repository forking |

The available evidence supports hypotheses A and B almost equally. Definitive operator attribution requires visibility into financial channels or C2 communications not available at time of investigation closure.

> **Display Name "aashii" — Analytical Note:** The display name in the `votily[.]icu` configuration is assessed as a kit-generated placeholder. Extensive OSINT investigation found no connection to any external identity. This artefact carries no attribution value.

### 7.5 Excluded Attribution Artefacts

| Information                       | Status   | Rationale                                                                                     |
| --------------------------------- | -------- | --------------------------------------------------------------------------------------------- |
| Alias `@heisalexie`               | EXCLUDED | No technical verification                                                                     |
| Affiliation — Afriverse           | EXCLUDED | No technical verification                                                                     |
| Affiliation — `questgig[.]com`    | EXCLUDED | No technical verification                                                                     |
| Sub-national location (Lagos/Edo) | EXCLUDED | GitHub profile states "Nigeria" only; no technical evidence supports sub-national attribution |

---

## 8. Indicators of Compromise

> **⚠️ Handling Note:** All network indicators are defanged (brackets substituted). `DEPRECATED` IOCs relate to burned infrastructure — retain for historical correlation and detection rule development; do not action for active blocking. `ACTIVE REFERENCE` IOCs retain high detection value.

### 8.1 Confirmed IOCs — Forensically Verified

| Type             | Indicator                                                          | Status               | Notes                                                         |
| ---------------- | ------------------------------------------------------------------ | -------------------- | ------------------------------------------------------------- |
| Domain           | `votily[.]icu`                                                     | DEPRECATED           | Primary infrastructure; NXDOMAIN since 2026-02-05             |
| IP Address       | `76[.]76[.]21[.]21`                                                | DEPRECATED           | Vercel Anycast; shared infrastructure — block with caution    |
| API Token        | `373cceb2d26abd`                                                   | REVOKED              | IPinfo; revoked 2026-02-07; retain for historical correlation |
| Telegram Chat ID | `7522435686`                                                       | DEPRECATED           | C2 endpoint; Telegram abuse report submitted                  |
| Campaign ID      | `instagram-286679`                                                 | DEPRECATED           | Unique to `votily[.]icu` instance                             |
| File SHA256      | `5f5ee6cccae791f9cc3d34020422c5cb49dd9f20522e53e71955ce472aaf2f2e` | **ACTIVE REFERENCE** | Lure image; 68-domain cluster identification pivot            |
| Image URL        | `hxxps[://]i[.]ibb[.]co/7xGP4j5k/89c501adf4d6[.]jpg`               | ACTIVE               | ImgBB lure hosting                                            |
| API Endpoint     | `/api/vote-click`                                                  | DEPRECATED           | Victim engagement tracking; Telegram C2 trigger               |
| Redirect Path    | `/ig-password-retry`                                               | DEPRECATED           | Password retry deception path                                 |
| Open Graph Title | `THE PEOPLE'S PICK: FASHION BRAND`                                 | DEPRECATED           | Hardcoded social engineering lure                             |
| Fake Footer      | `© 2025 Meta`                                                      | DEPRECATED           | Brand impersonation indicator                                 |
| Meta Tag Pattern | `no-ai, no-scraping, noindex, nofollow, nocache`                   | **ACTIVE REFERENCE** | WIXXI TOOLS kit evasion fingerprint                           |

### 8.2 Correlated IOCs — Pattern-Based

| Type           | Indicator        | Status                | Correlation Basis                               |
| -------------- | ---------------- | --------------------- | ----------------------------------------------- |
| Domain Pattern | `vote-ig-new-*`  | ACTIVE REFERENCE      | URI naming convention across 68-domain cluster  |
| Domain         | `vote4me[.]sbs`  | DEPRECATED            | Lure image hash; temporal alignment             |
| Domain         | `vot4us[.]sbs`   | DEPRECATED            | Lure image hash; temporal alignment             |
| Domain         | `sslip[.]sbs`    | DEPRECATED            | Lure image hash; temporal alignment             |
| Domain         | `pagently[.]icu` | ACTIVE (HTTP 200/404) | Lure image hash; Cloudflare fronting            |
| Domain         | `votag[.]xyz`    | ACTIVE (HTTP 200/404) | Lure image hash; Cloudflare fronting            |
| Domain         | `tikvot[.]cfd`   | BLOCKED (403)         | Lure image hash                                 |
| GitHub Account | `learnwithalex`  | ACTIVE REFERENCE      | Kit developer; repository archived for evidence |

### 8.3 STIX 2.1 Compatible Patterns

```stix
// Lure Image Hash — ACTIVE REFERENCE
[file:hashes.SHA256 = '5f5ee6cccae791f9cc3d34020422c5cb49dd9f20522e53e71955ce472aaf2f2e']
Confidence: HIGH | Labels: malicious-activity, phishing
Valid from: 2025-07-01 | Status: ACTIVE REFERENCE

// Primary Campaign Domain — DEPRECATED
[domain-name:value = 'votily.icu']
Confidence: HIGH | Labels: malicious-activity, phishing, deprecated
Valid from: 2026-02-01 | Valid until: 2026-02-05

// Telegram C2 Exfiltration Pattern — DEPRECATED
[network-traffic:dst_ref.type = 'domain-name' AND
 network-traffic:dst_ref.value = 'api.telegram.org' AND
 network-traffic:extensions.'http-request-ext'.request_body MATCHES '.*7522435686.*']
Confidence: HIGH | Labels: command-and-control, deprecated

// AiTM Behavioural Pattern — ACTIVE REFERENCE
[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' EXISTS AND
 domain-name:value != 'instagram.com' AND
 network-traffic:extensions.'http-request-ext'.request_body MATCHES '.*password.*' AND
 network-traffic:extensions.'http-request-ext'.request_body MATCHES '.*retry.*']
Confidence: MEDIUM | Labels: credential-access, aitm, phishing-kit
```

### 8.4 Behavioural Detection Hypotheses

```
HYPOTHESIS-001: AI Scanner Evasion Meta-Tag Clustering
  Detection Logic: Alert on any HTTP response from an external domain containing
    two or more of: <meta name="robots" content="no-ai">, no-scraping, noindex,
    nocache — when the response also contains HTML password input fields or OAuth flows.
  Risk: HIGH — Legitimate authentication portals do not combine password forms
    with aggressive anti-AI scraping directives. Distinctive WIXXI TOOLS fingerprint.
  ATT&CK v19: T1027.005 (Stealth)

HYPOTHESIS-002: AiTM Password Retry Manipulation
  Detection Logic: Alert on credential workflows that reject a structurally valid
    first password submission with a generic error and re-present an identical form,
    without triggering backend account lockout or CAPTCHA escalation.
  Risk: HIGH — Deliberate retry deception is a near-exclusive PhaaS AiTM behaviour.
    Anomalous for legitimate identity providers.
  ATT&CK v19: T1056.001

HYPOTHESIS-003: Telegram Bot Credential Exfiltration
  Detection Logic: Alert on HTTP POST requests to api.telegram.org/bot*/sendMessage
    originating from a web application that also serves credential input forms.
  Risk: HIGH — Consistent with PhaaS Telegram C2 exfiltration model.
  ATT&CK v19: T1041

HYPOTHESIS-004: Intermediate Contest Pretext Evasion
  Detection Logic: Flag URLs that require user interaction (button click, form
    submission) before rendering a login/credential form — where the intermediate
    page contains fabricated social proof elements (vote counts, leaderboards).
  Risk: HIGH — Delays credential form rendering to bypass sandbox single-page
    analysis. Distinctive multi-stage PhaaS deception pattern.
  ATT&CK v19: T1684
```

---

## 9. Threat Assessment

### 9.1 Actor Sophistication Profile

| Dimension                     | Rating        | Assessment                                                                                                                                                    |
| ----------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Operational Security**      | Low-Moderate  | Hardcoded credentials in client-side JS; 7-month token retention; real identity exposed in public GitHub repository — catastrophic persistent OPSEC failure   |
| **Infrastructure Management** | Moderate      | 7-month operational persistence; deliberate 48-hour infrastructure burn post-detection; effective use of legitimate cloud providers for attribution evasion   |
| **Evasion Architecture**      | High          | Programmatic no-ai meta-tag targeting of AI scraper pipelines demonstrates sophisticated understanding of 2026 automated threat collection methodologies      |
| **Victim Manipulation**       | Moderate-High | Multi-stage contest-to-login deception exploits sunk-cost fallacy; password retry enforces credential fidelity; trusted-account delivery maximises conversion |
| **Platform Targeting**        | Moderate      | Regex-based dynamic branding for four major platforms from a single codebase                                                                                  |
| **AiTM Capability**           | Moderate-High | Live session cookie interception renders standard MFA entirely ineffective; geolocation enrichment enables conditional access bypass in takeover phase        |

**Overall Assessment:** WIXXI TOOLS demonstrates **moderate-high** operational effectiveness driven primarily by social engineering sophistication and evasion architecture rather than complex technical exploitation. The developer's OPSEC failure — a single retained API token — was the decisive forensic vulnerability exploited by analysts.

### 9.2 2026 Threat Landscape Context

Three structural detection gaps are exposed by this campaign:

| Gap                                | Impact                                                                                                                                                                | Status                                                            |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| **Failure of legacy MFA**          | SMS, TOTP, and standard push notification MFA is entirely ineffective against AiTM session token interception. The authentication challenge is bypassed — not broken. | Requires migration to FIDO2/WebAuthn phishing-resistant MFA       |
| **Clean infrastructure blindspot** | Vercel and ImgBB are implicitly trusted by legacy domain-reputation engines. Traffic from major cloud CDNs bypasses perimeter reputation filters by default.          | Requires behavioural heuristics layered over infrastructure trust |
| **Intermediate pretext evasion**   | URL sandboxes that evaluate only the landing page will pass WIXXI TOOLS URLs as benign — the credential form only renders after user interaction.                     | Requires multi-stage session-flow sandbox analysis                |

### 9.3 Residual Risk

| Component                                            | Status       | Risk                                                                                   |
| ---------------------------------------------------- | ------------ | -------------------------------------------------------------------------------------- |
| Primary infrastructure                               | OFFLINE      | LOW                                                                                    |
| API token                                            | REVOKED      | LOW                                                                                    |
| Kit redeployment                                     | Unknown      | MODERATE — modular design; new token + domain + campaign ID enables rapid reactivation |
| Correlated cluster (`pagently[.]icu`, `votag[.]xyz`) | ACTIVE       | MODERATE — content unverified; monitor for malicious deployment                        |
| Secondary victims                                    | Unquantified | MODERATE — full notification not feasible                                              |

---

## 10. Recommendations

### 10.1 Completed Actions

| Action                                                                | Status       | Priority |
| --------------------------------------------------------------------- | ------------ | -------- |
| `[VICTIM-ALPHA]` password reset, FIDO2 MFA enforced, sessions revoked | ✅ COMPLETED | Critical |
| `[VICTIM-BRAVO]` account deleted, Gmail secured                       | ✅ COMPLETED | Critical |
| `[VICTIM-BRAVO-NETWORK]` out-of-band notification                     | ✅ COMPLETED | High     |
| Vercel abuse report submitted                                         | ✅ COMPLETED | High     |
| Telegram abuse report submitted                                       | ✅ COMPLETED | High     |
| IPinfo token revocation confirmed                                     | ✅ COMPLETED | Medium   |
| GitHub repository archived for evidence                               | ✅ COMPLETED | Medium   |
| GitHub account `learnwithalex` flagged for platform review            | ✅ COMPLETED | Low      |

### 10.2 Strategic Recommendations

**For individuals:**

- Migrate from SMS/TOTP MFA to **FIDO2/WebAuthn hardware keys or platform authenticators** immediately. These cryptographically bind authentication to the legitimate domain — AiTM cannot intercept a session cookie that was never issued to the phishing proxy.
- Treat all DMs containing external links — including from trusted contacts — as potentially hostile. A compromised account is indistinguishable from its owner.
- Verify the URL domain before submitting credentials to any page reached via a social media link, regardless of how convincing the pretext appears.

**For security teams:**

- Deploy **HYPOTHESIS-001** (meta-tag clustering) as a detection rule in WAF and proxy log environments.
- Configure URL sandboxing to evaluate **complete multi-stage session flows** — not just landing pages. WIXXI TOOLS is specifically architected to defeat single-page analysis.
- Integrate the lure image SHA256 into threat intelligence feeds. Monitor `pagently[.]icu` and `votag[.]xyz` for active malicious content deployment.
- Implement continuous **session token behavioural analytics** post-authentication. Anomalous geographic travel or rapid user-agent switching following login should trigger automated session revocation.

**For platforms:**

- Instagram, Facebook, TikTok: Deploy Open Graph preview scanning for URLs originating from accounts with recent compromise signals.
- Vercel: Rate-limit new deployments matching social media brand impersonation patterns.

---

## 11. Evidence & Chain of Custody

### 11.1 Secured Evidence

| Evidence Item              | Description                                                          | Storage                                 | Integrity                           |
| -------------------------- | -------------------------------------------------------------------- | --------------------------------------- | ----------------------------------- |
| Configuration Files        | 6 JavaScript/JSON files from `votily[.]icu` static SSR build         | Analyst workstation, encrypted volume   | SHA256 verified                     |
| Forensic Logs              | Token verification scripts, domain status checks, API response logs  | Case directory with timestamped outputs | Original timestamps preserved       |
| URLScan Results            | 68-domain cluster export from image hash pivot                       | Exported JSON; screenshot archives      | URLScan reference IDs logged        |
| GitHub Repository Snapshot | `vote-ig-new-testtt` full clone with commit history and contributors | Offline archive with Git metadata       | Clone date: 2026-02-06              |
| Victim Statements          | Interview notes; timeline confirmation; remediation actions          | Encrypted case management               | Confirmations obtained              |
| Network Indicators         | DNS resolution records; IPinfo API verification logs                 | Log aggregation system                  | Original query timestamps preserved |

### 11.2 Chain of Custody

| Stage            | Detail                                                                                                                                                                                        |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Acquisition**  | All digital evidence obtained via automated verification scripts and manual download to analyst-controlled systems. No unauthorised access to adversary backend infrastructure was conducted. |
| **Storage**      | Encrypted volumes with access logging. Sensitive configuration files air-gapped from networked systems.                                                                                       |
| **Transmission** | Secure internal channels only. No raw victim data shared externally. All IOCs defanged prior to publication.                                                                                  |
| **Retention**    | 7-year retention policy for confirmed incidents. All victim PII redacted in this public TLP:CLEAR release.                                                                                    |

---

## Appendix A — IOC Reference Tables

### A.1 Kit Capabilities Summary

| Capability                 | Implementation                                                | ATT&CK v19 |
| -------------------------- | ------------------------------------------------------------- | ---------- |
| Multi-stage deception      | Fake fashion contest → AiTM credential portal                 | T1684      |
| Dynamic platform targeting | Regex: `ig`, `fb`, `tiktok`, `gg` on campaign ID              | T1684      |
| Real-time victim tracking  | `/api/vote-click` endpoint                                    | T1041      |
| AiTM session token theft   | Server-side authentication proxy; session cookie interception | T1056.001  |
| Operational security       | 1-hour expiration window; placeholder Telegram ID detection   | T1497.003  |
| Victim geolocation         | IPinfo API — city, region, ISP, timezone                      | T1016      |
| C2 exfiltration            | Telegram Bot API                                              | T1041      |
| Password retry deception   | `PASSWORD_RETRY: 1`                                           | T1056.001  |
| AI scraper evasion         | `no-ai`, `no-scraping`, `noindex`, `nocache` meta tags        | T1027.005  |

---

## Appendix B — Attribution Evidence Summary

### B.1 Verified Identity

| Attribute  | Value                | Verification                      |
| ---------- | -------------------- | --------------------------------- |
| Name       | Alexander Paul       | GitHub profile; commit signatures |
| Username   | `learnwithalex`      | GitHub platform                   |
| Location   | Nigeria              | GitHub profile (self-declared)    |
| Repository | `vote-ig-new-testtt` | GitHub; locally cloned 2026-02-06 |

### B.2 Evidence of Association

| Evidence                               | Source                                        | Significance                                                                       |
| -------------------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------- |
| IPinfo token `373cceb2d26abd`          | GitHub (Jul 2025) + `votily[.]icu` (Feb 2026) | 7-month operational correlation; identical token across development and production |
| Repository naming `vote-ig-new-testtt` | GitHub                                        | Matches `/vote-ig-new-*/` URI pattern across 68-domain cluster                     |
| Contributor `wixxidevelop`             | GitHub commit history                         | Collaborative development; account deleted                                         |
| WIXXI TOOLS branding                   | Repository content + configuration files      | Consistent kit identification across all recovered artifacts                       |

### B.3 Attribution Confidence Summary

| Aspect                      | WEP                      | LCA      | Admiralty | Rationale                                                                                |
| --------------------------- | ------------------------ | -------- | --------- | ---------------------------------------------------------------------------------------- |
| Kit development             | **Highly Likely (>90%)** | High     | A1        | Direct GitHub authorship; forensic token overlap; naming correlation; temporal alignment |
| Kit distribution model      | **Likely**               | Moderate | B2        | Parameterised architecture; collaborative contributor; PhaaS ecosystem pattern           |
| Specific instance operation | **Even Chance (40–60%)** | Moderate | B3        | Developer–operator distinction unresolved; ACH yields two equally plausible hypotheses   |

---

```
┌──────────────────────────────────────────────────────────────────────┐
│  DOCUMENT CLASSIFICATION: UNCLASSIFIED // TLP:CLEAR                  │
│  DISTRIBUTION: Unrestricted — Community threat intelligence sharing  │
│  STATUS: INVESTIGATION CLOSED — No further updates planned           │
│                                                                      │
│  Published: 2026-02-07 | Version: 1.0 (Final)                        │
│  Analyst: Mohammed Uzair Shaikh                                      │
│  Report ID: CTI-2026-IG-001                                          │
│  Frameworks: MITRE ATT&CK v19 · Extended Diamond Model · STIX 2.1   │
│              FIRST WEP/LCA · TLP:CLEAR                               │
│                                                                      │
│  All IOCs defanged. Victim PII redacted.                             │
│  Released for community defence and educational purposes.            │
└──────────────────────────────────────────────────────────────────────┘
```
