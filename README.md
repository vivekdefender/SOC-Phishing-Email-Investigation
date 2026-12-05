# Phishing Email Analysis: Banco do Bradesco (Livelo)

Manual Tier-1 SOC triage of an archived phishing `.eml` sample (September 2023 campaign) impersonating **Banco do Bradesco (Livelo)**. The email uses a fake loyalty points expiration lure (`92,990 points expiring today`) to push recipients toward an unverified external domain.

## Summary & Lab Findings

- **Verdict:** True Positive (Brand Impersonation / Suspected Credential-Harvesting Phishing Attempt)
- **Display Sender (`From`):** `banco.bradesco@atendimento.com.br`
- **Actual Envelope Sender (`Return-Path`):** `root@ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06`
- **Originating IP (`X-Sender-IP`):** `137.184.34.4` (AS14061 - DigitalOcean, LLC)
- **IP Reputation (VirusTotal):** `0/92` malicious detections (`1` vendor flagged *Suspicious* — Gridinsoft). Because cloud VPS IPs are recycled after short-lived campaigns, current clean reputation does not rule out historical abuse.
- **Email Authentication Results:**
  - **Raw Header (`Authentication-Results`):** `spf=temperror` (DNS timeout), `dkim=none`, `dmarc=temperror`, `compauth=fail`
  - **MXToolbox Lookup:** No DMARC record published for `atendimento.com.br`; SPF/DKIM alignment and authentication checks not passed.
- **Extracted Phishing URL:** `hxxps://blog1seguimentmydomaine2bra[.]me/` *(Offline/expired 2023 campaign infrastructure; landing page no longer active for live inspection)*
- **MITRE ATT&CK:** `T1566.002` (Spearphishing Link), `T1656` (Impersonation)

---

## Investigation Walkthrough

### 1. Email Header & Authentication Check
Traced the `Received` header chain from bottom to top in MXToolbox. While the `From` header displays `atendimento.com.br`, the first external hop shows the email originated from a DigitalOcean Ubuntu VPS (`ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06` at `137.184.34.4`) via Postfix (`userid 0`). The message is unsigned (`dkim=none`), lacks a published DMARC record, and returned `temperror` during SPF/DMARC evaluation (`compauth=fail`).

![MXToolbox Header Analysis](screenshots/01-header-analysis-mxtoolbox.png)

### 2. Sender IP Reputation Lookup
Queried `137.184.34.4` on VirusTotal. It resolves to DigitalOcean infrastructure in the US with `0/92` malicious detections and 1 suspicious flag (Gridinsoft). Since attackers frequently dispose of cloud VPS instances after a campaign, infrastructure ownership and header anomalies take priority over current IP reputation.

![VirusTotal IP Check](screenshots/02-ip-reputation-virustotal.png)

### 3. Base64 Body Decoding & Link Extraction
The email body uses `Content-Transfer-Encoding: base64` to obfuscate the HTML payload. Decoded the content in CyberChef (`From Base64`) and inspected the `<a href>` anchor tags, confirming both the image-fallback link and the main CTA button point to `hxxps://blog1seguimentmydomaine2bra[.]me/`.

![CyberChef Base64 Decode](screenshots/03-extracted-malicious-url.png)

### 4. Visual Lure Inspection
Rendered the decoded HTML offline to review the social engineering lure. It mimics Bradesco Livelo branding and creates false urgency around `92.990` points expiring the same day to drive clicks on **Redeem Now** (suspected credential/card-harvesting intent, though the 2023 destination page is no longer live).

![Email HTML Preview](screenshots/04-email-html-preview.png)

---

## Indicators of Compromise (IOCs)

| Type | Indicator (Defanged) | Confidence | Notes |
| :--- | :--- | :--- | :--- |
| Domain / URL | `hxxps://blog1seguimentmydomaine2bra[.]me/` | High | Embedded external phishing link in Base64 HTML |
| IPv4 | `137[.]184[.]34[.]4` | Medium | Originating DigitalOcean VPS (shared cloud space; validate before blocking) |
| Sender Address | `banco[.]bradesco@atendimento[.]com[.]br` | High | Spoofed display address |
| Return-Path | `root@ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06` | High | Actual envelope sender |

## SOC Escalation Ticket

- **Ticket ID:** `SOC-PHISH-2023-0919`
- **Severity / Priority:** High (P2 — *based on standard Tier-1 triage model for targeted financial brand impersonation*)
- **Status:** Escalated to Tier-2 / Email Security
- **Summary:** External phishing email impersonating Banco do Bradesco (Livelo) sent from an unauthenticated DigitalOcean VPS (`137.184.34.4`) with `compauth=fail` and Base64-encoded HTML pointing to `hxxps://blog1seguimentmydomaine2bra[.]me/`.
- **Recommended Tier-2 Action:** Purge matching messages from user mailboxes, block the phishing domain at DNS/web proxy, and check proxy logs for any internal user clicks.

## Remediation Actions
- **Domain/URL Containment:** Block `blog1seguimentmydomaine2bra[.]me` at the DNS sinkhole and secure web proxy.
- **IP Handling:** Monitor `137.184.34.4` in SIEM/firewall logs and validate current ownership before applying a permanent perimeter block (to avoid blocking legitimate shared cloud hosts).
- **Mailbox & User Audit:** Quarantine similar emails at the email gateway (`Return-Path` / subject match) and reset credentials for any user who clicked the link.
