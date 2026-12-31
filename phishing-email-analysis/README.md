# Phishing Email Analysis — L1 SOC Lab Write-Up

A beginner-friendly walkthrough showing how an L1 SOC analyst triages a suspected phishing email, inspects headers and authentication results, extracts Indicators of Compromise (IOCs), and documents recommended containment steps.

> **Note:** This analysis uses a **simulated/synthetic email** built with reserved documentation domains (`.example`) and documentation IP ranges (`203.0.113.0/24`, `198.51.100.0/24`). It contains no live malicious links, real victim data, or malware.

---

## Files in This Folder

| File | Description |
| :--- | :--- |
| `README.md` | Full investigation write-up, verdict, and remediation steps |
| `sample-email/simulated_phish.eml` | Harmless synthetic email sample used for the walkthrough |
| `iocs.csv` | Defanged Indicators of Compromise (IOCs) in CSV format |
| `triage-checklist.md` | Reusable L1 checklist for analyzing suspected phishing emails |

---

## 1. Executive Summary

- **Alert Type:** Suspected Credential-Harvesting Phishing Email
- **Sample Date:** 2026-12-31
- **Subject:** `URGENT: Action Required — Microsoft 365 Password Expires in 2 Hours`
- **Verdict:** **Malicious (Simulated Phishing — High Confidence)**
- **Recommended Action:** Quarantine message, block sender/domain/URL, check mail logs for other recipients, and notify the reporting user.

---

## 2. Email Metadata & Key Headers

| Header | Observed Value | Analyst Note |
| :--- | :--- | :--- |
| **Display Name / From** | `IT Support Desk <support@it-helpdesk-verify.example>` | External lookalike domain; not the company domain (`acme.example`) |
| **Reply-To** | `billing-alerts@quickmail-relay.example` | Mismatches the `From` address and points to an unrelated domain |
| **Return-Path** | `<bounce@mail-sender-91.example>` | Third distinct domain—common in spoofed/bulk phishing campaigns |
| **To** | `employee@acme.example` | Targeted internal user |
| **Originating IP** | `203.0.113.45` | Earliest external hop in the `Received` header chain |
| **SPF** | `fail` | Sending IP `203.0.113.45` is not authorized for `mail-sender-91.example` (`smtp.mailfrom`) |
| **DKIM** | `none` | Message is not cryptographically signed |
| **DMARC** | `fail` | Failed alignment with sender domain |
| **Message-ID** | `<84920193@vps-mailer-04.example>` | Domain does not match `From` header |

---

## 3. Step-by-Step Analysis

### A. Header & Sender Review
- Reading the `Received` headers from **bottom to top** traces the email back to `203.0.113.45`, relayed via `vps-mailer-04.example`.
- Three separate unrelated domains appear across `From`, `Reply-To`, and `Return-Path`, indicating likely spoofing or unauthorized mail relay use.
- **Email Authentication (`Authentication-Results`):** SPF failed, DKIM was missing, and DMARC failed—strong technical indicators that the sender is untrusted.

### B. Body & Social Engineering Indicators
- **Urgency & Fear:** Threatens account lockout in **2 hours** to push the user into clicking quickly without verifying.
- **Generic Greeting:** Uses `"Dear User,"` instead of the employee's real name.
- **Brand Impersonation:** Pretends to be internal IT / Microsoft 365 support from an external domain.

### C. Link Inspection (Safe Static Check)
- Visible button/text in the HTML body displays: `https://account.microsoft.example/security`
- Actual destination (`href`) points to: `hxxps://login-verify-session[.]example/auth/m365?id=88412`
- **Mismatch confirmed:** Classic link-masking technique designed to send users to a fake login page and harvest credentials.

### D. Attachment Check
- No file attachments are present in this sample. The attack relies purely on credential harvesting via the embedded link.

---

## 4. Extracted IOCs (Defanged)

> All indicators below are defanged (`[.]`, `hxxps://`) so they cannot be clicked accidentally.

| Type | Defanged Indicator | Context |
| :--- | :--- | :--- |
| Sender Email | `support@it-helpdesk-verify[.]example` | Forged IT Support sender address |
| Reply-To Email | `billing-alerts@quickmail-relay[.]example` | Unrelated Reply-To address |
| Sender Domain | `it-helpdesk-verify[.]example` | External lookalike domain |
| Return-Path Domain | `mail-sender-91[.]example` | Bounce/envelope sender domain |
| Relay Hostname | `vps-mailer-04[.]example` | Sending host in `Received` / `Message-ID` |
| Originating IP | `203[.]0[.]113[.]45` | First external IP in `Received` chain |
| Phishing URL | `hxxps://login-verify-session[.]example/auth/m365?id=88412` | Mismatched credential-harvesting link |
| Phishing Domain | `login-verify-session[.]example` | Target domain in HTML `href` |

Also exported cleanly in [`iocs.csv`](./iocs.csv).

---

## 5. Verdict & Recommended SOC Actions

**Verdict:** **True Positive — Simulated Credential-Harvesting Phish**

1. **Email Containment:** Purge/quarantine the email from the reporting user's mailbox and search mail gateway logs for any other recipients who received the same `Message-ID`, sender domain, or URL.
2. **Block Indicators:** Submit the sender domain, phishing domain, and originating IP to the email security gateway and web proxy blocklist (after verifying no legitimate business traffic uses them).
3. **Check User Activity:** Inspect proxy/DNS logs and SIEM sign-in logs to confirm whether any user clicked the URL or had unusual login attempts afterward.
4. **Account Protection (if clicked):** Force password reset, revoke active sessions, verify MFA settings, and escalate to L2 SOC / Incident Response.
5. **User Communication:** Thank the employee for reporting the message and confirm it was malicious and safely handled.

---

## 6. Tools & Skills Practiced

- Reading raw email headers (`From`, `Reply-To`, `Return-Path`, `Received`, `Authentication-Results`)
- Interpreting **SPF**, **DKIM**, and **DMARC** results
- Identifying social engineering cues and mismatched HTML links
- Safely defanging and documenting IOCs for SOC reporting

*Next planned improvement: Run similar checks using a beginner Python header-parsing script and correlate simulated sign-in logs in Splunk.*
