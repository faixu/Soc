# L1 SOC Phishing Triage Checklist

Use this quick checklist whenever triaging a suspected phishing email:

## 1. Sender & Header Checks
- [ ] Compare display name vs. actual `From` email address and domain.
- [ ] Check if `Reply-To` and `Return-Path` match the `From` domain.
- [ ] Read `Received` headers from **bottom to top** to find the earliest external IP.
- [ ] Check `Authentication-Results` for **SPF**, **DKIM**, and **DMARC** status.
- [ ] Look for anomalies in `Message-ID` (domain mismatch, random strings).

## 2. Content & Social Engineering Checks
- [ ] Look for urgency, threats, payment demands, or password-reset pressure.
- [ ] Check for generic greetings, awkward phrasing, or unexpected requests.
- [ ] Verify the sender via a separate trusted channel if the request seems plausible.

## 3. Links & Attachments (Never Click Live Links)
- [ ] Inspect raw HTML / hover text to compare visible text vs. actual `href` destination.
- [ ] Defang suspicious URLs, domains, and IPs (`hxxps://`, `[.]`) before sharing notes.
- [ ] Note attachment filenames, double extensions (e.g., `.pdf.exe`), and compute file hashes if present.
- [ ] Check reputation in a safe threat-intelligence tool or sandbox (never submit confidential company data publicly).

## 4. Document & Contain
- [ ] Record the verdict (**Benign**, **Spam**, or **Malicious / Phishing**) with clear reasoning.
- [ ] Export defanged IOCs (sender, domain, IP, URL, file hash).
- [ ] Quarantine/block affected messages and check if other users received or clicked the email.
- [ ] Escalate to L2 SOC if credentials were entered, malware ran, or lateral activity appears.
