# Case report: Synthetic invoice email

## Executive Summary

Analyses in this case: 1 email, 1 file, 1 indicator lookup. Observations for review: 18.

Computed review priority: high.

ATT\&CK techniques: 1 confirmed by an analyst, 4 predicted and not confirmed, 1 rejected.

Findings by severity: 3 high, 9 medium, 4 low, 2 info.

Findings are observations for analyst review. No single finding, and no absence of findings, is a verdict on whether the sample is malicious.

**Synthetic sample data.** The lookup answers are invented.

## Analysis Information

- Case ID: `3e0f19bc-b80e-463a-9fa7-70426f42e56a`
- Report generated: 2026-12-19 14:20 UTC
- Not performed: execution of samples, contact with the indicators themselves

- Input: `suspicious_invoice.eml` (email)
- Size: 1533 bytes
- MD5: `0bbd16677d79cdc249f024cdf92e270d`
- SHA-1: `0f302540688a04d3c87cbff16afeaf87683ecd3f`
- SHA-256: `5cd03c1f13b96235f3f24e70a9f168a2d2905cd4fb61a082faa5b93c68ae53de`
- Analyzed: 2026-12-19 14:20:57 UTC, tool 1.0.0rc1
- Analysis ID: `d1016cc3-a6f4-48da-9fee-fde33d110055`

- Input: `synthetic.exe` (file)
- Size: 9728 bytes
- MD5: `a3edf442f7cb260540f4f6276b2d387c`
- SHA-1: `a7520964ae9e3642c864141c819100a6cd969f8b`
- SHA-256: `28e0330dd4fce6610d8a1f1cc575e8ff26d685004fd0931fe85d3ae6eed200c2`
- Analyzed: 2026-12-19 14:20:57 UTC, tool 1.0.0rc1
- Analysis ID: `1c3e99a7-a508-4d95-8041-cb647e26c30c`

- Input: `2 indicators` (indicator lookup)
- Analyzed: 2026-12-19 14:20:57 UTC, tool 1.0.0rc1
- Analysis ID: `4742f111-222f-4f79-bc44-72ae9f754b8f`

## Identified Indicators

Seen in more than one analysis:

- domain: `collector[.]test`

Observed and shown defanged. Being listed does not imply malice.

| Type | Value | Seen in |
| --- | --- | --- |
| domain | `bank[.]example` | `suspicious_invoice.eml: From` |
| domain | `collector[.]test` | `suspicious_invoice.eml: Reply-To, 2 indicators: analyst input` |
| domain | `mailer[.]test` | `suspicious_invoice.eml: Return-Path` |
| ip | `203[.]0[.]113[.]45` | `suspicious_invoice.eml: Received hop 2` |
| url | `hxxp://198[.]51[.]100[.]7/invoice` | `suspicious_invoice.eml: body part 1.1.1` |
| ip | `198[.]51[.]100[.]7` | `suspicious_invoice.eml: URL host` |
| url | `hxxps://login[.]collector[.]test/session` | `suspicious_invoice.eml: body part 1.1.2` |
| domain | `login[.]collector[.]test` | `suspicious_invoice.eml: URL host` |
| url | `hxxps://track[.]mailer[.]test/open.gif` | `suspicious_invoice.eml: body part 1.1.2` |
| domain | `track[.]mailer[.]test` | `suspicious_invoice.eml: URL host` |
| url | `hxxps://login[.]collector[.]test/submit` | `suspicious_invoice.eml: body part 1.1.2` |
| file_hash | `a751d68f58456481b6e8b9389324d182232fe2dfea2ceb0042b22948f0f6bb34` | `suspicious_invoice.eml: attachment part 1.2` |
| file_hash | `28e0330dd4fce6610d8a1f1cc575e8ff26d685004fd0931fe85d3ae6eed200c2` | `synthetic.exe: analysed file` |
| ip | `198[.]51[.]100[.]23` | `2 indicators: analyst input` |

## File Analysis Findings

### `synthetic.exe`

**MEDIUM: High entropy code section** (FIL-PE-001, confidence medium)

- Why: Near-random section content suggests that the program is packed or carries compressed or encrypted data, which hides it from static analysis.
- Evidence, section .text: `entropy 7.82`
- Caveat: Commercial protectors, installers and embedded images cause this too.

**MEDIUM: Section is both writable and executable** (FIL-PE-002, confidence medium)

- Why: Code that can modify itself is typical of packers; compilers normally keep these permissions apart.
- Evidence, section: `.text`
- Caveat: Some legitimate protectors and old toolchains do this.

**MEDIUM: Imports functions that can alter other processes** (FIL-PE-004, confidence low)

- Why: Together these functions allow writing to or starting code in another process.
- Evidence, imports: `CreateRemoteThread, WriteProcessMemory`
- Caveat: Debuggers, security and accessibility software need them. An import does not show that the function is called.

**INFO: No embedded Authenticode signature** (FIL-PE-007, confidence high)

- Why: The file does not name a publisher.
- Caveat: Much legitimate software is unsigned, and Windows components may be signed through separate catalogue files.

- Content type: Windows PE executable
- Extension: `exe`
- Entropy: 7.40 of 8 bits per byte
- PE: PE32, IMAGE\_FILE\_MACHINE\_I386, EXE
- Compile time: 2020-09-13 12:26:40 UTC (can be forged)
- Entry point: `0x1000` in `.text`
- Imphash: `25f3b0b451b6dd62fc64a7a1a047c773`
- Signature: none embedded
- Imports `KERNEL32.dll`: `CreateRemoteThread, WriteProcessMemory`

| Section | Raw size | Entropy | Writable | Executable |
| --- | --- | --- | --- | --- |
| `.text` | 8704 | 7.82 | yes | yes |
| `.idata` | 512 | 1.08 | yes | no |

22 ASCII and 0 UTF-16LE strings. First 22 listed.

- `0x160` `.idata`
- `0x647` `cKzSgt`
- `0x794` ` @"Pa!  `
- `0x917` `ZAlS<^9`
- `0xaeb` `)s|5*d`
- `0xb6c` `?{WG\N`
- `0xcca` ``  "K_/U u` ``
- `0xde6` `ut#3:UB`
- `0xe91` `\+uF4-`
- `0xf74` `YbKLbe`
- `0x1125` `.o}5c6`
- `0x11a9` `jyX[/G4`
- `0x1652` `5)+t?3`
- `0x1668` `H<^kvkx\u0009`
- `0x1730` `AmKF!8R[`
- `0x1ba1` `]m>iz!o`
- `0x1cac` `AA~Eh'`
- `0x2140` `?bpai)g`
- `0x2201` `TTW-SYNTHETIC-SAMPLE`
- `0x2442` `CreateRemoteThread`
- `0x2457` `WriteProcessMemory`
- `0x246a` `KERNEL32.dll`

## Email Analysis Findings

### `suspicious_invoice.eml`

**HIGH: DMARC result: fail** (EML-DMARC-001, confidence medium)

- Why: DMARC checks whether SPF or DKIM passed for the visible From domain. Reported outcome: check failed.
- Evidence, Authentication-Results: `dmarc=fail (bank.example)`
- Caveat: Forwarding and mailing lists can break SPF and DKIM. The header's origin was not verified; pass --trusted-authserv-id to confirm it.

**HIGH: Link text shows a different domain than its target \(1\)** (EML-URL-001, confidence medium)

- Why: The reader sees one domain but the link leads to another.
- Evidence, part 1.1.2, a\[href\]: `text: hxxps://www.bank.example/login -> link: hxxps://login.collector.test/session`
- Caveat: Click-tracking and link-protection services rewrite links in the same way.

**HIGH: Attachment hides an executable type behind a double extension** (EML-ATT-002, confidence high)

- Why: The name ends in .pdf.exe. Systems that hide known extensions would show it as a .pdf file.
- Evidence, attachment, part 1.2: `invoice.pdf.exe`
- Evidence, SHA-256: `a751d68f58456481b6e8b9389324d182232fe2dfea2ceb0042b22948f0f6bb34`

**MEDIUM: Reply-To domain differs from From domain** (EML-DOM-001, confidence medium)

- Why: Replies would go to collector.test, not to the apparent sender bank.example. This redirects conversations in fraud attempts.
- Evidence, From: `notice@bank.example`
- Evidence, Reply-To: `accounts@collector.test`
- Caveat: Newsletters, help desks and mailing lists do this legitimately.

**MEDIUM: URL uses an IP address instead of a domain \(1\)** (EML-URL-002, confidence medium)

- Why: Public services are normally reached by name; a bare address avoids domain reputation and registration records.
- Evidence, part 1.1.1, text: `hxxp://198.51.100.7/invoice`
- Caveat: Internal tools and devices are often linked by address.

**MEDIUM: HTML body contains a form** (EML-URL-006, confidence medium)

- Why: A form inside a message can collect credentials without a visible web page.
- Caveat: Some surveys embed forms. Many clients disable them.

**LOW: Return-Path domain differs from From domain** (EML-DOM-002, confidence low)

- Why: The envelope sender, which SPF checks, belongs to a different organisation than the visible sender.
- Evidence, From: `notice@bank.example`
- Evidence, Return-Path: `bounce@mailer.test`
- Caveat: Very common with bulk mail providers; weigh it together with DKIM and DMARC results.

**INFO: DKIM result: none** (EML-DKIM-001, confidence medium)

- Why: DKIM checks whether a domain signed the message and it was not altered. Reported outcome: no policy or signature was found.
- Evidence, Authentication-Results: `dkim=none`
- Caveat: Forwarding and mailing lists can break SPF and DKIM. The header's origin was not verified; pass --trusted-authserv-id to confirm it.

- Subject: `Ödeme hatırlatması`
- Date: `Mon, 5 Oct 2026 12:15:28 +0300`
- From: `support@bank.example <notice@bank.example>`
- To: `analyst@corp.example`
- Cc: -
- Reply-To: `Accounts <accounts@collector.test>`
- Return-Path: `bounce@mailer.test`
- Message-ID: `<synthetic-0001@mailer.test>`
- Authentication source: UNVERIFIED: topmost header used, origin not confirmed

| Method | Result | Domain | Meaning |
| --- | --- | --- | --- |
| SPF | `pass` | `mailer.test` | check passed, but for mailer.test, which is not aligned with the visible From domain |
| DKIM | `none` | - | no policy or signature was found |
| DMARC | `fail` | `bank.example` | check failed |

Received chain, oldest first. Early hops are claims by the sender.

| # | From | IP | By | Time (UTC) |
| --- | --- | --- | --- | --- |
| 1 | `workstation` | `192.168.1.20` | `relay.mailer.test` | 2026-10-05 09:15:30 |
| 2 | `relay.mailer.test` | `203.0.113.45` | `mx.corp.example` | 2026-10-05 09:15:42 |

| Part | Found in | URL | Link text |
| --- | --- | --- | --- |
| 1.1.1 | `text` | `hxxp://198[.]51[.]100[.]7/invoice` | - |
| 1.1.2 | `a[href]` | `hxxps://login[.]collector[.]test/session` | `hxxps://www.bank.example/login` |
| 1.1.2 | `img[src]` | `hxxps://track[.]mailer[.]test/open.gif` | - |
| 1.1.2 | `form[action]` | `hxxps://login[.]collector[.]test/submit` | - |

| Attachment | Declared type | Size | SHA-256 |
| --- | --- | --- | --- |
| `invoice.pdf.exe` | `application/octet-stream` | 44 | `a751d68f58456481b6e8b9389324d182232fe2dfea2ceb0042b22948f0f6bb34` |

## Threat Intelligence Results

### `2 indicators`

**MEDIUM: Flagged by engines on VirusTotal** (INT-VTL-001, confidence medium)

- Why: Security vendors classify this indicator as malicious or suspicious.
- Evidence, ip: `198[.]51[.]100[.]23`
- Evidence, VirusTotal: `6 of 87 engines say malicious, 1 suspicious.`
- Caveat: Engines copy each other's results, and shared hosting can give harmless sites a bad reputation.

**MEDIUM: Reported to AbuseIPDB** (INT-ABU-001, confidence medium)

- Why: Users reported abusive traffic from this address.
- Evidence, ip: `198[.]51[.]100[.]23`
- Evidence, AbuseIPDB: `18 report(s) from 7 user(s) in 30 days; abuse confidence 64%.`
- Caveat: Addresses are reassigned and shared \(NAT, VPN, cloud\). Reports are not verified.

**LOW: Flagged by engines on VirusTotal** (INT-VTL-001, confidence low)

- Why: Security vendors classify this indicator as malicious or suspicious. So few detections are often false positives.
- Evidence, domain: `collector[.]test`
- Evidence, VirusTotal: `2 of 92 engines say malicious, 0 suspicious.`
- Caveat: Engines copy each other's results, and shared hosting can give harmless sites a bad reputation.

**LOW: Mentioned in OTX community pulses** (INT-OTX-001, confidence low)

- Why: Community members included this indicator in threat reports, which may give context on related activity.
- Evidence, domain: `collector[.]test`
- Evidence, AlienVault OTX: `Listed in 1 community pulse(s).`
- Caveat: Anyone can publish a pulse, and very popular legitimate sites appear in many of them.

**LOW: Mentioned in OTX community pulses** (INT-OTX-001, confidence low)

- Why: Community members included this indicator in threat reports, which may give context on related activity.
- Evidence, ip: `198[.]51[.]100[.]23`
- Evidence, AlienVault OTX: `Listed in 2 community pulse(s).`
- Caveat: Anyone can publish a pulse, and very popular legitimate sites appear in many of them.

Mode: SYNTHETIC SAMPLE DATA, not real intelligence. Sources are not combined into a score.

**domain:** `collector[.]test`

| Source | Status | Answer | Context | Queried |
| --- | --- | --- | --- | --- |
| VirusTotal | found | 2 of 92 engines say malicious, 0 suspicious. | - | 2026-12-19 14:20 UTC |
| AlienVault OTX | found | Listed in 1 community pulse\(s\). | `Synthetic pulse A` | 2026-12-19 14:20 UTC |
| AbuseIPDB | unsupported | Does not cover domain indicators. | - | \- |

**ip:** `198[.]51[.]100[.]23`

| Source | Status | Answer | Context | Queried |
| --- | --- | --- | --- | --- |
| VirusTotal | found | 6 of 87 engines say malicious, 1 suspicious. | - | 2026-12-19 14:20 UTC |
| AlienVault OTX | found | Listed in 2 community pulse\(s\). | `Synthetic pulse A`, `Synthetic pulse B` | 2026-12-19 14:20 UTC |
| AbuseIPDB | found | 18 report\(s\) from 7 user\(s\) in 30 days; abuse confidence 64%. | `Synthetic Hosting`, `Data Center/Web Hosting/Transit` | 2026-12-19 14:20 UTC |

## MITRE ATT\&CK Mapping

ATT\&CK Enterprise 20.1. PREDICTED means a suggestion without analyst approval.

### CONFIRMED: T1684.002 Social Engineering: Email Spoofing

- Tactic: Stealth
- Observation: `DMARC result: fail: dmarc=fail (bank.example)` (EML-DMARC-001)
  - Why: The receiving server could not confirm the visible From domain, as with a forged sender address.
- Confidence: low
- Origin: automatic (M1)
- Analyst review: Example Analyst, 2026-12-19 14:20 UTC: Compared with the gateway log.

### PREDICTED: T1566.002 Phishing: Spearphishing Link

- Tactic: Initial Access
- Observation: `Link text shows a different domain than its target (1): text: hxxps://www.bank.example/login -> link: hxxps://login.collector.test/session` (EML-URL-001)
  - Why: The message contains a link built in a way that hides or disguises its destination.
- Confidence: medium
- Origin: automatic (M2)
- Analyst review: none yet

### PREDICTED: T1566.001 Phishing: Spearphishing Attachment

- Tactic: Initial Access
- Observation: `Attachment hides an executable type behind a double extension: invoice.pdf.exe; a751d68f58456481b6e8b9389324d182232fe2dfea2ceb0042b22948f0f6bb34` (EML-ATT-002)
  - Why: The message delivers a file of a kind that can run code or show a fake page when opened.
- Confidence: medium
- Origin: automatic (M3)
- Analyst review: none yet

### PREDICTED: T1036.007 Masquerading: Double File Extension

- Tactic: Stealth
- Observation: `Attachment hides an executable type behind a double extension: invoice.pdf.exe; a751d68f58456481b6e8b9389324d182232fe2dfea2ceb0042b22948f0f6bb34` (EML-ATT-002)
  - Why: The name shows a harmless extension in front of the real, executable one.
- Confidence: medium
- Origin: automatic (M4)
- Analyst review: none yet

### PREDICTED: T1027.002 Obfuscated Files or Information: Software Packing

- Tactic: Stealth
- Observation: `High entropy code section: entropy 7.82` (FIL-PE-001)
  - Why: The program's sections look packed, which hides code from static analysis.
- Observation: `Section is both writable and executable: .text` (FIL-PE-002)
  - Why: The program's sections look packed, which hides code from static analysis.
- Confidence: low
- Origin: automatic (M5)
- Analyst review: none yet

### REJECTED: T1055 Process Injection

- Tactic: Stealth, Privilege Escalation
- Observation: `Imports functions that can alter other processes: CreateRemoteThread, WriteProcessMemory` (FIL-PE-004)
  - Why: The program imports functions used to run code in other processes. An import does not show that it is used this way.
- Confidence: low
- Origin: automatic (M6)
- Analyst review: Example Analyst, 2026-12-19 14:20 UTC: Imports only; no supporting evidence.

## Detection Findings

### `synthetic.exe`

**MEDIUM: YARA rule matched: Synthetic\_Triage\_Marker** (FIL-YAR-001, confidence medium)

- Why: The condition of a rule you supplied is true for this file. The rule describes itself as: Finds the marker in this project's harmless sample files
- Evidence, rule file: `synthetic_marker.yar`
- Evidence, \$marker at offset 0x2201: `TTW-SYNTHETIC-SAMPLE`
- Caveat: Severity is fixed, not taken from the rule. A match is only as reliable as the rule, and broad rules also match harmless files.

1 match(es) from 1 rule file(s).

**Synthetic\_Triage\_Marker** in `synthetic_marker.yar`

- description: `Finds the marker in this project's harmless sample files`
- author: `Threat Triage Workbench`
- `$marker` at `0x2201`: `TTW-SYNTHETIC-SAMPLE`

## Risk Assessment

Computed level: **high**
(13 points)

| Area | Points | Strongest finding |
| --- | --- | --- |
| Sender identity | 3 | DMARC result: fail \(EML-DMARC-001, high, confidence medium\) |
| Links | 3 | Link text shows a different domain than its target \(1\) \(EML-URL-001, high, confidence medium\) |
| Files and attachments | 3 | Attachment hides an executable type behind a double extension \(EML-ATT-002, high, confidence high\) |
| YARA detections | 2 | YARA rule matched: Synthetic\_Triage\_Marker \(FIL-YAR-001, medium, confidence medium\) |
| Analyst-confirmed techniques | 2 | T1684.002 |

Each area counts once, with its strongest finding: high 3, medium 2, low 1, one less if confidence is low. Confirmed techniques add 2 but are not an area. High needs 5 points and two areas with at least 2; moderate needs 3 points.

- The level sets a priority for review. It is not a verdict on the sample.
- Synthetic sample data is in this case and was left out of the level.
- The level assumes that all analyses in the case belong together.

## Analyst Notes

**Example Analyst**, 2026-12-19 14:20 UTC

All data in this case is synthetic.

## Recommendations

**Example Analyst**, 2026-12-19 14:20 UTC

Block the sender domain at the gateway.

Suggested by the tool, not reviewed:

- Verify the request with the claimed sender through a known, separate channel, and search the mail gateway for other messages from the same sender or Reply-To. Because: `DMARC result: fail (EML-DMARC-001)`
- Search proxy and DNS logs for the listed hosts to see whether anyone opened the links. If credentials may have been entered, reset them and review sign-in logs. Because: `Link text shows a different domain than its target (1) (EML-URL-001)`
- Search mailboxes and endpoints for the attachment's SHA-256, and find out whether a recipient opened it. Because: `Attachment hides an executable type behind a double extension (EML-ATT-002)`
- Search endpoints for the file's SHA-256. If static results stay inconclusive, hand the file to malware analysis in an isolated environment. Because: `High entropy code section (FIL-PE-001)`
- Read the matching YARA rule and check the matched strings in context before relying on the detection. Because: `YARA rule matched: Synthetic_Triage_Marker (FIL-YAR-001)`
- Review the predicted ATT\&CK mappings and confirm or reject each one. Because: `Not reviewed: M2, M3, M4, M5`

## Source References

- `VirusTotal: www.virustotal.com/gui/domain/collector.test`
- `AlienVault OTX: otx.alienvault.com/indicator/domain/collector.test`
- `VirusTotal: www.virustotal.com/gui/ip-address/198.51.100.23`
- `AlienVault OTX: otx.alienvault.com/indicator/ip/198.51.100.23`
- `AbuseIPDB: www.abuseipdb.com/check/198.51.100.23`
- `MITRE ATT&CK T1684.002: attack.mitre.org/techniques/T1684/002/`
- `MITRE ATT&CK T1566.002: attack.mitre.org/techniques/T1566/002/`
- `MITRE ATT&CK T1566.001: attack.mitre.org/techniques/T1566/001/`
- `MITRE ATT&CK T1036.007: attack.mitre.org/techniques/T1036/007/`
- `MITRE ATT&CK T1027.002: attack.mitre.org/techniques/T1027/002/`
- `MITRE ATT&CK T1055: attack.mitre.org/techniques/T1055/`
- `ATT&CK Enterprise 20.1 (2026-11-05), raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.`

### Case history

- 2026-12-19 14:20 UTC: Case created
- 2026-12-19 14:20 UTC: Added email analysis d1016cc3-a6f4-48da-9fee-fde33d110055
- 2026-12-19 14:20 UTC: Added file analysis 1c3e99a7-a508-4d95-8041-cb647e26c30c
- 2026-12-19 14:20 UTC: Added indicator lookup analysis 4742f111-222f-4f79-bc44-72ae9f754b8f
- 2026-12-19 14:20 UTC, Example Analyst: Reviewed M1: status predicted -\> confirmed. Compared with the gateway log.
- 2026-12-19 14:20 UTC, Example Analyst: Reviewed M6: status predicted -\> rejected. Imports only; no supporting evidence.
- 2026-12-19 14:20 UTC, Example Analyst: Added a note
- 2026-12-19 14:20 UTC, Example Analyst: Added a recommendation
