# Threat Triage Workbench

**English** | [Türkçe](README.tr.md)

A command line tool for blue teams that triages suspicious emails, files and threat indicators. It explains every finding, maps findings to MITRE ATT&CK and combines them in a single case report.

![Case overview](docs/images/terminal.svg)

**Who it is for:** SOC analysts, incident responders, malware and threat intelligence analysts, detection engineers.

**Status:** 1.0.0rc1. All modules work. The VirusTotal and AbuseIPDB integrations have not yet been tried with a valid API key.

> The command line and reports are in English. The detailed documents under `docs/` are currently in Turkish.

## Contents

- [What it does and does not do](#what-it-does-and-does-not-do)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage](#usage): [email](#examine-a-suspicious-email) · [file](#examine-a-suspicious-file) · [IP, domain, URL, hash](#look-up-an-indicator) · [case report](#combine-everything-in-a-case)
- [Reading the results](#reading-the-results)
- [Output formats](#output-formats)
- [Configuration](#configuration)
- [Docker](#docker)
- [Troubleshooting](#troubleshooting)
- [Privacy and security limits](#privacy-and-security-limits)
- [Architecture](#architecture)
- [Development](#development)

## What it does and does not do

| Problem | How it helps |
|---|---|
| Triage is spread over many tools | Headers, links, attachments, files, YARA and reputation results go into one record |
| Scores do not say why | Every finding states its reason, evidence, confidence and limitations |
| Samples get touched by accident | Links are not opened, attachments are not run, addresses are shown as `hxxps://site[.]com` |
| Company data leaks out | Email and file analysis is entirely local |

The tool **does not decide whether something is malicious or clean.** It offers findings and a review priority that help an analyst decide faster. It does not run files, contains no sandbox and sends no requests to targets.

## Installation

You need Python **3.11, 3.12 or 3.13**. Tested on macOS and Linux; Windows is untested.

```bash
cd threat-triage-workbench      # the folder you downloaded the project to
python3 --version               # must be 3.11 - 3.13
python3 -m venv .venv
source .venv/bin/activate
pip install .
ttw --version
```

Run `source .venv/bin/activate` again in every new terminal. If you do not want to install Python, use [Docker](#docker).

## Quick start

Begin with the harmless, synthetic sample in this repository:

```bash
ttw email analyze examples/emails/suspicious_invoice.eml
```

Part of the output:

```
[HIGH] Link text shows a different domain than its target (1)  EML-URL-001, confidence medium
  Why       The reader sees one domain but the link leads to another.
  Evidence  part 1.1.2, a[href]: text: hxxps://www.bank.example/login -> link: hxxps://login.collector.test/session
  Caveat    Click-tracking and link-protection services rewrite links in the same way.
```

For comparison, try the sample that matches no rule: `ttw email analyze examples/emails/ordinary_message.eml`

## Usage

Add `--help` to any command to see its options.

### Examine a suspicious email

1. Save the message from your mail program as **`.eml`**. In Gmail use "Download original"; in Apple Mail use "Save As" with "Raw Message Source". Do not forward the message, because forwarding loses the original headers. Outlook's `.msg` format is not supported.
2. Analyse it:

```bash
ttw email analyze mail.eml
```

3. If you know the name of your own mail server, add it:

```bash
ttw email analyze mail.eml --trusted-authserv-id mx.yourcompany.com
```

SPF, DKIM and DMARC results are read from the `Authentication-Results` header in the message. A sender can add that header too, so without your server's name the results are shown as "UNVERIFIED". You find the right name directly after `Authentication-Results:` in an ordinary email you received.

Rule list: [docs/EMAIL_ANALYZER.md](docs/EMAIL_ANALYZER.md)

### Examine a suspicious file

```bash
ttw file analyze sample.exe
ttw file analyze sample.exe --yara my-rules/
```

This reports the real file type, hashes, entropy, embedded strings and, for Windows programs, PE details. No YARA rules are loaded automatically; pass a file or folder with `--yara`. To try it with the included sample:

```bash
ttw file analyze examples/files/report.pdf --yara rules/examples
```

Rule list: [docs/FILE_ANALYZER.md](docs/FILE_ANALYZER.md) · Using YARA: [rules/README.md](rules/README.md)

### Look up an indicator

IP addresses, domains, URLs and file hashes are supported. Try it first without a key, using invented data:

```bash
ttw ioc lookup 198.51.100.23 'collector[.]test' --sample-data
```

For real lookups, set an [API key](#api-keys):

```bash
ttw ioc lookup 'hxxps://suspicious[.]example/login'
ttw ioc lookup 203.0.113.45 --source abuseipdb     # one service only
ttw ioc lookup 203.0.113.45 --offline              # earlier answers only, sends nothing
ttw ioc clear-cache                                # deletes the lookup history
```

Put values that contain `[.]` or `?` in quotes, otherwise the shell interprets them.

> **The indicator you type is sent to the services.** Internal network addresses and URLs with passwords are refused; URLs with a query string need `--allow-url-query`. Details: [docs/IOC_INTELLIGENCE.md](docs/IOC_INTELLIGENCE.md)

### Combine everything in a case

Save the analyses as JSON, then create a case. Git ignores the `reports/` folder, so real data does not end up in the repository by mistake:

```bash
export TTW_ANALYST="Your Name"
mkdir -p reports

ttw email analyze examples/emails/suspicious_invoice.eml --format json --output reports/mail.json
ttw file analyze examples/files/report.pdf --format json --output reports/file.json

ttw case create reports/case.json reports/mail.json reports/file.json --title "Suspicious invoice"
ttw case report reports/case.json
```

The tool suggests ATT&CK techniques as **predictions** (`PREDICTED`). You decide on each one by its ID, such as `M1` or `M2`:

```bash
ttw case review reports/case.json M2 --status confirmed --note "Link target confirmed in the proxy log"
ttw case review reports/case.json M1 --status rejected --note "Known forwarding problem"
ttw attack search "spearphishing"
ttw case map reports/case.json T1204.002 --observation "User opened the attachment" --rationale "EDR record"
```

Add notes, recommendations and your own risk level, then write the report:

```bash
ttw case note reports/case.json "Found three more messages from the same sender."
ttw case recommend reports/case.json "Block the sender domain at the gateway."
ttw case risk reports/case.json moderate --reason "Deleted before the attachment was opened"
ttw case report reports/case.json --format html --output reports/report.html
```

To add an analysis later, use `ttw case add reports/case.json reports/new.json`. Details and risk calculation: [docs/CASES_AND_ATTACK.md](docs/CASES_AND_ATTACK.md)

## Reading the results

Every finding has two separate measures:

- **Severity** (`HIGH`, `MEDIUM`, `LOW`, `INFO`): how much attention does this deserve if the observation holds?
- **Confidence**: how strongly does the evidence support the concern?

| You see | Meaning |
|---|---|
| `Why` / `Evidence` / `Caveat` | Why it matters / what it is based on / when it also occurs harmlessly |
| `EML-…`, `FIL-…`, `INT-…` | Rule ID, explained in the lists under `docs/` |
| `No rule matched` | No rule applied. This **does not mean the sample is safe** |
| `INCOMPLETE ANALYSIS` | Something could not be examined; see the warnings below it |
| `not_found` | The service has no record. This does not mean clean |
| `PREDICTED` / `CONFIRMED` | The tool's guess / an analyst's approval |
| `Computed review priority` | Suggested order of work. The thresholds are not calibrated on real cases |

## Output formats

| Option | Use |
|---|---|
| `--format text` (default) | Reading in the terminal |
| `--format html` | Single-file report without scripts, links or external resources |
| `--format markdown` | Tickets and wikis |
| `--format json` | Adding to a case, and automation |

`--output file` saves the result; replacing an existing file needs `--force`.

Examples made from synthetic data: [Markdown](examples/reports/case.md) · [HTML](examples/reports/case.html) (download and open in a browser)

![HTML report](docs/images/report.png)

**Exit codes:** `0` finished (even with findings) · `2` wrong usage · `3` problem with input, rules or output · `4` limit exceeded or analysis failed. In scripts, check the `findings` field in the JSON rather than the exit code.

## Configuration

### API keys

Only `ttw ioc lookup` needs keys, and one is enough. To set a key for the current terminal without writing it to your command history:

```bash
read -rs TTW_VIRUSTOTAL_API_KEY && export TTW_VIRUSTOTAL_API_KEY
```

For permanent use, copy [.env.example](.env.example) to `.env`, fill it in and run `set -a; source .env; set +a`. The tool does not read `.env` itself.

| Service | Variable | Indicators |
|---|---|---|
| VirusTotal | `TTW_VIRUSTOTAL_API_KEY` | IP, domain, URL, hash |
| AlienVault OTX | `TTW_OTX_API_KEY` | IP, domain, URL, hash |
| AbuseIPDB | `TTW_ABUSEIPDB_API_KEY` | IP |

> VirusTotal's free API must not be used in commercial products or services. Check the licence terms before using it at work.

### Common settings

| Environment variable | Default | Description |
|---|---|---|
| `TTW_ANALYST` | – | Name recorded with case decisions |
| `TTW_PRIVATE_DOMAINS` | – | Domains that are never looked up, separated by commas |
| `TTW_TIMEOUT_SECONDS` | 30 | Time limit for an analysis |
| `TTW_MAX_FILE_BYTES` | 104857600 | Largest file (100 MB) |
| `TTW_MAX_EMAIL_BYTES` | 26214400 | Largest email (25 MB) |
| `TTW_CACHE_DIR` | `~/.cache/ttw` | Lookup cache |

<details>
<summary>Other limits</summary>

| Environment variable | Default |
|---|---|
| `TTW_MAX_MIME_PARTS` | 500 |
| `TTW_MAX_MIME_DEPTH` | 20 |
| `TTW_MAX_HEADERS` | 1000 |
| `TTW_MAX_URLS` | 1000 |
| `TTW_MIN_STRING_LENGTH` | 6 |
| `TTW_MAX_STRINGS` | 10000 |
| `TTW_MAX_YARA_FILES` | 1000 |
| `TTW_MAX_YARA_FILE_BYTES` | 10485760 |
| `TTW_MAX_TEXT_LENGTH` | 8192 |

Quota and cache settings: [docs/IOC_INTELLIGENCE.md](docs/IOC_INTELLIGENCE.md)

</details>

## Docker

```bash
docker build -t ttw .
docker run --rm --network none --read-only --cap-drop ALL -v "$PWD:/data:ro" ttw \
  email analyze examples/emails/suspicious_invoice.eml
```

The current folder appears read-only as `/data` in the container. To save reports, add a writable folder:

```bash
mkdir -p reports
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/data:ro" -v "$PWD/reports:/out" ttw \
  email analyze examples/emails/suspicious_invoice.eml --format html --output /out/mail.html
```

Real `ioc lookup` queries need the network: remove `--network none` and add `-e TTW_VIRUSTOTAL_API_KEY -v ttw-cache:/cache`.

## Troubleshooting

| Message | Solution |
|---|---|
| `command not found: ttw` | Run `source .venv/bin/activate` |
| `yara-python` error during `pip install` | You may be using Python 3.14; create a new `.venv` with 3.11 - 3.13 |
| `no email headers found` | The file is not a real `.eml`; export the message again |
| `refusing to follow a symbolic link` | Pass the file the link points to |
| `output file already exists` | Choose another name or add `--force` |
| `analysis exceeded the 30 second limit` | Try `TTW_TIMEOUT_SECONDS=120 ttw …` |
| `undefined identifier` (YARA) | The rule needs an external variable the tool does not define; see [rules/README.md](rules/README.md) |
| `no API key configured` | Set a key or use `--sample-data` |
| `API key was rejected` | Check the key. OTX may not report a wrong key |

## Privacy and security limits

- **It is not a sandbox.** Samples are examined in a separate process, but that process runs with your user's permissions. Examine unknown samples on an isolated machine or with the Docker command above.
- **Reports are sensitive.** JSON, HTML, Markdown and case files contain recipient addresses and text taken from the message. URLs in the JSON are also clickable. Files are written so that only you can read them; review them before sharing.
- **Only `ttw ioc lookup` sends data out,** limited to the indicators you type. API keys are not written to logs, reports or the cache.
- **A case file is not an evidence record.** It is not signed, and analyst names are not verified.
- **Detection quality has not been measured.** So far the tool has been tested with synthetic samples.

## Architecture

```
email / file / ioc  ──►  AnalysisRecord  ──►  text, JSON, HTML, Markdown
                               │
                               ▼  one or more records
                  Case: ATT&CK mapping, analyst decisions, risk  ──►  case report
```

| Folder | Contents |
|---|---|
| `app/analyzers/` | Analyses, rules, ATT&CK mapping, risk calculation |
| `app/models/` | Data model shared by all modules |
| `app/core/` | Limits, safe file reading, process isolation, text cleaning |
| `app/integrations/` | API clients and ATT&CK data |
| `app/reporting/` | Report formats |
| `app/storage/` | SQLite cache and case files |
| `app/cli/` | Commands |

A good place to start reading or changing rules: [app/analyzers/email/rules.py](app/analyzers/email/rules.py)

## Development

```bash
pip install -e '.[dev]'
sh scripts/check.sh               # lint, formatting, type checks and tests
sh scripts/docker_check.sh        # builds and tries the Docker image
python -m scripts.make_examples  # regenerates the example reports
```

For a long fuzz run use `TTW_FUZZ_EXAMPLES=5000 pytest tests/unit/test_fuzz.py`; for known vulnerabilities use `pip install pip-audit && pip-audit -r requirements.lock --require-hashes --disable-pip`. Do not add real samples, reports or keys to the repository.

**Roadmap:** [docs/PLAN.md](docs/PLAN.md) · **Changes:** [CHANGELOG.md](CHANGELOG.md)

## License

[MIT](LICENSE). MITRE ATT&CK data: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ([full text](app/integrations/attack_license.txt))
