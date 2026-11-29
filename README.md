# Data Loss Prevention (DLP) prototype

A rule-based DLP prototype that watches three channels where sensitive data can leave a network: **web downloads**, **email** and **network traffic (DNS tunneling)**. Detection relies on YARA rules, Suricata rules, regular expressions and thresholds (domain entropy, length, query counts). No machine learning model is used.

The test data is fake: the "credit card" numbers are standard test numbers (for example `4111 1111 1111 1111`).

## Architecture

| Module | What it does | Tools |
|---|---|---|
| `web/` | Intercepts HTTP(S) downloads through a proxy, scans files and blocks those that contain card numbers (403 page) | mitmproxy 4.0.4, YARA, PyPDF2 |
| `email/` | Scans emails and attachments before delivery, quarantines messages that contain card numbers or malware | Postfix, Amavis, ClamAV, YARA |
| `network/` | Detects possible DNS tunneling in captured traffic and writes JSON anomaly reports | Suricata 7, Scapy |

### Web module (`web/`)

- `intercept_fixed.py`, `intercept_files_only.py`: mitmproxy scripts. Downloaded files (`.txt`, `.pdf`, `.zip`, `.exe`…) are written to a temporary file and scanned with YARA (`rules.yar`). On a match, the response is replaced by a 403 "Download blocked" page. Search engines are excluded from interception.
- `pdf2.py`: extracts the text of downloaded PDFs (PyPDF2) and blocks those that contain a card number pattern.
- `pdf_detector.py`: logs every PDF that goes through the proxy.
- `script.py`: scans a local folder for files containing card numbers and encrypts them (Fernet).
- `test_generator.py`, `test_yara.py`: generate a test PDF and check the YARA rules directly.

### Email module (`email/`)

- Postfix sends every message to Amavis (`content_filter = smtp-amavis:[127.0.0.1]:10024`).
- Amavis runs two scanners (`config/amavis/50-user`): ClamAV for malware, and a custom YARA scanner (`yara_scan.sh`).
- `rules/custom.yar` detects Visa, MasterCard, American Express and Discover number formats, with optional spaces or dashes. A match makes Amavis block or quarantine the message.

### Network module (`network/`)

- `dlp.rules`: custom Suricata rules (large HTTP POST uploads, DNS queries to watch).
- `scripts/feature_extractor.py`: reads PCAP files (Scapy) and flags DNS queries that look like tunneling: domain longer than 100 characters, Shannon entropy above 3.5, or mostly base64-like characters.
- `scripts/anomaly_detector.py`: applies warning and critical thresholds (number of suspicious domains, DNS query count, packet volume) and writes a JSON report to `anomaly_reports/`.
- `scripts/pcap_processor.py`: watches Suricata's PCAP output and processes new files.
- `scripts/dns_tunneling_test_pcap.py`: generates a test capture with high-entropy domains.

Example report (`anomaly_reports/sample_report_1.json`): 50 DNS queries, all 50 flagged, reported as "CRITICAL: Potential DNS Tunneling".

## Repository notes

- `network/scripts/` holds the current network scripts. `network/feature_extractor.py` and `network/anomaly_detector.py` are earlier versions, kept for reference.
- `network/ml_models/` (three `.joblib` files) and `network/model_investigator.py` are not part of the detection pipeline: none of the detection scripts load these models, and the results described here come from rules and thresholds only.
- `email/yara-scan.sh` and `email/yara_scan.sh` are two versions of the Amavis YARA hook; `yara_scan.sh` is the one referenced in the Amavis configuration.

## Setup

Tested on Ubuntu 20.04 with Python 3.8. See `network/INSTALL.md` for versions.

```bash
sudo apt install suricata yara
pip3 install scapy mitmproxy==4.0.4 PyPDF2 cryptography reportlab

# Web: start the proxy, then install the mitmproxy certificate in the browser
mitmdump -s web/intercept_files_only.py

# Network: copy the rules and start Suricata
sudo cp network/dlp.rules /etc/suricata/rules/
sudo suricata -c network/suricata.yaml -i <interface>
python3 network/scripts/pcap_processor.py
python3 network/scripts/anomaly_detector.py
```

For email, copy `email/config/` into the Postfix, Amavis and ClamAV configuration folders and install `email/yara_scan.sh` as `/usr/local/bin/yara_scan.sh`.

## Limitations

- Prototype built in a lab VM: paths (`/root/dlp_project`, `~/rules.yar`, network interface `ens33`) are hard-coded and must be adapted.
- The web YARA rule only matches the test number `4111111111111111`. The email rule covers real card formats but does not check the Luhn checksum, so it can raise false alarms.
- Thresholds were set by hand and tested on generated captures, not on real traffic.
- HTTPS inspection requires installing the proxy certificate on each client.
