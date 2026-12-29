# 🔍 WebXRay: Website Vulnerability Scanner

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%3A2021-blue)
![License](https://img.shields.io/badge/License-MIT-green)

A passive website security checker with a web dashboard and command-line interface. It scores a site from 0 to 100,
grades it A to F and maps each finding to the OWASP Top 10:2021 with a suggested fix.

![Scan result](docs/screenshots/scan_result.png)

*A real scan of a deliberately weak demo page running locally.*

## What it checks
Security headers · cookie flags · HTTPS use · TLS certificate · SPF, DKIM and DMARC · software version disclosure ·
known CVEs · certificate transparency subdomains · HTML comments and script integrity · robots.txt, security.txt and sitemap

## OWASP mapping
![OWASP mapping](docs/screenshots/owasp_mapping.png)

## How it works
```mermaid
flowchart LR
  A[URL] --> B[Fetcher collects one snapshot]
  B --> C[10 check modules]
  C --> D[Weighted score and grade]
  D --> E[Dashboard, HTML and JSON reports]
```

**Scoring:** starts at 100. Critical −20, High −10, Medium −5, Low −2, with a cap for each category.

## Results
- 7/7 unit tests pass
- Scan of the local weak demo page: **0/100 (F)**, with 2 Critical, 3 High, 8 Medium, 9 Low and 3 Info findings

## Getting started
```bash
git clone https://github.com/bristibisai/WebXRay.git
cd WebXRay
pip install -r requirements.txt
python -m analyzer.main --serve --port 5000
```
Open http://127.0.0.1:5000. From the command line:
```bash
python -m analyzer.main --url https://example.com --output-html report.html
python -m unittest discover -s tests -v
```

## Sample data
The three sample buttons, `--preset` and the files in `sample_reports/` use **hand-written example data**, not live scans.

## Limitations
- CVE matching uses a small built-in list of product versions, not a live NVD search
- TLS is checked on port 443 only
- robots.txt is read and reported, but not used to restrict requests
- Only the home page and three standard files are inspected
- A good score does not prove that a site is secure

## Responsible use
Scan only websites you own or have permission to test.

## Team
Bristi Bisai (built as part of a three-member team)
Computer and Cyber Security Fundamentals Lab, Jaypee Institute of Information Technology, Noida

## License
[MIT](LICENSE)
