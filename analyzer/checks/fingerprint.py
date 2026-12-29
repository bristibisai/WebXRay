"""
Check 6: Passive Technology Fingerprinting
Extracts server, CMS, framework, and JS library versions from HTTP headers,
<meta name="generator"> tags, and script/link URLs.
"""
import re
from typing import Dict, Any, List, Tuple
from bs4 import BeautifulSoup
from .models import Finding

VERSION_PATTERNS = [
    ("jquery", re.compile(r"jquery[.-](\d+\.\d+\.\d+)", re.I)),
    ("bootstrap", re.compile(r"bootstrap(?:[.-]|@)(\d+\.\d+\.\d+)", re.I)),
    ("angular", re.compile(r"angular(?:[.-]|@)(\d+\.\d+\.\d+)", re.I)),
    ("vue", re.compile(r"vue(?:[.-]|@)(\d+\.\d+\.\d+)", re.I)),
    ("react", re.compile(r"react(?:[.-]|@)(\d+\.\d+\.\d+)", re.I)),
]

SERVER_BANNER_RE = re.compile(r"([a-zA-Z0-9_-]+)/(\d+\.\d+(?:\.\d+)?)")

def extract_technologies(snapshot: Dict[str, Any]) -> List[Dict[str, str]]:
    headers = {k.lower(): v for k, v in (snapshot.get("headers") or {}).items()}
    html = snapshot.get("html") or ""
    detected: List[Dict[str, str]] = []

    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        val = headers.get(hdr)
        if val:
            matches = SERVER_BANNER_RE.findall(val)
            if matches:
                for prod, ver in matches:
                    detected.append({"product": prod.lower(), "version": ver, "source": f"Header {hdr}: {val}", "confidence": "Medium"})
            else:
                detected.append({"product": val.strip().lower(), "version": "", "source": f"Header {hdr}: {val}", "confidence": "Low"})

    if html:
        soup = BeautifulSoup(html, "html.parser")
        for meta in soup.find_all("meta"):
            if (meta.get("name") or "").lower() == "generator" and meta.get("content"):
                content = meta["content"].strip()
                m = re.search(r"([a-zA-Z0-9_.-]+)\s+(\d+(?:\.\d+)*)", content)
                if m:
                    detected.append({"product": m.group(1).lower(), "version": m.group(2), "source": f"<meta name='generator' content='{content}'>", "confidence": "High"})
                else:
                    detected.append({"product": content.lower(), "version": "", "source": f"<meta name='generator' content='{content}'>", "confidence": "Medium"})

        for tag, attr in [("script", "src"), ("link", "href")]:
            for el in soup.find_all(tag):
                src = el.get(attr) or ""
                for prod_name, regex in VERSION_PATTERNS:
                    m = regex.search(src)
                    if m:
                        detected.append({
                            "product": prod_name,
                            "version": m.group(1),
                            "source": f"<{tag} {attr}='{src}'>",
                            "confidence": "High"
                        })

    return detected

def check_technology_fingerprinting(snapshot: Dict[str, Any]) -> Tuple[List[Finding], List[Dict[str, str]]]:
    detected = extract_technologies(snapshot)
    findings: List[Finding] = []

    for item in detected:
        prod = item["product"]
        ver = item["version"]
        src = item["source"]
        if ver:
            findings.append(Finding(
                check_name="Technology Fingerprinting",
                issue=f"Disclosed software version: {prod} {ver}",
                severity="Low",
                confidence=item["confidence"],
                evidence=src,
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix=f"Suppress verbose version banners (e.g., server_tokens off in nginx, ServerTokens Prod in Apache, expose_php = Off in PHP) and keep {prod} updated.",
                reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
            ))
        else:
            findings.append(Finding(
                check_name="Technology Fingerprinting",
                issue=f"Technology banner identified: {prod}",
                severity="Info",
                confidence=item["confidence"],
                evidence=src,
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Minimize unnecessary technology disclosure headers where practical.",
                reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
            ))

    return findings, detected
