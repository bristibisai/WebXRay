"""
Check 3: HTTPS & Transport Hygiene
Evaluates HTTP-to-HTTPS redirect behavior, mixed content references,
and forms posting over plaintext HTTP.
"""
from typing import Dict, Any, List
from bs4 import BeautifulSoup
from .models import Finding

def check_https_hygiene(snapshot: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    final_url = snapshot.get("final_url") or snapshot.get("target_url", "")
    redirects_to_https = bool(snapshot.get("http_redirects_to_https"))
    html = snapshot.get("html") or ""

    if final_url.startswith("http://"):
        findings.append(Finding(
            check_name="HTTPS & Transport",
            issue="Site serves primary content over unencrypted HTTP",
            severity="Critical",
            confidence="High",
            evidence=f"Final URL after navigation remained {final_url}",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Provision a valid TLS certificate (e.g., Let's Encrypt) and enforce HTTPS across all endpoints.",
            reference_url="https://top10.owasp.org/2021/"
        ))
    elif not redirects_to_https:
        findings.append(Finding(
            check_name="HTTPS & Transport",
            issue="Port 80 (HTTP) does not issue an immediate 301/308 redirect to HTTPS",
            severity="Medium",
            confidence="Medium",
            evidence=f"HTTP probe to http://{snapshot.get('hostname')} did not return a direct 301/302/307/308 redirect to https://.",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Configure the web server or load balancer to redirect all port 80 HTTP requests to HTTPS with HTTP 301 Moved Permanently.",
            reference_url="https://cheatsheetseries.owasp.org/IndexTopTen.html"
        ))

    if html:
        soup = BeautifulSoup(html, "html.parser")
        mixed_assets = []
        for tag, attr in [("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src")]:
            for el in soup.find_all(tag):
                val = (el.get(attr) or "").strip()
                if val.startswith("http://"):
                    if tag == "link" and "stylesheet" not in [r.lower() for r in (el.get("rel") or [])]:
                        continue
                    mixed_assets.append(f"<{tag} {attr}='{val}'>")

        if mixed_assets and final_url.startswith("https://"):
            findings.append(Finding(
                check_name="HTTPS & Transport",
                issue=f"Mixed content detected ({len(mixed_assets)} plaintext http:// subresource(s) on HTTPS page)",
                severity="High",
                confidence="High",
                evidence=", ".join(mixed_assets[:3]),
                owasp_mapping="A02:2021 - Cryptographic Failures",
                recommended_fix="Load all scripts, stylesheets, iframes, and images over https:// and add Content-Security-Policy: upgrade-insecure-requests.",
                reference_url="https://top10.owasp.org/2021/"
            ))

        insecure_forms = []
        for form in soup.find_all("form"):
            action = (form.get("action") or "").strip()
            if action.startswith("http://") or (final_url.startswith("http://") and not action.startswith("https://")):
                insecure_forms.append(f"<form action='{action or '(self over HTTP)'}'>")

        if insecure_forms:
            findings.append(Finding(
                check_name="HTTPS & Transport",
                issue="HTML form submits user data over unencrypted HTTP",
                severity="High",
                confidence="High",
                evidence=", ".join(insecure_forms[:3]),
                owasp_mapping="A02:2021 - Cryptographic Failures",
                recommended_fix="Ensure every <form action='...'> targets an explicit https:// endpoint.",
                reference_url="https://top10.owasp.org/2021/"
            ))

    return findings
