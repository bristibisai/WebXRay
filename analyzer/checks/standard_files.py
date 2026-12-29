"""
Check 10: Standard Metadata & Policy Files
Evaluates /robots.txt, /.well-known/security.txt (RFC 9116), and /sitemap.xml.
"""
import re
from typing import Dict, Any, List
from .models import Finding

SENSITIVE_ROBOTS_PATHS = ("/admin", "/backup", "/db", "/config", "/private", "/staging", "/phpmyadmin", "/wp-admin", "/.git", "/.env")

def check_standard_files(snapshot: Dict[str, Any]) -> List[Finding]:
    std = snapshot.get("standard_files") or {}
    findings: List[Finding] = []

    robots = std.get("robots.txt") or {}
    if robots.get("present"):
        content = robots.get("content") or ""
        disallowed_sensitive = []
        for line in content.splitlines():
            line_clean = line.strip()
            if line_clean.lower().startswith("disallow:"):
                path_val = line_clean.split(":", 1)[1].strip()
                if any(tok in path_val.lower() for tok in SENSITIVE_ROBOTS_PATHS):
                    disallowed_sensitive.append(path_val)
        if disallowed_sensitive:
            findings.append(Finding(
                check_name="Standard Files",
                issue="robots.txt discloses sensitive administrative or backup paths",
                severity="Low",
                confidence="High",
                evidence=f"Disallow directives: {', '.join(disallowed_sensitive[:5])}",
                owasp_mapping="A01:2021 - Broken Access Control",
                recommended_fix="Do not rely on robots.txt to hide sensitive directories; enforce proper authentication and access control on administrative routes.",
                reference_url="https://top10.owasp.org/2021/"
            ))
        else:
            findings.append(Finding(
                check_name="Standard Files",
                issue="robots.txt present without sensitive path disclosure",
                severity="Info",
                confidence="High",
                evidence="HTTP 200 on /robots.txt",
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Keep robots.txt limited to public crawler indexing directives.",
                reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
            ))

    sectxt = std.get("security.txt") or {}
    if not sectxt.get("present"):
        findings.append(Finding(
            check_name="Standard Files",
            issue="Missing /.well-known/security.txt vulnerability disclosure policy (RFC 9116)",
            severity="Low",
            confidence="High",
            evidence="HTTP 404/missing at /.well-known/security.txt",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Publish a UTF-8 /.well-known/security.txt file over HTTPS containing mandatory 'Contact:' and 'Expires:' fields per RFC 9116.",
            reference_url="https://www.rfc-editor.org/info/rfc9116/"
        ))
    else:
        content = sectxt.get("content") or ""
        has_contact = bool(re.search(r"^Contact\s*:", content, re.I | re.M))
        has_expires = bool(re.search(r"^Expires\s*:", content, re.I | re.M))
        if not (has_contact and has_expires):
            findings.append(Finding(
                check_name="Standard Files",
                issue="security.txt is missing mandatory RFC 9116 'Contact:' or 'Expires:' field",
                severity="Low",
                confidence="High",
                evidence=f"Contact present={has_contact}, Expires present={has_expires}",
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Ensure /.well-known/security.txt includes both 'Contact:' and an ISO-8601 'Expires:' timestamp less than 1 year in the future.",
                reference_url="https://www.rfc-editor.org/info/rfc9116/"
            ))
        else:
            findings.append(Finding(
                check_name="Standard Files",
                issue="RFC 9116 compliant /.well-known/security.txt present",
                severity="Info",
                confidence="High",
                evidence="Verified Contact and Expires fields in /.well-known/security.txt",
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Rotate the Expires field prior to expiration and consider OpenPGP cleartext signing.",
                reference_url="https://securitytxt.org/"
            ))

    sitemap = std.get("sitemap.xml") or {}
    findings.append(Finding(
        check_name="Standard Files",
        issue="sitemap.xml availability check",
        severity="Info",
        confidence="High",
        evidence=f"sitemap.xml present={bool(sitemap.get('present'))}",
        owasp_mapping="A05:2021 - Security Misconfiguration",
        recommended_fix="Ensure sitemap.xml lists only intended public pages and excludes staging or internal endpoints.",
        reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
    ))

    return findings
