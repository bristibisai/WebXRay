"""
Check 1: HTTP Security Headers
Evaluates CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
Referrer-Policy, and Permissions-Policy.
"""
from typing import Dict, Any, List
from .models import Finding

def check_security_headers(snapshot: Dict[str, Any]) -> List[Finding]:
    headers = {k.lower(): v for k, v in (snapshot.get("headers") or {}).items()}
    findings: List[Finding] = []

    # 1. Content-Security-Policy (CSP)
    csp = headers.get("content-security-policy")
    if not csp:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Missing Content-Security-Policy (CSP) header",
            severity="High",
            confidence="High",
            evidence="HTTP response did not include a Content-Security-Policy header.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Add a strict Content-Security-Policy header (e.g., Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self').",
            reference_url="https://cheatsheetseries.owasp.org/IndexTopTen.html"
        ))
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Content-Security-Policy permits unsafe-inline or unsafe-eval",
            severity="Medium",
            confidence="High",
            evidence=f"Content-Security-Policy: {csp}",
            owasp_mapping="A03:2021 - Injection",
            recommended_fix="Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or SHA-256/SHA-384 script hashes.",
            reference_url="https://top10.owasp.org/2021/A03_2021-Injection/"
        ))
    else:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Strong Content-Security-Policy (CSP) detected",
            severity="Info",
            confidence="High",
            evidence=f"Content-Security-Policy: {csp}",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Continue monitoring CSP violation reports via report-to / report-uri.",
            reference_url="https://securityheaders.com/"
        ))

    # 2. Strict-Transport-Security (HSTS)
    hsts = headers.get("strict-transport-security")
    if not hsts:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Missing Strict-Transport-Security (HSTS) header",
            severity="High",
            confidence="High",
            evidence="HTTP response omitted Strict-Transport-Security.",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Return Strict-Transport-Security: max-age=31536000; includeSubDomains; preload over HTTPS responses.",
            reference_url="https://securityheaders.com/"
        ))
    elif "max-age=" in hsts.lower():
        try:
            max_age_part = [p for p in hsts.lower().split(";") if "max-age=" in p][0]
            max_age = int(max_age_part.split("=")[1].strip())
            if max_age < 15768000:
                findings.append(Finding(
                    check_name="Security Headers",
                    issue="HSTS max-age is shorter than 6 months (15,768,000 seconds)",
                    severity="Low",
                    confidence="High",
                    evidence=f"Strict-Transport-Security: {hsts}",
                    owasp_mapping="A05:2021 - Security Misconfiguration",
                    recommended_fix="Increase HSTS max-age to at least 31536000 seconds (1 year) and add includeSubDomains.",
                    reference_url="https://securityheaders.com/"
                ))
        except Exception:
            pass

    # 3. X-Frame-Options
    xfo = headers.get("x-frame-options")
    has_frame_ancestors = csp and "frame-ancestors" in csp.lower()
    if not xfo and not has_frame_ancestors:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Missing anti-clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
            severity="Medium",
            confidence="High",
            evidence="Neither X-Frame-Options nor CSP frame-ancestors directive was found.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Set X-Frame-Options: DENY (or SAMEORIGIN) and include frame-ancestors 'none' or 'self' in CSP.",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))

    # 4. X-Content-Type-Options
    xcto = headers.get("x-content-type-options", "")
    if xcto.lower().strip() != "nosniff":
        findings.append(Finding(
            check_name="Security Headers",
            issue="Missing X-Content-Type-Options: nosniff header",
            severity="Low",
            confidence="High",
            evidence=f"X-Content-Type-Options: {xcto or '<missing>'}",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Add X-Content-Type-Options: nosniff to prevent MIME-sniffing attacks.",
            reference_url="https://securityheaders.com/"
        ))

    # 5. Referrer-Policy
    ref_pol = headers.get("referrer-policy")
    if not ref_pol:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Missing Referrer-Policy header",
            severity="Low",
            confidence="High",
            evidence="Referrer-Policy header not present in response.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            reference_url="https://securityheaders.com/"
        ))
    elif ref_pol.lower().strip() in ("unsafe-url", "origin-when-cross-origin"):
        findings.append(Finding(
            check_name="Security Headers",
            issue="Permissive Referrer-Policy may leak sensitive URL parameters cross-origin",
            severity="Low",
            confidence="High",
            evidence=f"Referrer-Policy: {ref_pol}",
            owasp_mapping="A04:2021 - Insecure Design",
            recommended_fix="Change Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
            reference_url="https://securityheaders.com/"
        ))

    # 6. Permissions-Policy
    perm_pol = headers.get("permissions-policy")
    if not perm_pol:
        findings.append(Finding(
            check_name="Security Headers",
            issue="Missing Permissions-Policy header",
            severity="Low",
            confidence="High",
            evidence="Permissions-Policy header not present in response.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Set Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=() to restrict powerful browser APIs.",
            reference_url="https://securityheaders.com/"
        ))

    return findings
