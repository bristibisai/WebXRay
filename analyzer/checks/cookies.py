"""
Check 2: Cookie Security Flags
Evaluates Set-Cookie headers for HttpOnly, Secure, and SameSite flags.
"""
from typing import Dict, Any, List
from .models import Finding

def check_cookie_flags(snapshot: Dict[str, Any]) -> List[Finding]:
    raw_cookies: List[str] = snapshot.get("raw_set_cookies") or []
    findings: List[Finding] = []

    if not raw_cookies:
        findings.append(Finding(
            check_name="Cookie Flags",
            issue="No cookies set on initial passive page load",
            severity="Info",
            confidence="High",
            evidence="0 Set-Cookie headers returned by the server.",
            owasp_mapping="A07:2021 - Identification and Authentication Failures",
            recommended_fix="Ensure any authenticated session cookies set later include Secure, HttpOnly, and SameSite=Lax/Strict.",
            reference_url="https://cheatsheetseries.owasp.org/IndexTopTen.html"
        ))
        return findings

    for cookie_str in raw_cookies:
        parts = [p.strip() for p in cookie_str.split(";")]
        cookie_name = parts[0].split("=")[0].strip() if parts else "unknown"
        attrs_lower = [p.lower() for p in parts[1:]]

        has_secure = any(a == "secure" for a in attrs_lower)
        has_httponly = any(a == "httponly" for a in attrs_lower)
        samesite_vals = [a.split("=", 1)[1].strip() for a in attrs_lower if a.startswith("samesite=")]

        if not has_secure:
            findings.append(Finding(
                check_name="Cookie Flags",
                issue=f"Cookie '{cookie_name}' missing Secure flag",
                severity="Medium",
                confidence="High",
                evidence=f"Set-Cookie: {cookie_str}",
                owasp_mapping="A02:2021 - Cryptographic Failures",
                recommended_fix=f"Append '; Secure' to Set-Cookie for '{cookie_name}' so it is never transmitted over plaintext HTTP.",
                reference_url="https://top10.owasp.org/2021/"
            ))

        if not has_httponly:
            findings.append(Finding(
                check_name="Cookie Flags",
                issue=f"Cookie '{cookie_name}' missing HttpOnly flag",
                severity="Medium",
                confidence="High",
                evidence=f"Set-Cookie: {cookie_str}",
                owasp_mapping="A07:2021 - Identification and Authentication Failures",
                recommended_fix=f"Append '; HttpOnly' to Set-Cookie for '{cookie_name}' to prevent client-side document.cookie access during XSS.",
                reference_url="https://top10.owasp.org/2021/"
            ))

        if not samesite_vals:
            findings.append(Finding(
                check_name="Cookie Flags",
                issue=f"Cookie '{cookie_name}' missing explicit SameSite attribute",
                severity="Low",
                confidence="High",
                evidence=f"Set-Cookie: {cookie_str}",
                owasp_mapping="A01:2021 - Broken Access Control",
                recommended_fix=f"Append '; SameSite=Lax' or '; SameSite=Strict' to '{cookie_name}' to mitigate Cross-Site Request Forgery (CSRF).",
                reference_url="https://top10.owasp.org/2021/"
            ))
        elif samesite_vals[0] == "none" and not has_secure:
            findings.append(Finding(
                check_name="Cookie Flags",
                issue=f"Cookie '{cookie_name}' uses SameSite=None without Secure flag",
                severity="High",
                confidence="High",
                evidence=f"Set-Cookie: {cookie_str}",
                owasp_mapping="A07:2021 - Identification and Authentication Failures",
                recommended_fix="Modern browsers reject or mishandle SameSite=None cookies without Secure. Add '; Secure' or switch to SameSite=Lax.",
                reference_url="https://top10.owasp.org/2021/"
            ))

    return findings
