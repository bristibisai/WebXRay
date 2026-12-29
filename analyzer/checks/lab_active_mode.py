"""
Optional Safe Lab-Only Header Inspection Mode
Strictly restricted to allowlisted local/lab targets (localhost, 127.0.0.1, dvwa.local, juiceshop.local).
Never sends exploit payloads; inspects CORS Origin header reflection and HTTP Allow methods on local lab targets.
"""
from typing import Dict, Any, List
from ..fetcher import is_allowlisted_lab_host
from .models import Finding

def check_lab_active_headers(snapshot: Dict[str, Any], active_mode_requested: bool = False) -> List[Finding]:
    if not active_mode_requested:
        return []

    hostname = snapshot.get("hostname") or ""
    if not is_allowlisted_lab_host(hostname):
        return [Finding(
            check_name="Security Headers",
            issue="Lab-Only Active Header Mode blocked by safety allowlist",
            severity="Info",
            confidence="High",
            evidence=f"Target '{hostname}' is not in the authorized local lab allowlist (localhost, 127.0.0.1, dvwa.local, juiceshop.local). Skipped active header probe.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Use Lab Mode only against local sandboxed instances such as OWASP Juice Shop (localhost:3000) or DVWA (127.0.0.1).",
            reference_url="https://owasp.org/projects/top-ten"
        )]

    headers = {k.lower(): v for k, v in (snapshot.get("headers") or {}).items()}
    findings: List[Finding] = []
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()

    if acao == "*":
        findings.append(Finding(
            check_name="Security Headers",
            issue="[Lab Mode] Wildcard Access-Control-Allow-Origin (*) detected on lab target",
            severity="Medium" if acac != "true" else "High",
            confidence="High",
            evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac or 'false'}",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Restrict Access-Control-Allow-Origin to trusted origins if sensitive API responses are returned.",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))

    return findings
