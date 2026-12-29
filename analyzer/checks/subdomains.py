"""
Check 8: Subdomain Exposure via Certificate Transparency Logs (crt.sh)
"""
from typing import Dict, Any, List
from .models import Finding

SENSITIVE_SUBDOMAIN_PREFIXES = ("dev.", "staging.", "stage.", "test.", "uat.", "admin.", "internal.", "vpn.", "beta.", "old.")

def check_subdomain_exposure(snapshot: Dict[str, Any]) -> List[Finding]:
    subdomains: List[str] = snapshot.get("subdomains") or []
    findings: List[Finding] = []

    if not subdomains:
        findings.append(Finding(
            check_name="Subdomain Exposure",
            issue="No Certificate Transparency subdomains enumerated",
            severity="Info",
            confidence="Medium",
            evidence=f"0 public CT log entries returned for {snapshot.get('hostname')}.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Periodically audit crt.sh logs to detect unauthorized certificate issuance.",
            reference_url="https://www.crt.sh/"
        ))
        return findings

    sensitive_subs = [s for s in subdomains if s.startswith(SENSITIVE_SUBDOMAIN_PREFIXES)]
    if sensitive_subs:
        findings.append(Finding(
            check_name="Subdomain Exposure",
            issue=f"Non-production / administrative subdomain(s) visible in Certificate Transparency logs ({len(sensitive_subs)})",
            severity="Low",
            confidence="High",
            evidence=f"crt.sh entries: {', '.join(sensitive_subs[:6])}",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Ensure staging/dev/admin subdomains discovered in CT logs are restricted via VPN, Zero-Trust IAP, or private DNS rather than exposed to the public internet.",
            reference_url="https://www.crt.sh/"
        ))

    findings.append(Finding(
        check_name="Subdomain Exposure",
        issue=f"Public Certificate Transparency footprint ({len(subdomains)} hostname(s) in crt.sh)",
        severity="Info",
        confidence="High",
        evidence=f"Sample hostnames: {', '.join(subdomains[:8])}",
        owasp_mapping="A05:2021 - Security Misconfiguration",
        recommended_fix="Review all CT-logged subdomains against your asset inventory and decommission dangling DNS records to prevent subdomain takeover.",
        reference_url="https://www.crt.sh/"
    ))

    return findings
