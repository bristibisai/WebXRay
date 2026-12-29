"""
Check 5: DNS & Email Spoofing Protection (SPF, DKIM, DMARC)
"""
from typing import Dict, Any, List
from .models import Finding

def check_dns_email(snapshot: Dict[str, Any]) -> List[Finding]:
    dns_data = snapshot.get("dns") or {}
    spf_records: List[str] = dns_data.get("spf") or []
    dmarc_records: List[str] = dns_data.get("dmarc") or []
    dkim_selectors: List[str] = dns_data.get("dkim_selectors") or []
    findings: List[Finding] = []

    if not spf_records:
        findings.append(Finding(
            check_name="DNS/Email Security",
            issue="Missing SPF (Sender Policy Framework) TXT record",
            severity="Medium",
            confidence="High",
            evidence=f"No v=spf1 TXT record found on {snapshot.get('hostname')}.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Publish a DNS TXT record on the apex domain (e.g., 'v=spf1 include:_spf.google.com -all').",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))
    else:
        spf = spf_records[0]
        if "+all" in spf.lower():
            findings.append(Finding(
                check_name="DNS/Email Security",
                issue="SPF record uses permissive '+all' (allows any host to send mail)",
                severity="High",
                confidence="High",
                evidence=f"SPF TXT: {spf}",
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Replace '+all' with '-all' (hard fail) or '~all' (soft fail) in the SPF TXT record.",
                reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
            ))
        elif "~all" in spf.lower():
            findings.append(Finding(
                check_name="DNS/Email Security",
                issue="SPF record uses '~all' (SoftFail) rather than strict '-all'",
                severity="Low",
                confidence="High",
                evidence=f"SPF TXT: {spf}",
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Once all legitimate mail senders are verified, tighten SPF from '~all' to '-all' alongside DMARC reject.",
                reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
            ))

    if not dmarc_records:
        findings.append(Finding(
            check_name="DNS/Email Security",
            issue="Missing DMARC record at _dmarc.<domain>",
            severity="Medium",
            confidence="High",
            evidence=f"No v=DMARC1 TXT record found at _dmarc.{snapshot.get('hostname')}.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Publish a DMARC TXT record at _dmarc.<domain> (e.g., 'v=DMARC1; p=quarantine; rua=mailto:dmarc@domain.edu').",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))
    else:
        dmarc = dmarc_records[0]
        if "p=none" in dmarc.lower():
            findings.append(Finding(
                check_name="DNS/Email Security",
                issue="DMARC policy is set to monitoring-only (p=none)",
                severity="Low",
                confidence="High",
                evidence=f"DMARC TXT: {dmarc}",
                owasp_mapping="A05:2021 - Security Misconfiguration",
                recommended_fix="Transition DMARC policy from p=none to p=quarantine or p=reject after reviewing aggregate RUA reports.",
                reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
            ))

    if dkim_selectors:
        findings.append(Finding(
            check_name="DNS/Email Security",
            issue=f"Common DKIM selector(s) verified: {', '.join(dkim_selectors)}",
            severity="Info",
            confidence="High",
            evidence=f"Resolved TXT at {', '.join(s + '._domainkey' for s in dkim_selectors)}",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Rotate DKIM 2048-bit RSA or Ed25519 keys periodically.",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))
    else:
        findings.append(Finding(
            check_name="DNS/Email Security",
            issue="No common DKIM selector discovered via passive check",
            severity="Info",
            confidence="Low",
            evidence="Checked common selectors (default, google, selector1, selector2, k1); custom selectors cannot be enumerated without a sample email header.",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Verify DKIM signing by inspecting 'DKIM-Signature' in an outbound message from the domain.",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))

    return findings
