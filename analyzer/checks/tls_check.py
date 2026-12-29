"""
Check 4: TLS/SSL Certificate & Cipher Inspection
Checks certificate validity, expiry window, negotiated TLS version, and weak ciphers.
"""
from typing import Dict, Any, List
from .models import Finding

WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ANON")

def check_tls_ssl(snapshot: Dict[str, Any]) -> List[Finding]:
    tls = snapshot.get("tls") or {}
    findings: List[Finding] = []

    if not tls.get("supported"):
        findings.append(Finding(
            check_name="TLS/SSL",
            issue="TLS/SSL handshake unavailable or failed on port 443",
            severity="Critical",
            confidence="High",
            evidence=tls.get("error", "No TLS listener on port 443"),
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Enable TLS 1.2 and TLS 1.3 with a valid X.509 certificate trusted by public root CAs.",
            reference_url="https://www.ssllabs.com/projects/rating-guide/index.html"
        ))
        return findings

    days_remaining = int(tls.get("days_remaining", 0))
    if not tls.get("valid") or days_remaining < 0:
        findings.append(Finding(
            check_name="TLS/SSL",
            issue="TLS certificate is expired or invalid",
            severity="Critical",
            confidence="High",
            evidence=f"Certificate notAfter={tls.get('not_after')} ({days_remaining} days remaining)",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Renew the TLS certificate immediately and configure automated ACME renewal.",
            reference_url="https://www.ssllabs.com/ssltest/"
        ))
    elif days_remaining < 14:
        findings.append(Finding(
            check_name="TLS/SSL",
            issue=f"TLS certificate expires soon ({days_remaining} days remaining)",
            severity="Medium",
            confidence="High",
            evidence=f"notAfter={tls.get('not_after')}, Issuer={tls.get('issuer')}",
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Renew the certificate at least 30 days prior to expiration via automated renewal.",
            reference_url="https://www.ssllabs.com/ssltest/"
        ))
    else:
        findings.append(Finding(
            check_name="TLS/SSL",
            issue=f"Valid TLS certificate ({days_remaining} days remaining)",
            severity="Info",
            confidence="High",
            evidence=f"Subject={tls.get('subject_cn')}, Issuer={tls.get('issuer')}, Expires={tls.get('not_after')}",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Maintain automated certificate lifecycle renewal and monitor CT logs.",
            reference_url="https://www.ssllabs.com/ssltest/"
        ))

    proto = (tls.get("protocol_version") or "").upper()
    if proto in ("SSLv2", "SSLv3", "TLSV1", "TLSV1.0", "TLSV1.1"):
        findings.append(Finding(
            check_name="TLS/SSL",
            issue=f"Deprecated protocol version negotiated ({proto})",
            severity="High",
            confidence="High",
            evidence=f"Negotiated protocol: {proto}",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Disable SSLv3, TLS 1.0, and TLS 1.1; support only TLS 1.2 and TLS 1.3.",
            reference_url="https://www.ssllabs.com/projects/rating-guide/index.html"
        ))

    cipher_name = (tls.get("cipher_name") or "").upper()
    if any(tok in cipher_name for tok in WEAK_CIPHER_TOKENS):
        findings.append(Finding(
            check_name="TLS/SSL",
            issue=f"Weak TLS cipher suite negotiated ({cipher_name})",
            severity="High",
            confidence="High",
            evidence=f"Cipher={cipher_name} ({tls.get('cipher_bits', 0)} bits)",
            owasp_mapping="A02:2021 - Cryptographic Failures",
            recommended_fix="Restrict cipher suites to AEAD ciphers with Forward Secrecy (ECDHE-ECDSA/RSA-AES128/256-GCM-SHA256/384, CHACHA20-POLY1305).",
            reference_url="https://www.ssllabs.com/projects/rating-guide/index.html"
        ))

    return findings
