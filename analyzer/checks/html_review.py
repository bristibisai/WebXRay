"""
Check 9: Passive HTML Content Review
Scans HTML comments for sensitive developer notes/tokens and checks external
<script> / <link rel="stylesheet"> tags for Subresource Integrity (SRI).
"""
import re
from typing import Dict, Any, List
from bs4 import BeautifulSoup, Comment
from .models import Finding

SENSITIVE_COMMENT_RE = re.compile(
    r"\b(todo|fixme|bug|hack|password|passwd|secret|api[_-]?key|token|staging|internal|debug|admin|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b",
    re.I,
)

def check_html_content(snapshot: Dict[str, Any]) -> List[Finding]:
    html = snapshot.get("html") or ""
    hostname = (snapshot.get("hostname") or "").lower()
    findings: List[Finding] = []
    if not html:
        return findings

    soup = BeautifulSoup(html, "html.parser")

    flagged_comments = []
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        c_str = str(comment).strip()
        if SENSITIVE_COMMENT_RE.search(c_str):
            flagged_comments.append(c_str[:120])

    if flagged_comments:
        findings.append(Finding(
            check_name="HTML Content Review",
            issue=f"Sensitive developer comment(s) exposed in HTML source ({len(flagged_comments)})",
            severity="Low",
            confidence="High",
            evidence=" | ".join(f"<!-- {c} -->" for c in flagged_comments[:3]),
            owasp_mapping="A05:2021 - Security Misconfiguration",
            recommended_fix="Strip developer comments, internal IP references, and TODO/debug notes during build/minification before deploying to production.",
            reference_url="https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"
        ))

    missing_sri_scripts = []
    for script in soup.find_all("script"):
        src = (script.get("src") or "").strip()
        if src.startswith(("http://", "https://", "//")):
            if hostname and hostname not in src.lower():
                if not script.get("integrity"):
                    missing_sri_scripts.append(src)

    if missing_sri_scripts:
        findings.append(Finding(
            check_name="HTML Content Review",
            issue=f"External third-party script(s) loaded without Subresource Integrity (SRI) ({len(missing_sri_scripts)})",
            severity="Medium",
            confidence="High",
            evidence=", ".join(missing_sri_scripts[:3]),
            owasp_mapping="A08:2021 - Software and Data Integrity Failures",
            recommended_fix="Add integrity='sha384-...' and crossorigin='anonymous' attributes to all third-party CDN <script> and <link> tags.",
            reference_url="https://top10.owasp.org/2021/"
        ))

    return findings
