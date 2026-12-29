from dataclasses import dataclass, asdict
from typing import Dict, Any, List, Optional

OWASP_LINKS = {
    "A01:2021 - Broken Access Control": "https://top10.owasp.org/2021/",
    "A02:2021 - Cryptographic Failures": "https://top10.owasp.org/2021/",
    "A03:2021 - Injection": "https://top10.owasp.org/2021/A03_2021-Injection/",
    "A04:2021 - Insecure Design": "https://top10.owasp.org/2021/A04_2021-Insecure_Design/",
    "A05:2021 - Security Misconfiguration": "https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/",
    "A06:2021 - Vulnerable and Outdated Components": "https://top10.owasp.org/2021/",
    "A07:2021 - Identification and Authentication Failures": "https://top10.owasp.org/2021/",
    "A08:2021 - Software and Data Integrity Failures": "https://top10.owasp.org/2021/",
    "A09:2021 - Security Logging and Monitoring Failures": "https://top10.owasp.org/2021/",
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

@dataclass
class Finding:
    check_name: str
    issue: str
    severity: str       # Critical, High, Medium, Low, Info
    confidence: str     # High, Medium, Low
    evidence: str
    owasp_mapping: str
    recommended_fix: str
    reference_url: str = "https://cheatsheetseries.owasp.org/IndexTopTen.html"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["owasp_url"] = OWASP_LINKS.get(self.owasp_mapping, "https://top10.owasp.org/2021/")
        return data
