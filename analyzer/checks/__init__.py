from typing import Dict, Any, List
from .models import Finding
from .headers import check_security_headers
from .cookies import check_cookie_flags
from .https_check import check_https_hygiene
from .tls_check import check_tls_ssl
from .dns_email import check_dns_email
from .fingerprint import check_technology_fingerprinting
from .cve_lookup import check_cve_lookup
from .subdomains import check_subdomain_exposure
from .html_review import check_html_content
from .standard_files import check_standard_files
from .lab_active_mode import check_lab_active_headers

def run_all_checks(snapshot: Dict[str, Any], active_lab_mode: bool = False, enable_network_cve: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(check_security_headers(snapshot))
    findings.extend(check_cookie_flags(snapshot))
    findings.extend(check_https_hygiene(snapshot))
    findings.extend(check_tls_ssl(snapshot))
    findings.extend(check_dns_email(snapshot))
    fp_findings, detected_tech = check_technology_fingerprinting(snapshot)
    findings.extend(fp_findings)
    findings.extend(check_cve_lookup(detected_tech, enable_network=enable_network_cve))
    findings.extend(check_subdomain_exposure(snapshot))
    findings.extend(check_html_content(snapshot))
    findings.extend(check_standard_files(snapshot))
    findings.extend(check_lab_active_headers(snapshot, active_mode_requested=active_lab_mode))
    return findings
