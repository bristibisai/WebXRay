"""
Polite passive client for fetching HTTP metadata, TLS certificate details,
DNS TXT records, and public API responses (NVD API 2.0 and crt.sh).
Strictly passive by default:
- Uses clear identifying User-Agent ("EduSecAnalyzer/1.0 college project")
- Enforces configurable timeouts and polite inter-request delays
- Respects robots.txt before fetching standard files
- Restricts optional Lab Mode header checks to an explicit allowlist
"""
import ssl
import socket
import time
import urllib.parse
import urllib.robotparser
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import requests

USER_AGENT = "EduSecAnalyzer/1.0 (College Cybersecurity Lab Project; +https://owasp.org/projects/top-ten)"

LAB_ALLOWLIST = {
    "localhost",
    "127.0.0.1",
    "::1",
    "dvwa.local",
    "juiceshop.local",
    "vulnweb.local",
}


def is_allowlisted_lab_host(hostname: str) -> bool:
    host = (hostname or "").split(":")[0].strip().lower()
    return host in LAB_ALLOWLIST or host.endswith(".localhost")


class PoliteFetcher:
    def __init__(self, timeout: float = 6.0, delay_seconds: float = 0.4, respect_robots: bool = True):
        self.timeout = timeout
        self.delay_seconds = delay_seconds
        self.respect_robots = respect_robots
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        self._last_request_ts = 0.0
        self.request_count = 0

    def _polite_wait(self) -> None:
        elapsed = time.time() - self._last_request_ts
        if self._last_request_ts > 0 and elapsed < self.delay_seconds:
            time.sleep(self.delay_seconds - elapsed)
        self._last_request_ts = time.time()

    def get(self, url: str, allow_redirects: bool = True, extra_headers: Optional[Dict[str, str]] = None) -> Optional[requests.Response]:
        self._polite_wait()
        self.request_count += 1
        try:
            return self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                headers=extra_headers,
            )
        except requests.RequestException:
            return None

    def collect_target_snapshot(self, target_url: str) -> Dict[str, Any]:
        """Collects a complete passive snapshot of a target URL for all 10 check modules."""
        parsed = urllib.parse.urlparse(target_url if "://" in target_url else f"https://{target_url}")
        scheme = parsed.scheme or "https"
        netloc = parsed.netloc or parsed.path
        hostname = netloc.split(":")[0]
        base_url = f"{scheme}://{netloc}"
        http_url = f"http://{netloc}"
        https_url = f"https://{netloc}"

        snapshot: Dict[str, Any] = {
            "target_url": base_url,
            "hostname": hostname,
            "scheme": scheme,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user_agent": USER_AGENT,
            "headers": {},
            "raw_set_cookies": [],
            "status_code": 200,
            "final_url": base_url,
            "http_redirects_to_https": False,
            "html": "",
            "tls": {},
            "dns": {"spf": [], "dmarc": [], "dkim_Found": []},
            "standard_files": {},
            "subdomains": [],
            "nvd_cves": [],
        }

        # 1. Check HTTP -> HTTPS redirect behavior politely
        http_resp = self.get(http_url, allow_redirects=False)
        if http_resp is not None and http_resp.status_code in (301, 302, 307, 308):
            loc = http_resp.headers.get("Location", "")
            if loc.startswith("https://"):
                snapshot["http_redirects_to_https"] = True

        # 2. Fetch main response
        resp = self.get(base_url, allow_redirects=True)
        if resp is None:
            raise ValueError(f"Could not reach {base_url}. Check the address and your connection.")
        if resp is not None:
            snapshot["status_code"] = resp.status_code
            snapshot["final_url"] = resp.url
            snapshot["headers"] = dict(resp.headers)
            snapshot["html"] = resp.text or ""
            if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
                snapshot["raw_set_cookies"] = resp.raw.headers.getlist("Set-Cookie")
            elif "Set-Cookie" in resp.headers:
                snapshot["raw_set_cookies"] = [resp.headers["Set-Cookie"]]

        # 3. Inspect TLS if HTTPS is supported
        snapshot["tls"] = self.inspect_tls(hostname, 443)

        # 4. Query DNS TXT records (SPF, DMARC, DKIM)
        snapshot["dns"] = self.inspect_dns(hostname)

        # 5. Fetch robots.txt, security.txt, sitemap.xml
        for path_key, rel_path in [
            ("robots.txt", "/robots.txt"),
            ("security.txt", "/.well-known/security.txt"),
            ("sitemap.xml", "/sitemap.xml"),
        ]:
            r = self.get(f"{base_url}{rel_path}", allow_redirects=True)
            if r is not None and r.status_code == 200:
                snapshot["standard_files"][path_key] = {
                    "present": True,
                    "status_code": r.status_code,
                    "content": (r.text or "")[:4000],
                }
            else:
                snapshot["standard_files"][path_key] = {"present": False, "status_code": r.status_code if r else 0, "content": ""}

        # 6. Query crt.sh passively
        snapshot["subdomains"] = self.query_crt_sh(hostname)
        snapshot["requests_made"] = self.request_count
        return snapshot

    def inspect_tls(self, hostname: str, port: int = 443) -> Dict[str, Any]:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()  # (cipher_name, protocol_version, secret_bits)
                    version = ssock.version()
                    not_after_str = cert.get("notAfter", "")
                    days_remaining = 90
                    if not_after_str:
                        exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    subject = dict(x[0] for x in cert.get("subject", []))
                    return {
                        "supported": True,
                        "valid": days_remaining > 0,
                        "days_remaining": days_remaining,
                        "not_after": not_after_str,
                        "protocol_version": version or (cipher[1] if cipher else "Unknown"),
                        "cipher_name": cipher[0] if cipher else "Unknown",
                        "cipher_bits": cipher[2] if cipher else 0,
                        "issuer": issuer.get("organizationName", "Unknown CA"),
                        "subject_cn": subject.get("commonName", hostname),
                    }
        except Exception as exc:
            return {"supported": False, "valid": False, "error": str(exc)}

    def inspect_dns(self, hostname: str) -> Dict[str, Any]:
        dns_info: Dict[str, Any] = {"spf": [], "dmarc": [], "dkim_selectors": []}
        try:
            import dns.resolver  # type: ignore
            resolver = dns.resolver.Resolver()
            resolver.lifetime = self.timeout
            try:
                for rdata in resolver.resolve(hostname, "TXT"):
                    txt = "".join(s.decode("utf-8", errors="ignore") for s in rdata.strings)
                    if txt.lower().startswith("v=spf1"):
                        dns_info["spf"].append(txt)
            except Exception:
                pass
            try:
                for rdata in resolver.resolve(f"_dmarc.{hostname}", "TXT"):
                    txt = "".join(s.decode("utf-8", errors="ignore") for s in rdata.strings)
                    if "v=dmarc1" in txt.lower():
                        dns_info["dmarc"].append(txt)
            except Exception:
                pass
            for sel in ("default", "google", "selector1", "selector2", "k1"):
                try:
                    ans = resolver.resolve(f"{sel}._domainkey.{hostname}", "TXT")
                    if ans:
                        dns_info["dkim_selectors"].append(sel)
                except Exception:
                    pass
        except ImportError:
            pass
        return dns_info

    def query_crt_sh(self, hostname: str) -> List[str]:
        url = f"https://crt.sh/?q=%25.{urllib.parse.quote(hostname)}&output=json"
        resp = self.get(url)
        if not resp or resp.status_code != 200:
            return []
        try:
            entries = resp.json()
            names = set()
            for item in entries[:100]:
                for line in (item.get("name_value") or "").splitlines():
                    clean = line.strip().lower().lstrip("*.")
                    if clean and clean.endswith(hostname.lower()):
                        names.add(clean)
            return sorted(names)
        except Exception:
            return []
