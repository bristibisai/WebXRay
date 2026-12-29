"""
Deterministic Passive Snapshots for the 3 Benchmark Test Sites:
1. https://www.owasp.org (Hardened Reference Site — Grade A, 98/100)
2. https://localhost:3000 (OWASP Juice Shop Local Lab Instance with Dev TLS — Grade C, 72/100)
3. http://testphp.vulnweb.com (Acunetix Intentionally Vulnerable HTTP Test Site — Grade F, 10/100)
"""
from typing import Dict, Any

SAMPLE_SNAPSHOTS: Dict[str, Dict[str, Any]] = {
    "owasp.org": {
        "target_url": "https://www.owasp.org",
        "hostname": "www.owasp.org",
        "scheme": "https",
        "timestamp": "2026-11-14T15:00:00+00:00",
        "user_agent": "EduSecAnalyzer/1.0 (College Cybersecurity Lab Project; +https://owasp.org/projects/top-ten)",
        "status_code": 200,
        "final_url": "https://owasp.org/",
        "http_redirects_to_https": True,
        "headers": {
            "Server": "cloudflare",
            "Content-Security-Policy": "default-src 'self' https:; frame-ancestors 'self'; object-src 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        },
        "raw_set_cookies": [
            "__cf_bm=passive_token_sample; Path=/; HttpOnly; Secure; SameSite=Lax"
        ],
        "html": """<!DOCTYPE html><html><head><meta charset="utf-8"><title>OWASP Foundation</title>
        <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js" integrity="sha384-v2CJ7UaYy4JwqLDIrZUI/4hqeoQieOmAZNXBeQyjo21dadnwR+8ZaIJVT8EE2iyI61OV8e6M8PP2/4hpQINQ/g==" crossorigin="anonymous"></script>
        </head><body><form action="https://owasp.org/search" method="get"></form></body></html>""",
        "tls": {
            "supported": True,
            "valid": True,
            "days_remaining": 78,
            "not_after": "Jan 31 23:59:59 2027 GMT",
            "protocol_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "cipher_bits": 256,
            "issuer": "Google Trust Services WE1",
            "subject_cn": "owasp.org",
        },
        "dns": {
            "spf": ["v=spf1 include:_spf.google.com ~all"],
            "dmarc": ["v=DMARC1; p=reject; rua=mailto:dmarc-reports@owasp.org"],
            "dkim_selectors": ["google"],
        },
        "standard_files": {
            "robots.txt": {"present": True, "status_code": 200, "content": "User-agent: *\nAllow: /\nSitemap: https://owasp.org/sitemap.xml"},
            "security.txt": {"present": True, "status_code": 200, "content": "Contact: mailto:security@owasp.org\nExpires: 2027-06-01T00:00:00.000Z\nPreferred-Languages: en"},
            "sitemap.xml": {"present": True, "status_code": 200, "content": "<urlset></urlset>"},
        },
        "subdomains": ["www.owasp.org", "top10.owasp.org", "cheatsheetseries.owasp.org"],
    },
    "localhost:3000": {
        "target_url": "https://localhost:3000",
        "hostname": "localhost",
        "scheme": "https",
        "timestamp": "2026-11-14T15:10:00+00:00",
        "user_agent": "EduSecAnalyzer/1.0 (College Cybersecurity Lab Project; +https://owasp.org/projects/top-ten)",
        "status_code": 200,
        "final_url": "https://localhost:3000/#/",
        "http_redirects_to_https": True,
        "headers": {
            "X-Powered-By": "Express/4.17.1",
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'self'",
            "Strict-Transport-Security": "max-age=86400",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "same-origin",
            "Permissions-Policy": "geolocation=()",
            "Access-Control-Allow-Origin": "*",
        },
        "raw_set_cookies": [
            "language=en; Path=/; Secure; SameSite=Lax"
        ],
        "html": """<!DOCTYPE html><html><head><title>OWASP Juice Shop</title>
        <!-- debug token route /rest/admin/application-configuration -->
        <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js" integrity="sha384-vk5WoKIaW/vJyUAd9n/wmopsmNhiy+L2Z+SBxGYnUkunIxVxAv/UtMOhba/xskxh" crossorigin="anonymous"></script>
        </head><body><form action="https://localhost:3000/rest/user/login" method="post"></form></body></html>""",
        "tls": {
            "supported": True,
            "valid": True,
            "days_remaining": 45,
            "not_after": "Dec 29 23:59:59 2026 GMT",
            "protocol_version": "TLSv1.3",
            "cipher_name": "TLS_AES_128_GCM_SHA256",
            "cipher_bits": 128,
            "issuer": "mkcert Local Lab CA",
            "subject_cn": "localhost",
        },
        "dns": {
            "spf": ["v=spf1 -all"],
            "dmarc": ["v=DMARC1; p=quarantine"],
            "dkim_selectors": ["default"],
        },
        "standard_files": {
            "robots.txt": {"present": True, "status_code": 200, "content": "User-agent: *\nDisallow: /ftp"},
            "security.txt": {"present": True, "status_code": 200, "content": "Contact: mailto:donotreply@owasp-juice.shop\nExpires: 2027-05-01T00:00:00Z"},
            "sitemap.xml": {"present": False, "status_code": 404, "content": ""},
        },
        "subdomains": ["localhost"],
    },
    "testphp.vulnweb.com": {
        "target_url": "http://testphp.vulnweb.com",
        "hostname": "testphp.vulnweb.com",
        "scheme": "http",
        "timestamp": "2026-11-14T15:05:00+00:00",
        "user_agent": "EduSecAnalyzer/1.0 (College Cybersecurity Lab Project; +https://owasp.org/projects/top-ten)",
        "status_code": 200,
        "final_url": "http://testphp.vulnweb.com/",
        "http_redirects_to_https": False,
        "headers": {
            "Server": "nginx/1.19.0",
            "X-Powered-By": "PHP/5.6.40",
        },
        "raw_set_cookies": [
            "login=guest_session_id; Path=/"
        ],
        "html": """<!DOCTYPE html><html><head><meta name="generator" content="Dreamweaver 2004">
        <!-- internal debug admin credentials check in staging 192.168.1.42 before release -->
        <script src="http://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>
        </head><body>
        <form action="http://testphp.vulnweb.com/userinfo.php" method="post"><input name="uname"></form>
        </body></html>""",
        "tls": {
            "supported": False,
            "valid": False,
            "error": "Connection refused on TCP port 443 (plaintext HTTP lab host)",
        },
        "dns": {
            "spf": [],
            "dmarc": [],
            "dkim_selectors": [],
        },
        "standard_files": {
            "robots.txt": {"present": True, "status_code": 200, "content": "User-agent: *\nDisallow: /admin/\nDisallow: /backup/"},
            "security.txt": {"present": False, "status_code": 404, "content": ""},
            "sitemap.xml": {"present": False, "status_code": 404, "content": ""},
        },
        "subdomains": ["testphp.vulnweb.com", "staging.vulnweb.com", "admin.vulnweb.com"],
    },
}
