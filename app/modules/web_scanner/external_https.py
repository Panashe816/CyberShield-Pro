"""Bounded HTTPS header assessment for explicitly approved public domains."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

APPROVED_HOSTS_FILE = Path(__file__).with_name("approved_external_hosts.json")
TIMEOUT = 8
_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def approved_hosts():
    try:
        entries = json.loads(APPROVED_HOSTS_FILE.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError("External assessor allowlist is unavailable") from exc
    if not isinstance(entries, list) or any(
        not isinstance(h, str) or not _HOST.fullmatch(h) or len(h) > 253
        for h in entries
    ):
        raise ValueError("External assessor allowlist must contain exact lowercase DNS names")
    return frozenset(entries)


def validate_external_target(target):
    if not isinstance(target, str) or not target or len(target) > 500:
        raise ValueError("Invalid external URL")
    if not target.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in target):
        raise ValueError("External URL must not contain whitespace or control characters")
    if "\\" in target or "?" in target or "#" in target:
        raise ValueError("Only the approved HTTPS homepage can be assessed")
    try:
        parsed = urlsplit(target)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid external HTTPS URL") from exc
    if (parsed.scheme != "https" or not host or
            parsed.username is not None or parsed.password is not None or
            port not in (None, 443) or parsed.path not in ("", "/") or
            parsed.netloc.lower() not in (host, host + ":443") or
            not _HOST.fullmatch(host) or host not in approved_hosts()):
        raise ValueError("External assessment requires an explicitly approved HTTPS homepage on port 443")
    return "https://" + host + "/"


def is_approved_external_target(target):
    try:
        validate_external_target(target)
        return True
    except ValueError:
        return False


def _public_ip(value):
    ip = ipaddress.ip_address(value)
    if (not ip.is_global or ip.is_multicast or ip.is_reserved or
            ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_private):
        return False
    if ip.version == 6:
        # Do not connect using mapped or transition addresses.
        if ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.is_site_local:
            return False
        # Restrict to conventional global-unicast IPv6.
        if ip not in ipaddress.ip_network("2000::/3"):
            return False
    else:
        # Reject special-purpose blocks with classification differences across Python versions.
        if any(ip in ipaddress.ip_network(block) for block in (
            "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
            "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"
        )):
            return False
    return True


def _resolve_public(host):
    if host not in approved_hosts():
        raise ValueError("External host is no longer approved")
    records = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    if not records:
        raise ValueError("No address returned for approved domain")
    allowed = []
    for family, kind, proto, _, address in records:
        if family not in (socket.AF_INET, socket.AF_INET6) or not _public_ip(address[0]):
            raise ValueError("External domain must resolve only to public unicast addresses")
        if address[1] != 443 or (family == socket.AF_INET6 and address[3] != 0):
            raise ValueError("Unexpected DNS socket address")
        allowed.append((family, kind, proto, address))
    # Prefer IPv4 on local Windows networks; connect to just one pinned IP, no retries.
    return sorted(allowed, key=lambda r: r[0] != socket.AF_INET)[0]


def _head(host):
    family, kind, proto, address = _resolve_public(host)
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    with socket.socket(family, kind, proto) as raw:
        raw.settimeout(TIMEOUT)
        raw.connect(address)
        with context.wrap_socket(raw, server_hostname=host) as tls:
            info = {
                "certificate_verified": True,
                "certificate_expires": tls.getpeercert().get("notAfter"),
                "protocol": tls.version(),
                "cipher": (tls.cipher() or (None,))[0],
            }
            # One ordinary HEAD request. No proxy, cookies, credentials, redirects, or response body.
            request = ("HEAD / HTTP/1.1\r\nHost: " + host +
                       "\r\nUser-Agent: CyberShield-Pro/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
            tls.sendall(request.encode("ascii"))
            response = http.client.HTTPResponse(tls, method="HEAD")
            try:
                response.begin()
                return response.status, response.getheaders(), info
            finally:
                response.close()


def _report(target, status, headers, tls):
    values = {}
    for key, value in headers:
        values.setdefault(key.lower(), []).append(value)
    observations = []

    def finding(title, description, recommendation, severity="low"):
        observations.append({
            "title": title, "description": description + " Manual verification required.",
            "severity": severity, "component": target, "recommendation": recommendation,
        })

    inspected = ("strict-transport-security", "content-security-policy", "x-frame-options",
                 "x-content-type-options", "referrer-policy")
    hsts = ";".join(values.get("strict-transport-security", []))
    max_age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)", hsts, re.I)
    if 200 <= status < 400 and (not max_age or int(max_age.group(1)) == 0):
        finding("HSTS missing or disabled", "The sampled HTTPS response does not advertise a positive HSTS max-age.",
                "Review HTTPS readiness and configure Strict-Transport-Security appropriately.")
    if 200 <= status < 300:
        csp = ";".join(values.get("content-security-policy", []))
        if not csp:
            finding("Content Security Policy not observed", "No enforced CSP header was present on the sampled homepage.",
                    "Develop and test a site-specific Content-Security-Policy.")
        frame_options = [v.strip().lower() for v in values.get("x-frame-options", [])]
        if not re.search(r"(?:^|;)\s*frame-ancestors\s+[^;]+", csp, re.I) and not any(
            v in ("deny", "sameorigin") for v in frame_options
        ):
            finding("Framing protection not observed", "The sampled homepage does not advertise a recognized framing policy.",
                    "Review CSP frame-ancestors or X-Frame-Options.")
        if not any(v.strip().lower() == "nosniff" for v in values.get("x-content-type-options", [])):
            finding("Content type protection not observed", "The sampled response does not advertise nosniff.",
                    "Set X-Content-Type-Options: nosniff after checking response content types.")
        if not values.get("referrer-policy"):
            finding("Referrer policy not observed", "No explicit Referrer-Policy was observed; browser defaults may apply.",
                    "Review whether an explicit privacy-preserving Referrer-Policy is appropriate.")
    cookie_count = len(values.get("set-cookie", []))
    insecure = 0
    for cookie in values.get("set-cookie", []):
        attributes = {part.split("=", 1)[0].strip().lower() for part in cookie.split(";")[1:]}
        if "secure" not in attributes:
            insecure += 1
    if insecure:
        finding("Cookies without Secure attribute observed", f"{insecure} sampled Set-Cookie header(s) omit Secure.",
                "Review affected cookies and use Secure for cookies intended for HTTPS.")
    expires = tls.get("certificate_expires")
    if expires:
        remaining = (ssl.cert_time_to_seconds(expires) - time.time()) / 86400
        if 0 <= remaining < 14:
            finding("TLS certificate approaching expiration", "The verified server certificate expires in under 14 days.",
                    "Check automated certificate renewal.", "medium")
    note = "Homepage HEAD response only; no body, redirects, authentication, crawling, or exploit testing."
    if 300 <= status < 400:
        note += " Redirect not followed; page-specific checks skipped."
    elif not 200 <= status < 300:
        note += " Non-success response; page-specific checks skipped."
    return {
        "target": target, "scan_type": "http_headers", "status_code": status,
        "method": "HEAD", "tls": tls,
        "header_presence": {h: bool(values.get(h)) for h in inspected},
        "cookies_observed": cookie_count, "cookies_without_secure": insecure,
        "assessment_note": note, "security_observations": observations,
    }


def run_external_https_scan(target):
    target = validate_external_target(target)
    status, headers, tls = _head(urlsplit(target).hostname)
    return _report(target, status, headers, tls)
