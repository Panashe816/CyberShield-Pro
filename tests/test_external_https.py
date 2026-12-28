import json
import socket
import ssl
from unittest.mock import MagicMock

import pytest

from app.modules.web_scanner import external_https as ext


@pytest.fixture(autouse=True)
def scope(tmp_path, monkeypatch):
    config = tmp_path / "approved_external_hosts.json"
    config.write_text(json.dumps(["viralnewsalert.com"]), encoding="utf-8")
    monkeypatch.setattr(ext, "APPROVED_HOSTS_FILE", config)
    return config


@pytest.mark.parametrize("url", [
    "https://viralnewsalert.com", "https://VIRALNEWSALERT.COM/",
    "https://viralnewsalert.com:443/",
])
def test_approved_homepage(url):
    assert ext.validate_external_target(url) == "https://viralnewsalert.com/"


@pytest.mark.parametrize("url", [
    "http://viralnewsalert.com/", "https://other.example/",
    "https://viralnewsalert.com.evil.example/", "https://www.viralnewsalert.com/",
    "https://viralnewsalert.com@other.example/", "https://other.example@viralnewsalert.com/",
    "https://viralnewsalert.com:8443/", "https://viralnewsalert.com:443:/",
    "https://viralnewsalert.com/path", "https://viralnewsalert.com/?x",
    "https://viralnewsalert.com/#x", "https://viralnewsalert.com./",
    "https://viralnewsalert.com\\@other.example/", "https://127.0.0.1/",
    "https://[::1]/", "https://viralnewsalert.com/\n",
])
def test_reject_unapproved(url):
    assert not ext.is_approved_external_target(url)
    with pytest.raises(ValueError):
        ext.validate_external_target(url)


def test_missing_allowlist(scope):
    scope.unlink()
    assert not ext.is_approved_external_target("https://viralnewsalert.com/")


def test_wildcard_allowlist(scope):
    scope.write_text('["*.viralnewsalert.com"]', encoding="utf-8")
    assert not ext.is_approved_external_target("https://viralnewsalert.com/")


def record(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    addr = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", addr)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.10.10.10", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "0.0.0.0", "224.0.0.1", "192.0.0.8", "::1",
    "::ffff:127.0.0.1", "fe80::1", "fc00::1", "ff02::1", "2002:7f00:1::1",
])
def test_reject_mixed_dns(monkeypatch, ip):
    monkeypatch.setattr(ext.socket, "getaddrinfo", lambda *a: [record("8.8.8.8"), record(ip)])
    with pytest.raises(ValueError):
        ext._resolve_public("viralnewsalert.com")


def test_pin_one_address_and_never_follow_redirect(monkeypatch):
    monkeypatch.setattr(ext.socket, "getaddrinfo", lambda *a: [record("8.8.8.8")])
    raw, tls, context, response = MagicMock(), MagicMock(), MagicMock(), MagicMock()
    raw.__enter__.return_value = raw
    tls.__enter__.return_value = tls
    context.wrap_socket.return_value = tls
    tls.getpeercert.return_value = {}
    tls.version.return_value = "TLSv1.3"
    tls.cipher.return_value = ("test cipher",)
    response.status = 302
    response.getheaders.return_value = [("Location", "https://other.example/")]
    factory = MagicMock(return_value=raw)
    monkeypatch.setattr(ext.socket, "socket", factory)
    monkeypatch.setattr(ext.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(ext.http.client, "HTTPResponse", lambda *a, **k: response)
    result = ext.run_external_https_scan("https://viralnewsalert.com/")
    raw.connect.assert_called_once_with(("8.8.8.8", 443))
    context.wrap_socket.assert_called_once_with(raw, server_hostname="viralnewsalert.com")
    tls.sendall.assert_called_once()
    payload = tls.sendall.call_args.args[0]
    assert payload.startswith(b"HEAD / HTTP/1.1\r\nHost: viralnewsalert.com\r\n")
    assert result["status_code"] == 302
    assert "Redirect not followed" in result["assessment_note"]
    assert "other.example" not in json.dumps(result)
    factory.assert_called_once()
    response.close.assert_called_once()


def test_certificate_failure_not_bypassed(monkeypatch):
    monkeypatch.setattr(ext.socket, "getaddrinfo", lambda *a: [record("8.8.8.8")])
    raw, context = MagicMock(), MagicMock()
    raw.__enter__.return_value = raw
    context.wrap_socket.side_effect = ssl.SSLCertVerificationError("invalid cert")
    monkeypatch.setattr(ext.socket, "socket", lambda *a: raw)
    monkeypatch.setattr(ext.ssl, "create_default_context", lambda: context)
    with pytest.raises(ssl.SSLCertVerificationError):
        ext.run_external_https_scan("https://viralnewsalert.com/")


def test_findings_and_no_cookie_value_retention(monkeypatch):
    monkeypatch.setattr(ext, "_head", lambda host: (200, [
        ("Set-Cookie", "session=do-not-store-me; HttpOnly"),
        ("Set-Cookie", "other=also-secret; Secure"),
    ], {"certificate_verified": True}))
    output = ext.run_external_https_scan("https://viralnewsalert.com/")
    assert output["cookies_observed"] == 2
    assert output["cookies_without_secure"] == 1
    assert len(output["security_observations"]) == 6
    assert all({"title", "description", "severity", "component", "recommendation"} <= set(row)
               for row in output["security_observations"])
    assert "do-not-store-me" not in json.dumps(output)
    assert "also-secret" not in json.dumps(output)


def test_secure_headers(monkeypatch):
    monkeypatch.setattr(ext, "_head", lambda host: (200, [
        ("Strict-Transport-Security", "max-age=31536000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "strict-origin"),
    ], {"certificate_verified": True}))
    assert ext.run_external_https_scan("https://viralnewsalert.com/")["security_observations"] == []
