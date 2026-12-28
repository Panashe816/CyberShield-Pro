from app.modules.web_scanner.scope import validate_local_web_target
import ipaddress
import json
import socket
import time
from urllib.parse import urlparse, urlencode
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

from app.core.config import settings


def validate_zap_target(target: str) -> str:
    """Validate the authorized local web application target."""
    return validate_local_web_target(target)

def _zap_request(endpoint: str, params: dict | None = None) -> dict:
    base_url = settings.ZAP_API_URL.rstrip("/")
    api_key = settings.ZAP_API_KEY

    if not api_key:
        raise RuntimeError("ZAP_API_KEY is missing from environment configuration")

    query = urlencode(params or {})
    url = f"{base_url}/JSON/{endpoint}/"
    if query:
        url += f"?{query}"

    request = Request(
        url,
        headers={"X-ZAP-API-Key": api_key},
        method="GET"
    )

    try:
        with urlopen(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise RuntimeError(f"ZAP API returned HTTP {exc.code}")
    except URLError as exc:
        raise RuntimeError(f"Could not connect to ZAP API: {exc.reason}")
    except TimeoutError:
        raise RuntimeError("ZAP API request timed out")

    if isinstance(result, dict) and "code" in result and "message" in result:
        raise RuntimeError(f"ZAP API error: {result['message']}")

    return result


def _run_zap_scan_internal(target: str, timeout: int = 300) -> dict:
    """Run a spider and passive scan against a local authorised application."""
    target = validate_zap_target(target)
    parsed = urlparse(target)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    version = _zap_request("core/view/version").get("version")

    if not version:
        raise RuntimeError("ZAP did not return its version")

    _zap_request(
        "core/action/accessUrl",
        {"url": target, "followRedirects": "false"}
    )

    spider = _zap_request(
        "spider/action/scan",
        {
            "url": target,
            "maxChildren": "100",
            "recurse": "true"
        }
    )

    spider_id = spider.get("scan")
    if spider_id is None:
        raise RuntimeError("ZAP did not return a spider scan ID")

    started = time.monotonic()

    while True:
        status = _zap_request(
            "spider/view/status",
            {"scanId": spider_id}
        )

        if int(status.get("status", 0)) >= 100:
            break

        if time.monotonic() - started > timeout:
            raise RuntimeError("ZAP spider scan timed out")

        time.sleep(2)

    # Wait for the passive scanner to process discovered traffic.
    while True:
        pending = _zap_request("pscan/view/recordsToScan")
        remaining = int(pending.get("recordsToScan", 0))

        if remaining <= 0:
            break

        if time.monotonic() - started > timeout:
            raise RuntimeError("ZAP passive scan timed out")

        time.sleep(2)

    response = _zap_request(
        "core/view/alerts",
        {
            "baseurl": base_url,
            "start": "0",
            "count": "5000"
        }
    )

    alerts = response.get("alerts", [])
    observations = []
    seen = set()

    severity_map = {
        "High": "high",
        "Medium": "medium",
        "Low": "low",
        "Informational": "informational"
    }

    for alert in alerts:
        title = alert.get("alert", "Unclassified ZAP alert")
        url = alert.get("url", target)
        parameter = alert.get("param", "")
        plugin_id = alert.get("pluginId", "")

        fingerprint = (plugin_id, title, url, parameter)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)

        risk = alert.get("risk", alert.get("riskdesc", "Informational"))
        risk = str(risk).split(" (")[0].strip().title()
        severity = severity_map.get(risk, "informational")

        observations.append({
            "title": title,
            "severity": severity,
            "description": alert.get("description", ""),
            "recommendation": alert.get("solution", ""),
            "component": url,
            "parameter": parameter,
            "evidence": alert.get("evidence", ""),
            "reference": alert.get("reference", ""),
            "confidence": alert.get("confidence", ""),
            "plugin_id": plugin_id,
            "source": "OWASP ZAP",
            "confirmed_vulnerability": False
        })

    return {
        "target": target,
        "scanner": "OWASP ZAP",
        "zap_version": version,
        "scan_mode": "spider_and_passive",
        "status": "completed",
        "alerts_count": len(observations),
        "security_observations": observations
    }



def run_zap_scan(target: str, timeout: int = 300) -> dict:
    """Reject live execution until scanner isolation is verified."""
    validate_zap_target(target)

    raise RuntimeError(
        "Live ZAP assessments are temporarily disabled "
        "pending scanner isolation verification"
    )
