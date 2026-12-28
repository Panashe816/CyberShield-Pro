
import ipaddress
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET


def validate_target(target: str) -> str:
    """Validate a single IP address or hostname."""

    if not isinstance(target, str):
        raise ValueError("Target must be a string")

    target = target.strip()

    if not target or len(target) > 253:
        raise ValueError("Invalid target length")

    # Reject URLs, command-line arguments and network ranges.
    if any(char in target for char in ("/", "\\", " ", ";", "&", "|")):
        raise ValueError("Only a single IP address or hostname is allowed")

    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    hostname_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
        r"[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
    )

    if not re.fullmatch(hostname_pattern, target):
        raise ValueError("Invalid hostname or IP address")

    return target


def run_nmap_scan(target: str) -> dict:
    """Run a service-detection scan against one validated target."""

    target = validate_target(target)

    nmap_path = shutil.which("nmap") or r"C:\Program Files (x86)\Nmap\nmap.exe"

    if not nmap_path:
        raise RuntimeError(
            "Nmap was not found. Check that Nmap is installed and on PATH."
        )

    command = [
        nmap_path,
        "-sT",
        "-sV",
        "--top-ports",
        "1000",
        "-oX",
        "-",
        target,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Nmap scan timed out after 180 seconds")

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Nmap scan failed"
        )

    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError:
        raise RuntimeError("Could not parse Nmap XML output")

    host = root.find("host")

    if host is None:
        raise RuntimeError("Nmap did not return host information")

    address_element = host.find("address")
    address = (
        address_element.get("addr")
        if address_element is not None
        else target
    )

    ports = []

    ports_element = host.find("ports")

    if ports_element is not None:
        for port in ports_element.findall("port"):
            state_element = port.find("state")
            service_element = port.find("service")

            if state_element is None:
                continue

            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": state_element.get("state"),
                "service": (
                    service_element.get("name")
                    if service_element is not None
                    else "unknown"
                ),
                "product": (
                    service_element.get("product")
                    if service_element is not None
                    else None
                ),
                "version": (
                    service_element.get("version")
                    if service_element is not None
                    else None
                ),
            })

    return {
        "target": target,
        "address": address,
        "status": "completed",
        "open_ports": [
            port for port in ports if port["state"] == "open"
        ],
        "ports_scanned": len(ports),
    }
