def analyse_scan_results(scan_results: dict) -> list[dict]:
    """
    Identify services that need security review.
    These are observations, not confirmed vulnerabilities.
    """
    observations = []

    rules = {
        135: {
            "title": "Windows RPC service detected",
            "severity": "low",
            "description": "Windows RPC is listening on this host.",
            "recommendation": "Check whether RPC must be accessible from other machines. Restrict access using Windows Firewall and trusted network rules."
        },
        445: {
            "title": "SMB file-sharing service detected",
            "severity": "medium",
            "description": "SMB is listening. Exposed SMB services can increase the attack surface.",
            "recommendation": "Restrict SMB access to trusted networks, apply security updates, check SMBv1 is disabled, and review SMB signing configuration."
        },
        5432: {
            "title": "PostgreSQL database service detected",
            "severity": "medium",
            "description": "A PostgreSQL service is listening on this host.",
            "recommendation": "Verify PostgreSQL listens only on required interfaces, restrict inbound connections, enforce strong authentication, and review database access permissions."
        },
        8000: {
            "title": "Development web server detected",
            "severity": "low",
            "description": "A service identified as Uvicorn is listening on port 8000.",
            "recommendation": "Avoid exposing development servers to untrusted networks. Use a properly configured production deployment and restrict access."
        }
    }

    for port in scan_results.get("open_ports", []):
        port_number = port.get("port")
        rule = rules.get(port_number)

        if rule:
            observations.append({
                "title": rule["title"],
                "severity": rule["severity"],
                "port": port_number,
                "protocol": port.get("protocol", "tcp"),
                "service": port.get("service"),
                "description": rule["description"],
                "recommendation": rule["recommendation"],
                "status": "requires_verification",
                "confirmed_vulnerability": False
            })
        else:
            observations.append({
                "title": f"Unclassified open port {port_number}",
                "severity": "informational",
                "port": port_number,
                "protocol": port.get("protocol", "tcp"),
                "service": port.get("service"),
                "description": "An open service was detected but no assessment rule is currently configured.",
                "recommendation": "Identify the service and determine whether it needs to be accessible.",
                "status": "requires_verification",
                "confirmed_vulnerability": False
            })

    return observations
