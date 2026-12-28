from app.modules.incident_management.classifier import (
    INCIDENT_CATEGORIES,
)


PLAYBOOKS = {
    "phishing": [
        "Preserve the suspicious message and headers securely.",
        "Review sender identity and authentication results.",
        "Identify potentially affected users.",
        "Quarantine confirmed malicious messages.",
        "Review affected account activity.",
        "Reset compromised credentials when authorized.",
        "Document findings and notify affected users.",
    ],

    "malware": [
        "Identify affected systems.",
        "Preserve relevant security evidence.",
        "Isolate affected systems when authorized.",
        "Review endpoint security alerts.",
        "Remove confirmed malicious software.",
        "Restore systems from trusted sources.",
        "Verify recovery and document findings.",
    ],

    "network_intrusion": [
        "Review network intrusion alerts.",
        "Identify affected network assets.",
        "Preserve relevant network logs.",
        "Investigate suspicious connections.",
        "Apply authorized containment measures.",
        "Verify that suspicious activity has stopped.",
        "Document investigation results.",
    ],

    "data_breach": [
        "Identify potentially affected information.",
        "Preserve relevant audit logs.",
        "Determine the scope of unauthorized access.",
        "Contain unauthorized disclosure.",
        "Notify authorized security and legal personnel.",
        "Assess applicable reporting obligations.",
        "Document recovery and corrective actions.",
    ],

    "unauthorized_access": [
        "Identify affected accounts.",
        "Review authentication and access logs.",
        "Revoke suspicious sessions when authorized.",
        "Rotate compromised credentials.",
        "Review access permissions.",
        "Verify account recovery.",
        "Document investigation results.",
    ],

    "vulnerability_exploitation": [
        "Verify the reported vulnerability.",
        "Identify affected assets.",
        "Preserve relevant security evidence.",
        "Apply authorized containment measures.",
        "Apply appropriate patches or mitigations.",
        "Verify remediation.",
        "Document the incident.",
    ],

    "denial_of_service": [
        "Identify affected services.",
        "Review availability and traffic metrics.",
        "Coordinate with infrastructure providers.",
        "Apply authorized traffic mitigation.",
        "Verify service recovery.",
        "Document service impact.",
    ],
}


DEFAULT_PLAYBOOK = [
    "Validate the reported security incident.",
    "Preserve relevant evidence.",
    "Identify affected systems and users.",
    "Assess severity and business impact.",
    "Apply authorized containment measures.",
    "Verify remediation and recovery.",
    "Document findings and lessons learned.",
]


def get_playbook(category):
    if category not in INCIDENT_CATEGORIES:
        raise ValueError("Unsupported incident category")

    steps = PLAYBOOKS.get(category, DEFAULT_PLAYBOOK)

    return {
        "category": category,
        "automatic_execution": False,
        "steps": [
            {
                "step": index,
                "action": action,
            }
            for index, action in enumerate(steps, start=1)
        ],
    }
