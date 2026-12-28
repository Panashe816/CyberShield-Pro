TRANSITIONS = {
    "open": {"investigating", "false_positive"},
    "investigating": {"contained", "false_positive"},
    "contained": {"eradicated", "investigating"},
    "eradicated": {"recovered", "investigating"},
    "recovered": {"closed", "investigating"},
    "closed": set(),
    "false_positive": set(),
}


def validate_transition(current_status, new_status):
    if current_status not in TRANSITIONS:
        raise ValueError("Invalid current status")

    if new_status not in TRANSITIONS:
        raise ValueError("Invalid requested status")

    if new_status not in TRANSITIONS[current_status]:
        raise ValueError(
            f"Cannot transition from {current_status} "
            f"to {new_status}"
        )

    return {
        "previous_status": current_status,
        "new_status": new_status,
        "valid": True,
    }


def get_available_transitions(status):
    if status not in TRANSITIONS:
        raise ValueError("Invalid incident status")

    return sorted(TRANSITIONS[status])
