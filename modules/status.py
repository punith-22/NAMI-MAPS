"""Interpret recorded host checks separately from port or service results."""

# Keep historical reports honest. Older writers could label skipped checks "up".
CHECKS = {
    "ping-ok": ("up", "Ping succeeded", "The local ping command reported success at check time."),
    "no-reply": ("unknown", "Unconfirmed", "Ping did not confirm a reply. The device may still be on."),
    "ping-timeout": ("unknown", "Unconfirmed", "The ping process timed out. Power state is unknown."),
    "ping-missing": ("unknown", "Check failed", "This computer could not find the ping program."),
    "ping-denied": ("unknown", "Check failed", "This computer did not allow the ping program to run."),
    "ping-error": ("unknown", "Check failed", "The ping command failed. Device status is unknown."),
    "discovery-skipped": ("unknown", "Unchecked", "The reachability check was skipped."),
    "local-sockets": ("observed", "Local snapshot", "NAMI recorded a local check at this time."),
    "local-check-in": ("observed", "Local check-in", "NAMI ran on this device at the recorded time."),
}


def clean(value):
    """Never emit terminal escape sequences supplied by a report."""
    return "".join(ch if ch.isprintable() else " " for ch in str(value))


def status(host):
    reason = host.get("reason")
    if isinstance(reason, str) and reason in CHECKS:
        return CHECKS[reason]
    state = host.get("state")
    if state == "up" or (state is None and host.get("up") is True):
        return "up", "Reported up", "This report says up but does not document the check."
    if state == "down" or (state is None and host.get("up") is False):
        return "down", "Reported down", "The saved label does not establish the device's power state."
    return "unknown", "Unconfirmed", "No reachability evidence was recorded."


def summary(host):
    _, label, detail = status(host)
    when = clean(host.get("observed_at") or "")
    return f"{label}  /  {detail}" + (f"  {when}" if when else "")
