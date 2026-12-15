"""Infer inventory hints from existing service observations without new probes."""

import re


def classify_host(ports):
    """Return service-derived hints, not TCP/IP OS fingerprints."""
    os_evidence = {}
    roles = {}

    def add(group, label, evidence):
        group.setdefault(label, set()).add(evidence)

    for p in ports:
        if p.get("state") != "open" or p.get("confidence") not in ("high", "medium"):
            continue
        service = str(p.get("service", "")).lower()
        product = str(p.get("product", ""))
        banner = str(p.get("banner", ""))[:4096]
        source = f"{p.get('port', '?')}/{p.get('protocol', '?')}"
        if service in ("http", "https"):
            add(roles, "Web service", source)
            if product == "Microsoft IIS":
                add(os_evidence, "Windows", f"{source}: IIS server header")
        if service in ("smtp", "imap", "pop3"):
            add(roles, "Mail service", source)
        if service == "ftp":
            add(roles, "File transfer service", source)
        if service == "ssh":
            add(roles, "Remote administration", source)
            if banner.startswith("SSH-"):
                first = banner.splitlines()[0]
                for label, pattern in (
                    ("Linux (Ubuntu)", r"\bUbuntu\b"),
                    ("Linux (Debian)", r"\bDebian\b"),
                    ("FreeBSD", r"\bFreeBSD\b"),
                    ("Windows", r"\bWindows\b"),
                ):
                    if re.search(pattern, first, re.I):
                        add(os_evidence, label, f"{source}: SSH identification mentions {label}")

    labels = sorted(os_evidence)
    families = {x.split(" (", 1)[0] for x in labels}
    if not labels:
        os_hint, confidence = "Unknown", "unknown"
    elif len(families) > 1:
        os_hint, confidence = "Conflicting evidence", "ambiguous"
    elif len(labels) > 1:
        os_hint, confidence = next(iter(families)), "low"
    else:
        os_hint, confidence = labels[0], "low"

    return {
        "os_hint": os_hint,
        "os_confidence": confidence,
        "os_evidence": sorted(e for items in os_evidence.values() for e in items),
        "device_roles": sorted(roles),
        "role_evidence": {k: sorted(v) for k, v in sorted(roles.items())},
        "method": "observed-service-hints",
    }
