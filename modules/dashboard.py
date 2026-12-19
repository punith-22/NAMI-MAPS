"""Terminal presentation for completed NAMI reports."""
import os
import sys
from collections import Counter

from .status import clean, status, summary


def render_report(records, color=None):
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def paint(value, code):
        return f"\033[{code}m{value}\033[0m" if color else str(value)

    counts = Counter(p.get("state", "unknown") for h in records for p in h.get("ports", []))
    labels = Counter(status(h)[1] for h in records)
    lines = [
        paint("  ≋  NAMI MAPS    /    Device report", "1;36"),
        f"  {len(records)} device records    {sum(counts.values())} port records    {counts['open']} open",
        "  " + "    ".join(f"{label} {number}" for label, number in labels.items()),
    ]
    if counts:
        lines.append("  Ports    " + "    ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    for i, host in enumerate(records, 1):
        name = clean(host.get("hostname") or "")
        lines.append(paint(f"\n  {i:>3}   {clean(host.get('host', '?'))}  {name}", "1;36"))
        lines.append("        " + summary(host))
        profile = host.get("host_profile")
        if profile:
            lines.append(paint(f" OS HINT: {profile['os_hint']} [{profile['os_confidence']}]", "36"))
            lines.append(" ROLES: " + (", ".join(profile["device_roles"]) or "Unknown"))
            for evidence in profile["os_evidence"]:
                lines.append(" EVIDENCE: " + evidence)
        visible = [p for p in host.get("ports", []) if p.get("state") in ("open", "open|filtered")]
        if not visible:
            continue
        lines.append(" PORT        STATE           SERVICE / VERSION [MATCH]")
        for port in visible:
            endpoint = f"{port.get('port')}/{port.get('protocol', '?')}"
            state = port.get("state", "unknown")
            service = " ".join(str(port.get(k, "")) for k in ("service", "product", "version")).strip()
            service = "".join(c for c in service if c.isprintable())
            match = port.get("confidence") or "not-probed"
            service += f" [{match}]"
            lines.append(f" {endpoint:11} {paint(state.ljust(15), '32' if state == 'open' else '33')} {service}")
    return "\n".join(lines)
