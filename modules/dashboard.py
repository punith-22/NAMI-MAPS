"""Terminal presentation for completed NAMI reports."""
import sys
from collections import Counter

def render_report(records, color=None):
    color = sys.stdout.isatty() if color is None else color
    def paint(value, code):
        return f"\033[{code}m{value}\033[0m" if color else str(value)
    counts = Counter(p.get("state", "unknown") for h in records for p in h.get("ports", []))
    lines = [
        paint("╔══════════════════════════════════════════════════════╗", "36"),
        paint("║ N A M I   / /   M A P S     NETWORK INTELLIGENCE    ║", "1;36"),
        paint("╚══════════════════════════════════════════════════════╝", "36"),
        f" HOSTS: {len(records)}   PORT RESULTS: {sum(counts.values())}   OPEN: {counts['open']}",
        " STATES: " + " | ".join(f"{k}: {v}" for k, v in sorted(counts.items())),
    ]
    for host in records:
        lines.append(paint(f"\n [+] {host.get('host', '?')}  {host.get('hostname', '')}", "1;36"))
        profile = host.get("host_profile")
        if profile:
            lines.append(paint(f" OS HINT: {profile['os_hint']} [{profile['os_confidence']}]", "36"))
            lines.append(" ROLES: " + (", ".join(profile["device_roles"]) or "Unknown"))
            for evidence in profile["os_evidence"]:
                lines.append(" EVIDENCE: " + evidence)
        lines.append(" PORT        STATE           SERVICE / VERSION [MATCH]")
        for port in host.get("ports", []):
            if port.get("state") not in ("open", "open|filtered"):
                continue
            endpoint = f"{port.get('port')}/{port.get('protocol', '?')}"
            state = port.get("state", "unknown")
            service = " ".join(str(port.get(k, "")) for k in ("service", "product", "version")).strip()
            service = "".join(c for c in service if c.isprintable())
            match = port.get("confidence") or "not-probed"
            service += f" [{match}]"
            lines.append(f" {endpoint:11} {paint(state.ljust(15), '32' if state == 'open' else '33')} {service}")
    return "\n".join(lines)
