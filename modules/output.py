"""Output renderers for NAMI Maps."""

import json
import xml.etree.ElementTree as ET

from .status import clean, status, summary


def normal(results: list[dict], verbose: bool = False) -> str:
    lines = []
    for host in results:
        lines.append(f"NAMI  /  {clean(host['host'])}")
        if host.get("hostname"):
            lines.append(f"Hostname: {clean(host['hostname'])}")
        lines.append(summary(host))
        profile = host.get("host_profile")
        if profile:
            lines.append(f"OS hint: {profile['os_hint']} ({profile['os_confidence']})")
            lines.append("Service roles: " + (", ".join(profile["device_roles"]) or "Unknown"))
            if verbose:
                lines.extend("OS evidence: " + e for e in profile["os_evidence"])
        if host.get("ports"):
            lines.append("PORT\tSTATE\tSERVICE\tVERSION\tMATCH")
            for p in host["ports"]:
                version = " ".join(filter(None, (p.get("product"), p.get("version"))))
                lines.append(f"{p['port']}/{p['protocol']}\t{p['state']}\t{p['service']}\t{version}\t{p.get('confidence') or 'not-probed'}")
        if verbose and host.get("latency_ms") is not None:
            lines.append(f"Processing time: {host['latency_ms']:.2f} ms")
        lines.append("")
    return "\n".join(lines)


def write_json(results: list[dict], path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2)


def write_xml(results: list[dict], path: str) -> None:
    root = ET.Element("nami")
    for host in results:
        node = ET.SubElement(root, "host", address=host["host"], status=status(host)[0])
        for key in ("reason", "observed_at", "engine_note"):
            if host.get(key):
                node.set(key, str(host[key]))
        if host.get("hostname"):
            ET.SubElement(node, "hostname").text = host["hostname"]
        profile = host.get("host_profile")
        if profile:
            info = ET.SubElement(node, "host_profile", method=profile["method"],
                                 os_hint=profile["os_hint"], os_confidence=profile["os_confidence"])
            for e in profile["os_evidence"]:
                ET.SubElement(info, "os_evidence").text = e
            for role in profile["device_roles"]:
                entry = ET.SubElement(info, "role", name=role)
                for e in profile["role_evidence"][role]:
                    ET.SubElement(entry, "evidence").text = e
        ports = ET.SubElement(node, "ports")
        for p in host.get("ports", []):
            ET.SubElement(
                ports,
                "port",
                protocol=p["protocol"],
                portid=str(p["port"]),
                state=p["state"],
                service=p.get("service", ""),
                product=p.get("product", ""),
                version=p.get("version", ""),
                confidence=p.get("confidence", ""),
                evidence=p.get("evidence", ""),
            )
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
