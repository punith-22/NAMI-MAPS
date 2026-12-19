"""Read the current Linux network namespace's socket tables without sending traffic."""
from pathlib import Path


def local_ports(root=Path("/proc/net")):
    """Return distinct protocol/port pairs plus notes for incomplete tables."""
    records = set()
    missing = []
    for table in ("tcp", "tcp6", "udp", "udp6"):
        protocol = table.rstrip("6")
        wanted = "0A" if protocol == "tcp" else "07"
        try:
            with (root / table).open(encoding="ascii") as stream:
                next(stream, None)  # Header
                for line in stream:
                    cells = line.split()
                    if len(cells) < 4 or cells[3] != wanted:
                        continue
                    try:
                        port = int(cells[1].rsplit(":", 1)[1], 16)
                    except (ValueError, IndexError):
                        continue
                    if 1 <= port <= 65535:
                        records.add((protocol, port))
        except OSError:
            missing.append(table)
    ports = [
        {"protocol": transport, "port": number, "service": "",
         "state": "listening" if transport == "tcp" else "bound"}
        for transport, number in sorted(records)
    ]
    if len(missing) == 4:
        note = "Local socket tables unavailable. This view requires Linux /proc/net."
    elif missing:
        note = "Partial local snapshot. Unavailable tables include " + ", ".join(missing) + "."
    else:
        note = ""
    return ports, note
