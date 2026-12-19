"""NAMI's word-based command language, shared by both launchers and the prompt."""

import json
import os
import shlex
import shutil
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from .local import local_ports
from .status import clean, status, summary

GUIDE = """  map here                Show this Linux machine's local ports
  map here save pc.json   Save a dated snapshot as well
  here                    Check this computer and its ping program
  map demo                Open sample data
  map FILE.json           Read a saved report
  ports 1                 Show port records for the first device
  why 2                   Explain the second device's status
  save FILE.json          Save the full current report
  list                    Return to the device list
  help                    Show this guide
  quit                    Leave NAMI

  From the shell    ./nami ports 1 in pc.json
                    ./nami why 2 in demo"""

DEMO = [
    {"host": "192.0.2.10", "hostname": "studio", "state": "up", "reason": "ping-ok",
     "ports": [{"port": 443, "protocol": "tcp", "state": "open", "service": "https"},
               {"port": 80, "protocol": "tcp", "state": "closed", "service": "http"}]},
    {"host": "192.0.2.11", "hostname": "desk", "state": "unknown", "reason": "no-reply", "ports": []},
    {"host": "192.0.2.12", "hostname": "lab", "state": "unknown", "reason": "ping-missing", "ports": []},
]


def accent(text):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        return f"\033[1;36m{text}\033[0m"
    return text


def heading():
    print(accent("  ≋  NAMI MAPS") + "    /    Device status")
    print("  Punith Kumar M G    ·    Local session\n")
    print(GUIDE)


def read_report(name):
    with Path(name).open(encoding="utf-8-sig") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        data = next((data[k] for k in ("hosts", "results", "records") if k in data), None)
    if not isinstance(data, list):
        raise ValueError("Expected a NAMI JSON report containing a list of devices.")
    for i, row in enumerate(data, 1):
        if (not isinstance(row, dict) or not isinstance(row.get("host"), str)
                or not row["host"].strip() or not isinstance(row.get("ports", []), list)):
            raise ValueError(f"Row {i} needs a device name or address and a valid port list.")
        for port in row.get("ports", []):
            number = port.get("port") if isinstance(port, dict) else None
            if isinstance(number, str) and number.isdecimal():
                number = int(number)
            if type(number) is not int or not 1 <= number <= 65535:
                raise ValueError(f"Row {i} contains an invalid port record.")
    return data


def check_in():
    return {
        "host": socket.gethostname() or "this computer",
        "state": "observed",
        "reason": "local-check-in",
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ports": [],
    }


def open_source(name):
    if name == "demo":
        return DEMO, "Sample data"
    if name == "here":
        row = check_in()
        row["ports"], note = local_ports()
        row["reason"] = "local-sockets"
        if note:
            row["coverage_note"] = note
        return [row], "This computer"
    if not name.lower().endswith(".json"):
        raise ValueError("Choose map here, map demo or map FILE.json. A network address is not a report.")
    return read_report(name), name


def require_rows(rows):
    if rows is None:
        raise ValueError("Open a report with map FILE.json or try map demo.")


def save(rows, name):
    require_rows(rows)
    path = Path(name)
    if path.suffix.lower() != ".json":
        raise ValueError("Use a .json filename.")
    with path.open("x", encoding="utf-8") as handle:
        json.dump(rows, handle, indent=2)
        handle.write("\n")
    print("  Saved " + clean(path))


def device(row):
    name = clean(row.get("hostname") or "")
    address = clean(row["host"])
    return f"{address} ({name})" if name and name != address else address


def show(rows, source, interactive):
    require_rows(rows)
    print(accent(f"  {clean(source)}") + f"    /    {len(rows)} device records")
    if not rows:
        print("  Empty report. No device status can be inferred.")
        return
    for i, row in enumerate(rows, 1):
        count = len(row.get("ports", []))
        print(f"  {i:>3}   {status(row)[1]:<16}  {device(row)}   ·   {count} port records")
    if interactive:
        print("  Try why 1 or ports 1 for details.")
    else:
        name = "demo" if rows is DEMO else shlex.quote(clean(source))
        print(f"  Explain a row    ./nami why 1 in {name}")


def select(rows, selector):
    require_rows(rows)
    if selector.isdecimal() and 1 <= int(selector) <= len(rows):
        return [rows[int(selector) - 1]]
    matches = [r for r in rows if selector and selector.casefold() in
               (r["host"].casefold(), str(r.get("hostname") or "").casefold())]
    if not matches:
        raise ValueError("No matching row. A missing entry says nothing about power state.")
    return matches


def details(row, include_ports):
    print(accent("  " + device(row)))
    print("  " + summary(row))
    if row.get("coverage_note"):
        print("  " + clean(row["coverage_note"]))
    ports = row.get("ports", [])
    print(f"  Port records   {len(ports)}")
    if include_ports and ports:
        print("  PROTOCOL    PORT    STATE             SERVICE / PRODUCT")
        for port in ports:
            protocol = clean(port.get("protocol") or "?").upper()
            state = clean(port.get("state") or "unknown")
            service = " ".join(clean(port.get(k) or "") for k in ("service", "product", "version")).strip()
            print(f"  {protocol:<9}  {int(port['port']):>5}    {state:<16}  {service or '—'}")
    if row.get("reason") in ("no-reply", "ping-timeout"):
        print("  For a dated check-in, run ./nami here on that computer.")
    if row.get("reason") == "local-sockets":
        print("  Local socket state alone cannot establish external reachability.")


def execute(args, rows, source, interactive):
    cmd, rest = args[0], args[1:]
    if cmd == "help" and not rest:
        heading()
        return rows, source
    if any(word.startswith("-") for word in args):
        raise ValueError("NAMI expects a command. Try map here or help.")
    # Keep the existing local console shortcuts. No bare argument becomes a target.
    if cmd == "read" and len(rest) == 1:
        rows, source = read_report(rest[0]), rest[0]
        show(rows, source, interactive)
    elif cmd == "demo" and not rest:
        rows, source = open_source("demo")
        show(rows, source, interactive)
    elif cmd == "here" and (not rest or (len(rest) == 2 and rest[0] == "save")):
        rows, source = [check_in()], "This computer"
        if rest:
            save(rows, rest[1])
        print(accent("  Running here") + "    /    " + device(rows[0]))
        print("  Local check-in    " + rows[0]["observed_at"])
        print("  Ping program      " + ("Found" if shutil.which("ping") else "Missing from PATH"))
    elif cmd == "map" and (len(rest) == 1 or (len(rest) == 3 and rest[1] == "save")):
        rows, source = open_source(rest[0])
        if len(rest) == 3:
            save(rows, rest[2])
        if rest[0] == "here":
            details(rows[0], True)
        else:
            show(rows, source, interactive)
    elif cmd in ("why", "ports") and (len(rest) == 1 or (len(rest) == 3 and rest[1] == "in")):
        if len(rest) == 3:
            rows, source = open_source(rest[2])
        for row in select(rows, rest[0]):
            details(row, cmd == "ports")
    elif cmd == "list" and not rest:
        show(rows, source, interactive)
    elif cmd == "save" and len(rest) == 1:
        save(rows, rest[0])
    else:
        raise ValueError("Unknown command or arguments. Type help to see examples.")
    return rows, source


def console(argv):
    rows, source = None, ""
    if not argv:
        heading()
    while True:
        try:
            args = argv or shlex.split(input(accent("\n  nami › ")))
            if not args:
                continue
            if args in (["exit"], ["quit"]):
                return 0
            rows, source = execute(args, rows, source, interactive=not argv)
            if argv:
                return 0
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        except (OSError, ValueError, RecursionError) as exc:
            print("  NAMI  /  " + clean(exc), file=sys.stderr)
            if argv:
                return 2
