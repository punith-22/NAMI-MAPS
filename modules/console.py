"""A local, report-first interface. No command in this module contacts a device."""

import json
import os
import shlex
import shutil
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from .status import clean, status, summary

COMMANDS = {"here", "read", "why", "demo", "help", "list", "quit", "exit"}
GUIDE = """  here                  Check this computer
  here save NAME.json   Save a dated check-in from this computer
  read FILE.json        Open a saved report
  why 2                 Explain row 2, or use a device name or address
  list                  Show the current report again
  demo                  Try a sample report
  quit                  Leave NAMI

  One command from the shell    ./nami why 2 in report.json"""
DEMO = [
    {"host": "192.0.2.10", "hostname": "studio", "state": "up", "reason": "ping-ok", "ports": []},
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
    return data


def check_in():
    return {
        "host": socket.gethostname() or "this computer",
        "state": "observed",
        "reason": "local-check-in",
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ports": [],
    }


def device(row):
    name = clean(row.get("hostname") or "")
    address = clean(row["host"])
    return f"{address} ({name})" if name and name != address else address


def show(rows, source, interactive):
    if rows is None:
        raise ValueError("Open a report with read FILE.json or try demo.")
    print(accent(f"  {clean(source)}") + f"    /    {len(rows)} device records")
    if not rows:
        print("  Empty report. No device status can be inferred.")
        return
    for i, row in enumerate(rows, 1):
        print(f"  {i:>3}   {status(row)[1]:<16}  {device(row)}")
    if interactive:
        print("  Type why followed by a row number for details.")
    else:
        name = "demo" if rows is DEMO else shlex.quote(clean(source))
        print(f"  Explain a row    ./nami why 1 in {name}")


def explain(rows, selector):
    if rows is None:
        raise ValueError("Use read FILE.json first, or run ./nami why 2 in FILE.json.")
    if selector.isdecimal() and 1 <= int(selector) <= len(rows):
        matches = [rows[int(selector) - 1]]
    else:
        matches = [r for r in rows if selector and selector.casefold() in
                   (r["host"].casefold(), str(r.get("hostname") or "").casefold())]
    if not matches:
        raise ValueError("No matching row. A missing entry says nothing about power state.")
    for row in matches:
        print(accent("  " + device(row)))
        print("  " + summary(row))
        print(f"  Port records   {len(row.get('ports', []))}")
        if row.get("reason") in ("no-reply", "ping-timeout"):
            print("  For a local check-in, run ./nami here on that computer.")
        if row.get("reason") == "local-check-in":
            print("  This saved check-in cannot verify the current power state.")


def execute(args, rows, source, interactive):
    cmd, rest = args[0], args[1:]
    if cmd in ("help", "-h", "--help") and not rest:
        heading()
    elif cmd == "here" and (not rest or (len(rest) == 2 and rest[0] == "save")):
        row = check_in()
        if rest:
            path = Path(rest[1])
            if path.suffix.lower() != ".json":
                raise ValueError("Use a .json filename for your check-in.")
            with path.open("x", encoding="utf-8") as handle:
                json.dump([row], handle, indent=2)
                handle.write("\n")
            print("  Saved " + clean(path))
        rows, source = [row], "This computer"
        print(accent("  Running here") + "    /    " + device(row))
        print("  Local check-in    " + row["observed_at"])
        print("  Ping program      " + ("Found" if shutil.which("ping") else "Missing from PATH"))
    elif cmd == "why" and (len(rest) == 1 or (len(rest) == 3 and rest[1] == "in")):
        if len(rest) == 3:
            if rest[2] == "demo":
                rows, source = DEMO, "Sample data"
            else:
                rows, source = read_report(rest[2]), rest[2]
        explain(rows, rest[0])
    elif cmd == "read" and len(rest) == 1:
        rows, source = read_report(rest[0]), rest[0]
        show(rows, source, interactive)
    elif cmd == "demo" and not rest:
        rows, source = DEMO, "Sample data"
        show(rows, source, interactive)
    elif cmd == "list" and not rest:
        show(rows, source, interactive)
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
