# NAMI Maps

**Network Analysis & Mapping Intelligence**
Developed by **Punith Kumar M G**

This branch uses the same commands in `./nami`, `python3 nami.py` and the
interactive prompt. It supports local Linux socket inspection and offline
review of NAMI reports. Both launchers reject remote targets and old
scanner flags. They never start a remote scan.

## Start on Kali

Use Python 3.9 or later. The console uses the standard library and reads
the local Linux socket tables without sending network traffic.

```sh
./nami map here
./nami map here save desk.json
./nami ports 1 in desk.json
```

Run `./nami` by itself to open a session. Try these lines one at a time.

```text
map demo
ports 1
why 2
list
quit
```

The first sample device has two port records. The second shows
**Unconfirmed** because a check did not confirm a reply. A device may be
running even if it did not answer.

## Commands

| Inside the console | What happens |
| --- | --- |
| `map here` | Read local TCP listeners and bound UDP ports. |
| `map here save desk.json` | Also save a timestamped snapshot in a new file. |
| `here` | Show this computer's name, UTC time and whether the ping program is on PATH. |
| `here save name.json` | Save a dated check-in with the device name and no ports. |
| `map demo` | Load sample data without opening a file. |
| `map desk.json` | Open a saved report. |
| `ports 1` | Show the first device's port records. |
| `why 2` | Explain the second device's status. |
| `ports studio in demo` | Select a sample device by name. |
| `why 2 in office.json` | Explain a record from a specific file. |
| `list` | Return to the device list. |
| `save copy.json` | Save the complete current report without overwriting an existing file. |
| `help` | Show the command guide. |
| `quit` | Leave the console. |

For a single command, put `./nami` or `python3 nami.py` before the words
in the table. For example, `python3 nami.py why 2 in demo` prints an
explanation and exits. For file names with spaces use quotes, as in
`./nami map "lab report.json"`. Device numbers start at 1. A name or
address in a report selects matching records without contacting the device.

## How to read a snapshot

- **Local snapshot** records the current computer's socket state. NAMI
  reads the TCP and UDP tables for IPv4 and IPv6 under `/proc/net`.
  It shows each protocol and port pair once, even when several interfaces
  share it. Inside a VM or container, this reflects the network namespace
  visible to that process.
- **Listening** means a local TCP socket is listening. **Bound** marks
  a local unconnected UDP socket. Neither proves that another computer
  can reach that port. Missing tables produce a warning in the snapshot.
- **Local check-in** records the device name and time only. A saved report
  can be edited and cannot prove current power state or identity.
- **Ping succeeded**, **Unconfirmed**, **Check failed** and **Unchecked**
  describe observations in saved reports. A local error differs from an
  unanswered check. Older reports may only have an up or down label, and
  missing rows cannot be recovered from those files.

## Offline viewer

Open [docs/index.html](docs/index.html) locally and choose **Import JSON**.
The initial view contains labelled sample data. In **Devices**, select
**Why?** or type `why 2` to inspect a result. **Ports** shows the port
records, including service details when the report contains them.

The browser filters locally. Exporting in **Devices** keeps all matching
devices, including those with no ports. Exporting in **Ports** keeps only
matching port records grouped by device. Keep the original report for raw
fields that may be omitted from a filtered export.

## Tests

```sh
python3 -m unittest discover -s tests -v
node --test tests/viewer.test.js
```

The Python tests cover both launchers, local table parsing, error handling
and file round trips. The optional Node tests use table and form stand-ins
to exercise the viewer's JavaScript.

## License

MIT License.
