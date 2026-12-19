# NAMI Maps

**Network Analysis & Mapping Intelligence**

Developed by **Punith Kumar M G**

A computer can be running even when a network check gets no reply.
NAMI keeps a row for that device and explains the result in the terminal
and in the [offline viewer](docs/index.html).

## Start on Kali

From the project directory, use Python 3.9 or newer. The console uses the
standard library. Launch it with `./nami` or `python3 nami.py`.

```text
nami › demo
nami › why 2
```

The second sample device shows **Unconfirmed**. For your own data, enter
`read report.json` and use the number, address or name shown in your report.
Quote file names containing spaces. Enter `list` to see all rows again,
`help` for the menu or `quit` to leave.

| From the shell | What you get |
| --- | --- |
| `./nami here` | The name of the computer running NAMI, the current UTC time and whether the local ping program is on PATH |
| `./nami here save desk.json` | A dated check-in file with the local device name. Existing files are never overwritten. |
| `./nami read report.json` | A numbered list from a saved report |
| `./nami why 2 in report.json` | The evidence behind the second row |
| `./nami why 2 in demo` | A sample explanation without a report file |

The console works offline. It does not contact any machine. To document
that another computer is running, use `here save desk.json` on **that computer**,
then open its file on the reviewing computer. A check-in describes one moment,
can be edited, and cannot prove the device's current state or identity.

## What a result means

| Display | Meaning |
| --- | --- |
| **Ping succeeded** | The ping program returned success at check time. |
| **Unconfirmed** | No reply was confirmed, the process timed out or the report lacks evidence. The device may still be on. |
| **Check failed** | The local program was missing, could not run or returned an error. |
| **Unchecked** | The reachability check was skipped. Port records are shown separately. |
| **Local check-in** | A local copy of NAMI recorded its hostname and time. |
| **Reported up / down** | An older report supplied a label without the underlying check result. |

An unanswered check cannot establish power state. Older files may omit silent
devices altogether. Reopening an old report cannot recover missing records.

## Browser view

Open [docs/index.html](docs/index.html) locally, then select **Import JSON**.
The initial data is a labelled example. In **Devices**, select **Why?** or type
`why 2` in the search box for the second observation. In **Ports**, search by
device, service, product, version, OS hint or role. The counters describe the
entire file.

**Export JSON** in Devices saves every matching device with its port records,
including devices with none. In Ports it saves only matching port records
grouped by original device row. A host profile still describes the original
report. These are filtered views. Keep the original file for raw fields such
as banners. The viewer processes the file in memory without uploading it.

## Compatibility

The existing collection interface stays in `nami.py` for older scripts.
The new launcher `./nami` only accepts the local commands above. The Python
entry point reserves the console command names when they are the first argument.
Use the existing collection tools only for systems you own or have explicit
permission to assess.

**Report format change.** Failed checks used to drop records, even preventing
an output file when all checks failed. Text, JSON and XML now include these
observations. In JSON, check `state` and `reason` to count confirmed results. A missed check has `state` set to `unknown`, no port records
and no measured processing time. The XML host element uses `status` and
`reason`. An engine fallback is recorded separately as `engine_note` in JSON
and XML. The set of devices receiving further checks is unchanged.

## Tests

```sh
python3 -m unittest discover -s tests -v
node --test tests/viewer.test.js
```

The Python suite simulates check outcomes. The optional JavaScript suite
uses Node's built-in test runner with table and form stand-ins.

<details>
<summary>Existing collection features and report fields</summary>

### Implemented

- IPv4 target and CIDR parsing
- Hostname resolution
- ICMP-based host discovery
- `-sn` host-discovery-only mode
- `-Pn` skip-discovery mode
- TCP connect scanning
- UDP scanning
- Port lists and ranges with `-p`
- Timing profiles `-T1` through `-T5`
- Concurrent scanning
- Reverse DNS
- Service identification with `-sV`
- HTTP/HTTPS probing
- SSH/FTP/SMTP banner recognition
- Normal output
- JSON output with `-oJ`
- XML output with `-oX`
- Normal file output with `-oN`
- Verbose mode with `-v`
- Standard-library runtime

## Fingerprint intelligence

The existing `-sV` option classifies observed TCP banners using curated
SSH, HTTP, FTP, SMTP, IMAP and POP3 signatures. Product versions are
extracted separately from protocol versions.

### Match labels

- **High** means a recognizable product with a self-reported version.
- **Medium** means a recognizable protocol or product without a version.
- **Low** means a conventional port assignment with no service verification.
- **Unknown** means there was no matching evidence.

These categories describe the available evidence. They cannot prove software identity. Hidden, modified or misleading banners can defeat
identification. UDP fingerprints, broad protocol probing and TCP/IP OS fingerprinting
remain future work.

## Host intelligence

With `-sV`, NAMI now adds a `host_profile` to each TCP scan report.
It uses the service evidence already collected.

- OS hints can include Ubuntu, Debian, FreeBSD or Windows when an observed service
  explicitly suggests one. Generic OpenSSH is not evidence of Linux.
- Services can suggest web, mail, file transfer and remote administration roles.
  A device can have multiple roles.
- Conflicting OS families are reported as ambiguous. Missing evidence is marked unknown.
- Even a matching OS hint has low confidence because banners can be
  modified and services can run in containers or behind proxies.

</details>

<details>
<summary>Project structure and roadmap</summary>

## Architecture

```text
NAMI-MAPS/
├── nami                     # Local console launcher
├── nami.py                  # Existing entry point
├── docs/index.html          # Standalone report viewer
├── modules/
│   ├── __init__.py
│   ├── console.py           # Local check-ins and report review
│   ├── status.py            # Host status and explanations
│   ├── dashboard.py         # Terminal report
│   ├── discovery.py         # Host discovery
│   ├── services.py          # Service/version probes
│   └── output.py            # Normal/JSON/XML output
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

## Roadmap to NAMI 1.0

### Phase 1 — Scanning Engine
- TCP SYN scanning
- Improved TCP state classification
- Full UDP probe engine
- IPv6
- ARP/Neighbor Discovery
- ICMPv6
- SCTP support
- Adaptive retransmission and congestion control

### Phase 2 — Fingerprinting
- Large service-probe database
- Application/version matching
- TLS/SSL fingerprinting
- HTTP technology detection
- CPE generation
- MAC vendor identification
- TCP/IP OS fingerprinting
- Device classification

### Phase 3 — Intelligence
- DNS intelligence
- Network topology mapping
- Traceroute
- Asset inventory
- Host/service correlation
- Scan history and diffing
- Risk scoring
- Exposure summaries

### Phase 4 — Script Engine
- Native NAMI plugin system
- Safe discovery scripts
- Service-specific enumeration
- Custom user probes
- Script categories and metadata
- Sandboxed execution model

### Phase 5 — Output & Automation
- JSON, XML, CSV, NDJSON
- HTML reports
- Machine-readable API mode
- Streaming output
- Scan resume/checkpoints
- Configuration profiles
- CI/CD integration

### Phase 6 — Futuristic NAMI
- Adaptive scan planning
- Intelligent probe selection
- Distributed scanning workers
- Passive + active asset correlation
- Baseline comparison
- Anomaly detection
- Network graph generation
- Optional AI-assisted result summarization

## Design Principle

NAMI should not become a collection of random scanning scripts. The long-term architecture is:

```text
Target Parser
     ↓
Discovery Engine
     ↓
Scan Scheduler
     ↓
Protocol Engines
     ├── TCP
     ├── UDP
     ├── ICMP
     ├── IPv6
     └── ARP/ND
     ↓
Fingerprint Engine
     ├── Services
     ├── TLS
     ├── OS
     └── Device
     ↓
Intelligence Engine
     ↓
Output / Reporting / API
```

Each layer should remain independently testable and replaceable.

</details>

## License

MIT License.
