"""ICMP host discovery for NAMI Maps."""

import ipaddress
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


def _ping_outcome(host: ipaddress.IPv4Address) -> str:
    """Retain failures for reporting. Only exit code zero counts as success."""
    if platform.system().lower() == "windows":
        command = ["ping", "-n", "1", "-w", "1000", str(host)]
    else:
        command = ["ping", "-c", "1", "-W", "1", str(host)]

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
        if result.returncode == 0:
            return "ping-ok"
        return "no-reply" if result.returncode == 1 else "ping-error"
    except FileNotFoundError:
        return "ping-missing"
    except PermissionError:
        return "ping-denied"
    except subprocess.TimeoutExpired:
        return "ping-timeout"
    except OSError:
        return "ping-error"


def discover_hosts(
    network: ipaddress.IPv4Network,
    workers: int = 64,
    *,
    on_failure=None,
) -> list[ipaddress.IPv4Address]:
    candidates = (
        [network.network_address]
        if network.prefixlen == 32
        else list(network.hosts())
    )
    if not candidates:
        return []

    found = []
    with ThreadPoolExecutor(max_workers=min(workers, len(candidates))) as executor:
        futures = {executor.submit(_ping_outcome, host): host for host in candidates}
        for future in as_completed(futures):
            host = futures[future]
            outcome = future.result()
            if outcome == "ping-ok":
                found.append(host)
            elif on_failure is not None:
                on_failure(host, outcome)
    return sorted(found)
