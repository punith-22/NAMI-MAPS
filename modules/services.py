"""Service identification probes for NAMI Maps."""

import socket
import ssl

from .fingerprint import classify_banner


COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "microsoft-ds",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt",
}


def identify(host: str, port: int, timeout: float = 1.0) -> dict:
    service = COMMON_SERVICES.get(port, "unknown")
    result = classify_banner("", service)
    result["banner"] = ""

    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)

        if service in {"https", "https-alt"}:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
            sock.sendall(
                b"HEAD / HTTP/1.0\r\nHost: scan\r\nConnection: close\r\n\r\n"
            )
        elif service in {"http", "http-proxy"}:
            sock.sendall(
                b"HEAD / HTTP/1.0\r\nHost: scan\r\nConnection: close\r\n\r\n"
            )

        try:
            data = sock.recv(4096)
            result["banner"] = data.decode("utf-8", errors="replace").strip()
        except socket.timeout:
            pass
        finally:
            sock.close()

    except (OSError, ssl.SSLError):
        return result

    result.update(classify_banner(
        result["banner"], service, tls=service in {"https", "https-alt"}
    ))
    return result
