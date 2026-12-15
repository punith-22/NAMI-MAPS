"""Pure, offline classification of observed service banners.

A banner is self-reported evidence, not independent proof of installed software.
No network access or external dependencies are used here.
"""
import re

# Curated product signatures. Order matters; specific matches precede generic ones.
SIGNATURES = (
    ("ssh", "OpenSSH", r"^SSH-[\d.]+-OpenSSH[_/-]([\w.]+)"),
    ("ssh", "Dropbear", r"^SSH-[\d.]+-dropbear[_/-]([\w.]+)"),
    ("ftp", "vsftpd", r"^220[ -].*?\bvsftpd\s+([\d.]+)"),
    ("ftp", "ProFTPD", r"^220[ -].*?\bProFTPD\s+([\d.]+)"),
    ("ftp", "FileZilla Server", r"^220[ -].*?\bFileZilla Server\s+([\d.]+)"),
    ("smtp", "Exim", r"^220[ -].*?\bExim\s+([\w.]+)"),
    ("smtp", "Postfix", r"^220[ -].*?\bPostfix\b"),
    ("smtp", "Microsoft ESMTP", r"^220[ -].*?\bMicrosoft ESMTP\b"),
    ("imap", "Dovecot", r"^\* OK\b.*?\bDovecot\b"),
    ("pop3", "Dovecot", r"^\+OK\b.*?\bDovecot\b"),
)
HTTP_PRODUCTS = (
    ("Apache Tomcat", r"\bApache Tomcat(?:/([\w.-]+))?"),
    ("Apache", r"\bApache(?:/([\w.-]+))?"),
    ("Nginx", r"\bnginx(?:/([\w.-]+))?"),
    ("Microsoft IIS", r"\bMicrosoft-IIS(?:/([\w.-]+))?"),
    ("Caddy", r"\bCaddy(?:/([\w.-]+))?"),
    ("LiteSpeed", r"\bLiteSpeed(?:/([\w.-]+))?"),
    ("OpenResty", r"\bopenresty(?:/([\w.-]+))?"),
    ("Werkzeug", r"\bWerkzeug(?:/([\w.-]+))?"),
    ("Jetty", r"\bJetty(?:/([\w.-]+))?"),
    ("gunicorn", r"\bgunicorn(?:/([\w.-]+))?"),
)

def classify_banner(banner: str, port_hint: str = "unknown", tls: bool = False) -> dict:
    """Return normalized fields and the evidence supporting the match."""
    banner = banner[:4096].strip()
    result = {
        "service": port_hint, "product": "", "version": "",
        "confidence": "low" if port_hint != "unknown" else "unknown",
        "evidence": "port-hint" if port_hint != "unknown" else "none",
    }

    def matched(service, product="", version="", evidence="protocol-banner"):
        return dict(service=service, product=product, version=version,
                    confidence="high" if product and version else "medium",
                    evidence=evidence)

    if re.match(r"^HTTP/\d(?:\.\d)?\s+\d{3}\b", banner, re.I):
        service = "https" if tls else "http"
        header = re.search(r"(?im)^Server:[ \t]*([^\r\n]+)", banner.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0])
        if header:
            for product, pattern in HTTP_PRODUCTS:
                m = re.search(pattern, header.group(1), re.I)
                if m:
                    return matched(service, product, m.group(1) or "", "http-server-header")
        return matched(service, evidence="http-status-line")

    for service, product, pattern in SIGNATURES:
        m = re.search(pattern, banner, re.I)
        if m:
            return matched(service, product, m.group(1) if m.lastindex else "")

    if re.match(r"^SSH-[\d.]+-", banner):
        return matched("ssh")
    if re.match(r"^220[ -].*\bESMTP\b", banner, re.I):
        return matched("smtp")
    if re.match(r"^220[ -].*\bFTP\b", banner, re.I):
        return matched("ftp")
    if re.match(r"^\* OK\b.*\bIMAP\b", banner, re.I):
        return matched("imap")
    if re.match(r"^\+OK\b.*\bPOP3\b", banner, re.I):
        return matched("pop3")
    return result
