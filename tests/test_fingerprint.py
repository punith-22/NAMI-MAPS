import unittest

from modules.fingerprint import classify_banner
from modules.dashboard import render_report
from modules.output import normal


class FingerprintTests(unittest.TestCase):
    def test_known_banners(self):
        cases = [
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu", "unknown", False, "ssh", "OpenSSH", "9.6p1"),
            ("SSH-2.0-dropbear_2024.85", "unknown", False, "ssh", "Dropbear", "2024.85"),
            ("HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\n\r\n", "unknown", False, "http", "Apache", "2.4.58"),
            ("HTTP/1.1 200 OK\r\nServer: nginx/1.26.0\r\n\r\n", "https", True, "https", "Nginx", "1.26.0"),
            ("HTTP/1.1 200 OK\r\nServer: Apache Tomcat/10.1.20\r\n\r\n", "http", False, "http", "Apache Tomcat", "10.1.20"),
            ("220 (vsFTPd 3.0.5)", "ftp", False, "ftp", "vsftpd", "3.0.5"),
            ("220 mail.example ESMTP Exim 4.97", "smtp", False, "smtp", "Exim", "4.97"),
        ]
        for banner, hint, tls, service, product, version in cases:
            with self.subTest(banner=banner):
                match = classify_banner(banner, hint, tls)
                self.assertEqual((match["service"], match["product"], match["version"]), (service, product, version))
                self.assertEqual(match["confidence"], "high")

    def test_protocol_version_is_not_product_version(self):
        match = classify_banner("HTTP/1.1 200 OK\r\n\r\n", "http")
        self.assertEqual(match["version"], "")
        self.assertEqual(match["confidence"], "medium")

    def test_unknown_product(self):
        self.assertEqual(classify_banner("SSH-2.0-CustomServer")["version"], "")

    def test_port_hint_is_not_confirmation(self):
        match = classify_banner("", "ssh")
        self.assertEqual(match["confidence"], "low")
        self.assertEqual(match["evidence"], "port-hint")

    def test_unknown(self):
        self.assertEqual(classify_banner("unrecognized response")["confidence"], "unknown")

    def test_body_cannot_supply_server_header(self):
        match = classify_banner("HTTP/1.1 200 OK\r\n\r\nServer: nginx/1.2.3")
        self.assertEqual(match["product"], "")

    def test_report(self):
        records = [{"host": "127.0.0.1", "state": "up", "ports": [
            {"port": 22, "protocol": "tcp", "state": "open",
             **classify_banner("SSH-2.0-OpenSSH_9.6p1")}
        ]}]
        self.assertIn("OpenSSH 9.6p1 [high]", render_report(records, color=False))
        self.assertIn("Host is up.", normal(records))
        self.assertIn("OpenSSH 9.6p1", normal(records))


if __name__ == "__main__":
    unittest.main()
