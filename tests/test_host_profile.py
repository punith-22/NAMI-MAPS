import unittest
from modules.host_profile import classify_host
from modules.dashboard import render_report
from modules.output import normal

def observation(service, product="", banner="", port=22, confidence="high", state="open"):
    return dict(service=service, product=product, banner=banner, port=port,
                protocol="tcp", confidence=confidence, state=state)

class HostProfileTests(unittest.TestCase):
    def test_linux(self):
        p = classify_host([observation("ssh", "OpenSSH", "SSH-2.0-OpenSSH_9.6p1 Ubuntu")])
        self.assertEqual(p["os_hint"], "Linux (Ubuntu)")
        self.assertEqual(p["os_confidence"], "low")
        self.assertIn("Remote administration", p["device_roles"])

    def test_generic_ssh_is_not_linux(self):
        self.assertEqual(classify_host([observation("ssh", "OpenSSH")])["os_hint"], "Unknown")

    def test_iis(self):
        p = classify_host([observation("http", "Microsoft IIS", port=80)])
        self.assertEqual(p["os_hint"], "Windows")
        self.assertEqual(p["device_roles"], ["Web service"])

    def test_conflicting_os(self):
        p = classify_host([observation("ssh", "OpenSSH", "SSH-2.0-OpenSSH_9.6p1 Ubuntu"),
                           observation("https", "Microsoft IIS", port=443)])
        self.assertEqual(p["os_confidence"], "ambiguous")
        self.assertEqual(p["os_hint"], "Conflicting evidence")

    def test_no_port_only_or_closed_inference(self):
        p = classify_host([observation("http", confidence="low"),
                           observation("ssh", state="closed")])
        self.assertEqual(p["os_hint"], "Unknown")
        self.assertEqual(p["device_roles"], [])

    def test_output(self):
        ports = [observation("http", "Microsoft IIS", port=80)]
        report = [{"host": "127.0.0.1", "state": "up", "ports": ports,
                   "host_profile": classify_host(ports)}]
        self.assertIn("OS HINT: Windows [low]", render_report(report, color=False))
        self.assertIn("OS hint: Windows (low)", normal(report))

if __name__ == "__main__":
    unittest.main()
