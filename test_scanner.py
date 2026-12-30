"""Regression tests for Azuls Checker. Run from the repo root:  python -m unittest discover -s tests -v
Needs only the repo's test_fixture.dll (webhook + hardcoded C2 IP:port); no compiler, no extra packages."""
import base64
import io
import os
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import azuls_checker as az  # noqa: E402

FIXTURE = open(os.path.join(ROOT, "test_fixture.dll"), "rb").read()


def scan_bytes(data, name="sample.bin"):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return az.scan_file(p)


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def rules(node):
    return {f.rule for n in node.walk() for f in n.findings}


class FixtureTests(unittest.TestCase):
    def test_fixture_is_a_threat(self):
        n = scan_bytes(FIXTURE, "x.dll")
        self.assertEqual(n.verdict, az.V_THREAT)
        self.assertLessEqual({"WEBHOOK_DISCORD", "IP_PORT"}, rules(n))


class ArchiveTests(unittest.TestCase):
    def test_exe_inside_zip_is_scanned(self):
        n = scan_bytes(make_zip({"bin/tool.dll": FIXTURE}), "a.zip")
        self.assertEqual(n.verdict, az.V_THREAT)
        self.assertEqual(n.children[0].name, "bin/tool.dll")

    def test_nested_zip(self):
        inner = make_zip({"deep/tool.dll": FIXTURE})
        n = scan_bytes(make_zip({"inner.zip": inner}), "a.zip")
        self.assertEqual(n.verdict, az.V_THREAT)

    def test_exe_disguised_as_image(self):
        n = scan_bytes(make_zip({"logo.png": FIXTURE}), "a.zip")
        self.assertIn("DISGUISED_EXE", rules(n))

    def test_zip_slip(self):
        n = scan_bytes(make_zip({"../evil.txt": b"x"}), "a.zip")
        self.assertIn("ZIP_SLIP", rules(n))
        self.assertEqual(n.verdict, az.V_THREAT)

    def test_double_extension_is_suspicious(self):
        n = scan_bytes(make_zip({"invoice.pdf.exe": b"not really an exe"}), "a.zip")
        self.assertEqual(n.verdict, az.V_SUSP)

    def test_base64_exe_hidden_in_text(self):
        n = scan_bytes(make_zip({"note.txt": "cfg=" + base64.b64encode(FIXTURE).decode()}), "a.zip")
        self.assertIn("B64_PE", rules(n))

    def test_encoded_powershell(self):
        cmd = base64.b64encode("Write-Host 'hello there friend'".encode("utf-16le")).decode()
        n = scan_bytes(make_zip({"setup.ps1": "powershell.exe -NoP -enc " + cmd}), "a.zip")
        self.assertIn("PS_ENCODED", rules(n))


class FalsePositiveTests(unittest.TestCase):
    def test_normal_release_is_clean(self):
        z = make_zip({
            "README.md": "Discord: https://discord.gg/abc123 docs https://github.com/a/b server 93.184.216.34:25565",
            "LICENSE": "http://www.apache.org/licenses/LICENSE-2.0",
            "config.yml": "version: 1.2.3.4\nhost: 127.0.0.1:25565\nlan: 192.168.1.20:8080\n",
        })
        self.assertEqual(scan_bytes(z, "a.zip").verdict, az.V_CLEAN)

    def test_doc_mentioning_public_ip_is_not_a_threat(self):
        n = scan_bytes(make_zip({"readme.txt": "connect to 93.184.216.34:25565"}), "a.zip")
        self.assertNotEqual(n.verdict, az.V_THREAT)

    def test_public_dns_ip_is_ignored(self):
        self.assertEqual(scan_bytes(b"dns=8.8.8.8:53 and 1.1.1.1:53 here", "a.txt").verdict, az.V_CLEAN)

    def test_discord_invite_is_not_a_webhook(self):
        self.assertEqual(scan_bytes(b"join https://discord.gg/xyz123 now please", "a.txt").verdict, az.V_CLEAN)


class RobustnessTests(unittest.TestCase):
    def test_garbage_never_raises(self):
        for blob in (b"MZ" + os.urandom(3000), b"PK\x03\x04" + os.urandom(3000),
                     b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + os.urandom(2000), FIXTURE[:777], b""):
            node = scan_bytes(blob, "junk.bin")
            az.render_text(node)
            node.to_dict()

    def test_64bit_header_is_parsed_with_correct_offsets(self):
        pe = az.PEInfo.from_bytes(FIXTURE)
        self.assertTrue(pe.is_pe)
        if pe.machine == 0x8664:          # x64 fixture: PE32+ layout (directories at +112, not +96)
            self.assertTrue(pe.pe32_plus)
            self.assertEqual(len(pe.data_dirs), 16)


if __name__ == "__main__":
    unittest.main()
