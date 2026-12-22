"""Offline bootstrap checks with ephemeral keys and inert package commands."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import install


class Setup(unittest.TestCase):
    def test_targets(self):
        for distro, ext, tool in (("ubuntu", "deb", "apt-get"), ("rhel", "rpm", "dnf"),
                                  ("opensuse", "rpm", "zypper")):
            self.assertEqual(install.detect({"ID": "derived", "ID_LIKE": distro}, "arm64"),
                             ("aarch64", ext, tool))
        for distro, cpu in (("arch", "amd64"), ("debian", "i686")):
            with self.assertRaises(ValueError):
                install.detect({"ID": distro}, cpu)

    def test_url(self):
        for url in ("http://example.org", "https://user@example.org", "https://example.org/?x"):
            with self.assertRaises(ValueError):
                install.https(url)

    def test_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)

            def openssl(*args):
                return subprocess.check_output(["openssl", *args], cwd=folder)

            openssl("genpkey", "-algorithm", "Ed25519", "-out", "private")
            key = openssl("pkey", "-in", "private", "-pubout", "-outform", "DER")[-32:].hex()
            digest = hashlib.sha256(b"package").hexdigest()
            url = "https://example.org/app.deb"
            data = dict(schema_version=2, channel="stable", version="1.0.0", url=url,
                        target="linux-aarch64", sha256=digest)
            (folder / "signed").write_text(
                f"schema=2\nversion=1.0.0\nchannel=stable\ntarget=linux-aarch64\nurl={url}\nsha256={digest}\nnotes=")
            signature = openssl("pkeyutl", "-sign", "-inkey", "private", "-rawin", "-in", "signed").hex()

            def fetch(source, path, limit):
                if source == url:
                    path.write_bytes(payload)
                    return hashlib.sha256(payload).hexdigest()
                self.assertEqual(source, "https://example.org/deb/stable/linux-aarch64.json")
                path.write_text(json.dumps(data))

            original = subprocess.run
            for case in ("valid", "signature", "digest", "target", "cpu"):
                data["signature"] = "00" * 64 if case == "signature" else signature
                data["target"] = "linux-x86_64" if case == "target" else "linux-aarch64"
                payload = b"changed" if case == "digest" else b"package"
                calls = []

                def execute(args, **kwargs):
                    if args[0] == "openssl":
                        return original(args, **kwargs)
                    calls.append(args)

                def run():
                    install.install(("aarch64", "deb", "apt-get"), "https://example.org", key, folder)

                listing = b"./usr/bin/ordonnanz-desktop\n./usr/bin/ordonnanzd\n./usr/libexec/ordonnanz-helper"
                cpu = b"amd64" if case == "cpu" else b"arm64"
                with self.subTest(case=case), patch.object(install, "first_install"), \
                     patch.object(install, "download", fetch), patch("builtins.input", return_value="y"), \
                     patch.object(subprocess, "check_output", side_effect=[cpu, listing]), \
                     patch.object(subprocess, "run", execute):
                    if case == "valid":
                        run()
                        self.assertEqual(calls, [["/usr/bin/sudo", "/usr/bin/apt-get", "install",
                                                  str(folder / "ordonnanz.deb")]])
                    else:
                        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                            run()
                        self.assertEqual(calls, [])
