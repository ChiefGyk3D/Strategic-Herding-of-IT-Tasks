"""Hands-on script exercises only modeled security-key operations."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/approval-hands-on.sh"
FAKE = r"""#!/usr/bin/env python3
import base64, os, pathlib, sys
args = sys.argv[1:]
def s(b): return len(b).to_bytes(4, "big") + b
keytype = b"sk-ssh-ed25519@openssh.com"
key = s(keytype) + s(b"x" * 32) + s(b"ssh:")
if args[:3] == ["-q", "-t", "ed25519-sk"]:
    rest = args[3:]
    if rest[:2] == ["-O", "no-touch-required"]: rest = rest[2:]
    if len(rest) != 4 or rest[:3] != ["-N", "", "-f"]: sys.exit(99)
    if os.environ.get("FAIL_FAKE") == "yes": sys.exit(3)
    pathlib.Path(rest[3]).write_text("SECRET_MARKER")
    pathlib.Path(rest[3] + ".pub").write_bytes(keytype + b" " + base64.b64encode(key) + b"\n")
elif len(args) == 7 and args[:3] == ["-Y", "sign", "-f"] and args[4:6] == ["-n", "shit-approval"]:
    flags = b"\x00" if args[3].endswith("no-touch") else b"\x01"
    sig = s(keytype) + s(b"x" * 64) + flags + (1).to_bytes(4, "big")
    raw = b"SSHSIG" + (1).to_bytes(4, "big") + s(key) + s(b"shit-approval") + s(b"") + s(b"sha256") + s(sig)
    encoded = base64.b64encode(raw)
    pathlib.Path(args[6] + ".sig").write_bytes(b"-----BEGIN SSH SIGNATURE-----\n" + b"\n".join(encoded[i:i+70] for i in range(0, len(encoded), 70)) + b"\n-----END SSH SIGNATURE-----\n")
else: sys.exit(99)
"""


class HandsOnTests(unittest.TestCase):
    def run_script(self, *, fail=False, root=False):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            base = Path(directory)
            fake = base / "ssh-keygen"
            fake.write_text(FAKE)
            fake.chmod(0o700)
            python = base / "python3"
            python.write_text(f"""#!{sys.executable}
import os, sys
if len(sys.argv) == 6 and sys.argv[2] == 'inspect':
    sys.path.insert(0, {str(ROOT)!r})
    from tools import verify_ssh_approval as v
    v._identity = lambda: (os.open(os.devnull, os.O_RDONLY), {{'realpath': '/fake'}})
    calls = iter((0, 1, 1))
    v._check = lambda *args: next(calls)
    try:
        print(v.inspect_signature(*sys.argv[3:]))
    except v.VerificationError:
        sys.exit(1)
else:
    os.execv({sys.executable!r}, [{sys.executable!r}] + sys.argv[1:])
""")
            python.chmod(0o700)
            env = dict(
                os.environ,
                PATH=str(base) + os.pathsep + os.environ["PATH"],
                TMPDIR=directory,
            )
            if fail:
                env["FAIL_FAKE"] = "yes"
            if root:
                env["SHIT_HANDS_ON_TEST_ROOT"] = "root"
            result = subprocess.run(
                ["sh", str(SCRIPT)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            leftovers = [p.name for p in base.iterdir() if p not in (fake, python)]
            return result, leftovers

    def test_output_and_cleanup(self):
        result, leftovers = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(leftovers, [])
        self.assertNotIn("SECRET_MARKER", result.stdout + result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertRegex(
            result.stdout,
            r"^touch: key=sk-ssh-ed25519@openssh.com touch=yes flags=0x01 counter=present verified=no; no-touch: key=sk-ssh-ed25519@openssh.com touch=no flags=0x00 counter=present verified=no\n$",
        )

    def test_failure_cleans_up(self):
        result, leftovers = self.run_script(fail=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(leftovers, [])
        self.assertNotIn("SECRET_MARKER", result.stdout + result.stderr)

    def test_root_refused(self):
        result, leftovers = self.run_script(root=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(leftovers, [])
