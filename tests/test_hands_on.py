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
if os.environ.get("LD_PRELOAD") or os.environ.get("PYTHONPATH"): sys.exit(99)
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
    def run_script(self, *, fail=False, root=False, test_mode=True, poison=False):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            base = Path(directory)
            fake = base / "ssh-keygen"
            fake.write_text(FAKE)
            fake.chmod(0o700)
            python = base / "python3"
            python.write_text(f"""#!{sys.executable}
import os, sys
if os.environ.get("LD_PRELOAD") or os.environ.get("PYTHONPATH"): sys.exit(99)
if len(sys.argv) == 6 and sys.argv[2] == 'inspect':
    sys.path.insert(0, {str(ROOT)!r})
    from tools import verify_ssh_approval as v
    v._identity = lambda: (os.open(os.devnull, os.O_RDONLY), {{'realpath': '/fake', 'st_dev': 1, 'st_ino': 2, 'uid': 0, 'mode': 0o755, 'sha256': '0' * 64}})
    calls = iter((0, 1, 1))
    v._check = lambda *args: next(calls)
    try:
        print(v.inspect_signature(*sys.argv[3:]))
    except v.VerificationError:
        sys.exit(1)
else:
    sys.exit(99)
""")
            python.chmod(0o700)
            checks = {
                "id": '[ "$#" = 1 ] && [ "$1" = -u ] || exit 99\nprintf "1000\\n"\n',
                "mktemp": '[ "$#" = 1 ] && [ "$1" = -d ] || exit 99\nexec /usr/bin/mktemp "$@"\n',
                "rm": '[ "$#" = 3 ] && [ "$1" = -rf ] && [ "$2" = -- ] || exit 99\nexec /usr/bin/rm "$@"\n',
                "mv": '[ "$#" = 2 ] || exit 99\nexec /usr/bin/mv "$@"\n',
            }
            for name, check in checks.items():
                tool = base / name
                tool.write_text(
                    '#!/bin/sh\n[ -z "${LD_PRELOAD:-}" ] || exit 99\n' + check
                )
                tool.chmod(0o700)
            poison_dir = base / "poison"
            poison_dir.mkdir()
            for name in ("id", "dirname"):
                path = poison_dir / name
                path.write_text("#!/bin/sh\nexit 99\n")
                path.chmod(0o700)
            env = dict(
                os.environ,
                PATH=str(poison_dir) + os.pathsep + os.environ["PATH"],
                TMPDIR=directory,
            )
            if test_mode:
                env["SHIT_HANDS_ON_TEST"] = "1"
                env["SHIT_HANDS_ON_TOOLDIR"] = str(base)
            if poison:
                env["LD_PRELOAD"] = "/nonexistent-test-library.so"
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
            leftovers = [
                p.name
                for p in base.iterdir()
                if p.name
                not in ("ssh-keygen", "python3", "id", "mktemp", "rm", "mv", "poison")
            ]
            return result, leftovers

    def test_output_and_cleanup(self):
        result, leftovers = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(leftovers, [])
        self.assertNotIn("SECRET_MARKER", result.stdout + result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 2)
        self.assertRegex(
            result.stdout.splitlines()[-1] + "\n",
            r"^touch: key=sk-ssh-ed25519@openssh.com touch=yes flags=0x01 counter=present verified=no sha256=0{64} inode=2; no-touch: key=sk-ssh-ed25519@openssh.com touch=no flags=0x00 counter=present verified=no sha256=0{64} inode=2\n$",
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

    def test_poisoned_path_and_environment(self):
        result, leftovers = self.run_script(poison=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(leftovers, [])

    def test_fake_path_id_is_ignored(self):
        result, _ = self.run_script(root=True, test_mode=False)
        self.assertIn("Refusing to run as root", result.stderr)
