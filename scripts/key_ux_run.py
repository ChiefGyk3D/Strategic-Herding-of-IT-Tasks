"""Preview, sign, or verify a standalone approval receipt from a trusted checkout.

Use trusted local paths for the signing key, allowed signers and output directory.
Firmware is an operator hint. Only the OpenSSH signature is verified here.
"""

import argparse
import base64
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shit import approval_ux as ux
from shit._text import read_bounded

NAMESPACE = "shit-key-ux-v1"
TIMEOUT = 20


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostic can echo arbitrary input.
        self.exit(2, "Invalid arguments. See --help.\n")


def parse_args(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("detect", "prompt", "sign", "verify"):
        command = commands.add_parser(name, allow_abbrev=False)
        if name in ("detect", "verify"):
            command.add_argument("--json", action="store_true")
        if name != "verify":
            command.add_argument("--firmware")
        if name != "detect":
            command.add_argument("--action", required=True)
            command.add_argument("--digest", required=True)
            command.add_argument("--scope", required=True)
        if name in ("prompt", "sign"):
            command.add_argument("--target", required=True)
            command.add_argument("--ttl", type=int, default=120)
        if name == "sign":
            command.add_argument("--key", type=Path, required=True)
            command.add_argument("--out", type=Path, required=True)
        if name == "verify":
            for option in ("receipt", "sig", "allowed-signers", "replay-dir"):
                command.add_argument("--" + option, type=Path, required=True)
            command.add_argument("--principal", required=True)
    return parser.parse_args(argv)


def _trusted_ssh_keygen():
    for directory in ("/usr/local/bin", "/usr/bin", "/bin"):
        candidate = Path(directory) / "ssh-keygen"
        try:
            # Walk top down without resolving aliases through untrusted directories.
            for parent in reversed(candidate.parents):
                info = os.lstat(parent)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != 0
                    or info.st_mode & 0o022
                ):
                    break
            else:
                info = os.lstat(candidate)
                if (
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == 0
                    and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
                    and info.st_mode & 0o111
                ):
                    return str(candidate)
        except OSError:
            continue
    raise ux.KeyUxError("ssh-keygen-untrusted")


def keygen(operation, raw, *options):
    args = (
        ["-y", *options]
        if operation == "public"
        else ["-Y", operation, *options, "-n", NAMESPACE]
    )
    # Supply the exact bytes via stdin. OpenSSH handles PIN entry on the terminal.
    binary = _trusted_ssh_keygen()
    # Verified system ssh-keygen binary, explicit argv list, shell=False, fixed minimal env.
    return subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
        [binary, *args],
        input=raw,
        stdout=subprocess.PIPE if operation != "verify" else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"LC_ALL": "C"},
        timeout=TIMEOUT,
        check=True,
        shell=False,
    ).stdout


@contextmanager
def new_output(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(fd, 0o600)
            yield stream
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def sign(args, request):
    raw = ux.build_receipt_bytes(request, issued_at=int(time.time()))
    public = keygen("public", b"", "-f", args.key)
    parts = public.split(maxsplit=2)
    if len(public.splitlines()) != 1 or len(parts) < 2:
        raise ux.KeyUxError("invalid signing key")
    blob = ux.hardware_key_blob(parts[0], parts[1])
    with (
        new_output(args.out) as receipt,
        new_output(Path(str(args.out) + ".sig")) as signature,
    ):
        signed = keygen("sign", raw, "-f", args.key)
        # Bind the returned SSHSIG v1 public key to the checked key even if
        # the signing path changed between OpenSSH invocations.
        lines = signed.splitlines()
        if (
            len(lines) < 3
            or lines[0] != b"-----BEGIN SSH SIGNATURE-----"
            or lines[-1] != b"-----END SSH SIGNATURE-----"
            or not base64.b64decode(b"".join(lines[1:-1]), validate=True).startswith(
                b"SSHSIG\x00\x00\x00\x01" + len(blob).to_bytes(4, "big") + blob
            )
        ):
            raise ux.KeyUxError("unexpected signing key")
        receipt.write(raw)
        receipt.flush()
        signature.write(signed)


def verify(args):
    raw = read_bounded(
        args.receipt, ux.MAX_RECEIPT_BYTES, base=args.receipt.absolute().parent
    )
    fields = ux.validate_receipt_bytes(
        raw,
        expected_action=args.action,
        expected_target_digest=args.digest,
        expected_scope=args.scope,
        now=int(time.time()),
    )
    if not args.principal.strip():
        raise ValueError
    sig_bytes = read_bounded(args.sig, 16384, base=args.sig.absolute().parent)
    signers_bytes = ux.read_signers(args.allowed_signers)
    ux.validate_signers(signers_bytes)
    with tempfile.TemporaryDirectory() as folder:
        # tempfile.TemporaryDirectory creates mode 0700 atomically via mkdtemp.
        pinned_sig = Path(folder) / "receipt.sig"
        pinned_signers = Path(folder) / "allowed_signers"
        with new_output(pinned_sig) as s_out:
            s_out.write(sig_bytes)
        with new_output(pinned_signers) as a_out:
            a_out.write(signers_bytes)
        keygen(
            "verify",
            raw,
            "-f",
            pinned_signers,
            "-I",
            args.principal,
            "-s",
            pinned_sig,
        )
    ux.claim_nonce(
        args.replay_dir, fields["nonce"], fields["expires_at"], now=int(time.time())
    )
    if int(time.time()) > fields["expires_at"]:
        raise ux.KeyUxError("expired receipt")
    print(json.dumps({"verified": True}) if args.json else "Verified")


def main(argv=None):
    args = parse_args(argv)
    try:
        if args.command == "verify":
            verify(args)
            return 0
        capability = ux.select_backend(
            args.firmware, prefer_ctap23=args.command != "sign"
        )
        if args.command == "detect":
            print(
                json.dumps(asdict(capability), sort_keys=True)
                if args.json
                else capability.label
            )
            return 0
        request = ux.ApprovalRequest(
            args.action,
            args.target,
            args.digest,
            args.scope,
            args.ttl,
            secrets.token_hex(16),
        )
        print(
            *ux.format_prompt(request, capability, timeout_s=TIMEOUT),
            sep="\n",
            flush=True,
        )
        if args.command == "sign":
            sign(args, request)
        return 0
    except ux.KeyUxError as exc:
        reason = exc.reason
    except subprocess.TimeoutExpired:
        reason = "ssh-keygen-timeout"
    except subprocess.CalledProcessError:
        reason = "ssh-keygen-failed"
    except (OSError, ValueError, KeyboardInterrupt):
        reason = "operation-failed"
    if getattr(args, "json", False):
        print(json.dumps({"error": reason}), file=sys.stderr)
    else:
        print(f"Approval refused ({reason}).", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
