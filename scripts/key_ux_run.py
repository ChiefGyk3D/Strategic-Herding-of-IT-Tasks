"""Preview, sign, or verify a standalone approval receipt from a trusted checkout.

Use trusted local paths for the signing key, allowed signers and output directory.
Firmware is an operator hint. Only the OpenSSH signature is verified here.
"""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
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


def keygen(operation, raw, *options):
    # Supply the exact bytes via stdin. OpenSSH handles PIN entry on the terminal.
    binary = shutil.which("ssh-keygen")
    if binary is None:
        raise ux.KeyUxError("ssh-keygen unavailable")
    # Verified ssh-keygen binary, explicit argv list, shell=False, fixed minimal env.
    return subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args
        [Path(binary).absolute(), "-Y", operation, *options, "-n", NAMESPACE],
        input=raw,
        stdout=subprocess.PIPE if operation == "sign" else subprocess.DEVNULL,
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


def sign(args, request, capability):
    raw = ux.build_receipt_bytes(request, capability, issued_at=int(time.time()))
    with (
        new_output(args.out) as receipt,
        new_output(Path(str(args.out) + ".sig")) as signature,
    ):
        signed = keygen("sign", raw, "-f", args.key)
        if not signed:
            raise ValueError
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
    keygen(
        "verify", raw, "-f", args.allowed_signers, "-I", args.principal, "-s", args.sig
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
        capability = ux.select_backend(args.firmware)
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
            sign(args, request, capability)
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
