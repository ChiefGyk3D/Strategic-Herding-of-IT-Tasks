"""Synthetic SSHSIG parsing tests; these do not establish signature validity."""

import base64
import random
import struct
import unittest

import _bootstrap  # noqa: F401

from shit.gate_signature import SignatureError, parse_signature


def string(value):
    return struct.pack(">I", len(value)) + value


def fixture(
    flags=1, key_type=b"sk-ssh-ed25519@openssh.com", namespace=b"shit-approval"
):
    key = string(key_type) + string(b"k" * 32) + string(b"ssh:")
    sig = string(key_type) + string(b"s" * 64) + bytes([flags]) + struct.pack(">I", 7)
    raw = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + string(key)
        + string(namespace)
        + string(b"")
        + string(b"sha256")
        + string(sig)
    )
    return armor(raw)


def armor(raw):
    encoded = base64.b64encode(raw)
    return (
        b"-----BEGIN SSH SIGNATURE-----\n"
        + b"\n".join(encoded[i : i + 70] for i in range(0, len(encoded), 70))
        + b"\n-----END SSH SIGNATURE-----\n"
    )


class SignatureTests(unittest.TestCase):
    def test_valid_and_flags(self):
        for flags, uv in ((1, False), (5, True)):
            self.assertEqual(parse_signature(fixture(flags)).user_verified, uv)
        for flags in (0, 4, 128):
            with self.assertRaises(SignatureError):
                parse_signature(fixture(flags))

    def test_signature_without_user_presence_refused(self):
        with self.assertRaisesRegex(SignatureError, "^presence required$"):
            parse_signature(fixture(0))

    def test_all_truncations(self):
        value = fixture()
        for i in range(len(value)):
            with self.subTest(i=i), self.assertRaises(SignatureError):
                parse_signature(value[:i])

    def test_malformed(self):
        value = fixture()
        raw = base64.b64decode(b"".join(value.splitlines()[1:-1]))
        cases = [
            armor(b"BADMAG" + raw[6:]),
            armor(raw[:6] + struct.pack(">I", 2) + raw[10:]),
            fixture(namespace=b"wrong"),
            fixture(key_type=b"ssh-ed25519"),
            armor(raw + b"x"),
            value.replace(b"\n", b"\r\n"),
            value.replace(b"\n", b" \n", 1),
            b"x" * 16385,
        ]
        for case in cases:
            with (
                self.subTest(case=cases.index(case)),
                self.assertRaises(SignatureError),
            ):
                parse_signature(case)

    def test_mutations(self):
        rng = random.Random(221)
        value = fixture()
        for _ in range(2000):
            data = bytearray(value)
            for _ in range(rng.randrange(1, 5)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                parse_signature(bytes(data))
            except SignatureError:
                pass
