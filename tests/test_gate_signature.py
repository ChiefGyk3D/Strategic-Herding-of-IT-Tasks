"""Synthetic SSHSIG parsing tests; these do not establish signature validity."""

import base64
import struct
import unittest
from unittest import mock

import _bootstrap  # noqa: F401

from shit.gate_signature import SignatureError, parse_signature


def string(value):
    return struct.pack(">I", len(value)) + value


def fixture(
    flags=1, key_type=b"sk-ssh-ed25519@openssh.com", namespace=b"shit-approval"
):
    if key_type == b"sk-ecdsa-sha2-nistp256@openssh.com":
        key = (
            string(key_type)
            + string(b"nistp256")
            + string(bytes([4]) + b"k" * 64)
            + string(b"ssh:")
        )
    else:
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

    def test_sk_ecdsa_flags_and_presence(self):
        ecdsa = b"sk-ecdsa-sha2-nistp256@openssh.com"
        self.assertFalse(parse_signature(fixture(1, ecdsa)).user_verified)
        self.assertTrue(parse_signature(fixture(5, ecdsa)).user_verified)
        for flags in (0, 4):
            with self.assertRaisesRegex(SignatureError, "^presence required$"):
                parse_signature(fixture(flags, ecdsa))
        with self.assertRaisesRegex(SignatureError, "^invalid signature$"):
            parse_signature(fixture(0x81, ecdsa))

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
        value = fixture()
        raw = base64.b64decode(b"".join(value.splitlines()[1:-1]))
        key_type = b"sk-ssh-ed25519@openssh.com"
        namespace = b"shit-approval"
        key_start = raw.index(key_type)
        key_bytes = raw.index(b"k" * 32)
        application = raw.index(b"ssh:", key_bytes)
        signature = raw.index(b"s" * 64)
        flags = signature + 64
        counter = flags + 1
        cases = []

        def add(blob, expected, field=None):
            cases.append((blob, expected, field))

        for i in range(len(value)):
            add(value[:i], False)
        # Flip the low bit of each byte. Key material, application, signature
        # bytes and counter values are opaque to this structural parser.
        for start, end, accepted, field in (
            (0, 10, False, None),
            (raw.index(namespace), raw.index(namespace) + len(namespace), False, None),
            (key_start, key_start + len(key_type), False, None),
            (key_bytes, key_bytes + 32, True, "public_key"),
            (application, application + 4, True, "public_key"),
            (signature, signature + 64, True, "signature"),
            (flags, flags + 1, False, None),
            (counter, counter + 4, True, "counter"),
        ):
            for i in range(start, end):
                changed = bytearray(raw)
                changed[i] ^= 1
                expected_value = None
                if field == "counter":
                    expected_value = int.from_bytes(
                        changed[counter : counter + 4], "big"
                    )
                elif field == "signature":
                    expected_value = bytes(changed[signature : signature + 64])
                elif field == "public_key":
                    expected_value = bytes(
                        changed[14 : 14 + int.from_bytes(raw[10:14], "big")]
                    )
                add(
                    armor(bytes(changed)),
                    accepted,
                    (field, expected_value) if field else None,
                )
        for blob in (
            armor(raw + b"x"),
            armor(raw[:flags] + b"x" + raw[flags:]),
            value.replace(b"\n", b"\r\n"),
            value.replace(b"\n", b" \n", 1),
            value.replace(b"=", b"", 1),
            value.replace(b"=", b"==", 1),
        ):
            add(blob, False)
        # A different legal line wrapping carries the identical canonical base64.
        encoded = base64.b64encode(raw)
        add(
            b"-----BEGIN SSH SIGNATURE-----\n"
            + b"\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64))
            + b"\n-----END SSH SIGNATURE-----\n",
            True,
        )
        counts = [0, 0]
        for blob, accepted, field in cases:
            if accepted:
                parsed = parse_signature(blob)
                if field:
                    self.assertEqual(getattr(parsed, field[0]), field[1])
            else:
                with self.assertRaises(SignatureError):
                    parse_signature(blob)
            counts[accepted] += 1
        self.assertEqual(
            counts, [len(value) + 10 + len(namespace) + len(key_type) + 1 + 6, 105]
        )

    def test_mutation_sweep_rejects_accept_all_parser(self):
        with (
            mock.patch(__name__ + ".parse_signature", return_value=None),
            self.assertRaises(AssertionError),
        ):
            self.test_mutations()
