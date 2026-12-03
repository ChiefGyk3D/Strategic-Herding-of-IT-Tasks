"""Reference-only optional provider configuration."""

import unittest

import _bootstrap  # noqa: F401
from test_config import GOOD

from shit import config
from shit.errors import ContractError


def section(backend, reference="ref/provider/api-key", extra=""):
    return GOOD + f'\n[secrets.example-ai]\nbackend = "{backend}"\nreference = "{reference}"\n' + extra


class SecretConfigTests(unittest.TestCase):
    def test_backends(self):
        required = {"doppler", "cyberark", "azure-key-vault", "gcp-secret-manager", "aws-secrets-manager",
                    "hashicorp-vault"}
        self.assertEqual(set(config.SECRET_BACKENDS), required)
        for backend in sorted(required):
            with self.subTest(backend=backend):
                extra = 'project = "example-product"\nconfig = "dev"\n' if backend == "doppler" else ""
                self.assertEqual(config.parse(section(backend, extra=extra))["secrets"]["example-ai"]["backend"], backend)

    def test_rejects_unsafe_values_without_echo(self):
        for backend, ref in [("unknown", "ref/provider/key"), ("cyberark", "sk-example-secret"),
                             ("cyberark", "ref/sk-example-secret"), ("cyberark", "ref/foo;bar"),
                             ("cyberark", "ref/foo bar")]:
            with self.subTest(backend=backend, ref=ref):
                with self.assertRaises(ContractError) as caught:
                    config.parse(section(backend, ref))
                self.assertNotIn(ref, str(caught.exception))

    def test_doppler_requires_selection_and_unknown_fields_rejected(self):
        for text in (section("doppler"), section("cyberark", extra='value = "example"\n')):
            with self.assertRaises(ContractError):
                config.parse(text)

    def test_absent(self):
        self.assertEqual(config.parse(GOOD)["secrets"], {})
