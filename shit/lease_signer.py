"""Signing interface for canonical lease terms. Only the broker runs signers."""

from typing import Protocol


class LeaseSigner(Protocol):
    @property
    def metadata(self) -> dict[str, str]:
        """Public metadata included in the signed terms."""
        ...

    def sign(self, payload: bytes) -> str: ...

    def verify(self, payload: bytes, signature: str) -> bool: ...


def signer_from_config(config: dict) -> LeaseSigner:
    """Construct a broker signer only on explicit request with trusted settings."""
    from shit_lease_broker.signer import signer_from_config as build_signer

    return build_signer(config)
