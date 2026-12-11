"""Fail-closed preflight for a future interactive approval command."""


class PreflightError(Exception):
    """The approval prompt must not be shown."""


def require_ready(settings, *, terminal, key_usable):
    """Require configured, probed signing setup and a terminal before prompting.

    The caller supplies a probe that checks the configured method and location;
    only a literal True establishes readiness. This function grants no approval.
    """
    lifetime = settings.get("lifetime_seconds") if type(settings) is dict else None
    valid_lifetime = type(lifetime) is int and 30 <= lifetime <= 3600
    duration = (
        f"{lifetime} seconds"
        if valid_lifetime
        else "unavailable (configure lifetime_seconds)"
    )
    denial = (
        "Configure a usable signing key or token using the configured method and "
        "key location; set method and key_location in approval settings. "
        "A prompt without a terminal cannot approve. "
        f"Challenge lifetime: {duration}."
    )
    if not valid_lifetime or terminal is not True or not callable(key_usable):
        raise PreflightError(denial)
    method, location = settings.get("method"), settings.get("key_location")
    if any(type(value) is not str or not value.strip() for value in (method, location)):
        raise PreflightError(denial)
    try:
        ready = key_usable(method, location)
    except Exception:  # noqa: BLE001 - a broken probe must refuse without leaking details.
        raise PreflightError(denial) from None
    if ready is not True:
        raise PreflightError(denial)
