"""Client for an optional, self-hosted, Ollama-compatible local model (issue #25, docs/design/local-model-tier.md).

The product works with no local model at all. This module is used only when `[local_model] enabled = true`
and a caller asks for it (today: `shit digest` with mode `local`). Every call is bounded and fails closed:
a refusal or a failure raises `LocalModelError` with one reason from the closed set `REASONS`, and the
caller falls back to the plain code path and says so. The reason never carries server text.

Rules this module enforces, each with a test:

- nothing is sent unless the text passed in is within `max_prompt_bytes` and the privacy scan (secret
  patterns and the owner's deny terms) finds nothing in it or in the raw text it was made from;
- the settings that grant trust (turning the tier on, the endpoint, the list of trusted host:port pairs and
  the cleartext opt-in) come only from the user's environment (`resolve`); the same keys in a repository's
  config.toml are ignored and reported. The endpoint must be a plain http(s) URL whose exact host and port
  the user listed in SHIT_LOCAL_MODEL_HOSTS (this machine is not trusted by default, not even loopback);
  names are never looked up (`localhost` is the literal 127.0.0.1) and any other name is refused; plain
  http to a host that is not this machine needs the user's cleartext opt-in; cloud metadata endpoints
  (169.254.169.254, fd00:ec2::254, 100.100.100.200), link-local, multicast, unspecified, 0.0.0.0/8,
  255.255.255.255, and RFC 8215 local-use NAT64 (64:ff9b:1::/48) are unconditionally refused, along with
  IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96), deprecated IPv4-compatible (::/96),
  6to4 (2002::/16), Teredo (2001::/32), and RFC 6052 well-known NAT64 (64:ff9b::/96) addresses that carry
  a blocked IPv4 target (site-specific NAT64 prefixes outside RFC 6052 and RFC 8215 cannot be inferred
  from an address alone);
- the standard library only (http.client), no proxy, no redirect followed, no credential sent, one
  wall-clock deadline for the whole exchange, and a cap on the bytes read;
- the reply is parsed with the shared model-output validator and the text with its dangerous-text rules,
  and a reply that was cut or whose prompt filled the window is refused.

The returned text is model output: data, never executed, never trusted as an instruction.
"""

import http.client
import ipaddress
import json
import os
import threading
import time

from . import config, modelout, privacy
from .errors import ShitError

REASONS = (
    "disabled",
    "repo-settings-ignored",
    "prompt-too-large",
    "sensitive-text",
    "endpoint-invalid",
    "endpoint-not-trusted",
    "cleartext-remote",
    "unreachable",
    "timeout",
    "redirect",
    "http-error",
    "response-too-large",
    "bad-response",
    "truncated",
    "bad-output",
)
PATH = "/api/generate"
ENV_HOSTS = "SHIT_LOCAL_MODEL_HOSTS"
ENV_ENABLED = "SHIT_LOCAL_MODEL_ENABLED"
ENV_ENDPOINT = "SHIT_LOCAL_MODEL_ENDPOINT"
ENV_CLEARTEXT = "SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT"
# [local_model] keys that grant trust: read only from the user's environment, ignored in a repository.
TRUST_KEYS = ("enabled", "endpoint", "allow_cleartext")
READ_SIZE = 8192
_CHARS_PER_TOKEN = (
    8  # generous: a longer reply than this many characters per allowed token is refused
)
_ENVELOPE = modelout.Schema.object(
    {
        "response": modelout.Schema.string(),
        "done": modelout.Schema.boolean(),
        "done_reason": modelout.Schema.string(),
        "prompt_eval_count": modelout.Schema.integer(),
    },
    required=("response", "done"),
    allow_extra=True,
)


class LocalModelError(Exception):
    """A refusal or failure; `reason` is one of REASONS and nothing else is carried."""

    def __init__(self, reason):
        if reason not in REASONS:
            raise ValueError("unknown reason")
        super().__init__(reason)
        self.reason = reason


_LOOPBACK4 = ipaddress.ip_network("127.0.0.0/8")
_LOOPBACK6 = ipaddress.ip_address("::1")
_METADATA_HOSTS = frozenset(
    ipaddress.ip_address(addr)
    for addr in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200")
)
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_BROADCAST4 = ipaddress.ip_address("255.255.255.255")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")


def _embedded_addresses(address):
    """Yield `address` and any IPv4 address carried in checked IPv6 transition prefixes.

    Checked prefixes: IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96), 6to4 (2002::/16),
    Teredo (2001::/32), RFC 6052 well-known NAT64 (64:ff9b::/96), and deprecated IPv4-compatible
    (::/96 excluding ::1). RFC 8215 local-use NAT64 (64:ff9b:1::/48) is blocked unconditionally in
    `_is_blocked_address` because its embedded IPv4 bit positions depend on site prefix length.
    """
    yield address
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            yield address.ipv4_mapped
        if address.sixtofour is not None:
            yield address.sixtofour
        if address.teredo is not None:
            yield address.teredo[0]
            yield address.teredo[1]
        if (
            address in _NAT64
            or address in _IPV4_TRANSLATED
            or (int(address) < 2**32 and address != _LOOPBACK6)
        ):
            yield ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)


def _is_blocked_address(host):
    """True for cloud metadata, link-local, multicast, unspecified, 0/8, broadcast, RFC 8215 NAT64, or checked transition forms carrying them."""
    if host.lower() == "localhost":
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    if isinstance(address, ipaddress.IPv6Address) and address in _NAT64_LOCAL:
        return True
    for candidate in _embedded_addresses(address):
        if (
            candidate in _METADATA_HOSTS
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_unspecified
        ):
            return True
        if isinstance(candidate, ipaddress.IPv4Address) and (
            candidate in _THIS_NETWORK or candidate == _BROADCAST4
        ):
            return True
    return False


def _is_loopback(host):
    """True only for `localhost`, an IPv4 address in 127.0.0.0/8 and exactly `::1`.

    Any IPv6 transition form (::ffff:0:0/96, ::ffff:0:0:0/96, ::/96, 2002::/16, 2001::/32,
    64:ff9b::/96, 64:ff9b:1::/48) is never loopback here, and an IPv4 spelling the standard library
    does not accept (decimal, octal, hex, short forms) is just a name.
    """
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 4:
        return address in _LOOPBACK4
    return address == _LOOPBACK6


def _entry(item):
    """One SHIT_LOCAL_MODEL_HOSTS entry as (host, port), or None.

    The form is `host:port` or `[ipv6]:port`; the host is an IP literal or exactly `localhost`, and the port
    is explicit. Anything else (a name, no port, a bad port) is ignored.
    """
    item = item.strip()
    if item.startswith("["):
        host, bracket, rest = item[1:].partition("]")
        port = rest[1:] if bracket and rest.startswith(":") else ""
    else:
        host, _, port = item.rpartition(":")
        if ":" in host:  # an IPv6 address must be in brackets
            return None
    if (
        not port.isascii()
        or not port.isdigit()
        or len(port) > 5
        or not 1 <= int(port) <= 65535
    ):
        return None
    if host.lower() == "localhost":
        return "localhost", int(port)
    try:
        canonical = str(ipaddress.ip_address(host))
    except ValueError:
        return None
    if _is_blocked_address(canonical):
        return None
    return canonical, int(port)


def _listed(host, port, env):
    """Whether the user listed exactly this host and port in SHIT_LOCAL_MODEL_HOSTS (normalised).

    Names are never listable except `localhost`: any other name has to be looked up, and the lookup can
    change between the check and the connection, or hang.
    """
    if host.lower() == "localhost":
        wanted = "localhost"
    else:
        try:
            wanted = str(ipaddress.ip_address(host))
        except ValueError:
            return False
    return any(
        _entry(item) == (wanted, port) for item in (env.get(ENV_HOSTS) or "").split(",")
    )


def _trusted(host, port, env):
    """Whether this endpoint may receive text: only the exact host and port the user listed.

    Trust is granted by the user's environment variable `SHIT_LOCAL_MODEL_HOSTS` (comma-separated
    `host:port` entries, exact), never by a repository and never by default: not even this machine, since
    any loopback port may be some other service. The one name accepted is `localhost`, and it is never
    looked up (see `_parts`).
    """
    return _listed(host, port, env)


def resolve(section, env=None):
    """The effective local-model settings, with the trust-granting keys taken only from the environment.

    `section` is the validated `[local_model]` table, which may come from a repository. Its model name and
    limits are used; `enabled`, `endpoint` and `allow_cleartext` are not. They come from the user's
    environment (SHIT_LOCAL_MODEL_ENABLED=1, SHIT_LOCAL_MODEL_ENDPOINT, SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT=1),
    and the trusted host list from SHIT_LOCAL_MODEL_HOSTS (see `_trusted`).

    Returns (settings, ignored): `settings` is None unless the user enabled the tier and the table names a
    model; `ignored` lists the trust keys the repository set to something other than the default (their
    values are never used or echoed).
    """
    env = os.environ if env is None else env
    defaults = config.DEFAULTS["local_model"]
    ignored = tuple(key for key in TRUST_KEYS if section.get(key) != defaults[key])
    if env.get(ENV_ENABLED) != "1" or not section.get("model"):
        return None, ignored
    effective = dict(section)
    effective["enabled"] = True
    effective["endpoint"] = env.get(ENV_ENDPOINT, "")
    effective["allow_cleartext"] = env.get(ENV_CLEARTEXT) == "1"
    return effective, ignored


def _parts(cfg, env):
    parts = config.parse_endpoint(cfg.get("endpoint"))
    if parts is None:
        raise LocalModelError("endpoint-invalid")
    scheme, host, port, path = parts
    if _is_blocked_address(host) or not _trusted(host, port, env):
        raise LocalModelError("endpoint-not-trusted")
    if scheme == "http" and not _is_loopback(host) and not cfg.get("allow_cleartext"):
        raise LocalModelError("cleartext-remote")
    if host.lower() == "localhost":
        # Never look the name up: dial the literal loopback address, but keep the name for the Host header
        # and for certificate verification, so a certificate for `localhost` verifies in full.
        return scheme, host, port, path + PATH, "127.0.0.1"
    return scheme, host, port, path + PATH, None


def _expire(conn, expired):
    """The wall-clock deadline: wake whatever the exchange is blocked on, in any phase."""
    expired.set()
    sock = conn.sock
    if sock is not None:
        try:
            sock.shutdown(
                2
            )  # both directions; wakes a blocked read, write or handshake
        except OSError:
            pass


def _post(parts, body, timeout, limit):
    """POST `body`; return at most `limit` reply bytes. The only function here that touches the network.

    One wall-clock deadline covers the whole exchange: connecting, sending, the status line and headers
    and the body, however slowly the server sends them. No name is ever looked up (the host is an IP
    literal; see `_parts`), so nothing blocks outside it. There is no proxy, no redirect and no credential by construction.
    """
    scheme, host, port, path, address = parts
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    if address:
        # `_create_connection` is the connection's own dial function; only the address it dials changes.
        dial = conn._create_connection
        conn._create_connection = lambda target, *args, **kw: dial(
            (address, target[1]), *args, **kw
        )
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    expired = threading.Event()
    deadline = time.monotonic() + timeout
    timer = threading.Timer(timeout, _expire, (conn, expired))
    timer.daemon = True
    timer.start()
    try:
        conn.connect()
        if expired.is_set():
            raise LocalModelError("timeout")
        conn.request(
            "POST",
            path,
            body=body,
            headers=headers,
        )
        response = conn.getresponse()
        if 300 <= response.status < 400:
            raise LocalModelError("redirect")
        if response.status != 200:
            raise LocalModelError("http-error")
        declared = (response.getheader("Content-Length") or "").strip()
        if declared:
            if not (declared.isascii() and declared.isdigit()):
                raise LocalModelError("bad-response")
            trimmed = declared.lstrip("0") or "0"
            if len(trimmed) > len(str(max(limit, 0))):
                raise LocalModelError("response-too-large")
            if len(declared) > 64:
                raise LocalModelError("bad-response")
            try:
                declared_len = int(trimmed)
            except ValueError:
                raise LocalModelError("bad-response") from None
            if declared_len > limit:
                raise LocalModelError("response-too-large")
        chunks, size = [], 0
        while True:
            if expired.is_set() or time.monotonic() > deadline:
                raise LocalModelError("timeout")
            block = response.read1(min(READ_SIZE, limit + 1 - size))
            if not block:
                if expired.is_set():
                    raise LocalModelError("timeout")
                return b"".join(chunks)
            size += len(block)
            if size > limit:
                raise LocalModelError("response-too-large")
            chunks.append(block)
    except LocalModelError:
        raise
    except TimeoutError:
        raise LocalModelError("timeout") from None
    except (OSError, http.client.HTTPException):
        # Fail closed: any transport failure is an unreachable or slow model, never an error.
        raise LocalModelError(
            "timeout" if expired.is_set() else "unreachable"
        ) from None
    finally:
        timer.cancel()
        conn.close()


def _screen(prompt, raw, cfg, repo, env):
    """Refuse text that looks like it holds a secret or a deny-listed term; fail closed on a bad deny file."""
    terms = ()
    deny = privacy.resolve_deny_path(None, env)
    if deny:
        if repo is None:
            raise LocalModelError("sensitive-text")
        try:
            terms = privacy.load_deny(deny, repo)
        except ShitError:
            raise LocalModelError("sensitive-text") from None
    # The text as the caller received it, before any cleaning or cutting, then the prompt itself.
    for text in (raw, prompt):
        if text is None:
            continue
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        if privacy.scan_text(text, terms):
            raise LocalModelError("sensitive-text")


def generate(prompt, cfg, *, raw=None, repo=None, env=None):
    """Send `prompt` to the configured model and return its reply text, or raise LocalModelError.

    `raw` is the text the prompt was made from, before any cleaning or cutting; it is scanned too.
    `repo` is the project root, needed to read the owner's deny file (a deny file that is configured
    but unusable refuses the send). `env` is the environment (default: the process environment).
    """
    env = os.environ if env is None else env
    if not cfg.get("enabled"):
        raise LocalModelError("disabled")
    if type(prompt) is not str:
        raise LocalModelError("prompt-too-large")
    data = prompt.encode("utf-8", "replace")
    if not data.strip() or len(data) > cfg["max_prompt_bytes"]:
        raise LocalModelError("prompt-too-large")
    parts = _parts(cfg, env)
    _screen(prompt, raw, cfg, repo, env)
    body = json.dumps(
        {
            "model": cfg["model"],
            "prompt": prompt,
            "stream": False,
            "options": {
                "num_ctx": cfg["context_tokens"],
                "num_predict": cfg["max_output_tokens"],
                "temperature": 0,
            },
        }
    ).encode("utf-8")
    reply_bytes = _post(parts, body, cfg["timeout_seconds"], cfg["max_response_bytes"])
    try:
        reply = modelout.parse_json_reply(
            reply_bytes.decode("utf-8"),
            schema=_ENVELOPE,
            max_bytes=cfg["max_response_bytes"],
        )
    except (modelout.ModelOutputRejected, UnicodeDecodeError):
        raise LocalModelError("bad-response") from None
    if reply["done"] is not True:
        raise LocalModelError("bad-response")
    # A reply cut at the output limit, or a prompt that filled the window (the server may then have kept
    # only the tail of it), is not a usable answer.
    if reply.get("done_reason") == "length":
        raise LocalModelError("truncated")
    # The count is optional in the envelope schema but required here: without it the window guard cannot
    # work, so a missing, null, non-integer (a bool is not one) or negative count is an unusable reply.
    count = reply.get("prompt_eval_count")
    if type(count) is not int or count < 0:
        raise LocalModelError("bad-response")
    if count >= cfg["context_tokens"]:
        raise LocalModelError("truncated")
    text = reply["response"].strip()
    if not text:
        raise LocalModelError("bad-output")
    try:
        # Links and markup are harmless inside the plain-text frame that prints this; control characters,
        # bidirectional controls, backticks and shell constructs are always refused.
        return modelout.bounded_text(
            text,
            cfg["max_output_tokens"] * _CHARS_PER_TOKEN,
            allow_links=True,
            allow_markup=True,
        )
    except modelout.ModelOutputRejected:
        raise LocalModelError("bad-output") from None
