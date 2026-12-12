"""Client for an optional, self-hosted, Ollama-compatible local model (issue #25, docs/design/local-model-tier.md).

The product works with no local model at all. This module is used only when `[local_model] enabled = true`
and a caller asks for it (today: `shit digest` with mode `local`). Every call is bounded and fails closed:
a refusal or a failure raises `LocalModelError` with one reason from the closed set `REASONS`, and the
caller falls back to the plain code path and says so. The reason never carries server text.

Rules this module enforces, each with a test:

- nothing is sent unless the text passed in is within `max_prompt_bytes` and the privacy scan finds no
  secret pattern in it;
- the endpoint is a plain http(s) URL set in configuration; plain http to a host that is not this machine
  needs `allow_cleartext = true`;
- the standard library only (urllib), no proxy taken from the environment, no redirect followed, no
  credential sent, a total deadline, and a cap on the bytes read;
- the reply is parsed with the shared model-output validator and the text with its dangerous-text rules,
  and a reply that was cut or whose prompt filled the window is refused.

The returned text is model output: data, never executed, never trusted as an instruction.
"""

import ipaddress
import json
import time
import urllib.error
import urllib.request

from . import config, modelout, privacy

REASONS = (
    "disabled",
    "prompt-too-large",
    "sensitive-text",
    "endpoint-invalid",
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _url(cfg):
    parts = config.parse_endpoint(cfg.get("endpoint"))
    if parts is None:
        raise LocalModelError("endpoint-invalid")
    scheme, host, port, path = parts
    if scheme == "http" and not _is_loopback(host) and not cfg.get("allow_cleartext"):
        raise LocalModelError("cleartext-remote")
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}{path}{PATH}"


def _post(url, body, timeout, limit):
    """POST `body`; return at most `limit` reply bytes. The only function here that touches the network."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    deadline = time.monotonic() + timeout
    try:
        with opener.open(request, timeout=timeout) as response:
            declared = response.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > limit:
                raise LocalModelError("response-too-large")
            chunks, size = [], 0
            while True:
                if time.monotonic() > deadline:
                    raise LocalModelError("timeout")
                block = response.read(min(65536, limit + 1 - size))
                if not block:
                    return b"".join(chunks)
                size += len(block)
                if size > limit:
                    raise LocalModelError("response-too-large")
                chunks.append(block)
    except LocalModelError:
        raise
    except urllib.error.HTTPError as err:
        err.close()
        raise LocalModelError(
            "redirect" if 300 <= err.code < 400 else "http-error"
        ) from None
    except TimeoutError:
        raise LocalModelError("timeout") from None
    except urllib.error.URLError as err:
        slow = isinstance(err.reason, TimeoutError)
        raise LocalModelError("timeout" if slow else "unreachable") from None
    except (OSError, urllib.request.http.client.HTTPException):
        # Fail closed: a broken or malformed reply from the transport is an unreachable model, never an
        # error. (`http.client` is reached through urllib, which already imports it.)
        raise LocalModelError("unreachable") from None


def generate(prompt, cfg):
    """Send `prompt` to the configured model and return its reply text, or raise LocalModelError."""
    if not cfg.get("enabled"):
        raise LocalModelError("disabled")
    if type(prompt) is not str:
        raise LocalModelError("prompt-too-large")
    data = prompt.encode("utf-8", "replace")
    if not data.strip() or len(data) > cfg["max_prompt_bytes"]:
        raise LocalModelError("prompt-too-large")
    if privacy.scan_text(prompt):
        raise LocalModelError("sensitive-text")
    url = _url(cfg)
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
    raw = _post(url, body, cfg["timeout_seconds"], cfg["max_response_bytes"])
    try:
        reply = modelout.parse_json_reply(
            raw.decode("utf-8"),
            schema=_ENVELOPE,
            max_bytes=cfg["max_response_bytes"],
        )
    except (modelout.ModelOutputRejected, UnicodeDecodeError):
        raise LocalModelError("bad-response") from None
    if reply["done"] is not True:
        raise LocalModelError("bad-response")
    # A reply cut at the output limit, or a prompt that filled the window (the server may then have kept
    # only the tail of it), is not a usable answer.
    if reply.get("done_reason") == "length" or (
        reply.get("prompt_eval_count", 0) >= cfg["context_tokens"]
    ):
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
