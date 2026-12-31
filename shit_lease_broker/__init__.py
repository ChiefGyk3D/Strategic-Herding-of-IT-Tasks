"""Local approval lease transport, kept separate from the offline task package."""

import os
import re
import socket
import stat
import struct
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from shit import approvalbroker as wire

_MAX_CONNECTIONS = 16
_MAX_PER_PID = 4
_MAX_PER_UID = 8
_MAX_UNKNOWN = 4
_CLIENT = {"broker_uid", "socket_path"}
_SERVER = {
    "operator_uid",
    "caller_uid",
    "store_path",
    "signer",
}
_SIGNER = {
    "ssh_keygen",
    "signer_timeout_seconds",
    "key",
    "allowed_signers",
    "principal",
    "firmware",
    "helper",
}
_FIELDS = {
    "grant": {
        "scope",
        "issues",
        "ttl_seconds",
        "budget_microusd_cap",
        "max_calls",
        "note",
    },
    "list": {"offset", "limit"},
    "revoke": {"lease_id"},
    "authorize": {"lease_id", "scope", "issue", "cost_microusd"},
    "overflow": {"lease_id", "issue", "provider", "data_class", "prompt"},
}


def _trusted_parent(path):
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("absolute path required")
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
            raise PermissionError
        if info.st_mode & 0o022 and not (
            parent != path.parent and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        ):
            raise PermissionError


def read_config(path, *, server):
    """Read a policy only from the invoking account or root. Never take policy over IPC."""
    _trusted_parent(path)
    with open(
        path, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)
    ) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o022
        ):
            raise PermissionError
        body = stream.read(8193)
    if len(body) > 8192:
        raise ValueError("oversize policy")
    policy = tomllib.loads(body.decode())
    cfg = policy.get("leases")
    required = _CLIENT | (_SERVER if server else set())
    if (
        not isinstance(cfg, dict)
        or not required <= cfg.keys()
        or cfg.keys()
        - _CLIENT
        - _SERVER
        - _SIGNER
        - {"timeout_seconds", "allowed_scopes", "max_ttl_seconds"}
    ):
        raise ValueError("invalid policy")
    timeout = cfg.setdefault("timeout_seconds", 120)
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ValueError("invalid timeout")
    uids = [cfg[k] for k in ("broker_uid", "operator_uid", "caller_uid") if k in cfg]
    if any(type(uid) is not int or not 0 <= uid < 2**32 - 1 for uid in uids) or len(
        set(uids)
    ) != len(uids):
        raise ValueError("distinct UIDs required")
    if (cfg["broker_uid"] == os.geteuid()) != server:
        raise PermissionError
    for key in ("socket_path", "store_path") if server else ("socket_path",):
        raw = cfg[key]
        if (
            not isinstance(raw, str)
            or not raw.startswith("/")
            or ".." in Path(raw).parts
        ):
            raise ValueError("invalid path")
    if server:
        _trusted_parent(Path(cfg["socket_path"]))
        if not isinstance(cfg.get("allowed_scopes", []), list):
            raise ValueError("invalid scopes")
        overflow = policy.get("overflow", {})
        if not isinstance(overflow, dict):
            raise ValueError("invalid overflow policy")
        if "providers" in overflow or "enabled" in overflow:
            from shit import overflow_runner

            budgets = policy.get("budgets", {})
            overflow_runner.validate_config(overflow, budgets)
            cfg.update(overflow=overflow, budgets=budgets)
            for key in ("repos", "dlp"):
                if key in policy:
                    cfg[key] = policy[key]
    return cfg


def _peer_credentials(conn):
    if not hasattr(socket, "SO_PEERCRED"):
        raise PermissionError
    try:
        pid, uid, _ = struct.unpack(
            "iII",
            conn.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII")
            ),
        )
    except struct.error as exc:
        raise PermissionError from exc
    if pid <= 0 or uid == 2**32 - 1:
        raise PermissionError
    return pid, uid


def _peer_uid(conn):
    return _peer_credentials(conn)[1]


def _send(conn, value):
    body = wire.encode_canonical(value).encode()
    if len(body) > wire.MAX_FRAME_BYTES:
        raise ValueError("oversize frame")
    conn.sendall(struct.pack(">I", len(body)) + body)


def _receive(conn, seconds):
    deadline = time.monotonic() + seconds

    def read(size):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        conn.settimeout(remaining)
        return conn.recv(size)

    body = wire.read_frame(read, deadline_seconds=seconds)
    value = wire._parse_canonical_value(body)
    if not isinstance(value, dict):
        raise wire.FrameError("bad_frame")
    return value


def call(cfg, action, fields):
    uid = cfg["broker_uid"]
    path = wire.verify_socket_path(cfg["socket_path"], expected_uid=uid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(wire.DEFAULT_TIMEOUT_SECONDS)
        conn.connect(path)
        if _peer_uid(conn) != uid:
            raise PermissionError
        _send(conn, {"action": action, "fields": fields})
        reply = _receive(conn, cfg["timeout_seconds"])
    if reply.keys() != {"result"} or not isinstance(
        reply["result"], list if action == "list" else dict
    ):
        raise PermissionError
    result = reply["result"]
    if action == "overflow":
        if result.keys() != {"content"} or type(result["content"]) is not str:
            raise PermissionError
        return result
    for row in result if action == "list" else [result]:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("lease_id"), str)
            or not re.fullmatch("[0-9a-f]{32}", row["lease_id"])
        ):
            raise PermissionError
        if action in ("authorize", "revoke") and row["lease_id"] != fields["lease_id"]:
            raise PermissionError
        if action == "authorize" and (
            row.get("scope") != fields["scope"]
            or not isinstance(row.get("issues"), list)
            or fields["issue"] not in row["issues"]
            or row.get("revoked_at", True) is not None
            or type(row.get("calls_used")) is not int
            or row["calls_used"] < 1
            or type(row.get("budget_microusd_spent")) is not int
            or row["budget_microusd_spent"] < fields["cost_microusd"]
        ):
            raise PermissionError
    return result


def _request(conn, cfg, uid):
    if uid not in (cfg["operator_uid"], cfg["caller_uid"]):
        raise PermissionError
    request = _receive(conn, wire.READ_DEADLINE_SECONDS)
    if request.keys() != {"action", "fields"}:
        raise ValueError("invalid request")
    action, fields = request["action"], request["fields"]
    if (
        not isinstance(action, str)
        or not isinstance(fields, dict)
        or fields.keys() != _FIELDS.get(action)
    ):
        raise ValueError("invalid fields")
    if action in ("grant", "revoke") and uid != cfg["operator_uid"]:
        raise PermissionError
    if action in ("authorize", "overflow") and uid != cfg["caller_uid"]:
        raise PermissionError
    if action == "list":
        offset, limit = fields["offset"], fields["limit"]
        if (
            type(offset) is not int
            or offset < 0
            or (limit is not None and (type(limit) is not int or limit < 1))
        ):
            raise ValueError("invalid page")
    return action, fields


def _dispatch(store, cfg, uid, action, fields):
    if action == "overflow":
        from shit import overflow_runner

        return overflow_runner.run(store, cfg, uid, **fields)
    if action == "authorize":
        return store.authorize_lease(caller_uid=uid, **fields)
    if action == "list":
        return store.list_leases(caller_uid=uid, **fields)
    if action == "grant":
        return store.grant(caller_uid=uid, target_uid=cfg["caller_uid"], **fields)
    if action == "revoke":
        return store.revoke(caller_uid=uid, **fields)
    raise PermissionError


class _RefusalLimiter:
    """Share refusal audit limits across the broker's connection workers."""

    WINDOW_SECONDS = 60
    BURST = 8
    OTHER_PEERS = 64

    def __init__(self, cfg):
        # Keep the two configured peers independent even during UID churn.
        self.reserved = (cfg["operator_uid"], cfg["caller_uid"], None)
        self.deadline = None
        self.lock = threading.Lock()

    def __call__(self, uid):
        with self.lock:
            return self._decide(uid)

    def _decide(self, uid):
        now = time.monotonic()
        if self.deadline is None or now >= self.deadline:
            self.deadline = now + self.WINDOW_SECONDS
            self.counts = dict.fromkeys(self.reserved, 0)
        if type(uid) is not int or not 0 <= uid < 2**32 - 1:
            uid = None
        if (
            uid not in self.counts
            and len(self.counts) >= len(self.reserved) + self.OTHER_PEERS
        ):
            uid = None
        count = self.counts.get(uid, 0)
        if count > self.BURST:
            return "suppress"
        self.counts[uid] = count + 1
        return "marker" if count == self.BURST else "record"


def _handle(conn, store, cfg, uid=None):
    if store.refusal_limiter is None:
        store.refusal_limiter = _RefusalLimiter(cfg)
    try:
        try:
            if uid is None:
                uid = _peer_uid(conn)
            action, fields = _request(conn, cfg, uid)
        except (ValueError, OSError):
            store.refuse(caller_uid=uid)
            raise
        result = _dispatch(store, cfg, uid, action, fields)
        try:
            conn.settimeout(wire.DEFAULT_TIMEOUT_SECONDS)
            _send(conn, {"result": result})
        except OSError:
            # Never restart a partial frame with a second write deadline.
            return
    except (ValueError, RecursionError, OverflowError, TypeError, OSError):
        try:
            conn.settimeout(wire.DEFAULT_TIMEOUT_SECONDS)
            _send(conn, {"refused": True})
        except OSError:
            pass


def _connection(conn, store, cfg, uid):
    with conn:
        _handle(conn, store, cfg, uid)


def _has_capacity(peers, cfg, pid, uid):
    # Unknown peers share four workers for audited refusals. Even with one
    # configured UID at its limit, four workers remain for the other role.
    known = (cfg["operator_uid"], cfg["caller_uid"])
    return (
        len(peers) < _MAX_CONNECTIONS
        and sum(p == pid for p, _ in peers) < _MAX_PER_PID
        and sum(u == uid for _, u in peers) < _MAX_PER_UID
        and (uid in known or sum(u not in known for _, u in peers) < _MAX_UNKNOWN)
    )


def _serve_connections(listener, store, cfg):
    store.refusal_limiter = _RefusalLimiter(cfg)
    with ThreadPoolExecutor(max_workers=_MAX_CONNECTIONS) as pool:
        # Only the accept loop owns this bounded map. Reap without waiting
        # so a full pool never stops admission of the next eligible peer.
        pending = {}
        while True:
            conn, _ = listener.accept()
            try:
                try:
                    pid, uid = _peer_credentials(conn)
                except OSError:
                    conn.close()
                    continue
                for task in tuple(pending):
                    if task.done():
                        del pending[task]
                        task.result()
                if not _has_capacity(pending.values(), cfg, pid, uid):
                    conn.close()
                    continue
                task = pool.submit(_connection, conn, store, cfg, uid)
            except Exception:
                conn.close()
                raise
            pending[task] = (pid, uid)
def serve(cfg):
    from shit.approval_leases import LeaseStore

    from .signer import signer_from_config

    store = LeaseStore(
        Path(cfg["store_path"]),
        signer_from_config(cfg),
        **{k: cfg[k] for k in ("allowed_scopes", "max_ttl_seconds") if k in cfg},
    )
    path = Path(cfg["socket_path"])
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        try:
            path.chmod(0o660)
            listener.listen(_MAX_CONNECTIONS)
            _serve_connections(listener, store, cfg)
        finally:
            path.unlink()
