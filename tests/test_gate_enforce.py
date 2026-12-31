"""Stage 3: per-class tiers enforced at the execution boundary, with no side effect after a refusal."""

import base64
import fcntl
import hashlib
import inspect
import json
import os
import socket
import stat
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from test_gate_signature import armor, string
from test_store_queue import Base

from shit import gate_challenge, gate_enforce, gate_policy, gate_signature, gate_store

ROOT_FOR_POLICY = Path(tempfile.gettempdir())
POLICY = """
schema_version = 1
policy_id = "pol1"
[spend]
threshold = 100
unit = "units"
[models]
expensive = ["big-model"]
[guard]
paths = ["guard.yaml", "rules/", "deep/dir/file.yaml"]
[secrets]
scopes = ["prod-db"]
[live_assets]
resources = ["overlay-main"]
"""
CASES = {
    "spend": ({"amount": 500, "unit": "units"}, {"amount": 5, "unit": "units"}),
    "model-tier": ({"model": "big-model"}, {"model": "small-model"}),
    "guard-change": ({"path": "rules/x.txt"}, {"path": "docs/readme.md"}),
    "secret-scope": ({"scope": "prod-db"}, {"scope": "other"}),
    "live-asset-write": ({"resource": "overlay-main"}, {"resource": "scratch"}),
}


class Effects:
    """Test adapter. parse is deliberately sloppy (plain json.loads, last duplicate key wins)."""

    def __init__(self):
        self.calls, self.parsed, self.targets, self.seen = [], [], [], 0

    def parse(self, payload):
        self.seen += 1
        data = json.loads(payload)
        self.parsed.append(data)
        return data

    def apply(self, operation, target=None):
        self.calls.append(operation)
        self.targets.append(
            None
            if target is None
            else (target.relative, target.name, target.dir_fd is not None)
        )
        return "done"


class Records:
    def __init__(self, fail=False, fail_on=None):
        self.items, self.fail, self.fail_on, self.hook = [], fail, fail_on, None

    def __call__(self, entry):
        if self.fail or entry["decision"] == self.fail_on:
            raise OSError("disk")
        self.items.append(entry)
        if self.hook:
            self.hook(entry)

    def decisions(self):
        return [item["decision"] for item in self.items]


class GateBase(Base):
    def setUp(self):
        super().setUp()
        self.policy = gate_policy.parse_policy(POLICY)
        self.sig = self.signature(1)
        self.key = gate_signature.parse_signature(self.sig).public_key
        self.fp = (
            "SHA256:"
            + base64.b64encode(hashlib.sha256(self.key).digest()).rstrip(b"=").decode()
        )
        self.effects, self.records, self.ack = Effects(), Records(), False
        self.root = Path(self._tmp.name).resolve() / "root"
        for name in ("rules", "docs", "outside-target"):
            (self.root / name).mkdir(parents=True)
        (self.root / "deep" / "dir").mkdir(parents=True)
        for name in (
            "guard.yaml",
            "policy.toml",
            "docs/readme.md",
            "deep/dir/file.yaml",
        ):
            (self.root / name).write_text("x")
        self.adapters = dict.fromkeys(gate_policy.CLASSES, self.effects)
        self.nonce, self.t, self.sigs = 0, 1000, set()

    @staticmethod
    def signature(counter, flags=5):
        kt = b"sk-ssh-ed25519@openssh.com"
        key = string(kt) + string(b"k" * 32) + string(b"ssh:")
        sig = (
            string(kt) + string(b"s" * 64) + bytes([flags]) + struct.pack(">I", counter)
        )
        return armor(
            b"SSHSIG"
            + struct.pack(">I", 1)
            + string(key)
            + string(b"shit-approval")
            + string(b"")
            + string(b"sha256")
            + string(sig)
        )

    def backend(self, key, namespace, message, signature):
        return (
            key == self.key and namespace == "shit-approval" and signature in self.sigs
        )

    def gate(self, policy=None, **kw):
        args = {
            "worker": "worker",
            "conn": self.conn,
            "clock": lambda: self.t + 1,
            "recorder": self.records,
            "verify_signature": self.backend,
            "no_key_active": lambda: self.ack,
            "policy_path": "policy.toml",
            "root": self.root,
            "adapters": self.adapters,
        }
        args.update(kw)
        return gate_enforce.Gate(policy or self.policy, **args)

    def go(self, action_class, fields, *, approval=None, raw=None, **kw):
        payload = raw if raw is not None else json.dumps(fields).encode()
        return self.gate(**kw).run(action_class, payload, approval=approval)

    def approval(
        self, action_class, fields, payload=None, worker="worker", target=None
    ):
        self.nonce += 1
        self.t += 10
        if payload is None:
            payload = json.dumps(fields).encode()
        if target is None and action_class == "guard-change":
            target = fields["path"]
        digest = hashlib.sha256(
            gate_enforce.request_bytes(action_class, fields, payload, target)
        ).hexdigest()
        blob = gate_challenge.challenge_from_digest(
            action_class,
            digest,
            bytes([self.nonce]) * 16,
            self.t,
            self.t + 100,
            worker,
            "pol1",
            self.fp,
        )
        gate_store.issue_challenge(
            self.conn, challenge_bytes=blob, created_by=worker, now=self.t
        )
        sig = self.signature(self.nonce)
        self.sigs.add(sig)
        return gate_enforce.Approval(blob, sig, self.key)


def with_tier(tier):
    return gate_policy.parse_policy(
        POLICY.replace("threshold = 100", f'tier = "{tier}"\nthreshold = 100')
        .replace("expensive", f'tier = "{tier}"\nexpensive')
        .replace("paths =", f'tier = "{tier}"\npaths =')
        .replace("scopes =", f'tier = "{tier}"\nscopes =')
        .replace("resources =", f'tier = "{tier}"\nresources =')
    )


class PolicyTests(unittest.TestCase):
    def test_parse_and_default_tier_a(self):
        policy = gate_policy.parse_policy(POLICY)
        self.assertEqual(set(policy.tiers), set(gate_policy.CLASSES))
        self.assertEqual(set(policy.tiers.values()), {"A"})

    def test_invalid_policies_refused(self):
        bad = [
            POLICY.replace("threshold = 100\n", ""),
            POLICY.replace('unit = "units"', ""),
            POLICY.replace("threshold = 100", "threshold = true"),
            POLICY.replace("threshold = 100", "threshold = -1"),
            POLICY.replace("[spend]", '[spend]\ntier = "C"'),
            POLICY.replace("[spend]", "[spend]\nextra = 1"),
            POLICY + "\n[surprise]\nx = 1",
            POLICY.replace('["big-model"]', "[]"),
            POLICY.replace('["big-model"]', '["a", "a"]'),
            POLICY.replace('"guard.yaml"', '"../escape"'),
            POLICY.replace('"guard.yaml"', '"/abs"'),
            POLICY.replace("schema_version = 1", "schema_version = 2"),
            POLICY.replace('"pol1"', '"bad id"'),
            "not toml [",
            POLICY * 1 + "x" * 70000,
        ]
        for text in bad:
            with (
                self.subTest(text=text[:60]),
                self.assertRaises(gate_policy.PolicyError),
            ):
                gate_policy.parse_policy(text)

    def test_unknown_unconfigured_and_ambiguous_classify_refuse(self):
        policy = gate_policy.parse_policy(POLICY.split("[models]")[0])
        for action, fields in (
            ("nonsense", {}),
            (None, {}),
            ("model-tier", {"model": "x"}),
            ("spend", {"amount": 1, "unit": "other"}),
            ("spend", {"amount": True, "unit": "units"}),
            ("spend", {"amount": 1}),
            ("spend", {"amount": 1, "unit": "units", "x": 1}),
        ):
            with (
                self.subTest(action=action, fields=fields),
                self.assertRaises(gate_policy.PolicyError),
            ):
                policy.classify(
                    action, fields, root=ROOT_FOR_POLICY, policy_path="policy.toml"
                )


class EnforceTests(GateBase):
    def test_every_class_refuses_without_approval_with_no_side_effect(self):
        for action_class, (gated, _) in CASES.items():
            with (
                self.subTest(action_class),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.go(action_class, gated)
            self.assertEqual(caught.exception.reason, "approval-required")
            self.assertEqual(
                caught.exception.handoff,
                {
                    "decision": "deny",
                    "reason": "no-handler",
                    "next_action": "retry-interactively",
                },
            )
        self.assertEqual(self.effects.calls, [])
        self.assertEqual(self.records.decisions(), ["refuse"] * 5)

    def test_every_class_runs_once_with_a_valid_approval(self):
        for action_class, (gated, _) in CASES.items():
            with self.subTest(action_class):
                before = len(self.effects.calls)
                result = self.go(
                    action_class, gated, approval=self.approval(action_class, gated)
                )
                self.assertEqual(result, "done")
                self.assertEqual(len(self.effects.calls), before + 1)
        self.assertEqual(self.records.decisions(), ["allow", "executed"] * 5)
        self.assertEqual({r["tier"] for r in self.records.items}, {"A"})

    def test_ungated_requests_run_without_approval(self):
        for action_class, (_, free) in CASES.items():
            self.go(action_class, free)
        self.assertEqual(len(self.effects.calls), 5)
        self.assertEqual(
            {r["reason"] for r in self.records.items if r["decision"] == "allow"},
            {"not-gated"},
        )

    def test_spend_at_threshold_is_free_and_above_is_gated(self):
        self.go("spend", {"amount": 100, "unit": "units"})
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("spend", {"amount": 101, "unit": "units"})
        self.assertEqual(len(self.effects.calls), 1)

    def test_unknown_and_unconfigured_refuse_without_effect(self):
        small = gate_policy.parse_policy(POLICY.split("[models]")[0])
        for action_class, fields in (
            ("nonsense", {}),
            ("model-tier", {"model": "small"}),
            ("spend", {"amount": 1, "unit": "eur"}),
        ):
            with (
                self.subTest(action_class),
                self.assertRaises(gate_enforce.GateRefused),
            ):
                self.gate(small).run(action_class, json.dumps(fields).encode())
        self.assertEqual(self.effects.calls, [])
        self.assertEqual(self.records.decisions(), ["refuse"] * 3)

    def test_swapped_request_refused_after_approval(self):
        gated = CASES["spend"][0]
        approval = self.approval("spend", gated, b'{"amount":500,"unit":"units"}')
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("spend", gated, approval=approval)  # same fields, other bytes
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("spend", {"amount": 900, "unit": "units"}, approval=approval)
        self.assertEqual(self.effects.calls, [])

    def test_replayed_approval_refused_after_restart(self):
        gated = CASES["secret-scope"][0]
        approval = self.approval("secret-scope", gated)
        self.go("secret-scope", gated, approval=approval)
        for conn in (self.conn, self.connect()):
            with self.assertRaises(gate_enforce.GateRefused):
                self.go("secret-scope", gated, approval=approval, conn=conn)
        self.assertEqual(len(self.effects.calls), 1)

    def test_wrong_worker_and_bad_signature_refused(self):
        gated = CASES["model-tier"][0]
        approval = self.approval("model-tier", gated, worker="other")
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("model-tier", gated, approval=approval)
        approval = self.approval("model-tier", gated)
        with self.assertRaises(gate_enforce.GateRefused):
            self.go(
                "model-tier",
                gated,
                approval=approval,
                verify_signature=lambda *a: False,
            )
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("model-tier", gated, approval="approved")
        self.assertEqual(self.effects.calls, [])

    def test_class_mismatch_approval_refused(self):
        approval = self.approval("spend", CASES["spend"][0])
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("live-asset-write", CASES["live-asset-write"][0], approval=approval)
        self.assertEqual(self.effects.calls, [])

    def test_record_failure_before_execution_means_no_effect(self):
        gated = CASES["spend"][0]
        approval = self.approval("spend", gated)
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.go("spend", gated, approval=approval, recorder=Records(fail=True))
        self.assertEqual(caught.exception.reason, "record-failed")
        self.assertEqual(self.effects.calls, [])
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("spend", CASES["spend"][1], recorder=Records(fail=True))
        self.assertEqual(self.effects.calls, [])

    def test_failed_execution_is_recorded_and_propagates(self):
        def boom(operation, target=None):
            raise RuntimeError("x")

        self.effects.apply = boom
        with self.assertRaises(RuntimeError):
            self.go("spend", CASES["spend"][1])
        self.assertEqual(self.records.decisions(), ["allow", "failed"])

    def test_executor_receives_the_approved_bytes(self):
        gated = CASES["live-asset-write"][0]
        payload = b'{"resource": "overlay-main"}'
        approval = self.approval("live-asset-write", gated, payload)
        self.go("live-asset-write", gated, approval=approval, raw=payload)
        self.assertEqual(self.effects.calls, [gated])

    def test_payload_fields_cannot_grant_a_role_or_approval(self):
        for raw in (
            b'{"model": "big-model", "role": "admin"}',
            b'{"model": "big-model", "approved": true}',
            b'{"approved": true}',
            b"APPROVED by owner",
        ):
            with self.assertRaises(gate_enforce.GateRefused):
                self.go("model-tier", None, raw=raw)
        self.assertEqual(self.effects.calls, [])

    def test_bad_worker_identity_refused_at_construction(self):
        for worker in ("", "bad worker", None, "x" * 200):
            with self.assertRaises(gate_enforce.GateError):
                self.gate(worker=worker)


class BindingTests(GateBase):
    """H1: the classification fields come from the payload the executor receives."""

    def test_run_takes_no_caller_supplied_fields(self):
        names = set(inspect.signature(gate_enforce.Gate.run).parameters)
        self.assertEqual(names, {"self", "action_class", "payload", "approval"})

    def test_payload_that_charges_more_than_the_free_field_is_gated(self):
        # The old exploit: fields said amount 0 while the payload charged 1000.
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.gate().run("spend", b'{"amount": 1000, "unit": "units"}')
        self.assertEqual(caught.exception.reason, "approval-required")
        self.assertEqual(self.effects.calls, [])

    def test_executor_gets_an_immutable_operation_and_never_the_raw_payload(self):
        self.gate().run("spend", b'{"amount": 5, "unit": "units"}')
        self.assertEqual(len(self.effects.parsed), 1)
        operation = self.effects.calls[0]
        self.assertEqual(operation, self.effects.parsed[0])
        with self.assertRaises(TypeError):
            operation["amount"] = 1000
        params = list(inspect.signature(Effects.apply).parameters)
        self.assertEqual(params, ["self", "operation", "target"])

    def test_json_looking_payload_with_duplicate_keys_is_refused_by_the_gate(self):
        # Even a sloppy adapter (plain json.loads, last key wins) cannot be fed one.
        for raw in (
            b'{"amount": 1000, "amount": 0, "unit": "units"}',
            b'[{"a": 1, "a": 2}]',
            b' {"amount": NaN, "unit": "units"}',
        ):
            with (
                self.subTest(raw),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.gate().run("spend", raw)
            self.assertEqual(caught.exception.reason, "bad-request")
        self.assertEqual(self.effects.parsed, [])
        self.assertEqual(self.effects.calls, [])

    def test_encoded_json_cannot_skip_the_strict_check(self):
        dup = '{"amount": 1000, "amount": 0, "unit": "units"}'
        nul = chr(0).encode()
        for raw in (
            bytes.fromhex("efbbbf") + dup.encode(),
            dup.encode("utf-16"),
            dup.encode("utf-16-le"),
            dup.encode("utf-16-be"),
            dup.encode("utf-32"),
            dup.encode("utf-32-le"),
            dup.encode("utf-32-be"),
            b'{"amount": 1,' + nul + b' "unit": "units"}',
            bytes.fromhex("fffe"),
            bytes.fromhex("80") + b"amount=5;unit=units",
            b'{"unit": "' + bytes.fromhex("ff") + b'"}',
        ):
            with (
                self.subTest(raw),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.gate().run("spend", raw)
            self.assertEqual(caught.exception.reason, "bad-request")
        self.assertEqual(self.effects.seen, 0)
        self.assertEqual(self.effects.calls, [])

    def test_ordinary_non_json_payload_still_reaches_its_adapter(self):
        class Kv(Effects):
            def parse(self, payload):
                text = payload.decode("utf-8")
                amount, unit = (part.split("=")[1] for part in text.split(";"))
                return {"amount": int(amount), "unit": unit}

        kv = Kv()
        adapters = dict(self.adapters, spend=kv)
        self.assertEqual(
            self.gate(adapters=adapters).run("spend", b"amount=5;unit=units"),
            "done",
        )
        self.assertEqual(kv.calls, [{"amount": 5, "unit": "units"}])

    def test_oversized_payload_is_refused_before_the_adapter_parses_it(self):
        seen = []

        class Spy(Effects):
            def parse(self, payload):
                seen.append(len(payload))
                return {"amount": 1, "unit": "units"}

        raw = b"x" * (gate_enforce.MAX_PAYLOAD + 1)
        adapters = dict(self.adapters, spend=Spy())
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.gate(adapters=adapters).run("spend", raw)
        self.assertEqual(caught.exception.reason, "bad-request")
        self.assertEqual(seen, [])

    def test_strict_json_helper_rejects_duplicates_and_constants(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b"[1,", b'{"a":{"b":1,"b":2}}'):
            with self.subTest(raw), self.assertRaises(gate_enforce.GateError):
                gate_enforce.parse_json_strict(raw)
        self.assertEqual(gate_enforce.parse_json_strict(b'{"a":[1,2]}'), {"a": [1, 2]})

    def test_non_json_values_in_an_operation_are_refused(self):
        for value in (
            {1: 2},
            object(),
            {"a": b"x"},
            {"a": {"b": {"c": [[[[[[[[[1]]]]]]]]]}}},
        ):
            adapter = type("A", (Effects,), {"parse": lambda s, p, v=value: v})()
            with self.assertRaises(gate_enforce.GateRefused):
                self.gate(adapters=dict(self.adapters, spend=adapter)).run(
                    "spend", b"{}"
                )

    def test_missing_or_broken_adapter_refuses(self):
        adapters = dict(self.adapters)
        del adapters["spend"]
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate(adapters=adapters).run("spend", b"{}")

        class Broken(Effects):
            def parse(self, payload):
                raise ValueError("x")

        for adapter in (Broken(), type("L", (Effects,), {"parse": lambda s, p: [1]})()):
            adapters = dict(self.adapters, spend=adapter)
            with self.assertRaises(gate_enforce.GateRefused) as caught:
                self.gate(adapters=adapters).run("spend", b"{}")
            self.assertEqual(caught.exception.reason, "bad-request")
        self.assertEqual(self.effects.calls, [])

    def test_bad_adapters_refused_at_construction(self):
        for adapters in (None, {"spend": object()}, {"nonsense": self.effects}, []):
            with self.assertRaises(gate_enforce.GateError):
                self.gate(adapters=adapters)


class GuardPathTests(GateBase):
    def refused(self, path, reason="approval-required"):
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.go("guard-change", {"path": path})
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(self.effects.calls, [])

    def test_guard_paths_normalize_and_policy_file_is_protected(self):
        for path in (
            "./guard.yaml",
            "docs/../guard.yaml",
            "rules/new.txt",
            "policy.toml",
        ):
            with self.subTest(path):
                self.refused(path)
        for path in ("../guard.yaml", "/etc/x", ""):
            with self.subTest(path):
                self.refused(path, "bad-request")

    def test_normalize_path_collapses_dots_and_refuses_escapes(self):
        norm = gate_policy.normalize_path
        self.assertEqual(norm("x//y/./z"), "x/y/z")
        self.assertEqual(norm("a/../b/"), "b/")
        for bad in ("a/..", ".", "./", "..", "a/../..", "../x", "/x", "a\\b", ""):
            with self.subTest(bad), self.assertRaises(gate_policy.PolicyError):
                norm(bad)

    def test_protected_directory_itself_and_parents_are_gated(self):
        for path in ("rules", "rules/", "deep", "deep/dir"):
            with self.subTest(path):
                self.refused(path)
        self.go("guard-change", {"path": "docs/readme.md"})
        self.assertEqual(len(self.effects.calls), 1)

    def test_any_symlink_on_a_guard_path_is_refused(self):
        os.symlink("guard.yaml", self.root / "alias.yaml")
        os.symlink("rules", self.root / "ruleslink")
        os.symlink("policy.toml", self.root / "pol-alias")
        os.symlink("nowhere", self.root / "dangling")
        os.symlink(tempfile.gettempdir(), self.root / "escape")
        for path in (
            "alias.yaml",
            "ruleslink",
            "ruleslink/new.txt",
            "pol-alias",
            "dangling",
            "escape",
            "escape/x",
        ):
            with self.subTest(path):
                self.refused(path, "bad-request")

    def test_unresolvable_targets_refuse(self):
        for path in ("missing/x.txt", "guard.yaml/x", "a/b/c"):
            with self.subTest(path):
                self.refused(path, "bad-request")

    def test_hard_link_alias_of_a_protected_file_is_gated_by_identity(self):
        os.link(self.root / "guard.yaml", self.root / "docs" / "alias.yaml")
        os.link(self.root / "policy.toml", self.root / "docs" / "pol.toml")
        for path in ("docs/alias.yaml", "docs/pol.toml"):
            with self.subTest(path):
                self.refused(path)

    def test_names_not_yet_existing_match_case_and_unicode_folded(self):
        policy = gate_policy.parse_policy(
            POLICY.replace('"guard.yaml",', '"docs/Fresh.yaml", "docs/strasse.yaml",')
        )
        for path in (
            "docs/Fresh.yaml",
            "docs/FRESH.yaml",
            "docs/fresh.yaml",
            "docs/straße.yaml",
        ):
            with (
                self.subTest(path),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.gate(policy).run(
                    "guard-change", json.dumps({"path": path}).encode()
                )
            self.assertEqual(caught.exception.reason, "approval-required")
        self.gate(policy).run("guard-change", b'{"path": "docs/other.yaml"}')
        self.assertEqual(len(self.effects.calls), 1)

    def test_existing_case_alias_is_matched_by_identity(self):
        # Simulates a case-insensitive filesystem: an alias name that opens the same inode.
        real_stat, real_open = os.stat, os.open

        def stat_alias(name, *a, **kw):
            return real_stat("rules" if name == "RULES" else name, *a, **kw)

        def open_alias(name, *a, **kw):
            return real_open("rules" if name == "RULES" else name, *a, **kw)

        with (
            mock.patch("os.stat", stat_alias),
            mock.patch("os.open", open_alias),
            self.assertRaises(gate_enforce.GateRefused) as caught,
        ):
            self.go("guard-change", {"path": "RULES/new.txt"})
        self.assertEqual(caught.exception.reason, "approval-required")
        self.assertEqual(self.effects.calls, [])

    def test_executor_gets_a_pinned_handle_and_approval_binds_the_target(self):
        fields = {"path": "rules/x.txt"}
        wrong = self.approval("guard-change", fields, target="rules/other.txt")
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("guard-change", fields, approval=wrong)
        self.assertEqual(self.effects.calls, [])
        self.go("guard-change", fields, approval=self.approval("guard-change", fields))
        self.assertEqual(self.effects.targets, [("rules/x.txt", "x.txt", True)])

    def test_directory_swapped_for_a_symlink_after_the_allow_entry_is_refused(self):
        def swap(entry):
            if entry["decision"] == "allow":
                os.rename(self.root / "docs", self.root / "docs.bak")
                os.symlink("rules", self.root / "docs")

        self.records.hook = swap
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.go("guard-change", {"path": "docs/new.txt"})
        self.assertEqual(caught.exception.reason, "target-changed")
        self.assertEqual(self.effects.calls, [])
        self.assertFalse((self.root / "rules" / "new.txt").exists())

    def test_executor_acting_through_the_pinned_handle_stays_in_the_classified_directory(
        self,
    ):
        # Even a swap after revalidation (inside apply) cannot redirect a write made via dir_fd.
        root = self.root

        class Writer(Effects):
            def apply(self, operation, target=None):
                os.rename(root / "docs", root / "docs.bak")
                os.symlink("rules", root / "docs")
                fd = os.open(
                    target.name,
                    os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=target.dir_fd,
                )
                os.close(fd)
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Writer()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/new.txt"}')
        self.assertTrue((root / "docs.bak" / "new.txt").exists())
        self.assertFalse((root / "rules" / "new.txt").exists())

    def test_special_files_are_refused_as_final_targets(self):
        os.mkfifo(self.root / "docs" / "pipe")
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(self.root / "docs" / "sock"))
        for path in ("docs/pipe", "docs/sock"):
            with self.subTest(path):
                self.refused(path, "bad-request")
        self.go("guard-change", {"path": "docs/readme.md"})
        self.assertEqual(len(self.effects.calls), 1)

    def test_existing_target_is_pinned_by_descriptor_and_reopen_checks_the_inode(self):
        root, seen = self.root, {}

        class Swapper(Effects):
            def apply(self, operation, target=None):
                original = os.fstat(target.fd).st_ino
                (root / "docs" / "other").write_text("y")
                os.replace(root / "docs" / "other", root / "docs" / "readme.md")
                seen["held"] = os.fstat(target.fd).st_ino == original
                seen["now"] = (root / "docs" / "readme.md").stat().st_ino != original
                try:
                    target.reopen(os.O_RDONLY)
                except Exception as exc:  # noqa: BLE001 - recorded for the assertion
                    seen["reopen"] = type(exc).__name__
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Swapper()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/readme.md"}')
        self.assertEqual(seen, {"held": True, "now": True, "reopen": "PathError"})

    def test_reopen_accepts_only_an_access_mode_and_append(self):
        root, seen = self.root, {}

        class Prober(Effects):
            def apply(self, operation, target=None):
                for name, flags in (
                    ("trunc", os.O_WRONLY | os.O_TRUNC),
                    ("creat", os.O_WRONLY | os.O_CREAT),
                    ("excl", os.O_WRONLY | os.O_EXCL),
                    ("dir", os.O_RDONLY | os.O_DIRECTORY),
                    ("unknown", os.O_RDONLY | 0x40000000),
                    ("nofollow", os.O_RDONLY | os.O_NOFOLLOW),
                ):
                    try:
                        os.close(target.reopen(flags))
                        seen[name] = "accepted"
                    except Exception as exc:  # noqa: BLE001 - recorded for the assertion
                        seen[name] = type(exc).__name__
                for name, flags in (
                    ("ro", os.O_RDONLY),
                    ("wo", os.O_WRONLY),
                    ("rw", os.O_RDWR),
                    ("append", os.O_WRONLY | os.O_APPEND),
                ):
                    os.close(target.reopen(flags))
                    seen[name] = "ok"
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Prober()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/readme.md"}')
        self.assertEqual(
            {k: v for k, v in seen.items() if v != "ok"},
            dict.fromkeys(
                ("trunc", "creat", "excl", "dir", "unknown", "nofollow"), "PathError"
            ),
        )
        self.assertEqual(
            sorted(k for k, v in seen.items() if v == "ok"),
            ["append", "ro", "rw", "wo"],
        )
        self.assertEqual((root / "docs" / "readme.md").read_text(), "x")

    def test_truncating_reopen_of_a_swapped_file_never_touches_the_swapped_bytes(self):
        root, seen = self.root, {}

        class Swapper(Effects):
            def apply(self, operation, target=None):
                (root / "docs" / "other").write_text("swapped bytes")
                os.replace(root / "docs" / "other", root / "docs" / "readme.md")
                for flags in (os.O_WRONLY | os.O_TRUNC, os.O_WRONLY):
                    try:
                        os.close(target.reopen(flags))
                        seen[flags] = "accepted"
                    except Exception as exc:  # noqa: BLE001 - recorded for the assertion
                        seen[flags] = type(exc).__name__
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Swapper()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/readme.md"}')
        self.assertEqual(set(seen.values()), {"PathError"})
        self.assertEqual((root / "docs" / "readme.md").read_text(), "swapped bytes")

    def test_verified_reopen_then_truncate_empties_the_original(self):
        root = self.root

        class Truncator(Effects):
            def apply(self, operation, target=None):
                fd = target.reopen(os.O_WRONLY)
                try:
                    target.truncate(fd)
                finally:
                    os.close(fd)
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Truncator()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/readme.md"}')
        self.assertEqual((root / "docs" / "readme.md").read_text(), "")

    def test_truncate_refuses_a_descriptor_that_is_not_the_pinned_inode(self):
        root, seen = self.root, {}

        class Wrong(Effects):
            def apply(self, operation, target=None):
                fd = os.open(root / "guard.yaml", os.O_WRONLY)
                try:
                    target.truncate(fd)
                except Exception as exc:  # noqa: BLE001 - recorded for the assertion
                    seen["err"] = type(exc).__name__
                finally:
                    os.close(fd)
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Wrong()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/readme.md"}')
        self.assertEqual(seen, {"err": "PathError"})
        self.assertEqual((root / "guard.yaml").read_text(), "x")

    def test_new_file_is_created_exclusively_through_the_pinned_directory(self):
        root, seen = self.root, []

        class Maker(Effects):
            def apply(self, operation, target=None):
                os.close(target.create())
                try:
                    target.create()
                except FileExistsError:
                    seen.append("exists")
                return "done"

        adapters = dict(self.adapters, **{"guard-change": Maker()})
        self.gate(adapters=adapters).run("guard-change", b'{"path": "docs/new.txt"}')
        self.assertTrue((root / "docs" / "new.txt").exists())
        self.assertEqual(seen, ["exists"])

    def test_file_swapped_after_the_allow_entry_is_refused(self):
        def swap(entry):
            if entry["decision"] == "allow":
                (self.root / "docs" / "other").write_text("y")
                os.replace(
                    self.root / "docs" / "other", self.root / "docs" / "readme.md"
                )

        self.records.hook = swap
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.go("guard-change", {"path": "docs/readme.md"})
        self.assertEqual(caught.exception.reason, "target-changed")
        self.assertEqual(self.effects.calls, [])

    def test_symlinked_root_is_refused_at_construction(self):
        link = self.root.parent / "rootlink"
        link.symlink_to(self.root)
        with self.assertRaises(gate_enforce.GateError):
            self.gate(root=link)
        with self.assertRaises(gate_enforce.GateError):
            self.gate(root=self.root / "guard.yaml")

    def test_root_swapped_after_construction_is_refused_per_run(self):
        gate = self.gate()
        moved = self.root.parent / "root-moved"
        os.rename(self.root, moved)
        os.mkdir(self.root)
        (self.root / "docs").mkdir()
        (self.root / "docs" / "readme.md").write_text("x")
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            gate.run("guard-change", b'{"path": "docs/readme.md"}')
        self.assertEqual(caught.exception.reason, "bad-request")
        self.assertEqual(self.effects.calls, [])

    def test_policy_path_is_required_and_always_protected(self):
        kw = {k: v for k, v in self.gate_args().items() if k != "policy_path"}
        with self.assertRaises(TypeError):
            gate_enforce.Gate(self.policy, **kw)
        for bad in (None, "", "../p.toml", "/abs/p.toml", 5):
            with self.subTest(bad), self.assertRaises(gate_enforce.GateError):
                self.gate(policy_path=bad)
        self.refused("policy.toml")
        other = gate_policy.parse_policy(POLICY.replace('"guard.yaml", ', ""))
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate(other).run("guard-change", b'{"path": "policy.toml"}')

    def gate_args(self):
        return {
            "worker": "worker",
            "conn": self.conn,
            "clock": lambda: 1,
            "recorder": self.records,
            "verify_signature": self.backend,
            "no_key_active": lambda: False,
            "root": self.root,
            "adapters": self.adapters,
            "policy_path": "policy.toml",
        }


class TierBTests(GateBase):
    def setUp(self):
        super().setUp()
        self.policy = with_tier("B")

    def test_tier_b_needs_an_active_acknowledgement(self):
        gated = CASES["spend"][0]
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.go("spend", gated)
        self.assertEqual(caught.exception.reason, "no-key-not-acknowledged")
        self.assertEqual(caught.exception.handoff["reason"], "no-handler")
        self.assertEqual(self.effects.calls, [])
        self.ack = True
        self.go("spend", gated)
        self.assertEqual(len(self.effects.calls), 1)
        self.assertEqual(
            {r["tier"] for r in self.records.items if r["decision"] == "executed"},
            {"B"},
        )

    def test_acknowledgement_probe_failure_refuses(self):
        def broken():
            raise OSError("x")

        for probe in (broken, lambda: 1, lambda: None):
            with self.assertRaises(gate_enforce.GateRefused):
                self.go("spend", CASES["spend"][0], no_key_active=probe)
        self.assertEqual(self.effects.calls, [])

    def test_tier_a_never_falls_back_to_tier_b(self):
        self.policy = gate_policy.parse_policy(POLICY)
        self.ack = True
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("spend", CASES["spend"][0])
        self.assertEqual(self.effects.calls, [])

    def test_worker_cannot_pass_a_downgraded_policy_object(self):
        with self.assertRaises(gate_enforce.GateError):
            self.gate(policy={"spend": "B"})


class FrozenAndOutcomeTests(GateBase):
    def test_policy_cannot_be_mutated_after_construction(self):
        policy = self.policy
        digest = policy.digest
        with self.assertRaises(TypeError):
            policy._rules["spend"]["threshold"] = 10**12
        with self.assertRaises(TypeError):
            policy.tiers["spend"] = "B"
        with self.assertRaises(TypeError):
            policy._rules["spend"] = {}
        for name in ("tiers", "_rules", "digest", "policy_id"):
            with self.assertRaises(AttributeError):
                setattr(policy, name, {})
        with self.assertRaises(AttributeError):
            del policy.tiers
        with self.assertRaises(gate_enforce.GateRefused):
            self.go("spend", {"amount": 101, "unit": "units"})
        self.assertEqual(policy.digest, digest)

    def test_record_stat_uses_pin_and_detects_parent_swap(self):
        directory = self.root.parent / "records"
        directory.mkdir(mode=0o700)
        path = directory / "decisions.log"
        moved = directory.with_name("moved")
        recorder = gate_enforce.FileRecorder(path)
        self.addCleanup(recorder.close)
        real_stat = os.stat
        pins = []

        def swap(name, *args, **kwargs):
            info = real_stat(name, *args, **kwargs)
            if name == path.name:
                pins.append(kwargs.get("dir_fd"))
                if info.st_size and not moved.exists():
                    directory.rename(moved)
                    directory.mkdir(mode=0o700)
            return info

        with (
            mock.patch("os.stat", swap),
            self.assertRaises(gate_enforce.GateRefused) as caught,
        ):
            self.go("spend", CASES["spend"][1], recorder=recorder)
        self.assertGreaterEqual(len(pins), 2)
        self.assertEqual(set(pins), {recorder._dir_fd})
        self.assertTrue((moved / path.name).is_file())
        self.assertEqual(list(directory.iterdir()), [])
        self.assertEqual(caught.exception.reason, "record-failed")
        self.assertEqual(self.effects.calls, [])

    def test_record_directory_rechecked_after_target_validation(self):
        directory = self.root.parent / "records"
        directory.mkdir(mode=0o700)
        recorder = gate_enforce.FileRecorder(directory / "decisions.log")
        self.addCleanup(recorder.close)
        gate = self.gate(recorder=recorder)
        revalidate = gate._revalidate

        def swap(*args):
            revalidate(*args)
            directory.rename(directory.with_name("moved"))
            directory.symlink_to(self.root)

        with (
            mock.patch.object(gate, "_revalidate", swap),
            self.assertRaises(gate_enforce.GateRefused) as caught,
        ):
            gate.run("guard-change", b'{"path": "docs/new.txt"}')
        self.assertTrue(directory.is_symlink())
        self.assertEqual(caught.exception.reason, "record-failed")
        self.assertEqual(self.effects.calls, [])

    def test_record_parent_swap_during_fsync_refuses_before_effect(self):
        self._assert_record_swap_refused(swap_directory=True)

    def test_record_file_swap_during_fsync_refuses_before_effect(self):
        self._assert_record_swap_refused(swap_directory=False)

    def _assert_record_swap_refused(self, *, swap_directory):
        parent = self.root.parent / "records"
        directory = parent / "logs"
        directory.mkdir(mode=0o700, parents=True)
        path = directory / "decisions.log"
        recorder = gate_enforce.FileRecorder(path)
        self.addCleanup(recorder.close)
        real_fsync = os.fsync
        moved = self.root.parent / "moved"

        def swap(fd):
            real_fsync(fd)
            if fd != recorder._dir_fd or moved.exists():
                return
            if swap_directory:
                parent.rename(moved)
                directory.mkdir(mode=0o700, parents=True)
                # Keep the same record inode to isolate the directory check.
                os.link(moved / "logs" / path.name, path)
            else:
                path.rename(moved)
                path.touch()

        with (
            mock.patch("os.fsync", swap),
            self.assertRaises(gate_enforce.GateRefused) as caught,
        ):
            self.go("spend", CASES["spend"][1], recorder=recorder)
        self.assertTrue(moved.exists())
        self.assertEqual(caught.exception.reason, "record-failed")
        self.assertEqual(self.effects.calls, [])

    def test_held_record_lock_refuses_with_record_failed_and_no_effect(self):
        path = self.root.parent / "gate-decisions.log"
        recorder = gate_enforce.FileRecorder(path, lock_timeout=0.1)
        recorder({"decision": "seed"})
        holder = os.open(str(path) + ".lock", os.O_RDWR)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.go("spend", CASES["spend"][1], recorder=recorder)
        self.assertEqual(caught.exception.reason, "record-failed")
        self.assertEqual(self.effects.calls, [])

    def test_unrecorded_outcome_is_surfaced_after_execution(self):
        records = Records(fail_on="executed")
        with self.assertRaises(gate_enforce.ExecutedUnrecorded) as caught:
            self.go("spend", CASES["spend"][1], recorder=records)
        self.assertEqual(caught.exception.result, "done")
        self.assertEqual(len(self.effects.calls), 1)
        self.assertEqual(records.decisions(), ["allow"])

    def test_unrecorded_failure_keeps_the_original_cause(self):
        def boom(operation, target=None):
            raise RuntimeError("x")

        self.effects.apply = boom
        with self.assertRaises(gate_enforce.ExecutedUnrecorded) as caught:
            self.go("spend", CASES["spend"][1], recorder=Records(fail_on="failed"))
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)


class FileRecorderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name).resolve() / "decisions.log"
        os.chmod(self._tmp.name, 0o700)

    def test_private_directory_and_checkout_rechecked_on_append(self):
        base = self.path.parent
        logs = base / "logs"
        logs.mkdir(mode=0o700)
        path = logs / self.path.name
        rec = gate_enforce.FileRecorder(path)
        self.addCleanup(rec.close)
        for kind in ("mode", "worktree", "repository", "symlink"):
            marker = base / ".git"
            if kind == "mode":
                logs.chmod(0o750)
            elif kind == "worktree":
                marker.write_text("gitdir: elsewhere")
            elif kind == "repository":
                marker = logs / ".git"
                marker.mkdir()
            else:
                marker.symlink_to("missing")
            with self.subTest(kind=kind):
                with self.assertRaises(gate_enforce.GateError):
                    gate_enforce.FileRecorder(path)
                with self.assertRaises(OSError):
                    rec({"decision": "allow"})
                self.assertFalse(path.exists())
            if kind == "mode":
                logs.chmod(0o700)
            elif kind == "repository":
                marker.rmdir()
            else:
                marker.unlink()

    def test_swap_before_append_leaves_both_files_untouched(self):
        rec = gate_enforce.FileRecorder(self.path)
        self.addCleanup(rec.close)
        moved = self.path.with_name("moved")

        def swap():
            self.path.rename(moved)
            self.path.touch()

        with mock.patch.object(rec, "_anchor", swap), self.assertRaises(OSError):
            rec({"decision": "allow"})
        self.assertEqual(moved.read_bytes(), b"")
        self.assertEqual(self.path.read_bytes(), b"")

    def test_append_chain_and_refuse_symlink_and_tamper(self):
        rec = gate_enforce.FileRecorder(self.path)
        rec({"decision": "refuse"})
        rec({"decision": "allow"})
        lines = self.path.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(
            json.loads(lines[1])["prev"], hashlib.sha256(lines[0].encode()).hexdigest()
        )
        self.path.write_text(
            lines[0].replace("refuse", "allow") + "\n" + lines[1] + "\n"
        )
        with self.assertRaises(OSError):
            rec({"decision": "x"})
        link = Path(self._tmp.name) / "link"
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            gate_enforce.FileRecorder(link)({"decision": "x"})

    def test_full_file_rotates_keeping_the_chain_and_never_exceeds_the_limit(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=700)
        for index in range(40):
            rec({"decision": "allow", "n": index})
        archives = sorted(
            Path(self._tmp.name).glob("decisions.log.[0-9]*"),
            key=lambda f: int(f.suffix[1:]),
        )
        self.assertGreaterEqual(len(archives), 3)
        files = [*archives, self.path]
        previous = None
        for file in files:
            self.assertLessEqual(file.stat().st_size, 700)
            lines = file.read_text().splitlines()
            if previous is not None:
                self.assertEqual(
                    json.loads(lines[0])["prev"],
                    hashlib.sha256(previous.encode()).hexdigest(),
                )
            previous = lines[-1]
        total = sum(len(f.read_text().splitlines()) for f in files)
        self.assertEqual(total, 40)

    def test_crash_between_rename_and_new_file_continues_from_the_archive(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=700)
        for index in range(5):
            rec({"decision": "allow", "n": index})
        archive = Path(str(self.path) + ".1")
        os.rename(self.path, archive)  # the crash point: no active file yet
        last = archive.read_text().splitlines()[-1]
        rec({"decision": "allow", "n": 99})
        first = json.loads(self.path.read_text().splitlines()[0])
        self.assertEqual(first["prev"], hashlib.sha256(last.encode()).hexdigest())
        self.path.write_text("")  # an empty active file with archives present
        rec({"decision": "allow", "n": 100})
        self.assertEqual(
            json.loads(self.path.read_text().splitlines()[0])["prev"],
            hashlib.sha256(last.encode()).hexdigest(),
        )

    def test_corrupt_latest_archive_refuses_instead_of_restarting_the_chain(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=700)
        Path(str(self.path) + ".1").write_text("not json" + chr(10))
        with self.assertRaises(OSError):
            rec({"decision": "allow"})

    def test_duplicate_key_line_breaks_the_chain(self):
        rec = gate_enforce.FileRecorder(self.path)
        rec({"decision": "allow"})
        line = self.path.read_text().splitlines()[0]
        self.path.write_text(line[:-1] + ',"decision":"x"}' + chr(10))
        with self.assertRaises(OSError):
            rec({"decision": "allow"})

    def _rotated(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=700)
        for index in range(12):
            rec({"decision": "allow", "n": index})
        return rec, sorted(Path(self._tmp.name).glob("decisions.log.[0-9]*"))

    def test_corrupt_newest_archive_is_refused_even_with_active_entries(self):
        rec, archives = self._rotated()
        self.assertTrue(self.path.read_text())
        newest = archives[-1]
        newest.write_text("not json" + chr(10))
        with self.assertRaises(OSError):
            rec({"decision": "allow"})

    def test_active_file_must_continue_the_newest_archive(self):
        rec, archives = self._rotated()
        newest = archives[-1]
        lines = newest.read_text().splitlines()
        lines[-1] = lines[-1].replace("allow", "refus")  # valid inside, new last hash
        newest.write_text(chr(10).join(lines) + chr(10))
        with self.assertRaises(OSError):
            rec({"decision": "allow"})

    def test_directory_is_synced_after_the_new_active_file_is_created(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=700)
        for index in range(5):
            rec({"decision": "allow", "n": index})
        events = []
        real_rename, real_open, real_fsync = os.rename, os.open, os.fsync

        def rename(src, dst, *a, **kw):
            events.append("rename")
            return real_rename(src, dst, *a, **kw)

        def opener(name, *a, **kw):
            if os.fspath(name) == "decisions.log" and "rename" in events:
                events.append("open-active")
            return real_open(name, *a, **kw)

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                events.append("dir-fsync")
            return real_fsync(fd)

        with (
            mock.patch("os.rename", rename),
            mock.patch("os.open", opener),
            mock.patch("os.fsync", fsync),
        ):
            for index in range(5, 12):
                rec({"decision": "allow", "n": index})
                if "open-active" in events:
                    break
        self.assertIn("open-active", events)
        self.assertIn("dir-fsync", events[events.index("open-active") :])

    def test_symlinked_or_relative_record_directory_is_refused(self):
        real = Path(self._tmp.name).resolve() / "real"
        real.mkdir(mode=0o700)
        link = Path(self._tmp.name).resolve() / "link-dir"
        link.symlink_to(real)
        for bad in (
            link / "decisions.log",
            "decisions.log",
            Path("x/../decisions.log"),
        ):
            with self.subTest(bad), self.assertRaises(gate_enforce.GateError):
                gate_enforce.FileRecorder(bad)

    def test_record_directory_swapped_for_a_symlink_or_another_directory_is_refused(
        self,
    ):
        base = Path(self._tmp.name).resolve()
        for index, swap in enumerate(("symlink", "directory")):
            home = base / f"rec{index}"
            elsewhere = base / f"elsewhere{index}"
            home.mkdir(mode=0o700)
            elsewhere.mkdir()
            rec = gate_enforce.FileRecorder(home / "decisions.log")
            rec({"decision": "allow"})
            os.rename(home, base / f"moved{index}")
            if swap == "symlink":
                home.symlink_to(elsewhere)
            else:
                home.mkdir(mode=0o700)
            with self.subTest(swap), self.assertRaises(OSError):
                rec({"decision": "allow"})
            self.assertEqual(list(elsewhere.iterdir()), [])
            self.assertEqual(len(list(home.iterdir())) if swap == "directory" else 0, 0)

    def test_held_lock_times_out_instead_of_blocking(self):
        rec = gate_enforce.FileRecorder(self.path, lock_timeout=0.2)
        rec({"decision": "allow"})
        holder = os.open(str(self.path) + ".lock", os.O_RDWR)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        started = time.monotonic()
        with self.assertRaises(OSError) as caught:
            rec({"decision": "allow"})
        self.assertIn("lock timeout", str(caught.exception))
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(len(self.path.read_text().splitlines()), 1)

    def test_bad_lock_timeouts_are_refused(self):
        for bad in (-1, 61, "5", None):
            with self.subTest(bad), self.assertRaises(gate_enforce.GateError):
                gate_enforce.FileRecorder(self.path, lock_timeout=bad)

    def test_entry_larger_than_the_limit_is_refused_clearly(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=100)
        with self.assertRaises(OSError) as caught:
            rec({"decision": "allow", "pad": "x" * 200})
        self.assertIn("too large", str(caught.exception))
        self.assertFalse(self.path.exists() and self.path.read_text())

    def test_archive_chain_break_is_detected_on_the_active_file(self):
        rec = gate_enforce.FileRecorder(self.path, max_bytes=700)
        for index in range(10):
            rec({"decision": "allow", "n": index})
        lines = self.path.read_text().splitlines()
        self.path.write_text(
            "\n".join([lines[0].replace("allow", "refuse"), *lines[1:]]) + "\n"
        )
        with self.assertRaises(OSError):
            rec({"decision": "x"})


if __name__ == "__main__":
    unittest.main()
