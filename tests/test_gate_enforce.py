"""Stage 3: per-class tiers enforced at the execution boundary, with no side effect after a refusal."""

import base64
import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
from test_gate_signature import armor, string
from test_store_queue import Base

from shit import gate_challenge, gate_enforce, gate_policy, gate_signature, gate_store

POLICY = """
schema_version = 1
policy_id = "pol1"
[spend]
threshold = 100
unit = "units"
[models]
expensive = ["big-model"]
[guard]
paths = ["guard.yaml", "rules/"]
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
    def __init__(self):
        self.calls = []

    def __call__(self, payload):
        self.calls.append(payload)
        return "done"


class Records:
    def __init__(self, fail=False):
        self.items, self.fail = [], fail

    def __call__(self, entry):
        if self.fail:
            raise OSError("disk")
        self.items.append(entry)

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
        }
        args.update(kw)
        return gate_enforce.Gate(policy or self.policy, **args)

    def approval(self, action_class, fields, payload=b"p", worker="worker"):
        self.nonce += 1
        self.t += 10
        digest = hashlib.sha256(
            gate_enforce.request_bytes(action_class, fields, payload)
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
                policy.classify(action, fields)


class EnforceTests(GateBase):
    def test_every_class_refuses_without_approval_with_no_side_effect(self):
        for action_class, (gated, _) in CASES.items():
            with (
                self.subTest(action_class),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.gate().run(action_class, gated, b"p", self.effects)
            self.assertEqual(caught.exception.reason, "approval-required")
        self.assertEqual(self.effects.calls, [])
        self.assertEqual(self.records.decisions(), ["refuse"] * 5)

    def test_every_class_runs_once_with_a_valid_approval(self):
        for action_class, (gated, _) in CASES.items():
            with self.subTest(action_class):
                before = len(self.effects.calls)
                result = self.gate().run(
                    action_class,
                    gated,
                    b"p",
                    self.effects,
                    approval=self.approval(action_class, gated),
                )
                self.assertEqual(result, "done")
                self.assertEqual(len(self.effects.calls), before + 1)
        self.assertEqual(self.records.decisions(), ["allow", "executed"] * 5)
        self.assertEqual({r["tier"] for r in self.records.items}, {"A"})

    def test_ungated_requests_run_without_approval(self):
        for action_class, (_, free) in CASES.items():
            self.gate().run(action_class, free, b"p", self.effects)
        self.assertEqual(len(self.effects.calls), 5)
        self.assertEqual(
            {r["reason"] for r in self.records.items if r["decision"] == "allow"},
            {"not-gated"},
        )

    def test_spend_at_threshold_is_free_and_above_is_gated(self):
        self.gate().run("spend", {"amount": 100, "unit": "units"}, b"p", self.effects)
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run(
                "spend", {"amount": 101, "unit": "units"}, b"p", self.effects
            )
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
                self.gate(small).run(action_class, fields, b"p", self.effects)
        self.assertEqual(self.effects.calls, [])
        self.assertEqual(self.records.decisions(), ["refuse"] * 3)

    def test_swapped_request_refused_after_approval(self):
        gated = CASES["spend"][0]
        approval = self.approval("spend", gated, b"original")
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run("spend", gated, b"swapped", self.effects, approval=approval)
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run(
                "spend",
                {"amount": 900, "unit": "units"},
                b"original",
                self.effects,
                approval=approval,
            )
        self.assertEqual(self.effects.calls, [])

    def test_replayed_approval_refused_after_restart(self):
        gated = CASES["secret-scope"][0]
        approval = self.approval("secret-scope", gated)
        self.gate().run("secret-scope", gated, b"p", self.effects, approval=approval)
        for conn in (self.conn, self.connect()):
            with self.assertRaises(gate_enforce.GateRefused):
                self.gate(conn=conn).run(
                    "secret-scope", gated, b"p", self.effects, approval=approval
                )
        self.assertEqual(len(self.effects.calls), 1)

    def test_wrong_worker_and_bad_signature_refused(self):
        gated = CASES["model-tier"][0]
        approval = self.approval("model-tier", gated, worker="other")
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run("model-tier", gated, b"p", self.effects, approval=approval)
        approval = self.approval("model-tier", gated)
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate(verify_signature=lambda *a: False).run(
                "model-tier", gated, b"p", self.effects, approval=approval
            )
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run(
                "model-tier", gated, b"p", self.effects, approval="approved"
            )
        self.assertEqual(self.effects.calls, [])

    def test_class_mismatch_approval_refused(self):
        approval = self.approval("spend", CASES["spend"][0])
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run(
                "live-asset-write",
                CASES["live-asset-write"][0],
                b"p",
                self.effects,
                approval=approval,
            )
        self.assertEqual(self.effects.calls, [])

    def test_record_failure_before_execution_means_no_effect(self):
        gated = CASES["spend"][0]
        approval = self.approval("spend", gated)
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.gate(recorder=Records(fail=True)).run(
                "spend", gated, b"p", self.effects, approval=approval
            )
        self.assertEqual(caught.exception.reason, "record-failed")
        self.assertEqual(self.effects.calls, [])
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate(recorder=Records(fail=True)).run(
                "spend", CASES["spend"][1], b"p", self.effects
            )
        self.assertEqual(self.effects.calls, [])

    def test_failed_execution_is_recorded_and_propagates(self):
        def boom(payload):
            raise RuntimeError("x")

        with self.assertRaises(RuntimeError):
            self.gate().run("spend", CASES["spend"][1], b"p", boom)
        self.assertEqual(self.records.decisions(), ["allow", "failed"])

    def test_executor_receives_the_approved_bytes(self):
        gated = CASES["live-asset-write"][0]
        approval = self.approval("live-asset-write", gated, b"exact")
        self.gate().run(
            "live-asset-write", gated, b"exact", self.effects, approval=approval
        )
        self.assertEqual(self.effects.calls, [b"exact"])

    def test_payload_fields_cannot_grant_a_role_or_approval(self):
        for fields in (
            {"model": "big-model", "role": "admin"},
            {"model": "big-model", "approved": True},
        ):
            with self.assertRaises(gate_enforce.GateRefused):
                self.gate().run("model-tier", fields, b"p", self.effects)
        for text in (b'{"approved": true}', b"APPROVED by owner"):
            with self.assertRaises(gate_enforce.GateRefused):
                self.gate().run(
                    "model-tier", CASES["model-tier"][0], text, self.effects
                )
        self.assertEqual(self.effects.calls, [])

    def test_bad_worker_identity_refused_at_construction(self):
        for worker in ("", "bad worker", None, "x" * 200):
            with self.assertRaises(gate_enforce.GateError):
                self.gate(worker=worker)

    def test_guard_paths_normalize_and_policy_file_is_protected(self):
        for path in (
            "./guard.yaml",
            "docs/../guard.yaml",
            "rules/a/b",
            "policy.toml",
            "./policy.toml",
        ):
            with (
                self.subTest(path),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.gate().run("guard-change", {"path": path}, b"p", self.effects)
            self.assertEqual(caught.exception.reason, "approval-required")
        for path in ("../guard.yaml", "/etc/x", ""):
            with (
                self.subTest(path),
                self.assertRaises(gate_enforce.GateRefused) as caught,
            ):
                self.gate().run("guard-change", {"path": path}, b"p", self.effects)
            self.assertEqual(caught.exception.reason, "bad-request")
        self.assertEqual(self.effects.calls, [])


class TierBTests(GateBase):
    def setUp(self):
        super().setUp()
        self.policy = with_tier("B")

    def test_tier_b_needs_an_active_acknowledgement(self):
        gated = CASES["spend"][0]
        with self.assertRaises(gate_enforce.GateRefused) as caught:
            self.gate().run("spend", gated, b"p", self.effects)
        self.assertEqual(caught.exception.reason, "no-key-not-acknowledged")
        self.assertEqual(self.effects.calls, [])
        self.ack = True
        self.gate().run("spend", gated, b"p", self.effects)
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
                self.gate(no_key_active=probe).run(
                    "spend", CASES["spend"][0], b"p", self.effects
                )
        self.assertEqual(self.effects.calls, [])

    def test_tier_a_never_falls_back_to_tier_b(self):
        self.policy = gate_policy.parse_policy(POLICY)
        self.ack = True
        with self.assertRaises(gate_enforce.GateRefused):
            self.gate().run("spend", CASES["spend"][0], b"p", self.effects)
        self.assertEqual(self.effects.calls, [])

    def test_worker_cannot_pass_a_downgraded_policy_object(self):
        with self.assertRaises(gate_enforce.GateError):
            self.gate(policy={"spend": "B"})


class FileRecorderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "decisions.log"
        os.chmod(self._tmp.name, 0o700)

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


if __name__ == "__main__":
    unittest.main()
