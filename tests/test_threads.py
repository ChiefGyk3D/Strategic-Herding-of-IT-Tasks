"""Tests for the review-thread plan builder (issues 55 and 446): `shit threads list|status|apply`.

Run: python3 -m unittest discover -s tests -v

shit/threads.py never starts a process (H-29d in test_hostile.py); the launcher that does is tested in
test_threads_run.py. Each refusal here has an accepted twin, and "nothing is printed on refusal" is checked.
Exit codes are the shared table in docs/exit-codes.md.
"""

import copy
import json
import re
import tempfile
import unittest
from pathlib import Path
from time import perf_counter

import _bootstrap  # puts the repository root on sys.path, and names it as ROOT
from _helpers import run_main

from shit import config, records, threads
from shit.errors import ShitError

REPO = "example-owner/example-repo"
GOOD_OID = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
GOOD_SHA = GOOD_OID[:7]
GOOD_RATIONALE = "Keeping existing helper name for caller parity across repos."


def digest_for(cid, body="please fix", replies=None):
    items = [threads.ThreadComment(cid, "reviewer-one", body)]
    for rid, author, rbody in replies or ():
        items.append(threads.ThreadComment(rid, author, rbody))
    return threads.thread_digest(items)


def disp(
    cid=101,
    *,
    digest=None,
    severity="medium",
    action="reply_resolve",
    resolution="fix",
    body="Fixed.",
    **extra,
):
    if digest is None:
        digest = digest_for(
            cid if isinstance(cid, int) and not isinstance(cid, bool) else 101
        )
    row = {
        "comment_id": cid,
        "comment_digest": digest,
        "severity": severity,
        "action": action,
    }
    if action != "skip":
        row["resolution"] = resolution
        row["body"] = body
    row.update(extra)
    return row


def node(
    thread_id="T1",
    comment_id=101,
    path="a.py",
    line=3,
    body="please fix",
    resolved=False,
    outdated=False,
    author="reviewer-one",
    replies=None,
    comments_more=False,
):
    comment_nodes = [
        {"databaseId": comment_id, "author": {"login": author}, "body": body}
    ]
    for rid, rauthor, rbody in replies or ():
        comment_nodes.append(
            {"databaseId": rid, "author": {"login": rauthor}, "body": rbody}
        )
    return {
        "id": thread_id,
        "isResolved": resolved,
        "isOutdated": outdated,
        "path": path,
        "line": line,
        "comments": {
            "pageInfo": {"hasNextPage": comments_more},
            "nodes": comment_nodes,
        },
    }


def page(nodes, more=False, cursor="c1"):
    block = {"pageInfo": {"hasNextPage": more, "endCursor": cursor}, "nodes": nodes}
    return {"data": {"repository": {"pullRequest": {"reviewThreads": block}}}}


def commits_page(oids, more=False, cursor="c1"):
    block = {
        "pageInfo": {"hasNextPage": more, "endCursor": cursor},
        "nodes": [{"commit": {"oid": oid}} for oid in oids],
    }
    return {"data": {"repository": {"pullRequest": {"commits": block}}}}


class Case(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name).resolve()

    def file(self, rows, name="disp.json"):
        (self.dir / name).write_text(
            rows if isinstance(rows, str) else json.dumps(rows), encoding="utf-8"
        )
        return name

    def conf(self, extra="", name="config.toml"):
        text = (
            'schema_version = 1\n[project]\nname = "p"\n[tracker]\nrepository = "o/r"\n'
            + extra
            + '[review]\ndestination = "reviewer"\n[storage]\nroot = ".shit"\n'
            '[log]\nfile = ".shit/events.jsonl"\n[local_model]\ncontext_tokens = 32768\n'
        )
        (self.dir / name).write_text(text, encoding="utf-8")
        return name

    def go(self, argv):
        return run_main(lambda a: threads.main(a, cwd=self.dir), ["threads", *argv])

    def plan(self, argv):
        code, out, err = self.go(argv)
        self.assertEqual((code, err), (0, ""), argv)
        self.assertEqual(len(out.splitlines()), 1)
        return json.loads(out)


class ListAndStatusPlanTests(Case):
    def test_list_plan_is_one_read_request(self):
        plan = self.plan(["list", REPO, "9"])
        self.assertEqual(plan["kind"], "list")
        self.assertEqual(plan["schema_version"], threads.PLAN_SCHEMA_VERSION)
        self.assertEqual((plan["repo"], plan["pr"], plan["host"]), (REPO, 9, None))
        (request,) = plan["requests"]
        self.assertEqual(request["op"], "read_threads")
        self.assertEqual(
            request["fields"],
            {"owner": "example-owner", "name": "example-repo", "number": 9},
        )
        self.assertEqual(request["query"], threads.QUERY)
        self.assertIn("comments(first:100)", threads.QUERY)

    def test_status_plan_uses_lightweight_query_without_comments(self):
        plan = self.plan(["status", REPO, "9"])
        self.assertEqual(plan["kind"], "status")
        (request,) = plan["requests"]
        self.assertEqual(request["op"], "read_status")
        self.assertEqual(request["query"], threads.STATUS_QUERY)
        self.assertNotIn("comments", threads.STATUS_QUERY)
        self.assertNotIn("body", threads.STATUS_QUERY)

    def test_usage_errors_print_nothing_and_name_nothing(self):
        for argv in (
            ["list", "noslash", "9"],
            ["list", REPO, "0"],
            ["list", REPO, "-3"],
            ["list", "../x/y", "9"],
            ["list", "a/b;rm", "9"],
            ["list", REPO],
            ["list", REPO, "x"],
            ["status", REPO, "0"],
            ["apply", REPO, "9"],
            ["bogus"],
        ):
            with self.subTest(argv=argv):
                code, out, err = self.go(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertNotIn("noslash", err)

    def test_no_token_or_credential_is_in_a_plan(self):
        text = self.go(["list", REPO, "9"])[1].lower()
        for word in ("token", "authorization", "password", "secret"):
            self.assertNotIn(word, text)


class HostTests(Case):
    def test_host_comes_from_configuration(self):
        plan = self.plan(
            ["--config", self.conf('host = "git.example.org"\n'), "list", REPO, "9"]
        )
        self.assertEqual(plan["host"], "git.example.org")

    def test_config_without_host_has_no_host(self):
        self.assertIsNone(
            self.plan(["--config", self.conf(), "list", REPO, "9"])["host"]
        )

    def test_no_config_has_no_host(self):
        self.assertIsNone(self.plan(["list", REPO, "9"])["host"])

    def test_bad_host_is_rejected_by_the_config_contract(self):
        for bad in (
            "a b",
            "-x.example",
            "x/../y",
            "host:99999999",
            "",
            "<host>",
            "ex ample.org",
            "http://x.example",
        ):
            with self.subTest(bad=bad):
                text = (
                    (self.dir / self.conf())
                    .read_text()
                    .replace("[review]", f'host = "{bad}"\n[review]')
                )
                with self.assertRaises(Exception) as ctx:
                    config.parse(text)
                self.assertEqual(getattr(ctx.exception, "code", None), 3)

    def test_unreadable_config_is_refused(self):
        (self.dir / "bad.toml").write_text("schema_version = ", encoding="utf-8")
        for name, want in (("bad.toml", 3), ("missing.toml", 9), ("../x.toml", 5)):
            with self.subTest(name=name):
                code, out, _ = self.go(["--config", name, "list", REPO, "9"])
                self.assertEqual((code, out), (want, ""))

    def test_host_is_in_every_request_argument_list(self):
        name = self.file(
            [
                disp(
                    101,
                    severity="high",
                    action="reply_resolve",
                    resolution="fix",
                    fix_commit=GOOD_SHA,
                )
            ]
        )
        plan = self.plan(
            [
                "--config",
                self.conf('host = "git.example.org"\n'),
                "apply",
                REPO,
                "9",
                name,
            ]
        )
        for request in plan["requests"]:
            args = threads.request_args(plan, request, thread_id="T1")
            self.assertEqual(args[args.index("--hostname") + 1], "git.example.org")


class ApplyPlanAndPolicyTests(Case):
    def apply(self, rows, *extra_args, **kw):
        return self.go([*extra_args, "apply", REPO, "9", self.file(rows, **kw)])

    def test_replies_come_before_resolves_and_commits_read_added_when_needed(self):
        rows = [
            disp(
                101,
                severity="high",
                action="reply_resolve",
                resolution="fix",
                fix_commit=GOOD_SHA,
                body="Fixed.",
            ),
            disp(102, severity="low", action="skip"),
            disp(
                103,
                severity="medium",
                action="reply",
                resolution="escalate",
                rationale=GOOD_RATIONALE,
                body="Kept.",
            ),
            disp(
                104,
                severity="low",
                action="reply_resolve",
                resolution="note",
                rationale=GOOD_RATIONALE,
                body="Done.",
            ),
        ]
        plan = self.plan(["apply", REPO, "9", self.file(rows)])
        ops = [(r["op"], r.get("comment_id")) for r in plan["requests"]]
        self.assertEqual(
            ops,
            [
                ("read_threads", None),
                ("read_commits", None),
                ("reply", 101),
                ("reply", 103),
                ("reply", 104),
                ("resolve", 101),
                ("resolve", 104),
            ],
        )
        reply = plan["requests"][2]
        self.assertEqual(
            reply["endpoint"], f"repos/{REPO}/pulls/9/comments/101/replies"
        )
        self.assertEqual(reply["method"], "POST")
        self.assertEqual(reply["fields"], {"body": "Fixed."})
        self.assertEqual(plan["requests"][5]["query"], threads.MUTATION)
        self.assertEqual(len(plan["dispositions"]), 4)

    def test_plan_without_fix_commit_omits_commits_read(self):
        rows = [
            disp(
                101,
                severity="medium",
                action="reply_resolve",
                resolution="fix",
                body="Fixed.",
            )
        ]
        plan = self.plan(["apply", REPO, "9", self.file(rows)])
        self.assertEqual(
            [r["op"] for r in plan["requests"]], ["read_threads", "reply", "resolve"]
        )

    def test_all_skip_plan_has_only_the_read_and_carries_dispositions(self):
        plan = self.plan(
            ["apply", REPO, "9", self.file([disp(5, severity="low", action="skip")])]
        )
        self.assertEqual([r["op"] for r in plan["requests"]], ["read_threads"])
        self.assertEqual(len(plan["dispositions"]), 1)

    def test_critical_and_high_policy_rules(self):
        for sev in ("critical", "high"):
            # Allowed: reply_resolve fix with commit, reply fix with commit, reply escalate with rationale
            for ok_row in (
                disp(
                    101,
                    severity=sev,
                    action="reply_resolve",
                    resolution="fix",
                    fix_commit=GOOD_SHA,
                ),
                disp(
                    101,
                    severity=sev,
                    action="reply",
                    resolution="fix",
                    fix_commit=GOOD_SHA,
                ),
                disp(
                    101,
                    severity=sev,
                    action="reply",
                    resolution="escalate",
                    rationale=GOOD_RATIONALE,
                ),
            ):
                with self.subTest(
                    sev=sev, ok=ok_row["action"] + "/" + ok_row["resolution"]
                ):
                    self.assertEqual(self.apply([ok_row])[0], 0)
            # Blocked: dismissing or resolving without fix, missing/degenerate commit, owner_approved bypass
            for res in ("wontfix", "ignore", "defer", "escalate", "note"):
                bad = disp(
                    101,
                    severity=sev,
                    action="reply_resolve",
                    resolution=res,
                    rationale=GOOD_RATIONALE,
                )
                with self.subTest(sev=sev, blocked_resolve=res):
                    self.assertEqual(self.apply([bad])[0], 3)
                bad["owner_approved"] = True
                with self.subTest(sev=sev, bypass=res):
                    self.assertEqual(self.apply([bad])[0], 3)
            for res in ("wontfix", "ignore", "defer", "note"):
                bad = disp(
                    101,
                    severity=sev,
                    action="reply",
                    resolution=res,
                    rationale=GOOD_RATIONALE,
                )
                with self.subTest(sev=sev, blocked_reply=res):
                    self.assertEqual(self.apply([bad])[0], 3)
            for bad_sha in (
                None,
                "",
                "123456",
                "0000000",
                "aaaaaaa",
                "A1B2C3D",
                "g1b2c3d",
                "a" * 41,
                1234567,
            ):
                row = disp(101, severity=sev, action="reply_resolve", resolution="fix")
                if bad_sha is not None:
                    row["fix_commit"] = bad_sha
                with self.subTest(sev=sev, bad_sha=bad_sha):
                    self.assertEqual(self.apply([row])[0], 3)

    def test_medium_and_low_policy_rules(self):
        for res in ("escalate", "defer", "wontfix"):
            # Medium reply allowed with rationale, resolve requires strict boolean owner_approved=True
            self.assertEqual(
                self.apply(
                    [
                        disp(
                            101,
                            severity="medium",
                            action="reply",
                            resolution=res,
                            rationale=GOOD_RATIONALE,
                        )
                    ]
                )[0],
                0,
            )
            self.assertEqual(
                self.apply(
                    [
                        disp(
                            101,
                            severity="medium",
                            action="reply_resolve",
                            resolution=res,
                            rationale=GOOD_RATIONALE,
                            owner_approved=True,
                        )
                    ]
                )[0],
                0,
            )
            for bad_approval in (None, False, "true", "yes", 1):
                row = disp(
                    101,
                    severity="medium",
                    action="reply_resolve",
                    resolution=res,
                    rationale=GOOD_RATIONALE,
                )
                if bad_approval is not None:
                    row["owner_approved"] = bad_approval
                with self.subTest(res=res, bad_approval=bad_approval):
                    self.assertEqual(self.apply([row])[0], 3)
        # Low non-fix allows note/wontfix/defer/escalate with rationale
        for res in ("note", "wontfix", "defer", "escalate"):
            self.assertEqual(
                self.apply(
                    [
                        disp(
                            101,
                            severity="low",
                            action="reply_resolve",
                            resolution=res,
                            rationale=GOOD_RATIONALE,
                        )
                    ]
                )[0],
                0,
            )

    def test_rationale_rejects_invisible_unicode_and_whitespace_padding(self):
        padded_cases = (
            "abcdef\u200b\u200b\u200b\u200b\u200b\u200b",  # ZWSP (Cf)
            "abcdef\u2060\u2060\u2060\u2060\u2060\u2060",  # WORD JOINER (Cf)
            "abcdef\u00ad\u00ad\u00ad\u00ad\u00ad\u00ad",  # SOFT HYPHEN (Cf)
            "abcdef\u3164\u3164\u3164\u3164\u3164\u3164",  # HANGUL FILLER (Lo)
            "abcdef\u2800\u2800\u2800\u2800\u2800\u2800",  # BRAILLE PATTERN BLANK (So)
            "abcdef\ufe0f\ufe0f\ufe0f\ufe0f\ufe0f\ufe0f",  # VARIATION SELECTOR-16 (Mn)
            "abcdef\x1b[31m123456",  # ANSI ESC (Cc)
            "abcdef\u2028ghijkl",  # LINE SEPARATOR (Zl)
            "abcdef" + "\u0301" * 6,  # combining acute accents (Mn)
            "abcdef" + "\u20dd" * 6,  # combining enclosing circle (Me)
            "abcdef" + "\u0903" * 6,  # spacing combining mark (Mc)
            "abcdef       gh",  # whitespace-only padding collapsing to 9 visible chars
            "too short",
            "................",
            "a" * 1001,
            "valid text\x00more",
        )
        for padded in padded_cases:
            with self.subTest(padded=ascii(padded)[:40]):
                code, out, _ = self.apply(
                    [
                        disp(
                            101,
                            severity="low",
                            action="reply_resolve",
                            resolution="note",
                            rationale=padded,
                        )
                    ]
                )
                self.assertEqual((code, out), (3, ""))

    def test_every_bad_file_prints_nothing(self):
        good = disp(101, severity="medium", action="reply", resolution="fix", body="ok")
        d102 = digest_for(102)
        cases = {
            "legacy 3-field format": [
                {"comment_id": 101, "action": "reply_resolve", "body": "done"}
            ],
            "not a list": {"comment_id": 101},
            "empty list": [],
            "not an object": [good, 5],
            "extra key": [good, disp(102, action="skip", x=1)],
            "missing action": [
                good,
                {"comment_id": 102, "comment_digest": d102, "severity": "low"},
            ],
            "missing digest": [
                good,
                {"comment_id": 102, "severity": "low", "action": "skip"},
            ],
            "missing severity": [
                good,
                {"comment_id": 102, "comment_digest": d102, "action": "skip"},
            ],
            "missing resolution": [
                good,
                {
                    "comment_id": 102,
                    "comment_digest": d102,
                    "severity": "low",
                    "action": "reply",
                    "body": "x",
                },
            ],
            "bad digest short": [disp(102, digest=d102[:6], action="skip")],
            "bad digest upper": [disp(102, digest=d102.upper(), action="skip")],
            "bad digest nonhex": [disp(102, digest="zzzzzzzzzzzz", action="skip")],
            "bad digest long": [disp(102, digest=d102 * 2, action="skip")],
            "bad digest int": [disp(102, digest=123456789012, action="skip")],
            "bad severity": [disp(102, severity="CRITICAL", action="skip")],
            "bool id": [good, disp(True, action="skip")],
            "zero id": [good, disp(0, action="skip")],
            "string id": [good, disp("102", action="skip")],
            "unknown action": [good, disp(102, action="close")],
            "ignore resolution": [
                disp(
                    102,
                    severity="low",
                    action="reply_resolve",
                    resolution="ignore",
                    rationale=GOOD_RATIONALE,
                )
            ],
            "medium note": [
                disp(
                    102,
                    severity="medium",
                    action="reply_resolve",
                    resolution="note",
                    rationale=GOOD_RATIONALE,
                    owner_approved=True,
                )
            ],
            "medium fix with owner_approved": [
                disp(
                    102,
                    severity="medium",
                    action="reply_resolve",
                    resolution="fix",
                    owner_approved=True,
                )
            ],
            "low fix with owner_approved": [
                disp(
                    102,
                    severity="low",
                    action="reply_resolve",
                    resolution="fix",
                    owner_approved=True,
                )
            ],
            "low note with owner_approved": [
                disp(
                    102,
                    severity="low",
                    action="reply_resolve",
                    resolution="note",
                    rationale=GOOD_RATIONALE,
                    owner_approved=True,
                )
            ],
            "fix_commit on non-fix": [
                disp(
                    102,
                    severity="low",
                    action="reply_resolve",
                    resolution="note",
                    rationale=GOOD_RATIONALE,
                    fix_commit=GOOD_SHA,
                )
            ],
            "empty body": [good, disp(102, action="reply", body="  ")],
            "missing body": [
                good,
                {
                    "comment_id": 102,
                    "comment_digest": d102,
                    "severity": "low",
                    "action": "reply",
                    "resolution": "fix",
                },
            ],
            "body not text": [good, disp(102, action="reply", body=5)],
            "skip with body": [
                good,
                {
                    "comment_id": 102,
                    "comment_digest": d102,
                    "severity": "low",
                    "action": "skip",
                    "body": "x",
                },
            ],
            "skip with resolution": [
                good,
                {
                    "comment_id": 102,
                    "comment_digest": d102,
                    "severity": "low",
                    "action": "skip",
                    "resolution": "fix",
                },
            ],
            "skip with fix_commit": [
                good,
                disp(102, action="skip", fix_commit=GOOD_SHA),
            ],
            "skip with rationale": [
                good,
                disp(102, action="skip", rationale=GOOD_RATIONALE),
            ],
            "skip with owner_approved": [
                good,
                disp(102, action="skip", owner_approved=True),
            ],
            "nul body": [good, disp(102, action="reply", body="a\x00b")],
            "tab body": [good, disp(102, action="reply", body="a\tb")],
            "bidi body": [
                good,
                disp(102, action="reply", body="a" + chr(0x202E) + "b"),
            ],
            "long body": [
                good,
                disp(102, action="reply", body="x" * (threads.MAX_BODY + 1)),
            ],
            "repeat id": [good, disp(101, action="skip")],
            "too many": [
                disp(n, action="skip") for n in range(1, threads.MAX_ITEMS + 2)
            ],
        }
        for label, rows in cases.items():
            with self.subTest(label):
                code, out, _ = self.apply(rows)
                self.assertEqual((code, out), (3, ""), label)

    def test_a_body_at_the_limit_and_a_newline_are_accepted(self):
        code, _, _ = self.apply(
            [disp(1, action="reply", body="a\n" + "x" * (threads.MAX_BODY - 2))]
        )
        self.assertEqual(code, 0)

    def test_lone_surrogate_in_body_is_refused(self):
        d1 = digest_for(101)
        raw = f'[{{"comment_id": 101, "comment_digest": "{d1}", "severity": "low", "action": "reply", "resolution": "fix", "body": "a\\ud800b"}}]'
        code, out, _ = self.apply(raw)
        self.assertEqual((code, out), (3, ""))

    def test_hostile_json_is_refused(self):
        d1 = digest_for(101)
        for raw in (
            f'[{{"comment_id": 101, "comment_id": 101, "comment_digest": "{d1}", "severity": "low", "action": "skip"}}]',
            "[NaN]",
            "\ufeff[]",
            "[" * 20 + "]" * 20,
            "not json",
            "\xff",
        ):
            with self.subTest(raw=raw[:20]):
                code, out, _ = self.apply(raw)
                self.assertIn(code, (3, 7))
                self.assertEqual(out, "")

    def test_oversize_file_is_input_limit(self):
        big = json.dumps([disp(1, action="skip")]) + " " * threads.FILE_LIMIT
        self.assertEqual(self.apply(big)[0], 7)

    def test_file_must_be_a_regular_file_below_the_base(self):
        (self.dir / "sub").mkdir()
        real = self.dir / "real.json"
        real.write_text("[]", encoding="utf-8")
        (self.dir / "link.json").symlink_to(real)
        for arg, want in (
            ("missing.json", 9),
            ("../elsewhere.json", 5),
            ("/etc/hostname", 5),
            ("sub", 5),
            ("link.json", 5),
        ):
            with self.subTest(arg=arg):
                code, out, _ = self.go(["apply", REPO, "9", arg])
                self.assertEqual((code, out), (want, ""))


class ConfigurablePolicyTests(Case):
    def policy_file(self, obj, name="policy.json"):
        (self.dir / name).write_text(
            obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8"
        )
        return name

    def test_strict_custom_policy_tightens_medium_and_low_requirements(self):
        pol = self.policy_file(
            {
                "min_rationale_chars": 24,
                "min_rationale_alnum": 12,
                "max_rationale_chars": 500,
                "require_fix_commit_severities": ["critical", "high", "medium"],
                "medium_non_fix_resolutions": ["escalate"],
                "low_non_fix_resolutions": ["note"],
                "owner_approval_resolve_severities": ["medium", "low"],
                "record_note_severities": ["low", "medium"],
            }
        )
        # Medium fix without commit fails under strict policy, passes with commit
        f1 = self.file(
            [disp(101, severity="medium", action="reply_resolve", resolution="fix")],
            "d1.json",
        )
        self.assertEqual(self.go(["--policy", pol, "apply", REPO, "9", f1])[0], 3)
        f2 = self.file(
            [
                disp(
                    101,
                    severity="medium",
                    action="reply_resolve",
                    resolution="fix",
                    fix_commit=GOOD_SHA,
                )
            ],
            "d2.json",
        )
        self.assertEqual(self.go(["--policy", pol, "apply", REPO, "9", f2])[0], 0)
        # Medium wontfix blocked when only escalate allowed
        f3 = self.file(
            [
                disp(
                    101,
                    severity="medium",
                    action="reply",
                    resolution="wontfix",
                    rationale=GOOD_RATIONALE,
                )
            ],
            "d3.json",
        )
        self.assertEqual(self.go(["--policy", pol, "apply", REPO, "9", f3])[0], 3)
        # Low resolve requires owner_approved=True under strict policy
        f4 = self.file(
            [
                disp(
                    101,
                    severity="low",
                    action="reply_resolve",
                    resolution="note",
                    rationale=GOOD_RATIONALE,
                )
            ],
            "d4.json",
        )
        self.assertEqual(self.go(["--policy", pol, "apply", REPO, "9", f4])[0], 3)
        f5 = self.file(
            [
                disp(
                    101,
                    severity="low",
                    action="reply_resolve",
                    resolution="note",
                    rationale=GOOD_RATIONALE,
                    owner_approved=True,
                )
            ],
            "d5.json",
        )
        self.assertEqual(self.go(["--policy", pol, "apply", REPO, "9", f5])[0], 0)
        # Short rationale (15 chars) rejected when min_rationale_chars=24
        f6 = self.file(
            [
                disp(
                    101,
                    severity="low",
                    action="reply",
                    resolution="note",
                    rationale="short rationale",
                )
            ],
            "d6.json",
        )
        self.assertEqual(self.go(["--policy", pol, "apply", REPO, "9", f6])[0], 3)

    def test_custom_policy_cannot_weaken_core_safety_floors(self):
        bad_policies = (
            {"require_fix_commit_severities": ["critical"]},  # missing high
            {"require_fix_commit_severities": ["high"]},  # missing critical
            {"require_fix_commit_severities": []},
            {"medium_non_fix_resolutions": ["ignore"]},
            {"medium_non_fix_resolutions": ["note"]},
            {"low_non_fix_resolutions": ["ignore"]},
            {"owner_approval_resolve_severities": []},  # missing medium
            {
                "owner_approval_resolve_severities": ["medium", "high"]
            },  # cannot add high
            {"record_note_severities": ["critical"]},
            {"min_rationale_chars": 0},
            {"min_rationale_chars": 1},
            {"min_rationale_chars": 11},
            {"min_rationale_alnum": 1},
            {"min_rationale_alnum": 5},
            {"max_rationale_chars": 11},
            {"min_rationale_chars": True},
            {"min_rationale_chars": 20, "min_rationale_alnum": 25},
            {"min_rationale_chars": 500, "max_rationale_chars": 100},
            {"max_rationale_chars": 4001},
            {"unknown_key": True},
            {
                "require_fix_commit_severities": ["critical", "high", "high"]
            },  # duplicate
        )
        for bad in bad_policies:
            with self.subTest(bad=bad):
                with self.assertRaises(ShitError) as ctx:
                    threads.parse_policy(json.dumps(bad).encode("utf-8"))
                self.assertEqual(ctx.exception.code, 3)

    def test_unreadable_or_unconfined_policy_file_refused(self):
        for arg, want in (("missing.json", 9), ("../outside.json", 5)):
            with self.subTest(arg=arg):
                code, out, _ = self.go(["--policy", arg, "list", REPO, "9"])
                self.assertEqual((code, out), (want, ""))


class SeverityDetectionAndDigestTests(unittest.TestCase):
    def test_thread_digest_uses_length_prefixed_framing_against_boundary_collisions(
        self,
    ):
        a = threads.thread_digest(
            [threads.ThreadComment(1, "u", "ab"), threads.ThreadComment(2, "u", "c")]
        )
        b = threads.thread_digest(
            [threads.ThreadComment(1, "u", "a"), threads.ThreadComment(2, "u", "bc")]
        )
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^[0-9a-f]{12}$")

    def test_ascii_fast_path_matches_unicode_slow_path_for_all_128_codepoints(self):
        import unicodedata

        all_ascii = "".join(chr(i) for i in range(128))
        fast = threads._strip_invisible_for_markers(all_ascii)
        slow = "".join(
            ch
            for ch in unicodedata.normalize("NFKC", all_ascii)
            if not threads._is_invisible_or_control(ch)
        )
        self.assertEqual(fast, slow)

    def test_detected_min_severity_handles_all_marker_forms_and_follow_ups(self):
        cases = (
            ("Severity: Critical\nSQL injection here.", [], "critical"),
            ("**Severity:** High - missing check.", [], "high"),
            ("**Severity**: High - asterisks before colon.", [], "high"),
            ("[High | I | O1 | threads.py:10] Missing validation.", [], "high"),
            ("**Critical**: bypassable check.", [], "critical"),
            ("**High:** SQL injection in query builder.", [], "high"),
            ("**Critical:** auth bypass on empty header.", [], "critical"),
            ("*High:* missing signature check.", [], "high"),
            ("__Medium:__ unbounded cache growth.", [], "medium"),
            ("__Critical:__ unchecked path join.", [], "critical"),
            ("Medium: should document edge case.", [], "medium"),
            ("- High: missing bounds check", [], "high"),
            (
                "Looks like a small typo.",
                [(12, "sec", "[Critical] Actually this skips auth.")],
                "critical",
            ),
            ("Se\u200bverity: Cr\u200bitical\nFix now.", [], "critical"),
            (
                "[Critical | "
                + "a" * 90
                + "] Long bracket annotation must still enforce floor.",
                [],
                "critical",
            ),
            (
                "[Critical | missing `[` in parser "
                + "x" * 90
                + "] Still enforces critical.",
                [],
                "critical",
            ),
            ("[Low | unclosed bracket before [Critical] real finding.", [], "critical"),
        )
        for body, replies, expected in cases:
            with self.subTest(body=body[:50]):
                comments = [threads.ThreadComment(1, "rev", body)]
                comments.extend(threads.ThreadComment(r, a, b) for r, a, b in replies)
                self.assertEqual(threads.detected_min_severity(comments), expected)

    def test_ordinary_prose_does_not_trigger_false_severity_floor(self):
        body = "High-level note: this touches a critical path and medium-sized buffer; consider renaming."
        self.assertIsNone(
            threads.detected_min_severity([threads.ThreadComment(1, "rev", body)])
        )

    def test_severity_detection_scales_linearly_on_adversarial_inputs(self):
        adversarial_bodies = (
            "High" + " " * 10_000 + "x",
            "Severity:" + " " * 10_000 + "x",
            "[High" + " " * 10_000 + "x",
            "**High" + " " * 10_000 + "x",
            "High" + " *" * 5_000 + "x",
            "[Critical | " + "x" * 10_000,
            "[Critical | " * 5_000,
            "]" + "[Critical | " * 5_000,
            "[High" + " " * 10_000 + "x]",
        )
        for body in adversarial_bodies:
            with self.subTest(prefix=body[:25]):
                start = perf_counter()
                got = threads.detected_min_severity(
                    [threads.ThreadComment(1, "rev", body)]
                )
                elapsed = perf_counter() - start
                self.assertIsNone(got)
                self.assertLess(
                    elapsed,
                    0.5,
                    f"severity detection took {elapsed:.3f}s (possible ReDoS)",
                )


class PageStatusAndCommitsTests(unittest.TestCase):
    def test_unresolved_threads_include_outdated_and_drop_resolved(self):
        found, more, cursor = threads.parse_page(
            page(
                [
                    node("T1", 101),
                    node("T2", 102, resolved=True),
                    node("T3", 103, outdated=True),
                ],
                more=True,
                cursor="next",
            )
        )
        self.assertEqual(
            [(t["comment_id"], t["outdated"]) for t in found],
            [(101, False), (103, True)],
        )
        self.assertEqual((more, cursor), (True, "next"))

    def test_thread_with_over_100_comments_fails_closed(self):
        with self.assertRaises(Exception) as ctx:
            threads.parse_page(page([node("T1", 101, comments_more=True)]))
        self.assertEqual(ctx.exception.code, 8)

    def test_bad_answer_shape_fails_closed(self):
        for data in (
            {"data": {}},
            {"errors": [{"message": "x"}]},
            page([node(comment_id=True)]),
            page([node(comment_id=0)]),
            page([node(thread_id="bad id!")]),
            page([], more="yes"),
            page([], more=True, cursor=""),
            [],
            "x",
        ):
            with self.subTest(data=str(data)[:40]):
                with self.assertRaises(Exception) as ctx:
                    threads.parse_page(data)
                self.assertEqual(ctx.exception.code, 8)

    def test_read_answer_is_strict(self):
        self.assertEqual(threads.read_answer('{"a": 1}'), {"a": 1})
        for raw in ("not json", '{"a": 1, "a": 2}', "", "[NaN]"):
            with self.subTest(raw=raw):
                with self.assertRaises(Exception) as ctx:
                    threads.read_answer(raw)
                self.assertEqual(ctx.exception.code, 8)

    def refused_page(self, data):
        with self.assertRaises(Exception) as ctx:
            threads.parse_page(data)
        self.assertEqual(ctx.exception.code, 8)

    def test_a_cursor_must_be_text_or_null(self):
        for bad in (123, 1.5, ["abc"], {"a": 1}, True):
            with self.subTest(cursor=bad):
                self.refused_page(page([node()], more=True, cursor=bad))
                self.refused_page(page([node()], more=False, cursor=bad))
        found, more, cursor = threads.parse_page(
            page([node()], more=False, cursor=None)
        )
        self.assertEqual((len(found), more, cursor), (1, False, ""))
        self.assertEqual(
            threads.parse_page(page([node()], more=True, cursor="abc"))[2], "abc"
        )
        self.refused_page(page([node()], more=True, cursor=None))

    def test_every_field_and_container_must_have_its_declared_type(self):
        def changed(**fields):
            item = node()
            for key, value in fields.items():
                if key in ("databaseId", "author", "body"):
                    item["comments"]["nodes"][0][key] = value
                else:
                    item[key] = value
            return page([item])

        for label, data in {
            "isResolved 0": changed(isResolved=0),
            "isResolved 1": changed(isResolved=1),
            "isResolved null": changed(isResolved=None),
            "isResolved text": changed(isResolved="false"),
            "isOutdated 0": changed(isOutdated=0),
            "isOutdated null": changed(isOutdated=None),
            "isOutdated text": changed(isOutdated="no"),
            "resolved thread with bad outdated flag": changed(
                isResolved=True, isOutdated=0
            ),
            "resolved thread with bad id": changed(isResolved=True, id="bad id!"),
            "resolved thread with bad path": changed(isResolved=True, path=123),
            "resolved thread with bad line": changed(isResolved=True, line=-1),
            "resolved thread with bad comments container": changed(
                isResolved=True, comments="not-a-dict"
            ),
            "resolved thread with bad comments nodes": changed(
                isResolved=True,
                comments={"pageInfo": {"hasNextPage": False}, "nodes": {}},
            ),
            "id number": changed(id=5),
            "id null": changed(id=None),
            "path number": changed(path=5),
            "path null": changed(path=None),
            "line text": changed(line="3"),
            "line bool": changed(line=True),
            "line neg": changed(line=-1),
            "line float": changed(line=3.5),
            "author text": changed(author="rev"),
            "author list": changed(author=[]),
            "login number": changed(author={"login": 5}),
            "body number": changed(body=5),
            "body null": changed(body=None),
            "databaseId text": changed(databaseId="101"),
            "databaseId float": changed(databaseId=101.0),
            "nodes not a list": {
                "data": {
                    "repository": {
                        "pullRequest": {
                            "reviewThreads": {
                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                "nodes": {"a": 1},
                            }
                        }
                    }
                }
            },
            "comments not a list": changed(
                comments={"pageInfo": {"hasNextPage": False}, "nodes": {"a": 1}}
            ),
            "comments empty list": changed(
                comments={"pageInfo": {"hasNextPage": False}, "nodes": []}
            ),
            "comments pageInfo bad": changed(
                comments={
                    "pageInfo": {"hasNextPage": "false"},
                    "nodes": [{"databaseId": 1, "body": "x"}],
                }
            ),
            "duplicate comment id in thread": page(
                [node("T1", 101, replies=[(101, "rev2", "dup")])]
            ),
            "data not a dict": [],
        }.items():
            with self.subTest(label):
                self.refused_page(data)
        ok = changed(line=None, author=None)
        found = threads.parse_page(ok)[0]
        self.assertEqual((found[0]["line"], found[0]["author"]), ("?", "?"))

    def test_parse_status_page_strict_booleans_and_lightweight_shape(self):
        block = {
            "pageInfo": {"hasNextPage": True, "endCursor": "c2"},
            "nodes": [
                {"id": "PRRT_1", "isResolved": False, "isOutdated": False},
                {"id": "PRRT_2", "isResolved": True, "isOutdated": False},
                {"id": "PRRT_3", "isResolved": False, "isOutdated": True},
            ],
        }
        ids, more, cursor = threads.parse_status_page(
            {"data": {"repository": {"pullRequest": {"reviewThreads": block}}}}
        )
        self.assertEqual(ids, ["PRRT_1", "PRRT_3"])
        self.assertEqual((more, cursor), (True, "c2"))
        for bad_bool in ("false", "true", "", 0, 1, None, [], {}):
            for field in ("isResolved", "isOutdated"):
                n = {"id": "PRRT_1", "isResolved": False, "isOutdated": False}
                n[field] = bad_bool
                with (
                    self.subTest(field=field, bad_bool=bad_bool),
                    self.assertRaises(Exception) as ctx,
                ):
                    threads.parse_status_page(page([n]))
                self.assertEqual(ctx.exception.code, 8)
        # Resolved thread with bad outdated flag or bad id must still fail closed
        for bad_node in (
            {"id": "PRRT_1", "isResolved": True, "isOutdated": "no"},
            {"id": "bad id!", "isResolved": True, "isOutdated": False},
        ):
            with self.subTest(bad_node=bad_node), self.assertRaises(Exception) as ctx:
                threads.parse_status_page(page([bad_node]))
            self.assertEqual(ctx.exception.code, 8)

    def test_page_comment_and_commit_node_counts_are_capped(self):
        # Exceeding PAGE threads fails closed in both parse_page and parse_status_page
        too_many_threads = [node(f"T{i}", i) for i in range(1, threads.PAGE + 2)]
        with self.assertRaises(Exception) as ctx:
            threads.parse_page(page(too_many_threads))
        self.assertEqual(ctx.exception.code, 8)
        with self.assertRaises(Exception) as ctx:
            threads.parse_status_page(page(too_many_threads))
        self.assertEqual(ctx.exception.code, 8)
        # Exceeding COMMENTS_PAGE comments in one thread fails closed
        replies = [(i, "rev", "r") for i in range(2, threads.COMMENTS_PAGE + 2)]
        with self.assertRaises(Exception) as ctx:
            threads.parse_page(page([node("T1", 1, replies=replies)]))
        self.assertEqual(ctx.exception.code, 8)
        # Exceeding COMMITS_PAGE commits fails closed
        too_many_commits = [f"{i:040x}" for i in range(1, threads.COMMITS_PAGE + 2)]
        with self.assertRaises(Exception) as ctx:
            threads.parse_commits_page(commits_page(too_many_commits))
        self.assertEqual(ctx.exception.code, 8)

    def test_parse_commits_page_validates_oids(self):
        oids, more, cursor = threads.parse_commits_page(
            commits_page([GOOD_OID.upper()], more=True, cursor="p2")
        )
        self.assertEqual((oids, more, cursor), ([GOOD_OID], True, "p2"))
        for bad in (
            commits_page(["not-a-sha"]),
            commits_page([GOOD_OID[:7]]),
            {
                "data": {
                    "repository": {
                        "pullRequest": {
                            "commits": {"nodes": {}, "pageInfo": {"hasNextPage": False}}
                        }
                    }
                }
            },
        ):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(Exception) as ctx:
                threads.parse_commits_page(bad)
            self.assertEqual(ctx.exception.code, 8)

    def test_check_targets_dispositions_and_fix_commits(self):
        found = threads.parse_page(
            page([node("T1", 101, body="Severity: High\nFix bug")])
        )[0]
        good_d = disp(
            101,
            digest=found[0]["digest"],
            severity="high",
            action="reply_resolve",
            resolution="fix",
            fix_commit=GOOD_SHA,
        )
        threads.check_dispositions(found, [good_d])
        # Unknown id -> exit 9
        with self.assertRaises(ShitError) as ctx:
            threads.check_dispositions(found, [disp(999, action="skip")])
        self.assertEqual(ctx.exception.code, 9)
        # Digest mismatch -> exit 3
        with self.assertRaises(ShitError) as ctx:
            threads.check_dispositions(
                found,
                [disp(101, digest="000000000000", severity="high", action="skip")],
            )
        self.assertEqual(ctx.exception.code, 3)
        # Severity downgrade below floor -> exit 3
        with self.assertRaises(ShitError) as ctx:
            threads.check_dispositions(
                found,
                [
                    disp(
                        101, digest=found[0]["digest"], severity="medium", action="skip"
                    )
                ],
            )
        self.assertEqual(ctx.exception.code, 3)
        # Commit checks: exact match ok (even if same OID repeated), missing or ambiguous -> exit 3
        threads.check_fix_commits([good_d], [GOOD_OID])
        threads.check_fix_commits([good_d], [GOOD_OID, GOOD_OID])
        with self.assertRaises(ShitError) as ctx:
            threads.check_fix_commits([good_d], ["1" * 40])
        self.assertEqual(ctx.exception.code, 3)
        with self.assertRaises(ShitError) as ctx:
            threads.check_fix_commits(
                [good_d], [GOOD_SHA + "0" * 33, GOOD_SHA + "1" * 33]
            )
        self.assertEqual(ctx.exception.code, 3)

    def test_list_lines_print_full_body_follow_ups_digest_and_escape_controls(self):
        tail = "TAIL_PAST_200_CHARS"
        body = (
            "line one\nline two\x1b[31m red "
            + chr(0x202E)
            + chr(0x200B)
            + "x" * 400
            + " "
            + tail
        )
        replies = [(11, "sec", "Follow up comment " + "z" * 250)]
        found = threads.parse_page(
            page(
                [
                    node("T1", 1, "b.py", 7, body, replies=replies, outdated=True),
                    node("T2", 2, "a.py", 3, "first"),
                ]
            )
        )[0]
        lines = threads.format_list(found, REPO, 9)
        self.assertEqual(lines[0], "file: a.py")
        self.assertEqual(lines[2], "file: b.py")
        self.assertIn("[outdated] ", lines[3])
        self.assertIn(f"[digest:{found[0]['digest']}]", lines[3])
        self.assertIn(tail, lines[3])
        self.assertTrue(lines[4].startswith("    reply 11 sec: Follow up comment "))
        self.assertEqual(lines[4].count("z"), 250)
        self.assertEqual(lines[-1], f"2 unresolved thread(s) on {REPO}#9")
        text = "\n".join(lines)
        for bad in ("\x1b", chr(0x202E), chr(0x200B)):
            self.assertNotIn(bad, text)

    def test_a_hostile_path_cannot_start_a_workflow_command(self):
        found = threads.parse_page(page([node("T1", 1, "::add-mask::SECRET", 7, "x")]))[
            0
        ]
        lines = threads.format_list(found, REPO, 9)
        self.assertEqual(lines[0], "file: ::add-mask::SECRET")
        self.assertFalse(any(line.startswith("::") for line in lines))

    def test_check_unique(self):
        a, b = threads.parse_page(page([node("A", 7), node("B", 8)]))[0]
        threads.check_unique([a, b])
        for pair in ([a, {**b, "comment_id": 7}], [a, {**b, "thread_id": "A"}]):
            with self.assertRaises(Exception) as ctx:
                threads.check_unique(pair)
            self.assertEqual(ctx.exception.code, 8)
        threads.check_unique_ids(["A", "B"])
        with self.assertRaises(Exception) as ctx:
            threads.check_unique_ids(["A", "A"])
        self.assertEqual(ctx.exception.code, 8)

    OUTPUT_SENTENCE = (
        "Every line that carries text from the API (a path, an author or a comment body) starts with "
        "`file: ` or with two spaces; the summary line and the empty-list line hold only the "
        "repository, the pull request number and a count."
    )

    def test_the_documented_output_rule_matches_the_real_output(self):
        docs = (_bootstrap.ROOT / "docs" / "threads.md").read_text()
        self.assertIn(self.OUTPUT_SENTENCE, docs)
        hostile = [
            "::add-mask::x",
            "\x1b[31m",
            "a" + chr(0x202E),
            "line\nbreak",
            "::error::z",
        ]
        nodes = [
            node(f"T{i}", i + 1, path=text, body=text, replies=[(i + 100, text, text)])
            for i, text in enumerate(hostile)
        ]
        found = threads.parse_page(page(nodes))[0]
        fixed_line = re.compile(
            rf"(\d+ unresolved thread\(s\)|no unresolved threads) on {re.escape(REPO)}#9"
        )
        for lines in (
            threads.format_list(found, REPO, 9),
            threads.format_list([], REPO, 9),
        ):
            for line in lines:
                self.assertTrue(
                    line.startswith(("file: ", "  ")) or fixed_line.fullmatch(line),
                    line,
                )
                self.assertFalse(line.startswith("::"), line)
        self.assertIsNone(fixed_line.fullmatch("::add-mask::x"))

    def test_empty_list_and_status_lines(self):
        self.assertEqual(
            threads.format_list([], REPO, 9), [f"no unresolved threads on {REPO}#9"]
        )
        self.assertEqual(
            threads.format_status([], REPO, 9), [f"no unresolved threads on {REPO}#9"]
        )
        self.assertEqual(
            threads.format_status(["T1"], REPO, 9),
            ["  T1", f"1 unresolved thread(s) on {REPO}#9"],
        )


class PlanValidationTests(Case):
    def good(self):
        rows = [
            disp(
                101,
                severity="high",
                action="reply_resolve",
                resolution="fix",
                fix_commit=GOOD_SHA,
                body="Fixed.",
            ),
            disp(
                102,
                severity="medium",
                action="reply",
                resolution="escalate",
                rationale=GOOD_RATIONALE,
                body="Kept.",
            ),
        ]
        return self.plan(["apply", REPO, "9", self.file(rows)])

    def check(self, plan, **kw):
        return threads.parse_plan(json.dumps(plan).encode(), **kw)

    def refused(self, plan, code=3, **kw):
        with self.assertRaises(Exception) as ctx:
            self.check(plan, **kw)
        self.assertEqual(ctx.exception.code, code)

    def test_a_printed_plan_is_accepted(self):
        plan = self.good()
        self.assertEqual(self.check(plan), plan)
        self.assertEqual(self.check(self.plan(["list", REPO, "9"]))["kind"], "list")
        self.assertEqual(self.check(self.plan(["status", REPO, "9"]))["kind"], "status")

    def test_every_tamper_is_refused(self):
        def mut(fn):
            plan = copy.deepcopy(self.good())
            fn(plan)
            return plan

        tampers = {
            "extra top key": lambda p: p.update(extra=1),
            "missing key": lambda p: p.pop("host"),
            "missing dispositions": lambda p: p.pop("dispositions"),
            "schema": lambda p: p.update(schema="other"),
            "version 1 rejected": lambda p: p.update(schema_version=1),
            "version float 2.0 rejected": lambda p: p.update(schema_version=2.0),
            "version 3 rejected": lambda p: p.update(schema_version=3),
            "kind": lambda p: p.update(kind="delete"),
            "list kind with replies": lambda p: p.update(kind="list"),
            "status kind with replies": lambda p: p.update(kind="status"),
            "repo": lambda p: p.update(repo="a/b;rm"),
            "repo dots": lambda p: p.update(repo="../x"),
            "pr zero": lambda p: p.update(pr=0),
            "pr bool": lambda p: p.update(pr=True),
            "host bad": lambda p: p.update(host="a b"),
            "host not text": lambda p: p.update(host=5),
            "drop read_commits": lambda p: p["requests"].pop(1),
            "endpoint": lambda p: p["requests"][2].update(
                endpoint="repos/other/x/pulls/1/comments/101/replies"
            ),
            "endpoint mismatch id": lambda p: p["requests"][2].update(comment_id=999),
            "method": lambda p: p["requests"][2].update(method="DELETE"),
            "query text": lambda p: p["requests"][0].update(query=threads.QUERY + " "),
            "commits query text": lambda p: p["requests"][1].update(
                query=threads.COMMITS_QUERY + " "
            ),
            "mutation text": lambda p: p["requests"][4].update(
                query="mutation{deleteRepository}"
            ),
            "read fields": lambda p: p["requests"][0]["fields"].update(owner="someone"),
            "extra request key": lambda p: p["requests"][2].update(extra=1),
            "reply extra field": lambda p: p["requests"][2]["fields"].update(label="x"),
            "unknown op": lambda p: p["requests"][2].update(op="delete"),
            "resolve without reply": lambda p: p["requests"].append(
                {
                    "op": "resolve",
                    "method": "POST",
                    "endpoint": "graphql",
                    "query": threads.MUTATION,
                    "comment_id": 555,
                    "fields": {},
                }
            ),
            "resolve before reply": lambda p: p["requests"].insert(
                2, p["requests"].pop(4)
            ),
            "body tab": lambda p: p["requests"][2]["fields"].update(body="a\tb"),
            "empty body": lambda p: p["requests"][2]["fields"].update(body=" "),
            "tamper severity to low with fix_commit removed": lambda p: (
                p["dispositions"][0].update(severity="high", resolution="wontfix"),
                p["dispositions"][0].pop("fix_commit"),
            ),
            "tamper disposition body injected": lambda p: p["dispositions"][0].update(
                body="injected"
            ),
            "no requests": lambda p: p.update(requests=[]),
            "requests not list": lambda p: p.update(requests="x"),
            "first not read": lambda p: p["requests"].pop(0),
        }
        for label, fn in tampers.items():
            with self.subTest(label):
                self.refused(mut(fn))
        # Exact-type equality rejects boolean/float masquerading as int (True == 1, 1.0 == 1)
        pr1 = self.plan(["list", REPO, "1"])
        pr1_bool = copy.deepcopy(pr1)
        pr1_bool["requests"][0]["fields"]["number"] = True
        self.refused(pr1_bool)
        pr1_float = copy.deepcopy(pr1)
        pr1_float["requests"][0]["fields"]["number"] = 1.0
        self.refused(pr1_float)

    def test_a_trusted_host_stands_for_a_null_host_and_nothing_else(self):
        null_plan = self.good()
        self.assertIsNone(null_plan["host"])
        trusted = "git.example.org"
        out = threads.parse_plan(json.dumps(null_plan).encode(), trusted_host=trusted)
        self.assertEqual(out, {**null_plan, "host": trusted})
        explicit = {**null_plan, "host": trusted}
        self.assertEqual(
            threads.parse_plan(json.dumps(explicit).encode(), trusted_host=trusted),
            explicit,
        )
        upper = {**null_plan, "host": "Git.Example.org"}
        self.assertEqual(
            threads.parse_plan(json.dumps(upper).encode(), trusted_host=trusted)[
                "host"
            ],
            trusted,
        )
        for other in ("other.example.org", "github.com", "git.example.org.evil.net"):
            with self.subTest(other=other), self.assertRaises(ShitError) as ctx:
                threads.parse_plan(
                    json.dumps({**null_plan, "host": other}).encode(),
                    trusted_host=trusted,
                )
            self.assertEqual(ctx.exception.code, 3)
        self.assertIsNone(threads.parse_plan(json.dumps(null_plan).encode())["host"])

    def test_tampering_is_still_refused_when_a_trusted_host_is_given(self):
        plan = copy.deepcopy(self.good())
        for fn in (
            lambda p: p["requests"][2].update(
                endpoint="repos/x/y/pulls/1/comments/101/replies"
            ),
            lambda p: p.update(extra=1),
            lambda p: p["requests"][0].update(query="q"),
            lambda p: p["requests"].pop(0),
            lambda p: p.update(repo="a/b;c"),
        ):
            bad = copy.deepcopy(plan)
            fn(bad)
            with self.assertRaises(ShitError) as ctx:
                threads.parse_plan(
                    json.dumps(bad).encode(), trusted_host="git.example.org"
                )
            self.assertEqual(ctx.exception.code, 3)

    def test_hostile_json_and_size(self):
        for raw in (
            b"[]",
            b"not json",
            b'{"a":1,"a":2}',
            b"\xef\xbb\xbf{}",
            b"[" * 30 + b"]" * 30,
        ):
            with self.subTest(raw=raw[:12]):
                with self.assertRaises(Exception) as ctx:
                    threads.parse_plan(raw)
                self.assertIn(ctx.exception.code, (3, 7))
        with self.assertRaises(Exception) as ctx:
            threads.parse_plan(b" " * (threads.PLAN_LIMIT + 1))
        self.assertEqual(ctx.exception.code, 7)


class RequestArgsTests(Case):
    def test_body_is_a_field_value_never_an_option(self):
        plan = self.plan(
            ["apply", REPO, "9", self.file([disp(1, action="reply", body="-X DELETE")])]
        )
        args = threads.request_args(plan, plan["requests"][1])
        self.assertEqual(args[args.index("-f") + 1], "body=-X DELETE")
        self.assertEqual(args[:2], ["api", "-X"])

    def test_resolve_needs_a_clean_thread_id(self):
        plan = self.plan(
            ["apply", REPO, "9", self.file([disp(1, action="reply_resolve", body="x")])]
        )
        resolve = plan["requests"][2]
        self.assertIn("id=T1", threads.request_args(plan, resolve, thread_id="T1"))
        for bad in (None, "", "a b", "x;y", 5):
            with self.subTest(bad=bad), self.assertRaises(ShitError):
                threads.request_args(plan, resolve, thread_id=bad)

    def test_cursor_is_added_only_after_the_first_page(self):
        for kind in ("list", "status"):
            plan = self.plan([kind, REPO, "9"])
            self.assertNotIn(
                "cursor=n1", threads.request_args(plan, plan["requests"][0])
            )
            self.assertIn(
                "cursor=n1",
                threads.request_args(plan, plan["requests"][0], cursor="n1"),
            )

    def test_resolved_ok_requires_true_and_no_errors(self):
        ok = {"data": {"resolveReviewThread": {"thread": {"isResolved": True}}}}
        self.assertTrue(threads.resolved_ok(ok))
        for bad in (
            {"data": {"resolveReviewThread": {"thread": {"isResolved": False}}}},
            {**ok, "errors": [{"message": "x"}]},
            {"data": None},
            {},
            {"data": {"resolveReviewThread": {"thread": {"isResolved": "true"}}}},
            [],
        ):
            with self.subTest(bad=str(bad)[:40]):
                self.assertFalse(threads.resolved_ok(bad))


class ParseValueTests(unittest.TestCase):
    """records.parse_value: strict JSON of any top-level type, used for the dispositions file and plans."""

    def test_accepts_list_and_respects_depth_and_size(self):
        self.assertEqual(
            records.parse_value(b'[{"a": 1}]', limit=100, max_depth=2), [{"a": 1}]
        )
        with self.assertRaises(Exception) as ctx:
            records.parse_value(b"[[[1]]]", limit=100, max_depth=2)
        self.assertEqual(ctx.exception.code, 7)
        with self.assertRaises(Exception) as ctx:
            records.parse_value(b"[1, 2, 3]", limit=3, max_depth=2)
        self.assertEqual(ctx.exception.code, 7)

    def test_refuses_duplicates_constants_bom_and_surrogates(self):
        for raw in (
            b'{"a": 1, "a": 2}',
            b"[NaN]",
            b"[Infinity]",
            b"\xef\xbb\xbf[]",
            b'["\\ud800"]',
            b"\xff",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(Exception) as ctx:
                    records.parse_value(raw, limit=100, max_depth=4)
                self.assertEqual(ctx.exception.code, 3)

    def test_record_parse_still_requires_an_object(self):
        with self.assertRaises(Exception) as ctx:
            records.parse(b"[]")
        self.assertEqual(ctx.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
