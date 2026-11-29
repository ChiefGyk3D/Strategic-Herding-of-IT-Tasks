"""Hostile and valid cases for the shared model-output validator."""

import unittest
from unittest import mock

import _bootstrap  # noqa: F401

from shit.modelout import (
    ModelOutputRejected,
    RejectionCounter,
    Schema,
    bounded_text,
    closed_label,
    parse_json_reply,
)

OBJECT = Schema.object(
    {"status": Schema.string(), "count": Schema.integer()},
    required=("status",),
)


class JsonReplyTests(unittest.TestCase):
    def test_schema_fields_are_immutable_and_detached_from_the_input(self):
        fields = {"status": Schema.string()}
        schema = Schema.object(fields, required=("status",))

        fields["count"] = Schema.integer()
        self.assertNotIn("count", schema.fields)
        with self.assertRaises(TypeError):
            schema.fields["count"] = Schema.integer()

    def test_plain_and_once_fenced_objects_are_accepted(self):
        for text in ('{"status":"ok","count":2}', '```json\n{"status":"ok"}\n```'):
            with self.subTest(text=text):
                self.assertEqual(
                    parse_json_reply(text, schema=OBJECT, max_bytes=200)["status"], "ok"
                )

    def test_non_object_requires_an_explicit_scalar_schema(self):
        with self.assertRaisesRegex(ModelOutputRejected, "top_level"):
            parse_json_reply('"ok"', schema=OBJECT, max_bytes=200)
        self.assertEqual(
            parse_json_reply('"ok"', schema=Schema.string(), max_bytes=200), "ok"
        )

    def test_malformed_or_more_than_once_wrapped_json_is_rejected(self):
        cases = (
            'preamble {"status":"ok"}',
            '```json\n```json\n{"status":"ok"}\n```\n```',
            '{"status":"ok"',
        )
        for text in cases:
            with (
                self.subTest(text=text),
                self.assertRaisesRegex(ModelOutputRejected, "invalid_json"),
            ):
                parse_json_reply(text, schema=OBJECT, max_bytes=500)

    def test_duplicate_keys_and_non_finite_numbers_are_rejected(self):
        cases = (
            ('{"status":"ok","status":"bad"}', "duplicate_key"),
            ('{"status":"ok","count":NaN}', "non_finite_number"),
            ('{"status":"ok","count":Infinity}', "non_finite_number"),
            ('{"status":"ok","count":-Infinity}', "non_finite_number"),
        )
        for text, reason in cases:
            with (
                self.subTest(text=text),
                self.assertRaisesRegex(ModelOutputRejected, reason),
            ):
                parse_json_reply(text, schema=OBJECT, max_bytes=500)

    def test_overflowing_numbers_are_rejected_as_non_finite(self):
        cases = (
            '{"status":"ok","count":1e1000000}',
            '{"status":"ok","count":-1e1000000}',
            '{"status":"ok","count":1E999}',
            '{"status":"ok","extra":[1,[2,1e1000000]]}',
            '{"status":"ok","extra":{"a":{"b":-1e1000000}}}',
            '```json\n{"status":"ok","count":1e1000000}\n```',
        )
        for text in cases:
            with (
                self.subTest(text=text),
                self.assertRaisesRegex(ModelOutputRejected, "non_finite_number"),
            ):
                parse_json_reply(text, schema=OBJECT, max_bytes=500)

    def test_ordinary_floats_are_still_parsed(self):
        schema = Schema.object({"status": Schema.string()}, required=("status",))
        for text in ('{"status":"ok","x":1.5}', '{"status":"ok","x":[1e300,-2.5e-5]}'):
            with self.subTest(text=text):
                try:
                    parse_json_reply(text, schema=schema, max_bytes=500)
                except ModelOutputRejected as error:
                    self.assertNotEqual(error.reason, "non_finite_number")

    def test_size_is_checked_before_json_parsing(self):
        text = "{" + "x" * 100
        with self.assertRaises(ModelOutputRejected) as caught:
            parse_json_reply(text, schema=OBJECT, max_bytes=16)
        self.assertEqual(caught.exception.reason, "input_too_large")
        self.assertEqual(caught.exception.code, 7)
        self.assertEqual(caught.exception.counts, {"bytes": len(text.encode())})

    def test_depth_is_bounded(self):
        shallow = Schema.array(Schema.array(Schema.integer()))
        self.assertEqual(
            parse_json_reply("[[1]]", schema=shallow, max_bytes=100, max_depth=3), [[1]]
        )
        with self.assertRaisesRegex(ModelOutputRejected, "max_depth"):
            try:
                parse_json_reply(
                    "[[[1]]]", schema=Schema.array(), max_bytes=100, max_depth=3
                )
            except ModelOutputRejected as error:
                self.assertEqual(error.code, 7)
                raise

    def test_depth_is_bounded_before_the_parser_builds_the_value(self):
        text = "[" * 200000 + "]" * 200000
        with (
            mock.patch("shit.modelout.json.loads") as loads,
            self.assertRaises(ModelOutputRejected) as caught,
        ):
            parse_json_reply(
                text, schema=Schema.array(), max_bytes=1_000_000, max_depth=20
            )
        loads.assert_not_called()
        self.assertEqual(caught.exception.reason, "max_depth")
        self.assertEqual(caught.exception.code, 7)

    def test_brackets_inside_strings_do_not_count_toward_depth(self):
        text = '{"a":"[[[[[[[[ \\" [[[["}'
        self.assertEqual(
            parse_json_reply(
                text,
                schema=Schema.object({"a": Schema.string()}),
                max_bytes=200,
                max_depth=2,
            ),
            {"a": '[[[[[[[[ " [[[['},
        )

    def test_a_limit_beyond_the_parser_recursion_still_fails_closed(self):
        text = "[" * 200000 + "]" * 200000
        with self.assertRaisesRegex(ModelOutputRejected, "max_depth"):
            parse_json_reply(
                text, schema=Schema.array(), max_bytes=1_000_000, max_depth=10_000_000
            )

    def test_an_unconstrained_top_level_schema_is_refused(self):
        for text in ("42", '"x"', "[1]", '{"a":1}'):
            with (
                self.subTest(text=text),
                self.assertRaisesRegex(ValueError, "top-level"),
            ):
                parse_json_reply(text, schema=Schema.any(), max_bytes=100)
        # any() stays available for nested positions.
        self.assertEqual(
            parse_json_reply('[1,"a"]', schema=Schema.array(), max_bytes=100),
            [1, "a"],
        )

    def test_an_unpaired_surrogate_is_a_rejection_not_a_raw_error(self):
        for text in ("\ud800", '{"status":"\ud800"}'):
            with (
                self.subTest(text=text),
                self.assertRaises(ModelOutputRejected) as caught,
            ):
                parse_json_reply(text, schema=OBJECT, max_bytes=200)
            self.assertEqual(caught.exception.reason, "text_encoding")
            self.assertEqual(caught.exception.code, 3)

    def test_schema_is_closed_and_checks_required_fields_and_types(self):
        cases = (
            ('{"count":2}', "schema_required"),
            ('{"status":"ok","extra":1}', "schema_unknown_key"),
            ('{"status":"ok","count":true}', "schema_type"),
        )
        for text, reason in cases:
            with (
                self.subTest(text=text),
                self.assertRaisesRegex(ModelOutputRejected, reason),
            ):
                parse_json_reply(text, schema=OBJECT, max_bytes=200)


class ClosedValueTests(unittest.TestCase):
    def test_closed_label_accepts_only_exact_text_members(self):
        self.assertEqual(closed_label("accept", ("accept", "reject")), "accept")
        for value in ("Accept", "accept ", 1, True):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ModelOutputRejected, "closed_label"),
            ):
                closed_label(value, ("accept", "reject"))

    def test_bounded_text_accepts_plain_text_and_enforces_length(self):
        self.assertEqual(bounded_text("plain words", 20), "plain words")
        with self.assertRaisesRegex(ModelOutputRejected, "text_too_long"):
            bounded_text("four", 3)

    def test_links_in_common_spellings_are_rejected(self):
        links = (
            "https://example.com/x",
            "ftp://example.com",
            "mailto:user@example.com",
            "custom+thing:value",
            "www.example.com",
            "example.com",
            "sub.example.co.uk",
            "user@example.com",
            "hxxp://example[.]com",
        )
        for value in links:
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ModelOutputRejected, "link"),
            ):
                bounded_text(value, 200)
        self.assertEqual(
            bounded_text("https://example.com", 100, allow_links=True),
            "https://example.com",
        )

    def test_rendering_markup_is_rejected(self):
        markup = (
            "<b>bold</b>",
            "[label](target)",
            "**bold**",
            "# heading",
            "> quote",
            "- item",
        )
        for value in markup:
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ModelOutputRejected, "markup"),
            ):
                bounded_text(value, 200)
        self.assertEqual(bounded_text("**bold**", 100, allow_markup=True), "**bold**")

    def test_policy_flags_must_be_real_booleans(self):
        for flag in ("false", "true", 1, 0, None, [], "no"):
            for name in ("allow_links", "allow_markup"):
                with (
                    self.subTest(flag=flag, name=name),
                    self.assertRaises(ModelOutputRejected) as caught,
                ):
                    bounded_text("plain", 20, **{name: flag})
                self.assertEqual(caught.exception.reason, "policy_type")

    def test_shell_constructs_are_rejected_even_when_markup_is_allowed(self):
        shell = (
            "`command`",
            "$(command)",
            "value | sh",
            "value | /bin/bash",
            "value | powershell",
        )
        for value in shell:
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ModelOutputRejected, "shell_construct"),
            ):
                bounded_text(value, 200, allow_markup=True)

    def test_control_and_bidirectional_characters_are_rejected(self):
        cases = (
            ("line\x00end", "control_character"),
            ("line\nend", "control_character"),
            ("safe\u202eevil", "bidi_control"),
            ("safe\u2066evil", "bidi_control"),
        )
        for value, reason in cases:
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ModelOutputRejected, reason),
            ):
                bounded_text(value, 200)


class RejectionCounterTests(unittest.TestCase):
    def test_rejection_rejects_unrecognized_metadata_names(self):
        with self.assertRaisesRegex(ValueError, "unknown rejection reason"):
            ModelOutputRejected("raw private text")
        with self.assertRaisesRegex(ValueError, "invalid rejection counts"):
            ModelOutputRejected("link", counts={"raw private text": 1})

    def test_code_is_derived_from_the_reason_and_mismatches_are_refused(self):
        self.assertEqual(ModelOutputRejected("link").code, 3)
        self.assertEqual(ModelOutputRejected("max_depth").code, 7)
        self.assertEqual(ModelOutputRejected("input_too_large").code, 7)
        self.assertEqual(ModelOutputRejected("max_depth", code=7).code, 7)
        for reason, code in (("link", 7), ("max_depth", 3), ("schema_type", 7)):
            with (
                self.subTest(reason=reason, code=code),
                self.assertRaisesRegex(ValueError, "invalid rejection code"),
            ):
                ModelOutputRejected(reason, code=code)
        with self.assertRaisesRegex(ValueError, "invalid rejection code"):
            ModelOutputRejected("link", code=True)

    def test_counter_uses_the_rejection_reason(self):
        counter = RejectionCounter()
        counter.record(ModelOutputRejected("schema_type"))
        self.assertEqual(counter.counts(), {"schema_type": 1})

    def test_counter_records_reasons_but_never_text(self):
        secret = "private-input-value"
        counter = RejectionCounter()
        try:
            bounded_text(secret + ".com", 200)
        except ModelOutputRejected as error:
            counter.record(error)
        self.assertEqual(counter.counts(), {"link": 1})
        self.assertNotIn(secret, repr(counter))
        self.assertNotIn(secret, str(counter.counts()))


if __name__ == "__main__":
    unittest.main()
