"""The depth limit counts structure and nothing inside a string."""

import unittest

from tatarusgate.protocol import MAX_BODY, MAX_DEPTH, Refusal, parse


def nested(depth, opener=b"[", closer=b"]", inner=b""):
    return opener * depth + inner + closer * depth


class DepthLimit(unittest.TestCase):
    def refused(self, raw):
        with self.assertRaises(Refusal) as caught:
            parse(raw)
        return caught.exception.status, caught.exception.reason

    def test_the_limit_is_the_deepest_document_that_is_read(self):
        value = parse(b'{"v":' + nested(MAX_DEPTH - 1) + b"}")
        levels = 0
        while isinstance(value, (dict, list)) and value:
            value = value["v"] if isinstance(value, dict) else value[0]
            levels += 1
        self.assertEqual((levels, value), (MAX_DEPTH - 1, []))
        self.assertEqual(self.refused(b'{"v":' + nested(MAX_DEPTH) + b"}"), (413, "depth_limit"))

    def test_objects_and_arrays_count_alike(self):
        objects = b'{"a":' * MAX_DEPTH + b"1" + b"}" * MAX_DEPTH
        self.assertEqual(self.refused(b"[" + objects + b"]"), (413, "depth_limit"))
        mixed = b'[{"a":' * (MAX_DEPTH // 2) + b"1" + b"}]" * (MAX_DEPTH // 2)
        self.assertEqual(self.refused(b'{"v":' + mixed + b"}"), (413, "depth_limit"))

    def test_depth_is_how_deep_and_not_how_many(self):
        # Many containers side by side are no deeper than one.
        self.assertEqual(len(parse(b'{"v":[' + b"[]," * 10_000 + b"[]]}")["v"]), 10_001)

    def test_brackets_inside_a_string_are_text(self):
        for text in (
            b"[" * (MAX_DEPTH * 4),
            b"{" * (MAX_DEPTH * 4),
            b'\\"' + b"[" * (MAX_DEPTH * 4),          # an escaped quote does not end the string
            b"\\\\\\\"" + b"{" * (MAX_DEPTH * 4),     # nor does one after an escaped backslash
            b"\\u005b" * (MAX_DEPTH * 4),             # an escaped bracket is text too
        ):
            with self.subTest(text=text[:12]):
                document = b'{"v":"' + text + b'"}'
                self.assertIsInstance(parse(document)["v"], str)

    def test_a_string_that_ends_in_a_backslash_ends_where_json_says(self):
        # `"\\"` is one backslash and the string is over: what follows is structure, and is counted.
        deep = b'{"k":"\\\\","v":' + nested(MAX_DEPTH) + b"}"
        self.assertEqual(self.refused(deep), (413, "depth_limit"))
        # A key is a string as well.
        self.assertEqual(parse(b'{"' + b"[" * (MAX_DEPTH * 4) + b'":1}'), {"[" * (MAX_DEPTH * 4): 1})

    def test_input_that_is_not_json_is_refused_whatever_the_counter_made_of_it(self):
        # In each of these the old expression and the byte loop count differently, or the
        # counter falls below zero. None of them is JSON, and each is refused as that.
        for raw in (
            b'"' + b"[" * (MAX_DEPTH + 1),                     # a string that never ends
            b'{"v":"\\\n' + b"[" * (MAX_DEPTH + 1) + b'"}',    # a backslash before a raw newline
            b"]" * 8 + nested(MAX_DEPTH),                      # closers first
            b"[]" + nested(MAX_DEPTH),                         # a second document after the first
            b'{"v":[' + b"]" * 4 + b"}",
        ):
            with self.subTest(raw=raw[:12]):
                self.assertEqual(self.refused(raw), (400, "invalid_json"))

    def test_a_body_over_the_size_limit_is_refused_before_it_is_read(self):
        self.assertEqual(self.refused(b" " * (MAX_BODY + 1)), (413, "size_limit"))
        # At the limit it is read: here it is one long string of brackets.
        at_limit = b'{"v":"' + b"[" * (MAX_BODY - 8) + b'"}'
        self.assertEqual(len(at_limit), MAX_BODY)
        self.assertEqual(len(parse(at_limit)["v"]), MAX_BODY - 8)


if __name__ == "__main__":
    unittest.main()
