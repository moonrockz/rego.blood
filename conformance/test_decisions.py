"""Regression checks for both comparison runners."""

import unittest

from decisions import UNDEFINED, canonical, decode, matches_error


class DecisionTests(unittest.TestCase):
    def test_numbers_compare_by_exact_value(self):
        self.assertEqual(canonical(decode("[3, 0.01, -0]")), canonical(decode("[3.0, 1e-2, 0]")))
        self.assertNotEqual(canonical(decode("0.1234567890123456789012345678901")),
                            canonical(decode("0.1234567890123456789012345678902")))
        self.assertNotEqual(canonical(decode("9007199254740993")), canonical(decode("9007199254740992")))

    def test_types_and_undefined_stay_distinct(self):
        values = [True, False, 0, 1, "1", None, UNDEFINED, {}, []]
        self.assertEqual(len(set(map(canonical, values))), len(values))

    def test_only_outer_binding_order_can_be_ignored(self):
        a = decode('[[1,2], {"z":3, "a":4}]')
        b = decode('[{"a":4, "z":3}, [1,2]]')
        c = decode('[{"a":4, "z":3}, [2,1]]')
        self.assertNotEqual(canonical(a), canonical(b))
        self.assertEqual(canonical(a, True), canonical(b, True))
        self.assertNotEqual(canonical(a, True), canonical(c, True))

    def test_error_checks_require_the_requested_code_and_message(self):
        diagnostic = "test-0.rego:4: eval_builtin_error: div: divide by zero"
        self.assertTrue(matches_error(diagnostic, "eval_builtin_error", "divide by zero"))
        self.assertTrue(matches_error(diagnostic, None, diagnostic))
        query = "query:2: eval_builtin_error: div: divide by zero"
        self.assertTrue(matches_error(query, "eval_builtin_error", "divide by zero"))
        self.assertFalse(matches_error(query, None, "test-0.rego:2: eval_builtin_error"))
        self.assertTrue(matches_error(diagnostic, "eval_builtin_error", ""))
        self.assertFalse(matches_error(diagnostic, "eval_type_error", "divide by zero"))
        self.assertFalse(matches_error(diagnostic, "eval_builtin_error", "modulo by zero"))
        self.assertFalse(matches_error(diagnostic, None, "test-0.rego:3: eval_builtin_error"))
        self.assertFalse(matches_error("Error.Invalid { line: 4 }", None, "Invalid"))
        self.assertFalse(matches_error(diagnostic, None, ""))

    def test_source_keeps_number_scale_and_object_order(self):
        self.assertEqual(canonical(decode('{"z":1.00,"a":0.2}'), source=True), '{"z":1.00,"a":0.2}')


if __name__ == "__main__":
    unittest.main()
