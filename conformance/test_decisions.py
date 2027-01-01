"""Regression checks for both comparison runners."""

import unittest

from decisions import UNDEFINED, canonical, decode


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

    def test_source_keeps_number_scale_and_object_order(self):
        self.assertEqual(canonical(decode('{"z":1.00,"a":0.2}'), source=True), '{"z":1.00,"a":0.2}')


if __name__ == "__main__":
    unittest.main()
