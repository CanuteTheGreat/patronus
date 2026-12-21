import unittest
from measure import measure


class TestResume(unittest.TestCase):
    def test_empty_tail(self):
        self.assertEqual(measure(5, 5.1, [1]), (0, 0))

    def test_burst(self):
        self.assertEqual(measure(5, 5.1, [1, 5, 5.25]), (2, .25))

    def test_invalid(self):
        for down, frames in [(6, [1]), (4, [1]), (5, []), (5, [5]),
                             (5.1, [1, 6]), (5.1, [1, 7, 5.2])]:
            with self.assertRaises(ValueError):
                measure(5, down, frames)
