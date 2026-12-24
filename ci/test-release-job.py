#!/usr/bin/env python3
"""Tests of the pure parts of ci/release-job.py (version step, plain notes, RELEASE-NOTES.md reading). Run: python3 ci/test-release-job.py"""
import importlib.util, os, tempfile, unittest

spec = importlib.util.spec_from_file_location("rj", os.path.join(os.path.dirname(os.path.abspath(__file__)), "release-job.py"))
rj = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rj)


class T(unittest.TestCase):
    def test_bump(self):
        self.assertEqual(rj.bump("v0.3.0", False), "0.3.1")
        self.assertEqual(rj.bump("v0.3.4", True), "0.4.0")

    def test_plain(self):
        self.assertEqual(rj.plain("fix the log page (0123abcd)"), "Fix the log page.")
        self.assertEqual(rj.plain("Already ends well!"), "Already ends well!")

    def test_notes_cap_and_dedupe(self):
        with tempfile.TemporaryDirectory() as d:
            commits = [{"text": f"change number {i}"} for i in range(30)] + [{"text": "change number 1"}]
            lines = rj.write_notes(os.path.join(d, "n.md"), ["A user note"], commits)
            self.assertEqual(len(lines), 16)  # 15 bullets + the "and N smaller" line
            self.assertTrue(lines[-1].startswith("- And 16 smaller"))
            self.assertEqual(lines[0], "- A user note.")
            self.assertTrue(open(os.path.join(d, "n.md")).read().startswith("### What changed"))

    def test_empty_notes_still_say_something(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(rj.write_notes(os.path.join(d, "n.md"), [], []), ["- Small fixes and improvements."])


if __name__ == "__main__":
    unittest.main()
