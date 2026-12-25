import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
from prune_images import to_delete

def v(n, day): return {"version": ("%x" % n).rjust(40, "0"), "created_at": "2026-12-%02dT10:00:00Z" % day}

class T(unittest.TestCase):
    def test_keeps_newest_three(self):
        vs = [v(i, i) for i in range(1, 11)]
        self.assertEqual(sorted(to_delete(vs, v(10, 10)["version"])), sorted(x["version"] for x in vs[:7]))

    def test_other_tags_never_touched(self):
        vs = [v(i, i) for i in range(1, 6)] + [{"version": "latest", "created_at": "2020-01-01T00:00:00Z"}, {"version": "v1.2.3", "created_at": "2020-01-01T00:00:00Z"}]
        self.assertEqual(len(to_delete(vs, v(5, 5)["version"])), 2)

    def test_current_never_deleted_even_if_old(self):
        vs = [v(i, i) for i in range(1, 8)]
        self.assertNotIn(v(1, 1)["version"], to_delete(vs, v(1, 1)["version"]))

    def test_fewer_than_keep(self):
        self.assertEqual(to_delete([v(1, 1), v(2, 2)], v(2, 2)["version"]), [])

if __name__ == "__main__":
    unittest.main()
