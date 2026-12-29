import sys, os, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import bench


class Void(unittest.TestCase):
    def s(self, psi, a_st, a_tot, b_st=0, b_tot=1000):
        return {'psi_some_us': psi, 'members': {'a': {'steal': a_st, 'total': a_tot}, 'b': {'steal': b_st, 'total': b_tot}}}

    def test_quiet_is_valid(self):
        v, why, n = bench.Bench.load_verdict(self.s(0, 0, 0), self.s(2_000_000, 10, 6000, 5, 6000), 100, 10.0, 3.0)
        self.assertFalse(v, why)
        self.assertEqual(n['host_psi_some_pct'], 2.0)

    def test_host_pressure_voids(self):
        v, why, _ = bench.Bench.load_verdict(self.s(0, 0, 0), self.s(30_000_000, 0, 6000), 100, 10.0, 3.0)
        self.assertTrue(v); self.assertIn('host CPU pressure', why)

    def test_steal_voids(self):
        v, why, _ = bench.Bench.load_verdict(self.s(0, 0, 0), self.s(0, 500, 6000), 100, 10.0, 3.0)
        self.assertTrue(v); self.assertIn('member a steal', why)

    def test_no_sample_voids(self):
        self.assertTrue(bench.Bench.load_verdict(None, self.s(0, 0, 1), 10, 10.0, 3.0)[0])


if __name__ == '__main__':
    unittest.main()
