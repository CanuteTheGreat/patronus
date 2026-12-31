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


import judge as J


class PauseRule(unittest.TestCase):
    def rec(self, steal, viol=(), fault='pause', void=False):
        return {'fault': fault, 'void': void, 'clients': {'cl_k': {}}, 'owner': {}, 'pass': not viol,
                'violations': [{'kind': k} for k in viol], 'load': {'host_psi_some_pct': 4.0, 'steal_a_pct': steal, 'steal_b_pct': 1.0}}

    def test_quiet_run_judges_times(self):
        r = J.pause_steal_rule(self.rec(2.0, ['double_wan_owner']))
        self.assertTrue(r['counts'] and r['quiet'] and not r['pass'] and not r['conn_lost'])

    def test_loud_run_lists_times_and_passes(self):
        r = J.pause_steal_rule(self.rec(6.0, ['double_wan_owner', 'gap_over_limit']))
        self.assertTrue(r['counts'] and not r['quiet'] and r['pass'])
        self.assertEqual(len(r['times_listed']), 2)

    def test_lost_connection_always_fails(self):
        for steal in (1.0, 9.9):
            r = J.pause_steal_rule(self.rec(steal, ['tcp_lost']))
            self.assertTrue(r['counts'] and r['conn_lost'] and not r['pass'])
        r = J.pause_steal_rule(self.rec(9.0, ['ssh_lost']))
        self.assertTrue(r['conn_lost'])

    def test_above_ten_percent_is_not_counted(self):
        self.assertFalse(J.pause_steal_rule(self.rec(10.5))['counts'])

    def test_incomplete_results_are_not_counted(self):
        r = self.rec(6.0); del r['load']
        self.assertFalse(J.pause_steal_rule(r)['counts'])

    def test_other_faults_keep_the_strict_rule(self):
        self.assertFalse(J.pause_steal_rule(self.rec(6.0, fault='kill9', void=True))['counts'])
        self.assertTrue(J.pause_steal_rule(self.rec(1.0, fault='kill9'))['counts'])

    def test_proof_needs_sixty_and_ten_quiet(self):
        loud = [self.rec(6.0) for _ in range(50)]
        quiet = [self.rec(1.0) for _ in range(9)]
        self.assertFalse(J.pause_proof(loud + quiet)['proof'])
        self.assertTrue(J.pause_proof(loud + quiet + [self.rec(1.0)])['proof'])
        self.assertFalse(J.pause_proof(loud + quiet + [self.rec(1.0), self.rec(7.0, ['tcp_lost'])])['proof'])


class Captures(unittest.TestCase):
    def test_every_fault_captures_pre_thaw_end_and_the_lab_op_is_valid_shell(self):
        import subprocess, re
        src = open(os.path.join(os.path.dirname(__file__), '..', 'bench.py')).read()
        self.assertEqual(sorted(re.findall(r"self\.capture\('(\w+)', fd\)", src)), ['end', 'pre', 'thaw'])
        lab = os.path.join(os.path.dirname(__file__), '..', 'lab', 'labctl.sh')
        self.assertEqual(subprocess.run(['bash', '-n', lab]).returncode, 0)
        text = open(lab).read()
        self.assertIn('ct state invalid', text)
        self.assertIn('conntrack -S', text)


if __name__ == '__main__':
    unittest.main()
