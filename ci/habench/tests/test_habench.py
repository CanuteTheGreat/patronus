"""Offline tests of the bench itself (no lab): determinism of the plan, and that the judge FAILS on each known bug and PASSES on a clean run."""
import os, subprocess, sys, unittest
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import faults as F, judge as J, bench as B  # noqa: E402


def ev(stream, t0, t1):
    return {'ev': 'gap', 's': stream, 't0': t0, 't1': t1, 'gap': round(t1 - t0, 3)}


class Plan(unittest.TestCase):
    def test_same_seed_same_plan(self):
        a, b = F.plan(7, 300), F.plan(7, 300)
        self.assertEqual(a, b)
        self.assertNotEqual(a, F.plan(8, 300))

    def test_every_fault_of_design_55_is_in_the_catalog_and_gets_drawn(self):
        need = {'kill9', 'pause', 'crash', 'link_down', 'netem', 'partition', 'disk_full', 'rofs', 'modem_silent', 'modem_nak', 'rolling_update', 'reboot_both', 'clock_jump'}
        self.assertTrue(need <= set(F.CATALOG))
        self.assertTrue(need <= {e['fault'] for e in F.plan(1, 400)})

    def test_cli_plan_is_byte_identical(self):
        c = [sys.executable, os.path.join(HERE, 'bench.py'), 'plan', '--seed', '42', '--n', '50']
        self.assertEqual(subprocess.run(c, capture_output=True).stdout, subprocess.run(c, capture_output=True).stdout)

    def test_max_dwell_caps(self):
        self.assertTrue(all(e['params'].get('dwell', 0) <= 600 for e in F.plan(3, 500, max_dwell=600)))


class Judge(unittest.TestCase):
    def per(self, events):
        return {'c': J.client_summary(events, 100, 200)}

    def run_j(self, events, owner=None, ident=(), own=(), planned=False, role='owner', fault='kill9', rec=20.0):
        ow = J.owner_analysis(owner or [(100.0 + i, 'a', 'data') for i in range(100)], 100, 200)
        return J.judge(fault, planned, role, self.per(events), ow, list(ident), list(own), rec is not None, rec or 300)[0]

    def kinds(self, v):
        return {x['kind'] for x in v}

    def test_clean_run_passes(self):
        self.assertEqual(self.run_j([ev('icmp4:1.1.1.1', 150, 150.9)], rec=3.0), [])

    def test_gap_over_limit_unplanned_and_planned(self):
        e = [ev('icmp6:2606:4700:4700::1111', 150, 156)]
        self.assertEqual(self.kinds(self.run_j(e)), {'v6_partial_outage'} | set())  # 6 s < 8 s limit: not a gap violation
        e = [ev('icmp6:x', 150, 160)]
        self.assertIn('gap_over_limit', self.kinds(self.run_j(e)))
        e = [ev('icmp4:x', 150, 153)]
        self.assertIn('gap_over_limit', self.kinds(self.run_j(e, planned=True)))
        e = [ev('icmp4:x', 150, 154)]
        self.assertIn('gap_over_limit', self.kinds(self.run_j(e, role='standby')))  # a standby-side fault must be invisible (3 s)
        self.assertNotIn('gap_over_limit', self.kinds(self.run_j(e)))               # 4 s < 8 s for an owner-side fault

    def test_open_outage_counts_to_window_end(self):
        e = [{'ev': 'down', 's': 'call4', 'since': 120.0}]
        self.assertEqual(J.client_summary(e, 100, 200)['max_gap']['call'], 80.0)

    def test_double_owner_is_caught(self):
        own = [(150.0, 'a', 'data'), (150.2, 'b', 'arp'), (150.3, 'a', 'data'), (151.0, 'a', 'data')]
        r = J.owner_analysis(own, 100, 200)
        self.assertEqual(r['double_owner_episodes'], 1)
        self.assertIn('double_wan_owner', self.kinds(self.run_j([], owner=own)))

    def test_thaw_burst_is_tolerated_only_for_a_pause_up_to_150_ms_one_episode(self):
        def kinds(fault, eps, mx):
            ow = {'double_owner_episodes': eps, 'double_owner_max_s': mx, 'double_owner_at': [150.0], 'no_owner_max_s': 0}
            return self.kinds(J.judge(fault, False, 'owner', self.per([]), ow, [], [], True, 3.0)[0])
        self.assertNotIn('double_wan_owner', kinds('pause', 1, 0.149))
        self.assertIn('double_wan_owner', kinds('pause', 1, 0.151))
        self.assertIn('double_wan_owner', kinds('kill9', 1, 0.149))
        self.assertIn('double_wan_owner', kinds('pause', 2, 0.01))

    def test_handover_without_overlap_is_not_double_owner(self):
        own = [(150.0, 'a', 'data'), (150.1, 'a', 'data'), (152.0, 'b', 'data'), (152.1, 'b', 'data')]
        self.assertEqual(J.owner_analysis(own, 100, 200)['double_owner_episodes'], 0)

    def test_gateway_change_is_caught(self):
        pre = {'c': {'gw_mac_v4': 'aa:aa:aa:aa:aa:01', 'router_ll_list': ['fe80::1']}}
        post = {'c': {'gw_mac_v4': 'aa:aa:aa:aa:aa:02', 'router_ll_list': ['fe80::1']}}
        i = J.identity_change(pre, post)
        self.assertEqual(i[0]['what'], 'gateway_mac_v4')
        self.assertIn('client_visible_gateway_change', self.kinds(self.run_j([], ident=i)))
        self.assertEqual(J.identity_change(pre, pre), [])

    def test_nm_keeps_old_router_is_caught(self):
        views = {'cl_nm': {'router_ll_list': ['fe80::aaaa', 'fe80::5']}}  # fe80::aaaa = member alpha's OWN link-local, fe80::5 the shared one
        o = J.own_address_routers(views, ['fe80::aaaa', 'fe80::bbbb'], 'fe80::5')
        self.assertEqual(o, [{'client': 'cl_nm', 'router': 'fe80::aaaa'}])
        self.assertIn('own_address_router', self.kinds(self.run_j([], own=o)))
        self.assertEqual(J.own_address_routers({'c': {'router_ll_list': ['fe80::5']}}, ['fe80::aaaa'], 'fe80::5'), [])

    def test_partial_v6_loss_is_the_two_routes_signature(self):
        e = [ev('icmp6:d%d' % i, 150, 170) for i in range(3)]
        self.assertTrue(J.client_summary(e, 100, 200)['v6_partial'])
        e = [ev('icmp6:d%d' % i, 150, 170) for i in range(6)]
        self.assertFalse(J.client_summary(e, 100, 200)['v6_partial'])

    def test_no_recovery_is_a_violation(self):
        self.assertIn('no_recovery_within_5min', self.kinds(self.run_j([], rec=None)))


class Misc(unittest.TestCase):
    def test_green(self):
        self.assertTrue(B.green({'vms': {'a': 'running', 'b': 'running'}, 'ha': {'a': 'MASTER', 'b': 'BACKUP'}, 'owner': 'a'}))
        self.assertFalse(B.green({'vms': {'a': 'running', 'b': 'running'}, 'ha': {'a': 'MASTER', 'b': 'MASTER'}, 'owner': 'both'}))
        self.assertFalse(B.green({}))

    def test_probe_threshold_names(self):
        import probe
        self.assertEqual(probe.thresh('icmp4:1.1.1.1'), 0.8)
        self.assertEqual(probe.thresh('call6'), 0.2)


if __name__ == '__main__':
    unittest.main()

class CompareTest(unittest.TestCase):
    def _run(self, d, seed, passes):
        import json, os
        rs = [{'idx': i, 'fault': 'link_down', 'pass': ok, 'recovered': True, 'recovery_s': 0.7, 'violations': [], 't_end': 100 + i,
               'owner': {'double_owner_episodes': 0}, 'identity_changes': [], 'own_address_routers': []} for i, ok in enumerate(passes)]
        open(os.path.join(d, 'results.jsonl'), 'w').write('\n'.join(json.dumps(r) for r in rs) + '\n')
        json.dump({'seed': seed, 'started': 0}, open(os.path.join(d, 'run.json'), 'w'))

    def test_same_seed_first_k_and_regression(self):
        import tempfile, json, os, importlib.util
        spec = importlib.util.spec_from_file_location('bench', os.path.join(os.path.dirname(__file__), '..', 'bench.py'))
        B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            self._run(a, 7, [True] * 10)
            base = B.make_baseline(a); self.assertTrue(base['partial']); self.assertIn('seed 7', base['note'])
            bp = os.path.join(a, 'base.json'); json.dump(base, open(bp, 'w'))
            self._run(b, 7, [True] * 4)
            self.assertEqual(B.compare(b, bp), 0)            # shorter run of the same seed: only the first 4 are compared
            self._run(b, 7, [True, False, False, False])
            self.assertEqual(B.compare(b, bp), 1)            # worse than the baseline's first 4



class RenewalAtTheSwitch(unittest.TestCase):
    """design 5.3 'DHCP renewal at the switch', opt-in. Timestamped client traces through the judge: success, failure, absent, wrong address."""
    W = (100.0, 130.0)   # the switch window [t0, t1]
    A = '10.66.69.100'

    def trace(self, rc=0, before=A, after=A, req=True, ack=A, mt='ACK', try_t=100.5, xid=7, ciaddr=None):
        e = [{'ev': 'start', 't': 90.0}, {'ev': 'renew_cfg', 't': 90.0, 'supported': True}]
        if req:
            e.append({'ev': 'dhcp_msg', 't': try_t + 0.1, 'mt': 'REQUEST', 'xid': xid, 'ciaddr': ciaddr or before or '0.0.0.0', 'yiaddr': '0.0.0.0'})
        if ack is not None and req:
            e.append({'ev': 'dhcp_msg', 't': try_t + 2.3, 'mt': mt, 'xid': xid, 'ciaddr': '0.0.0.0', 'yiaddr': ack})
        e.append({'ev': 'renew_try', 't0': try_t, 't1': try_t + 0.2, 'rc': rc, 'before': before, 'after': after})
        return e

    def check(self, events, supported=True):
        return J.renewal_check(events, *self.W, supported=supported)

    def verdict(self, renewal):
        ow = J.owner_analysis([(100.0 + i, 'a', 'data') for i in range(100)], 100, 200)
        return J.judge('handoff', True, 'owner', {'c': J.client_summary([], 100, 200)}, ow, [], [], True, 3.0, True, renewal=renewal)[0]

    def test_ack_for_the_same_address_passes(self):
        r = self.check(self.trace())
        self.assertEqual((r['status'], r['problems']), ('pass', []))
        self.assertEqual((r['tries'][0]['ack_yiaddr'], r['tries'][0]['xid']), (self.A, 7))
        self.assertEqual(self.verdict({'cl_nd': r}), [])

    def test_failed_command_is_rejected(self):
        r = self.check(self.trace(rc=1, ack=None))
        self.assertIn('renew_command_failed', r['problems'])
        self.assertIn('renew_command_failed', {x['kind'] for x in self.verdict({'cl_nd': r})})

    def test_command_ok_but_no_ack_is_rejected(self):   # rc 0 proves nothing: networkctl renew returns before the server answered
        r = self.check(self.trace(ack=None))
        self.assertEqual(r['problems'], ['renew_no_ack'])

    def test_absent_evidence_is_rejected(self):
        for ev in ([], [{'ev': 'start', 't': 90.0}], [{'ev': 'renew_fail', 't': 105.0, 'rc': 1}]):
            self.assertEqual(self.check(ev)['problems'], ['renew_not_triggered'])
        r = self.check(self.trace(try_t=140.0))   # a renewal outside the switch window does not count
        self.assertEqual(r['problems'], ['renew_not_triggered'])

    def test_wrong_address_is_rejected(self):
        self.assertIn('renew_address_changed', self.check(self.trace(ack='10.66.69.101'))['problems'])
        self.assertIn('renew_address_changed', self.check(self.trace(after='10.66.69.101'))['problems'])
        self.assertIn('renew_address_changed', self.check(self.trace(ciaddr='10.66.69.55'))['problems'])
        self.assertIn('renew_no_lease_evidence', self.check(self.trace(before=None, after=None))['problems'])

    def test_nak_is_rejected(self):
        self.assertIn('renew_nak', self.check(self.trace(mt='NAK', ack='0.0.0.0'))['problems'])

    def test_ack_of_another_transaction_is_not_evidence(self):
        e = self.trace()
        e[-2] = dict(e[-2], xid=8)
        self.assertEqual(self.check(e)['problems'], ['renew_no_ack'])

    def test_client_without_renewal_is_unsupported_not_pass_or_fail(self):
        r = self.check([], supported=False)
        self.assertEqual((r['status'], r['problems']), ('unsupported', []))
        good = self.check(self.trace())
        self.assertEqual(self.verdict({'cl_nd': good, 'cl_nm': r}), [])
        self.assertEqual({x['kind'] for x in self.verdict({'cl_nm': r})}, {'renew_assert_vacuous'})   # nobody was asked: not a pass

    def test_option_off_changes_nothing(self):
        # the old judge never read renew_fail; with renewal=None the new one returns the identical result for the same input
        ow = J.owner_analysis([(100.0 + i, 'a', 'data') for i in range(100)], 100, 200)
        pc = {'c': J.client_summary([ev('icmp4:1.1.1.1', 150, 156)], 100, 200)}
        a = J.judge('handoff', True, 'owner', pc, ow, [], [], True, 3.0)
        self.assertEqual(a, J.judge('handoff', True, 'owner', pc, ow, [], [], True, 3.0, True, None, None))
        self.assertEqual(self.verdict(None), [])

    def test_probe_reads_the_clients_own_dhcp_frames_only(self):
        import probe, struct
        mac, other = bytes.fromhex('02aabbccdd01'), bytes.fromhex('02babe000001')

        def frame(chaddr, mt, sport, dport, ci='0.0.0.0', yi='0.0.0.0'):
            import socket as so
            b = struct.pack('!BBBBIHH', 1, 1, 6, 0, 7, 0, 0) + so.inet_aton(ci) + so.inet_aton(yi) + b'\0' * 8 + chaddr + b'\0' * 10 + b'\0' * 192
            b += b'\x63\x82\x53\x63\x35\x01' + bytes([mt]) + b'\xff'
            u = struct.pack('!HHHH', sport, dport, 8 + len(b), 0) + b
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0, b'\0' * 4, b'\0' * 4)
            return b'\0' * 12 + b'\x08\x00' + ip + u
        m = probe.parse_dhcp(frame(mac, 5, 67, 68, yi='10.66.69.100'), mac)
        self.assertEqual((m['mt'], m['xid'], m['yiaddr']), ('ACK', 7, '10.66.69.100'))
        self.assertEqual(probe.parse_dhcp(frame(mac, 3, 68, 67, ci='10.66.69.100'), mac)['mt'], 'REQUEST')
        self.assertIsNone(probe.parse_dhcp(frame(other, 5, 67, 68), mac))   # the probe's own private-chaddr DISCOVERs are not the client's lease

    def test_cli_has_the_option_and_plan_is_unchanged(self):
        c = [sys.executable, os.path.join(HERE, 'bench.py'), 'plan', '--seed', '42', '--n', '50']
        self.assertEqual(subprocess.run(c, capture_output=True).stdout, subprocess.run(c + ['--assert-renew'], capture_output=True).stdout)
        self.assertIn(b'--assert-renew', subprocess.run([sys.executable, os.path.join(HERE, 'bench.py'), 'run', '-h'], capture_output=True).stdout)
