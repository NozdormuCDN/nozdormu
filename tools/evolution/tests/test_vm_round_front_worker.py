import json
import time
import unittest

import vm_round as vm

INV_A = 'a' * 32
INV_B = 'b' * 32
SHA_A = '1' * 64
SHA_B = '2' * 64


class VmRoundFrontWorkerTests(unittest.TestCase):
    def test_check_front_worker_303_and_snapshot_ok(self):
        front_h = {'status': 'ok', 'role': 'front', 'node': '303'}
        worker_h = {
            'status': 'ok',
            'role': 'worker',
            'connected': True,
            'applied_rev': 7,
            'draining_readonly': False,
            'oversize_isolated': False,
            'lease_epoch': 3,
            'worker_incarnation': 2,
        }
        res = vm.check_front_worker_303(front_h, worker_h, 1024000, 2048000, expected_rev=7,
                                        draining_health={'draining': 'absent'}, expected_front_sha256=SHA_A)
        self.assertEqual(res['applied_rev'], 7)
        self.assertEqual(res['front_cgroup_peak'], 1024000)

        now = time.time()
        rows = [
            f'{now:.6f}', 'yes',
            INV_A, SHA_A, '1024000',
            INV_B, SHA_B, '2048000',
            json.dumps(front_h),
            json.dumps(worker_h),
            json.dumps({'status': 'ok', 'role': 'worker', 'draining_readonly': True, 'connected': True}),
        ]
        rev = vm.snapshot(rows, 2, 7, now - 0.1, now + 0.1, front_worker=True)
        self.assertEqual(rev, 7)
        self.assertIn(SHA_A, rows)
        self.assertIn(SHA_B, rows)

    def test_front_worker_rejects_bad_role_rev_draining_or_cgroup(self):
        front_ok = {'status': 'ok', 'role': 'front'}
        worker_ok = {'status': 'ok', 'role': 'worker', 'connected': True, 'applied_rev': 7}
        with self.assertRaises(ValueError):
            vm.check_front_worker_303({'status': 'ok', 'role': 'native'}, worker_ok, 10, 20, expected_rev=7)
        with self.assertRaises(ValueError):
            vm.check_front_worker_303(front_ok, {**worker_ok, 'applied_rev': 6}, 10, 20, expected_rev=7)
        with self.assertRaises(ValueError):
            vm.check_front_worker_303(front_ok, {**worker_ok, 'draining_readonly': True}, 10, 20, expected_rev=7)
        with self.assertRaises(ValueError):
            vm.check_front_worker_303(front_ok, {**worker_ok, 'oversize_isolated': True}, 10, 20, expected_rev=7)
        with self.assertRaises(ValueError):
            vm.check_front_worker_303(front_ok, worker_ok, 0, 20, expected_rev=7)
        with self.assertRaises(ValueError):
            vm.check_front_worker_303(
                front_ok, worker_ok, 10, 20, expected_rev=7,
                draining_health={'status': 'ok', 'role': 'worker', 'draining_readonly': False},
            )
