import hashlib
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest

import coordinator_v2 as c2

ROOT = Path(__file__).resolve().parents[1]


def _sha_hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


class CoordinatorV2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.v1_state = base / 'v1'
        self.v2_state = base / 'v2'
        self.v1_state.mkdir(mode=0o700)
        self.v2_state.mkdir(mode=0o700)
        self.v1_ledger = self.v1_state / 'ledger'
        self.v1_ledger.write_text('11 p02-test 123 released 1700000000 ' + _sha_hex('v1') + '\n', encoding='utf-8')
        self.v1_ledger.chmod(0o600)
        self.v1_sha = hashlib.sha256(self.v1_ledger.read_bytes()).hexdigest()

        raw = (ROOT / 'coordinator_v2.sh').read_text(encoding='utf-8')
        host = socket.gethostname().split('.')[0]
        patched = (
            raw.replace('readonly V1_STATE=/var/lib/nozdormu-evolution', f'readonly V1_STATE={self.v1_state}')
               .replace('readonly STATE=/var/lib/nozdormu-evolution-v2', f'readonly STATE={self.v2_state}')
               .replace('readonly HOST_EXPECTED=nozdormu-client', f'readonly HOST_EXPECTED={host}')
        )
        self.script = base / 'coordinator_v2_test.sh'
        self.script.write_text(patched, encoding='utf-8')
        self.script.chmod(0o700)
        self.client = c2.CoordinatorV2Client(c2.LocalTransport(self.script))

    def tearDown(self):
        self.tmp.cleanup()

    def test_derive_capacity_bounds(self):
        cap = c2.derive_capacity()
        self.assertGreaterEqual(cap['lease_s'], 120 * 3600)
        self.assertGreaterEqual(cap['max_events'], 500_000)
        self.assertLessEqual(cap['heartbeat_ttl_s'], 10)
        with self.assertRaises(ValueError):
            c2.derive_capacity(heartbeat_ttl_s=11)
        with self.assertRaises(ValueError):
            c2.derive_capacity(margin=1)

    def test_init_requires_v1_released(self):
        self.v1_ledger.write_text('11 p02-test 123 held 1700000000 ' + _sha_hex('v1h') + '\n', encoding='utf-8')
        res = self.client.transport.run(['init'])
        self.assertEqual(res.returncode, 3)
        self.assertIn('v1-not-released', res.stdout)

    def test_full_lifecycle_barrier_intent_commit_migration_and_release(self):
        init_out = self.client.init(11, self.v1_sha)
        self.assertTrue(init_out.startswith('0 released '))
        st = self.client.status()
        self.assertEqual(st['generation'], 0)
        self.assertEqual(st['phase'], 'released')
        self.assertTrue(st['v1_released'])
        self.assertFalse(st['migration_committed'])

        d0 = _sha_hex('state-O')
        d_a = _sha_hex('state-A-prime')
        chk_a = _sha_hex('checks-A-prime')
        sess = self.client.claim('p24a-run-1', lease_s=432000, max_events=500000, heartbeat_ttl_s=5)
        try:
            self.assertEqual(sess.generation, 1)
            sess.heartbeat()
            sess.baseline(d0)
            sess.checkpoint('step1_301', _sha_hex('ckpt1'))
            sess.barrier('all-writers-p24a', ['ctrl', 'dns', 'edge303', 'edge304', 'shield'], d_a)
            ticket, _ = sess.intent(1, 'cli_307', d0)
            sess.commit(1, ticket, d_a)
            sess.migration_commit(d_a, chk_a)
            n1, _ = sess.recheck(d_a)
            n2, _ = sess.recheck(d_a)
            self.assertEqual((n1, n2), (1, 2))
            rel = sess.release()
            self.assertEqual(rel['generation'], 1)
        finally:
            sess.close()

        st2 = self.client.status()
        self.assertEqual(st2['generation'], 1)
        self.assertEqual(st2['phase'], 'released')
        self.assertTrue(st2['migration_committed'])
        self.assertIn('chain_ok', self.client.verify_chain())

        chain = c2.verify_write_log_chain(self.v2_state / 'write_log_v2.jsonl')
        self.assertTrue(chain['migration_committed'])
        self.assertGreaterEqual(chain['count'], 10)
        self.assertEqual(chain['rows'][0]['v1_gen'], 11)
        self.assertEqual(chain['rows'][0]['v1_ledger_sha256'], self.v1_sha)

    def test_crash_recovery_and_chain_tamper_detection(self):
        self.client.init(11, self.v1_sha)
        sess = self.client.claim('crash-run-1', lease_s=120, max_events=1000, heartbeat_ttl_s=1)
        sess.baseline(_sha_hex('base'))
        # Simulate abrupt crash / stdin close without release -> heartbeat timeout -> isolated + fence
        sess.proc.stdin.close()
        rc = sess.proc.wait(timeout=5)
        sess.close()
        self.assertEqual(rc, 3)

        st = self.client.status()
        self.assertEqual(st['exit_code'], 3)
        self.assertEqual(st['phase'], 'isolated')
        self.assertTrue((self.v2_state / 'pending_fence').exists())

        # Cannot start a new claim while recovery is pending
        with self.assertRaises(Exception):
            self.client.claim('blocked-claim')

        # Recover cleanly
        rec = self.client.recover('crash-run-1', st['generation'], heartbeat_ttl_s=5)
        try:
            self.assertEqual(rec.generation, 2)
            rec.recheck(_sha_hex('base'))
            rec.recheck(_sha_hex('base'))
            rec.release()
        finally:
            rec.close()
        self.assertEqual(self.client.status()['phase'], 'released')
        self.assertFalse((self.v2_state / 'pending_fence').exists())

        # Tampering with write_log_v2.jsonl must be detected both by Bash & Python verifiers
        log_path = self.v2_state / 'write_log_v2.jsonl'
        orig = log_path.read_text(encoding='utf-8')
        log_path.write_text(orig.replace('"crash-run-1"', '"tampered-1"', 1), encoding='utf-8')
        with self.assertRaises(ValueError):
            c2.verify_write_log_chain(log_path)
        bad_status = self.client.transport.run(['status'])
        self.assertNotEqual(bad_status.returncode, 0)

    def test_recover_clears_dangling_pending_intent_after_crash_before_commit(self):
        self.client.init(11, self.v1_sha)
        d0 = _sha_hex('preimage-g43')
        sess = self.client.claim('crash-intent-1', lease_s=120, max_events=1000, heartbeat_ttl_s=1)
        sess.baseline(d0)
        ticket, _ = sess.intent(1, 'edge_303', d0)
        self.assertTrue(len(ticket) == 64)
        # Crash immediately after intent (before commit)
        sess.proc.stdin.close()
        rc = sess.proc.wait(timeout=5)
        sess.close()
        self.assertEqual(rc, 3)

        st = self.client.status()
        self.assertEqual(st['exit_code'], 3)
        self.assertEqual(st['phase'], 'isolated')

        rec = self.client.recover('crash-intent-1', st['generation'], heartbeat_ttl_s=5)
        try:
            self.assertEqual(rec.generation, 2)
            # Simulate second disconnect during recovering (tests replay_state on recover event too)
            rec.proc.stdin.close()
            rc2 = rec.proc.wait(timeout=5)
            self.assertEqual(rc2, 3)
        finally:
            rec.close()

        st2 = self.client.status()
        self.assertEqual(st2['exit_code'], 3)
        self.assertEqual(st2['phase'], 'isolated')

        rec2 = self.client.recover('crash-intent-1', st2['generation'], heartbeat_ttl_s=5)
        try:
            self.assertEqual(rec2.generation, 3)
            n1, _ = rec2.recheck(d0)
            n2, _ = rec2.recheck(d0)
            self.assertEqual((n1, n2), (1, 2))
            rel = rec2.release()
            self.assertEqual(rel['generation'], 3)
        finally:
            rec2.close()

        st3 = self.client.status()
        self.assertEqual(st3['exit_code'], 0)
        self.assertEqual(st3['phase'], 'released')
        self.assertIn('chain_ok', self.client.verify_chain())

        # Subsequent claim succeeds cleanly
        sess2 = self.client.claim('after-intent-recover-2', lease_s=120, max_events=1000, heartbeat_ttl_s=5)
        try:
            self.assertEqual(sess2.generation, 4)
            sess2.recheck(d0)
            sess2.recheck(d0)
            sess2.release()
        finally:
            sess2.close()
        self.assertEqual(self.client.status()['exit_code'], 0)
