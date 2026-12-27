"""The first sanitized trace of the fixed G3 coordinator integration, never a live claim."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess as sp
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release import terminal_review as terminal
import vm_round as vm

RAW = (Path(__file__).parent / 'fixtures/g3-normal.jsonl').read_bytes()
EVIDENCE = '3480e9d7ea5c4de0f71902ef2fedd2ef129d0cf1dc8c9de2988148eb99755c43'
REGISTRATION = '158d6df16f8ee4e72d09e9f436bcf2d34128c4f9eaebdfb160387bb4a88dd6b0'


class TerminalReview(unittest.TestCase):
    def setUp(self):
        self.trace = json.loads(RAW)

    def reject(self, trace, reason):
        # Re-seal mutations; require a semantic rejection, not just stale component pins.
        data = terminal.encode(trace) + b'\n'
        with self.assertRaisesRegex(ValueError, reason):
            terminal.review(data, evidence_sha256=sha256(data).hexdigest(),
                            registration_sha256=terminal.digest(trace['registration']))

    def test_fixed_integration(self):
        result = terminal.review(RAW, evidence_sha256=EVIDENCE, registration_sha256=REGISTRATION)
        self.assertEqual((result['records'], result['max_gap_s'], result['objects']), (70, 1, 2))
        self.assertEqual((result['rechecks'], result['recheck_observations']), (2, 4))
        self.assertEqual(result['residues'], [0, 0, 0])
        self.assertTrue(result['direct_child_reaped'])
        for key in ('release_confirmed', 'frozen', 'recommend_release'):
            self.assertIs(result[key], False)

    def test_external_pins_and_unique_registration(self):
        for data, pin in [(RAW + b'\n', EVIDENCE), (RAW, '0'*64), (RAW*2, sha256(RAW*2).hexdigest())]:
            with self.assertRaises(ValueError):
                terminal.review(data, evidence_sha256=pin, registration_sha256=REGISTRATION)
        with self.assertRaisesRegex(ValueError, 'missing pinned registration'):
            terminal.review(RAW, evidence_sha256=EVIDENCE, registration_sha256='0'*64)
        duplicate = b'{"case":"normal",' + RAW[1:]
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            terminal.review(duplicate, evidence_sha256=sha256(duplicate).hexdigest(), registration_sha256=REGISTRATION)

    def test_registration(self):
        for change, reason in [(dict(generation='9'), 'historical'), (dict(run_id='g33-20261216T162627Z'), 'historical'),
                               (dict(format='change-v1'), 'protocol'), (dict(scope='partial'), 'scope'),
                               (dict(objects=['alpha']*2), 'object registration'), (dict(objects=[]), 'digest')]:
            with self.subTest(change=change):
                self.reject(dict(self.trace, registration=dict(self.trace['registration'], **change)), reason)

    def test_append_projection_and_ack(self):
        for col, old, new, reason in [(3, '1 local-', '2 local-', 'ledger'), (3, 'CHILD', 'OTHER', 'owner'),
                                     (4, 'row 2 1', 'row 3 1', 'sequence'), (4, 'row 2 1', 'row 2 2', 'generation'),
                                     (4, '144847db', 'ffffffff', 'projection'), (4, 'held', 'recovering', 'projection'),
                                     (5, '1 held', '2 held', 'ACK'), (5, 'held', 'checked', 'ACK')]:
            with self.subTest(new=new):
                trace = deepcopy(self.trace)
                event = trace['events'][1]
                event[col] = event[col].replace(old, new)
                self.reject(trace, reason)
        self.reject(dict(self.trace, events=self.trace['events'][:-1]), 'incomplete')
        self.reject(dict(self.trace, events=self.trace['events']*2), 'trailing')
        self.trace['events'][-1][4] = self.trace['events'][-1][4][:-1]
        self.reject(self.trace, 'projection')

    def test_clocks_and_stale_scans(self):
        trace = deepcopy(self.trace)
        trace['events'][1][1] = trace['events'][0][2]
        self.reject(trace, 'ACK timing')
        for col in (3, 4):
            event = self.trace['events'][1]
            event[col] = event[col].replace('1797443326', '1797443356')
        self.reject(self.trace, 'lease gap')
        trace = json.loads(RAW)
        trace['scans'][2]['start_ns'] = trace['scans'][1]['end_ns']
        self.reject(trace, 'scan time')

    def test_itemized_inventory_including_creation_and_cleanup(self):
        a, b = self.trace['scans'][2]['rows']
        for change, reason in [(dict(rows=[a]), 'incomplete'), (dict(rows=[a, a]), 'observation'),
                               (dict(rows=[a, dict(b, observed='present')]), 'residue'),
                               (dict(rows=[a, dict(b, observed='unknown')]), 'observation'),
                               (dict(extra=1), 'incomplete'), (dict(residue=False), 'count'),
                               (dict(check=1), 'identity'), (dict(after_seq=1), 'order'),
                               (dict(registration_sha256='0'*64), 'identity')]:
            with self.subTest(change=change):
                trace = deepcopy(self.trace)
                trace['scans'][2].update(change)
                self.reject(trace, reason)
        for key in ('created', 'cleanup'):
            self.reject(dict(self.trace, **{key: dict(self.trace[key], rows=[])}), 'incomplete')
        self.reject(dict(self.trace, scans=self.trace['scans'][:-1]), 'missing inventory')
        self.trace['events'][-1][0] = '1 tick'
        self.reject(self.trace, 'ledger')

    def test_direct_wait_after_release(self):
        wait = self.trace['wait']
        for change in [dict(source='channel-exit'), dict(registration_sha256='0'*64), dict(exit_code=3),
                       dict(reaped_ns=wait['ack_ns']), dict(ack_ns=self.trace['scans'][-1]['start_ns'])]:
            with self.subTest(change=change):
                self.reject(dict(self.trace, wait=dict(wait, **change)), 'direct child')
        self.reject(dict(self.trace, wait_elapsed_ns=self.trace['events'][-1][2]), 'direct child')
        del self.trace['wait']
        self.reject(self.trace, 'missing direct child')

    def test_component_pins(self):
        for key in ('registration', 'projection', 'protocol', 'wait'):
            trace = deepcopy(self.trace)
            for pins in ('pins_before', 'pins_after'):
                trace[pins][key] = '0'*64
            self.reject(trace, 'source pins')
        self.trace['pins_after']['ledger'] = '0'*64
        self.reject(self.trace, 'source pins')

    def test_vm_round_direct_child_wait_and_projection_receipts(self):
        reg_pin = sha256(b'reg-pin').hexdigest()
        before = sha256(b'before-ledger').hexdigest()
        after = sha256(b'after-ledger').hexdigest()
        stable = sha256(b'stable-digest').hexdigest()
        earliest_ns = time.monotonic_ns()
        proc = sp.Popen([sys.executable, '-c', 'import sys; sys.exit(0)'])
        ack_ns = time.monotonic_ns()
        receipt = vm.reap_direct_child(proc, registration_sha256=reg_pin,
                                       earliest_ns=earliest_ns, ack_ns=ack_ns, timeout=3)
        self.assertEqual(receipt['source'], 'direct-child-wait')
        self.assertEqual(receipt['exit_code'], 0)
        self.assertGreater(receipt['reaped_ns'], receipt['ack_ns'])

        # Reject invalid direct-child-wait receipts.
        for bad in (
            dict(receipt, source='channel-exit'),
            dict(receipt, exit_code=3),
            dict(receipt, registration_sha256='0' * 64),
            dict(receipt, reaped_ns=receipt['ack_ns']),
        ):
            with self.assertRaisesRegex(ValueError, 'direct child'):
                vm.verify_direct_child_wait(bad, registration_sha256=reg_pin,
                                            earliest_ns=earliest_ns, last_ack_ns=ack_ns,
                                            wait_elapsed_ns=receipt['reaped_ns'] + 1)
        with self.assertRaisesRegex(ValueError, 'direct child'):
            vm.verify_direct_child_wait(receipt, registration_sha256=reg_pin,
                                        earliest_ns=earliest_ns, last_ack_ns=receipt['reaped_ns'],
                                        wait_elapsed_ns=receipt['reaped_ns'])

        # Verify wait projection matches transcript and rejects time-shifts or gaps >= 30s.
        transcript = [
            ('claim', '1 held'),
            (f'1 baseline {stable} 0', '1 held'),
            ('1 tick', '1 held'),
            (f'1 recheck {stable} 0', '1 checked'),
            (f'1 recheck {stable} 0', '1 released'),
        ]
        rows = [
            f'row 1 1 test-run held 100 -',
            f'row 2 1 test-run held 105 {stable}',
            f'row 3 1 test-run held 110 {stable}',
            f'row 4 1 test-run checked 115 {stable}',
            f'row 5 1 test-run released 120 {stable}',
        ]
        proj_bytes = ('\n'.join(rows) + '\n').encode('ascii')
        proj_sha = sha256(proj_bytes).hexdigest()
        trailer = f'waited 1 test-run 0 {len(rows)} {before} {after} {proj_sha}\n'.encode('ascii')
        verified = vm.verify_wait_projection(proj_bytes + trailer, 'test-run', 1, stable, transcript, before)
        self.assertEqual((verified['rows'], verified['max_gap_seconds'], verified['wait_exit']), (5, 5, 0))
        self.assertFalse(verified['release_accepted'])

        shifted = rows[:]
        shifted[0] = 'row 1 1 test-run held 101 -'
        with self.assertRaisesRegex(ValueError, 'projection digest'):
            vm.verify_wait_projection(('\n'.join(shifted) + '\n').encode('ascii') + trailer,
                                      'test-run', 1, stable, transcript, before)
        bad_gap = rows[:]
        bad_gap[1] = f'row 2 1 test-run held 130 {stable}'
        bad_gap_bytes = ('\n'.join(bad_gap) + '\n').encode('ascii')
        bad_gap_trailer = f'waited 1 test-run 0 {len(rows)} {before} {after} {sha256(bad_gap_bytes).hexdigest()}\n'.encode('ascii')
        with self.assertRaisesRegex(ValueError, 'ledger timing'):
            vm.verify_wait_projection(bad_gap_bytes + bad_gap_trailer,
                                      'test-run', 1, stable, transcript, before)
