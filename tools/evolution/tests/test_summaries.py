from contextlib import redirect_stdout
from io import StringIO
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from collect import ROOT, cli, digest, validate
from scenario import parse
from test_scenarios import fixture, run


class Summaries(unittest.TestCase):
    def test_offline_never_certifies_measurements(self):
        for n, size in enumerate([10, 1, 2, 2, 5, 7], 4):
            doc = fixture(n)
            result = run(doc)
            self.assertEqual(len(result['records']), size)
            self.assertEqual(result['status'], 'parsed')
            self.assertEqual(result['measurement'], 'blocked')
            self.assertIn('live_business', result['missing_evidence'])
            for row in result['records']:
                record = validate(row['record'])
                self.assertEqual(record['evidence_sha256'], digest(doc))
                self.assertFalse(record['release_lock'])
            doc['runs'].pop()
            self.assertEqual(run(doc)['status'], 'blocked')

    def test_counter_contract_and_redaction(self):
        for n in range(4, 10):
            for patch in [{'errors': True}, {'timeouts': 1}, {'responses': 0}, {'window_ms': 0},
                          {'address': 'private.invalid'}, {'p99_us': -1}]:
                doc = fixture(n)
                doc['runs'][0].update(patch)
                with self.assertRaises(ValueError):
                    run(doc)
            doc = fixture(n)
            doc['runs'][0]['metrics']['body'] = 'private.invalid'
            with self.assertRaises(ValueError):
                run(doc)

    def test_body_profiles_do_not_substitute_ftw(self):
        doc = fixture(4)
        self.assertIn('real_ftw_summary', run(doc)['missing_evidence'])
        doc['runs'][0]['metrics']['allowed'] -= 1
        self.assertEqual(run(doc)['status'], 'failed')
        doc['runs'][5]['metrics']['input_sha256'] = '0'*64
        with self.assertRaises(ValueError):
            run(doc)
        doc = fixture(4)
        doc['runs'][5]['metrics']['files'] = 319
        with self.assertRaises(ValueError):
            run(doc)

    def test_meas_uses_distinct_denominators(self):
        doc = fixture(5)
        row = run(doc)['records'][0]
        self.assertEqual((row['dhr_pct'], row['bhr_pct']), (72, 75))
        self.assertAlmostEqual(row['record']['actual'], 1000 / 30)
        doc['runs'][0]['warmup_ms'] -= 1
        with self.assertRaises(ValueError):
            run(doc)

    def test_shield_wrong_count_or_content(self):
        for key in ('origin_delta', 'correct'):
            doc = fixture(6)
            doc['runs'][1]['metrics'][key] -= 1
            self.assertEqual(run(doc)['status'], 'failed')

    def test_no_physical_read_claim_and_no_key_reuse(self):
        doc = fixture(7)
        result = run(doc)
        self.assertIsNone(result['records'][1]['physical_read_bytes'])
        self.assertIn('page_cache_exclusion', result['missing_evidence'])
        doc['runs'][1]['metrics']['distinct_keys'] -= 1
        with self.assertRaises(ValueError):
            run(doc)

    def test_upgrade_separates_protocols_and_rejects_retries(self):
        doc = fixture(8)
        doc['runs'][-1]['metrics']['switches'][0]['retries'] = 1
        doc['runs'][1]['metrics']['new_valid'] -= 1
        self.assertEqual([r['key'] for r in run(doc)['records'] if r['status'] == 'failed'], ['rotation', 'h3'])
        doc['runs'][0]['metrics']['updates'][1]['revision'] += 1
        with self.assertRaises(ValueError):
            run(doc)

    def test_default_dns_not_peak(self):
        doc = fixture(9)
        doc['runs'][2]['metrics']['invalid_signatures'] = 1
        row = run(doc)['records'][2]
        self.assertEqual((row['status'], row['record']['unit'], row['record']['actual']), ('failed', 'query/s', 100))
        self.assertFalse(row['peak_claim'])
        doc['runs'][0]['metrics']['policy'] = 'historical'
        with self.assertRaises(ValueError):
            run(doc)

    def test_dev_replay_read_only_and_still_blocked(self):
        command = [sys.executable, '-B', ROOT/'scenario.py', '--dev-replay', '--fixture', ROOT/'fixtures/sop7.json']
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'new'
            self.assertEqual(subprocess.run([*command, '--output-dir', path], capture_output=True).returncode, 2)
            self.assertFalse(path.exists())
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 3)
        data = json.loads(result.stdout)
        self.assertEqual(data['status'], 'blocked')
        self.assertFalse(data['release_lock'])
        if any(issues != ['dirty'] for issues in data['blockers'].values()):
            self.assertNotIn('offline_status', data)
            self.assertNotIn('records', data)
        else:
            self.assertEqual(data['offline_status'], 'parsed')

    def test_dev_replay_only_allows_dirty_without_digest_drift(self):
        args = ['scenario.py', '--dev-replay', '--fixture', str(ROOT/'fixtures/sop7.json')]
        for issues in (['dirty'], ['dirty', 'digest_drift:Cargo.lock']):
            output = StringIO()
            blockers = {'nozdormu-ctrl': issues}
            with patch.object(sys, 'argv', args), redirect_stdout(output), \
                    patch('collect.repositories', return_value=({}, blockers)):
                self.assertEqual(cli(parse), 3)
            data = json.loads(output.getvalue())
            self.assertEqual(data['blockers'], blockers)
            self.assertEqual(data['status'], 'blocked')
            self.assertFalse(data['release_lock'])
            if issues == ['dirty']:
                self.assertEqual(data['offline_status'], 'parsed')
                self.assertEqual(len(data['records']), 2)
            else:
                self.assertNotIn('records', data)
                self.assertNotIn('offline_status', data)
