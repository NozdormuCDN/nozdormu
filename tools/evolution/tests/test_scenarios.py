from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from collect import ROOT, digest, read, validate
from scenario import parse


def fixture(n):
    return read(ROOT / f'fixtures/sop{n}.json')


def run(doc):
    return parse(doc, 'a'*64)


class Scenarios(unittest.TestCase):
    def test_catalog(self):
        catalog = read(ROOT / 'scenarios/catalog.json')
        self.assertEqual([r['sop'] for r in catalog], list(range(1, 10)))
        self.assertEqual([r['sop'] for r in catalog if r['status'] == 'fixture'], list(range(1, 10)))

    def test_all_golden_and_checksums(self):
        for n, size in enumerate([2, 97, 9], 1):
            doc = fixture(n)
            result = run(doc)
            self.assertEqual(result['status'], 'passed' if n == 2 else 'parsed')
            self.assertEqual(len(result['records']), size)
            for item in result['records']:
                record = validate(item['record'])
                self.assertEqual(record['evidence_sha256'], digest(doc))
                self.assertEqual(record['sop'], n)
                self.assertFalse(record['release_lock'])

    def test_missing_fields_and_truncated_each(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'private.invalid'
            for n in range(1, 10):
                doc = fixture(n)
                if n == 2:
                    doc['rates'][0]['pairs'][0]['a'].pop()
                else:
                    del doc['runs'][0]['window_ms']
                with self.assertRaises((KeyError, ValueError)):
                    run(doc)
                path.write_bytes((ROOT / f'fixtures/sop{n}.json').read_bytes()[:-2])
                cmd = [sys.executable, '-B', ROOT / 'scenario.py', '--fixture', path]
                result = subprocess.run(cmd, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b'private.invalid', result.stdout + result.stderr)

    def test_iperf_roles_and_denominator(self):
        doc = fixture(1)
        rows = run(doc)['records']
        self.assertEqual([r['streams'] for r in rows], [1, 8])
        self.assertEqual(rows[1]['record']['unit'], 'bit/s')
        self.assertIsNone(rows[0]['record']['requests'])
        doc['runs'].pop()
        self.assertEqual(run(doc)['status'], 'blocked')
        doc['roles'].reverse()
        with self.assertRaises(ValueError):
            run(doc)

    def test_http1_pairing_and_hot_gate(self):
        doc = fixture(2)
        result = run(doc)
        self.assertEqual(set(result['comparison']), {'20000', '50000', '100000', '130000'})
        self.assertEqual(result['records'][0]['record']['scenario'], 'peak')
        row = result['records'][1]['record']
        self.assertEqual((row['warmup_ms'], row['window_ms'], row['actual']), (10000, 5000, 20000))
        pair = doc['rates'][0]['pairs'][-1]
        pair['b'][8] = 1
        pair['b'][9] = True
        failed = run(doc)
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(failed['comparison']['20000']['hard_failures'], ['origin_delta'])

    def test_http1_calibration_and_missing(self):
        doc = fixture(2)
        doc['wrk2']['co_corrected'] = False
        self.assertEqual(run(doc)['status'], 'blocked')
        doc['wrk2']['duration_ms'] = 14999
        with self.assertRaises(ValueError):
            run(doc)
        doc = fixture(2)
        doc['rates'][0]['pairs'][1]['b'][2] = None
        self.assertEqual(run(doc)['status'], 'uncertain')
        doc['rates'].pop()
        self.assertEqual(run(doc)['status'], 'blocked')

    def test_http3_protocol_checks(self):
        doc = fixture(3)
        doc['h3bench_verified'] = False
        self.assertEqual(run(doc)['status'], 'blocked')
        doc['runs'][-1]['bytes'] -= 1
        self.assertEqual(run(doc)['status'], 'failed')
        doc = fixture(3)
        doc['runs'][-1]['sha256'] = '0'*64
        doc['runs'][0]['negotiated'] = 'X25519MLKEM768'
        doc['runs'][1]['full_handshakes'] -= 1
        self.assertEqual(sum(item['status'] == 'failed' for item in run(doc)['records']), 3)

    def test_redaction_when_blocked(self):
        for n in range(1, 10):
            doc = fixture(n)
            doc['config_sha256'] = 'private.invalid'
            with self.assertRaises(ValueError):
                run(doc)
