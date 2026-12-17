"""Only sanitized in-memory G5 fixtures. No traffic or live measurements."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import calibrate
from collect import digest, sha256
import performance_matrix
from release import verify_evidence as audit
from test_performance_matrix import bundle, packed, pinned


def green(n, **extra):
    return dict(listed=n, passed=n, failed=0, skipped=0, unknown=0, exit=0, **extra)


class MetricsReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = pinned(bundle())
        d = cls.base
        cls.cal = calibrate.replay(d['raw'], d['inputs'], d['a'], d['b'], d['calibration_plan_raw'],
                                   d['calibration_evidence_raw'], plan_sha256=sha256(d['calibration_plan_raw']),
                                   evidence_sha256=sha256(d['calibration_evidence_raw']))
        cls.matrix = performance_matrix.replay(**d)

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'run-review'
        (self.root / 'raw').mkdir(parents=True)
        self.sidecar = Path(tmp.name) / 'independent'
        self.originals = self.sidecar / 'metrics'
        self.originals.mkdir(parents=True)
        d = self.base
        for key, name in [('raw', 'mixed'), ('registration_raw', 'registration'), ('seal_raw', 'seal'),
                          ('calibration_plan_raw', 'calibration-plan'), ('calibration_evidence_raw', 'calibration-evidence')]:
            (self.originals / (name + '.json')).write_bytes(d[key])
        (self.originals / 'inputs.json').write_bytes(packed(d['inputs']))
        for scope, plan in d['plans'].items():
            directory = self.originals / 'cells' / scope
            directory.mkdir(parents=True)
            (directory / 'plan.json').write_bytes(plan)
            (directory / 'evidence.json').write_bytes(d['evidence'][scope])
        self.options = dict(sidecar=self.sidecar, calibration_pins=(sha256(d['calibration_plan_raw']),
                            sha256(d['calibration_evidence_raw'])), matrix_pins=(d['registration_sha256'], d['seal_sha256']))
        self.runs = {'G2.3': 'run-reserved', 'G5.2': self.cal['run_id'], 'G5.3': self.matrix['run_id']}
        self.freeze = dict(pair_sha256=digest([d['a'], d['b']]), frozen_ns=1, runs=self.runs,
                           metrics=dict(mixed_sha256=sha256(d['raw']), inputs_sha256=digest(d['inputs']),
                                        matrix_sha256=self.matrix['matrix_sha256']))
        scopes = sorted(set(d['inputs']) - {'2/steady-co', '6/direct', '6/shield'})
        self.gates = {'G2.3': {}, 'G5.2': dict(calibration=green(54, replay_sha256=digest(self.cal))),
                      'G5.3': dict(noninferiority=green(53, replay_sha256=digest(self.matrix), capacity_scopes=scopes),
                                   business=green(1272, replay_sha256=digest(self.matrix)), device=green(1),
                                   **{f'sop{i}': green(n) for i, n in enumerate((2, 2, 22, 10, 1, 2, 2, 5, 7), 1)})}

    def review(self, **changes):
        # Exercise the real v2 entry, isolating G5 from unrelated task fixtures.
        files = {'freeze.json': self.freeze, 'A.json': self.base['a'], 'B.json': self.base['b']}
        for i, (task, gates) in enumerate(self.gates.items(), 1):
            start = i * 10
            checks = [dict(at_ns=start+j, exit=0, residuals=0, restored_sha256=digest(files['A.json'])) for j in (2, 3)]
            recovery = dict(coordinator=307, generation=i, start_ns=start, stop_ns=start+1, checks=checks,
                            released_ns=start+4, state='released', holder_exited=True, residuals=0)
            files['raw/' + task + '.json'] = dict(task=task, run_id=self.runs[task], pair_sha256=self.freeze['pair_sha256'],
                                                  freeze_sha256=digest(self.freeze), exit=0, source='vm307',
                                                  gates=gates, recovery=recovery)
        for path, value in files.items():
            (self.root / path).write_bytes(packed(value))
        index = dict(version=2, task='G3.4', run_id=self.root.name, pair_sha256=self.freeze['pair_sha256'],
                     freeze_sha256=digest(self.freeze), files={k: digest(v) for k, v in files.items()})
        (self.root / 'index.json').write_bytes(packed(index))
        tasks = {'G2.3': (), 'G5.2': audit.GATES['G5.2'], 'G5.3': audit.GATES['G5.3']}
        with patch.dict(audit.GATES, tasks, clear=True):
            result = audit.verify(self.root, digest(index), **dict(self.options, **changes))
        self.assertEqual((result['status'], result['recommend_release'], result['release_lock']), ('blocked', False, False))
        self.assertEqual(result['blockers']['device'], 'missing_task_contract')
        self.assertEqual(result['blockers']['sop6'], 'missing_task_contract')
        return result['raw_review']['metrics']

    def reseal(self, scope, edit):
        path = self.originals / 'cells' / scope / 'evidence.json'
        doc = json.loads(path.read_bytes())
        edit(doc['rounds'])
        path.write_bytes(packed(doc))
        seal = json.loads(self.base['seal_raw'])
        seal['evidence'][scope] = digest(doc)
        (self.originals / 'seal.json').write_bytes(packed(seal))
        self.options['matrix_pins'] = self.base['registration_sha256'], digest(seal)

    def test_consistent_replay_is_diagnostic_only(self):
        r = self.review()
        self.assertEqual(r['matrix_replay'], self.matrix)
        self.assertEqual(r['calibration_replay'], self.cal)
        self.assertEqual(r['matrix'], 'blocked_origin_unverified')
        self.assertEqual(r['calibration'], 'blocked_origin_unverified')
        self.assertIn('fixture_only', r['blockers'])
        self.assertEqual(r['mismatches'], [])

    def test_green_summary_cannot_hide_resealed_business_failure(self):
        self.reseal('2/peak', lambda rows: rows[-1].update(wrong_content=1, contention_ms=1))
        r = self.review()
        self.assertEqual(r['matrix'], 'blocked_summary_mismatch')
        self.assertEqual(r['matrix_replay']['failed'], ['2/peak'])
        self.assertIn('business:hard_failures', r['mismatches'])
        self.assertIn('matrix_failed', r['blockers'])

    def test_missing_pair_survives_reseal(self):
        self.reseal('9/doh', lambda rows: rows.pop())
        r = self.review()
        self.assertEqual(r['matrix_replay']['uncertain'], ['9/doh'])
        self.assertIn('matrix_uncertain', r['blockers'])
        self.assertIn('business', r['mismatches'])

    def test_full_digest_denominators_and_capacity_scope(self):
        self.gates['G5.2']['calibration'] = green(53, replay_sha256=digest(self.cal))
        g = self.gates['G5.3']
        g['business'] = green(1, replay_sha256=digest(0))
        g['noninferiority'].update(listed=52, passed=52, replay_sha256=digest(1))
        g['noninferiority']['capacity_scopes'].extend(['6/shield', '2/steady-co'])
        g['sop6'] = green(1)
        r = self.review()
        self.assertEqual(r['calibration'], 'blocked_summary_mismatch')
        self.assertCountEqual(r['mismatches'], ['noninferiority', 'business', 'sop6', 'noninferiority:replay',
                                                'business:replay', 'noninferiority:capacity'])

    def test_original_pins_are_external_and_independent(self):
        self.freeze['calibration_pins'] = self.options['calibration_pins']
        self.freeze['matrix_pins'] = self.options['matrix_pins']
        missing = self.review(calibration_pins=None)
        self.assertEqual(missing['calibration'], 'blocked_missing')
        self.assertNotIn('matrix_replay', missing)
        self.assertEqual(self.review(matrix_pins=None)['matrix'], 'blocked_missing')
        for key, stage in [('calibration_pins', 'calibration'), ('matrix_pins', 'matrix')]:
            for i in (0, 1):
                pins = list(self.options[key])
                pins[i] = digest(i)
                with self.subTest(key=key, i=i):
                    self.assertEqual(self.review(**{key: pins})[stage], 'blocked_missing_or_inconsistent_originals')
        with self.assertRaises(ValueError):
            self.review(sidecar=self.root / 'raw')
        with self.assertRaises(ValueError):
            audit.verify_gate('calibration', green(54, plan_sha256=digest(1)))

    def test_cross_binding_and_missing_original(self):
        for obj, key, value, stage in [(self.runs, 'G5.2', 'run-'+'d'*16, 'calibration'),
                                      (self.runs, 'G5.3', 'run-'+'c'*16, 'matrix'),
                                      *[(self.freeze['metrics'], k, digest(1), 'calibration') for k in self.freeze['metrics']]]:
            with self.subTest(key=key), patch.dict(obj, {key: value}):
                self.assertEqual(self.review()[stage], 'blocked_missing_or_inconsistent_originals')
        with patch.dict(self.base, a=self.base['b'], b=self.base['a']):
            with patch.dict(self.freeze, pair_sha256=digest([self.base['a'], self.base['b']])):
                self.assertEqual(self.review()['calibration'], 'blocked_missing_or_inconsistent_originals')
        (self.originals / 'cells/6/direct/evidence.json').unlink()
        self.assertEqual(self.review()['matrix'], 'blocked_missing_or_inconsistent_originals')

    def test_reused_round_and_wrong_calibration(self):
        self.reseal('1/parallel', lambda rows: rows.__setitem__(1, rows[0]))
        self.assertEqual(self.review()['matrix'], 'blocked_missing_or_inconsistent_originals')
        doc = json.loads(self.base['calibration_evidence_raw'])
        doc['rounds'].pop()
        (self.originals / 'calibration-evidence.json').write_bytes(packed(doc))
        r = self.review(calibration_pins=(self.options['calibration_pins'][0], digest(doc)))
        self.assertEqual(r['calibration'], 'blocked_missing_or_inconsistent_originals')
        self.assertNotIn('matrix_replay', r)

    def test_reuse_of_frozen_task_or_calibration_time(self):
        scope = '1/parallel'
        slot = json.loads(self.base['plans'][scope])['aa'][0]['A']
        with patch.dict(self.runs, {'G2.3': slot}):
            self.assertEqual(self.review()['matrix'], 'blocked_missing_or_inconsistent_originals')
        self.reseal(scope, lambda rows: rows[0].update(warmup_start_ms=0))
        self.assertEqual(self.review()['matrix'], 'blocked_missing_or_inconsistent_originals')

    def test_resealed_latency_regression_is_not_averaged_away(self):
        def slower(rows):
            for row in rows:
                if row['candidate'] == 'B':
                    row['latency_us'][0]['us'] = 111
        self.reseal('6/shield', slower)
        r = self.review()
        self.assertEqual(r['matrix_replay']['failed'], ['6/shield'])
        self.assertIn('noninferiority:verdict', r['mismatches'])
        self.assertNotIn('business:hard_failures', r['mismatches'])
