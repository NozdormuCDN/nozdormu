from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from collect import ROOT, digest, read
from review import markdown, package, review
from runner import REPOSITORIES


class Review(unittest.TestCase):
    def setUp(self):
        self.path = ROOT / 'fixtures/review.json'
        self.doc = read(self.path)

    def claimed(self):
        doc = self.doc
        for row in doc['compatibility'].values():
            row.update(dict.fromkeys(row, True))
        doc['rollback'].update(reversible=True, readable_preimage=True, procedure_sha256=digest('procedure'),
                               restore_A_sha256=digest(doc['A']))
        for key, gate in doc['gates'].items():
            gate.update(status='passed', skipped=0, pair_sha256=digest([doc['A'], doc['B']]),
                        evidence_sha256=digest(key))
        return doc

    def test_both_complete_locks_and_no_extra_fields(self):
        for version in ('A', 'B'):
            for name in REPOSITORIES:
                doc = deepcopy(self.doc)
                del doc[version]['repositories'][name]
                with self.assertRaises(ValueError):
                    review(doc)
        self.doc['B']['repositories']['lers']['head'] = '123abc'
        with self.assertRaises(ValueError):
            review(self.doc)

    def test_invalid_rollback_and_gate_structure(self):
        for key in ('rollback', 'compatibility', 'gates', 'changes_sha256'):
            doc = deepcopy(self.doc)
            del doc[key]
            with self.assertRaises(ValueError):
                review(doc)
        self.doc['gates']['sop4']['skipped'] = False
        with self.assertRaises(ValueError):
            review(self.doc)

    def test_even_fully_claimed_fixture_has_no_release_authority(self):
        result = review(self.claimed())
        self.assertFalse(result['recommend_release'])
        self.assertFalse(result['release_lock'])
        self.assertEqual(result['blockers'], ['offline_only', 'raw_evidence_unverified'])

    def test_gate_claims_and_fixture_digests_cannot_mark_evidence_verified(self):
        doc = self.claimed()
        doc['gates']['sop7']['evidence_sha256'] = digest(read(ROOT/'fixtures/sop7.json'))
        doc['gates']['pg']['skipped'] = None
        doc['gates']['redb']['status'] = 'failed'
        result = package(doc)
        for key, gate in result['gates'].items():
            self.assertEqual(gate['declared_status'], doc['gates'][key]['status'])
            self.assertEqual(gate['status'], 'failed' if key == 'redb' else 'blocked')
        self.assertIn('gate:pg', result['blockers'])
        self.assertIn('|sop7|passed|blocked|0|', markdown(result))
        self.assertIn('|pg|passed|blocked|未知|', markdown(result))
        for sample in [*result['synthetic'], result['soak']]:
            self.assertEqual(sample['measurement'], 'blocked')

    def test_each_gate_requires_bound_evidence_and_zero_skips(self):
        doc = self.claimed()
        for key in doc['gates']:
            for change in [dict(status='not_applicable'), dict(skipped=1), dict(pair_sha256='0'*64),
                           dict(evidence_sha256=None)]:
                sample = deepcopy(doc)
                sample['gates'][key].update(change)
                self.assertIn('gate:' + key, review(sample)['blockers'])

    def test_drift_and_rollback_blockers(self):
        doc = self.claimed()
        doc['A']['repositories']['dredge']['clean'] = False
        doc['rollback']['readable_preimage'] = False
        doc['compatibility']['mixed']['snapshot'] = False
        result = review(doc)
        for key in ('dirty:dredge', 'rollback:target_mismatch', 'rollback:readable_preimage',
                    'mixed:snapshot', 'gate:isolated_A_B_A'):
            self.assertIn(key, result['blockers'])

    def test_markdown_and_json_cli_agree(self):
        command = [sys.executable, '-B', ROOT/'review.py', '--fixture', self.path]
        raw = subprocess.run(command, capture_output=True)
        md = subprocess.run([*command, '--markdown'], capture_output=True, text=True)
        self.assertEqual((raw.returncode, md.returncode), (3, 3))
        result = json.loads(raw.stdout)
        self.assertIn('**' + result['status'] + '**', md.stdout)
        self.assertIn('未知', md.stdout)
        self.assertNotIn(str(ROOT), md.stdout)
        for key in result['blockers']:
            self.assertIn(key, md.stdout)
        for row in result['synthetic']:
            self.assertIn(row['sha256'], md.stdout)

    def test_invalid_input_not_echoed(self):
        self.doc['rollback']['private'] = 'private.invalid'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'private.invalid'
            path.write_text(json.dumps(self.doc))
            result = subprocess.run([sys.executable, '-B', ROOT/'review.py', '--fixture', path, '--markdown'],
                                    capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b'private.invalid', result.stdout + result.stderr)
