import unittest

from change_compat import ZERO, digest, evaluate, prepare


class CompatibilityEvidence(unittest.TestCase):
    def setUp(self):
        self.plan = prepare('run-1111111111111111', 'a'*64, outage_budget_ms=20, recovery_budget_ms=10)
        self.rows = [dict(plan_sha256=digest(self.plan), component=c['component'], direction=c['direction'],
                          checks=dict.fromkeys(c['checks'], True), counts=dict.fromkeys(ZERO.split(), 0),
                          protection='write_barrier', timeline=dict(last_ack_ms=8, stop_ms=9,
                              unavailable_ms=10, restore_start_ms=20, visible_ms=30))
                     for c in self.plan['cells']]

    def test_matrix_is_complete_deterministic_and_fixture_only(self):
        result = evaluate(self.plan, self.rows)
        self.assertEqual(result, evaluate(self.plan, self.rows[::-1]))
        self.assertEqual((result['observed'], result['required']), (27, 27))
        self.assertEqual(result['status'], 'fixture_complete')
        self.assertIs(result['release_lock'], False)
        for incomplete in ([], self.rows[1:]):
            result = evaluate(self.plan, incomplete)
            self.assertEqual(result['status'], 'blocked')
            self.assertEqual(result['cells'][0]['reasons'], ['missing'])

    def test_wrong_pair_duplicate_invalid_timeline_and_untyped_input(self):
        first = self.rows[0]
        self.assertRaises(ValueError, evaluate, dict(self.plan, pair_sha256='b'*64), self.rows)
        self.assertRaises(ValueError, evaluate, self.plan, [first, first])
        for bad in (dict(timeline=dict(first['timeline'], last_ack_ms=11)),
                    dict(counts=dict(first['counts'], residue=False)),
                    dict(checks=dict(first['checks'], reopen=1)), dict(direction='unknown'),
                    dict(checks={}), dict(extra=True)):
            self.assertRaises(ValueError, evaluate, self.plan, [dict(first, **bad)])

    def test_preserves_all_failures_and_measures_elapsed_time(self):
        row = self.rows[0]
        row['counts']['lost_acknowledged'] = 1
        row['checks']['backup_reread'] = False
        row['protection'] = 'unproven'
        row['timeline']['visible_ms'] += 1
        result = evaluate(self.plan, self.rows)
        self.assertEqual(result['status'], 'blocked')
        cell = result['cells'][0]
        self.assertEqual((cell['outage_ms'], cell['recovery_ms']), (21, 11))
        self.assertEqual(cell['reasons'], ['backup_reread', 'lost_acknowledged', 'unproven',
                                           'outage_budget_ms', 'recovery_budget_ms'])
