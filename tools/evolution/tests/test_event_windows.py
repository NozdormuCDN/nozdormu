"""Synthetic local events; no capture, job or external evidence tree required."""
from hashlib import sha256
import json
import unittest

from event_windows import LIMIT, STEP, replay


def recount(raw):
    # Pin synthetic mutations so each negative test reaches the intended check.
    return replay(raw, expected_sha256=sha256(raw).hexdigest())


class EventWindows(unittest.TestCase):
    def setUp(self):
        run = 'c' * 32
        start = 1_000_000_000
        self.header = f'capture {run} {start-1}'
        self.rows = []
        total = 0

        def add(kind, when):
            end = when + (kind == 'unit')
            self.rows.append([f'local-CLOCK_MONOTONIC-ns:{run}:2', str(len(self.rows)+1), kind,
                              str(total), str(when), str(end), str(end+10)])

        add('start', start)
        gauges = []
        for index in range(4):
            due = start + index * STEP
            actual = due + index
            gauge = dict(index=index, deadline_ns=due, actual_ns=actual, finish_ns=actual+10,
                         jitter_ns=index, cpu_ticks=index, rss_pages=42)
            if index:
                prior = gauges[-1]['actual_ns']
                gauge.update(start_ns=prior, elapsed_ns=actual-prior, exact=False)
                add('seal', due)
            gauges.append(gauge)
            for unit in range((144, 143, 143, 6)[index]):
                total += 1
                add('unit', due + unit * 208_000_000)
        add('stop', due + 1_200_000_000)
        guard = dict(case='normal', measurement='blocked', release_lock=False,
                     pid_start=dict(hash=[2, 1], job=[1, 1]), observations=gauges,
                     stop=['stopped', '1', 'drill_only', '436', '19', '9100', '9101'],
                     joined='joined 1 0 0', checks=[436, 436], exits=dict(owner=0, guard=0, sampler=3),
                     residual=0, eof_checks=2)
        self.result = 'RESULT ' + json.dumps(guard)
        self.raw = self.stream()
        self.k = next(i for i, r in enumerate(self.rows) if r[2] == 'seal')
        self.due = int(self.rows[0][4]) + STEP

    def stream(self):
        return ('\n'.join([self.header, *(' '.join(r) for r in self.rows), self.result]) + '\n').encode()

    def test_sealed_counts_and_separate_gauges(self):
        data = recount(self.raw)
        self.assertEqual(data['issued'], [144, 143, 143, 6])
        self.assertEqual(data['done'], data['issued'])
        self.assertEqual(data['total'], 436)
        self.assertEqual([g['exact'] for g in data['gauges'][1:]], [False] * 3)

    def test_unknown_or_missing_receipt(self):
        for patch in (dict(measurement='pass'), dict(release_lock=True), dict(checks=[436, None]),
                      dict(pid_start={}), dict(observations=[]), dict(residual=False), dict(stop=[])):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.result = 'RESULT ' + json.dumps(dict(json.loads(self.raw.split(b'RESULT ')[1]), **patch))
                recount(self.stream())
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            recount(self.raw.replace(b'RESULT {', b'RESULT {"case":"normal",'))

    def test_gauge_claims(self):
        for patch in (dict(jitter_ns=0), dict(actual_ns=1.0), dict(exact=True), dict(elapsed_ns=STEP),
                      dict(index=0), dict(rss_pages=None), dict(finish_ns=0)):
            guard = json.loads(self.raw.split(b'RESULT ')[1])
            guard['observations'][1].update(patch)
            self.result = 'RESULT ' + json.dumps(guard)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                recount(self.stream())

    def test_unknown_record(self):
        self.rows[1][2] = 'unknown'
        self.rows[1][4] = self.rows[1][5]
        with self.assertRaisesRegex(ValueError, 'unexpected record'):
            recount(self.stream())

    def test_half_open_and_delayed_read(self):
        # A seal exactly at the boundary, with the previous completion read
        # after that boundary. Only the next unit belongs to the next window.
        k, t = self.k, self.due
        self.rows[k-1][5:] = [str(t-1), str(t+1)]
        self.rows[k][4:6] = [str(t)] * 2
        self.rows[k+1][4] = str(t)
        self.assertEqual(recount(self.stream())['done'], recount(self.raw)['done'])

    def test_final_boundary_excluded(self):
        k = max(i for i, row in enumerate(self.rows) if row[2] == 'seal')
        stop = self.due + 2 * STEP
        self.rows[k][4:6] = [str(stop)] * 2
        self.rows[k+1][4:6] = [str(stop)] * 2
        self.assertEqual(recount(self.stream())['done'], recount(self.raw)['done'])

    def test_in_flight(self):
        self.rows[self.k-1][5:] = [str(self.due)] * 2
        with self.assertRaisesRegex(ValueError, 'in flight'):
            recount(self.stream())

    def test_after_watermark(self):
        self.rows[self.k+1][4:6] = [str(self.due-1)] * 2
        with self.assertRaisesRegex(ValueError, 'time order'):
            recount(self.stream())

    def test_early_seal(self):
        self.rows[self.k][4:6] = [str(self.due-1)] * 2
        with self.assertRaisesRegex(ValueError, 'watermark'):
            recount(self.stream())

    def test_missing_seal(self):
        del self.rows[self.k]
        for i, row in enumerate(self.rows, 1):
            row[1] = str(i)
        with self.assertRaisesRegex(ValueError, 'unsealed'):
            recount(self.stream())

    def test_clock_domain(self):
        self.rows[1][0] = self.rows[1][0].replace('local-CLOCK_MONOTONIC', 'vm307-monotonic')
        with self.assertRaisesRegex(ValueError, 'source or clock'):
            recount(self.stream())

    def test_no_start(self):
        self.rows[0][2] = 'seal'
        with self.assertRaisesRegex(ValueError, 'baseline'):
            recount(self.stream())

    def test_sequence(self):
        a, b = self.rows[1:3]
        for variant in ([b, a], [a, a], [b]):
            self.rows[1:3] = variant
            with self.assertRaisesRegex(ValueError, 'sequence|time order'):
                recount(self.stream())

    def test_continuity(self):
        del self.rows[1:15]
        self.rows[1][1:4] = ['2', 'unit', '1']
        with self.assertRaisesRegex(ValueError, 'continuity'):
            recount(self.stream())

    def test_stale_read(self):
        self.rows[1][6] = str(int(self.rows[1][5]) + LIMIT)
        with self.assertRaisesRegex(ValueError, 'continuity'):
            recount(self.stream())

    def test_truncated(self):
        for data in (self.raw[:-1], self.raw[:self.raw.index(b'RESULT ')]):
            with self.assertRaises(ValueError):
                recount(data)
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, 'stop'):
            recount(self.stream())

    def test_reconciliation(self):
        guard = json.loads(self.result[7:])
        guard['stop'][3] = str(int(guard['stop'][3]) - 1)
        self.result = 'RESULT ' + json.dumps(guard)
        with self.assertRaisesRegex(ValueError, 'guard final'):
            recount(self.stream())

    def test_reset(self):
        self.rows[-1][3] = '0'
        with self.assertRaisesRegex(ValueError, 'cumulative count'):
            recount(self.stream())

    def test_untrusted(self):
        with self.assertRaisesRegex(ValueError, 'untrusted original'):
            replay(self.raw, expected_sha256='0' * 64)
        with self.assertRaisesRegex(ValueError, 'untrusted original'):
            replay(self.raw[:-1], expected_sha256=sha256(self.raw).hexdigest())


if __name__ == '__main__':
    unittest.main(verbosity=2)
