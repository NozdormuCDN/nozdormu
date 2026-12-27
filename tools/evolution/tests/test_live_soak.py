import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from copy import deepcopy
from functools import cache

from adapters import live_metrics as m
from change_journal import Journal, sandbox
from collect import digest, encode, sha256
from session import baseline
import live_soak as live
import calibrate


@cache
def checked_fixture(long, generation):
    from test_calibrate import synthetic

    raw, binding, inputs, a, b, plan, evidence = synthetic()
    args = dict(raw=raw, inputs=inputs, a=a, b=b, plan_raw=plan, evidence_raw=evidence,
                plan_sha256=sha256(plan), evidence_sha256=sha256(evidence))
    binding.update(calibration_sha256=calibrate.replay(**args)['calibration_sha256'], generation=generation)
    if long:
        binding.update(window='24h', run_id='run-' + '2'*16, generation=13)
    return calibrate.checked_window(binding, **args)


def window(long=False, generation=11):
    return deepcopy(checked_fixture(long, generation))


def row(k, n):
    unit, code, details = 'req/s', '200', None
    if k in m.GROUPS['events']:
        unit, code = 'event/h', 'verified'
    if k in m.GROUPS['dns']:
        unit, code = 'query/s', 'NOERROR'
        details = dict(rrset=n, ttl=n, signature=n)
    if k in m.GROUPS['large']:
        unit = 'object/s'
        code, a, b = ('206', 1047552, 1049599) if k == 'range' else ('200', 0, 67108863)
        details = dict(bytes=n * (b-a+1), range_start=a, range_end=b, digest_matches=n)
    if ':' in k:
        details = dict(fields=n, actions=n, scores=n, semantics=n)
    return dict(unit=unit, requests=n, responses=n, correct=n, errors=0, timeouts=0,
                expected_negative=0, codes={code: n, 'negative': 0}, histogram=[n, 0, 0, 0, 0],
                origin_delta=n if k == 'cold' else n//64 if k == 'shield' else 0, details=details)


def snapshot(w, i, *, rss=100, shift=0):
    counts = m.cumulative(w.spec, w.rates, i)
    rows = None
    if i:
        sent = m.delta(m.cumulative(w.spec, w.rates, i-1), counts)
        sent['h1'] += shift
        sent['h2'] -= shift
        rows = {k: row(k, v) for k, v in sent.items()}
    http = sum(counts[k] for k in (*m.GROUPS['http'], *m.GROUPS['large']))
    dns = sum(counts[k] for k in m.GROUPS['dns'])
    origin = counts['cold'] + counts['shield']//64
    roles = {}
    payload = counts['full'] * 67108864 + counts['range'] * 2048
    for k, n in dict(ctrl=counts['revision']+counts['rotation'], dns=dns, edge303=http//2,
                     edge304=http-http//2, shield=counts['shield'], origin=origin, client=http+dns).items():
        totals = dict.fromkeys(m.COUNTERS.split(), 0)
        totals.update(requests=n, responses=n, correct=n, cpu_us=10*i,
                      delivered_bytes=n*1024 + (payload if k in ('client', 'edge303') else 0), origin_bytes=origin*1024 if k == 'shield' else 0)
        roles[k] = dict(instance=digest(k), synced=True, offset_us=-1, mono_ms=i*30000,
                        gauges=dict(rss_bytes=rss if k == 'dns' else 100, fd=3, queue=0,
                                    disk_free_bytes=2**32, connections=10), totals=totals)
    rev = dict.fromkeys(['ctrl_edge', 'edge303', 'edge304', 'shield'], 10+counts['revision'])
    rev.update(ctrl_dns=4, dns=4)
    return dict(rows=rows, roles=roles, checks=dict.fromkeys(live.CHECKS.split(), 0),
                revisions=rev, cache_hits=counts['hot'], cache_misses=counts['cold'],
                certificate_sha256=digest(counts['rotation']))


def event(w, t, sample=None):
    return dict(run_id=w.binding['run_id'], generation=w.binding['generation'], phase='held',
                seq=w.ticks+1, mono_ns=t*1_000_000, sample=sample)


def feed(w, sample):
    if w.last_tick is None:
        return w.observe(event(w, 8000000 if w.limit == 2880 else 1, sample))
    for _ in range(5):
        if not w.observe(event(w, w.last_tick+5000)):
            return False
    return w.observe(event(w, w.last_tick+5000, sample))


def simulate(w, size, rss=100):
    for i in range(size+1):
        if not feed(w, snapshot(w, i, rss=rss if i > size-30 else 100)):
            raise AssertionError((i, w.stop))
    return w


def receipt(w, journal=None):
    run = w.binding['run_id']
    gen = w.binding['generation'] + 1
    if journal is None:
        journal = dict(run=run, generation=gen, phase='released', checks=2, head=digest('journal'), pending=0)
    head = journal['head']
    expected = {k: digest(k) for k in ('artifact_a', 'policy', 'certificate', 'cache', 'resolution', 'resources')}
    expected.update(edge=dict(ctrl=500, agent=500), dns=dict(ctrl=4, agent=4))
    evidence, refs = {}, []
    for i in (1, 2):
        check = dict(version=1, run_id=run, generation=gen, mono_ms=w.last_tick+i, state=expected,
                     residue=0, queue=0, head=head)
        path = f'raw/recheck-{i}.json'
        evidence[path] = encode(check).encode()
        refs.append(dict(path=path, sha256=sha256(evidence[path])))
    data = {k: w.binding[k] for k in live.IDENTITY.split()}
    data.update(version=1, journal=journal, stopped=True, children_stopped=True, owner_exited=True,
                confirmed_control=True, takeover_confirmed=True, expected=expected, rechecks=refs,
                released_ms=w.last_tick+3, exit_ms=w.last_tick+4)
    raw = encode(data).encode()
    return w, raw, sha256(raw), evidence


class RetainedFrame(unittest.TestCase):
    def accepted_frame(self, index):
        w = window()
        for i in range(index+1):
            previous = snapshot(w, i)
            self.assertTrue(feed(w, previous))
        return w, previous

    def test_prior_role_timestamp_cannot_hide_30001_ms_gap(self):
        for index in (0, 1):
            with self.subTest(index=index):
                w, previous = self.accepted_frame(index)
                previous['roles']['dns']['mono_ms'] += 1
                current = snapshot(w, index+1)
                current['roles']['dns']['mono_ms'] += 1
                self.assertFalse(feed(w, current))
                self.assertEqual((w.stop, w.valid), ('sample_gap', index))
                self.assertEqual(w.previous, snapshot(w, index))

    def test_prior_role_timestamp_cannot_reject_30000_ms_gap(self):
        for index in (0, 1):
            with self.subTest(index=index):
                w, previous = self.accepted_frame(index)
                previous['roles']['client']['mono_ms'] += 1
                self.assertTrue(feed(w, snapshot(w, index+1)), w.stop)
                self.assertEqual((w.stop, w.valid), (None, index+1))

    def test_reused_buffer_preserves_snapshots_counts_and_timeline(self):
        w = window()
        buffer = {}
        for i in range(3):
            buffer.clear()
            buffer.update(snapshot(w, i))
            self.assertTrue(feed(w, buffer), w.stop)
            buffer['roles']['client']['totals']['requests'] += 1
            buffer['roles']['dns']['gauges']['rss_bytes'] += 1
            buffer['revisions']['ctrl_edge'] += 1
            if i:
                buffer['rows']['h1']['histogram'][0] += 1
            self.assertEqual(w.previous, snapshot(w, i))
        buffer.clear()
        control = simulate(window(), 2)
        self.assertEqual(w.totals, control.totals)
        self.assertEqual(w.result(), control.result())


class LiveSoak(unittest.TestCase):
    def test_independent_windows_do_not_certify_virtual_samples(self):
        a = receipt(simulate(window(), 240))
        b = receipt(simulate(window(True), 2880))
        result = live.independent(a, b)
        self.assertEqual(result['status'], 'blocked')
        self.assertFalse(result['recommend_release'])
        self.assertEqual([(x['ticks'], x['valid']) for x in result['windows']], [(1441, 240), (17281, 2880)])
        self.assertEqual(a[0].result(), simulate(window(), 240).result())
        with self.assertRaises(ValueError):
            live.independent(a, a)
        b[0].start = a[0].last_tick
        with self.assertRaisesRegex(ValueError, 'window_reuse'):
            live.independent(a, b)

    def test_truncation_and_rss_review(self):
        self.assertEqual(simulate(window(), 239).result()['reason'], 'incomplete_window')
        self.assertEqual(simulate(window(True), 240).result()['reason'], 'incomplete_window')
        self.assertEqual(simulate(window(), 240, 110).result()['status'], 'complete')
        review = simulate(window(), 240, 111).result()
        self.assertEqual((review['status'], review['rss_review']), ('review', ['dns']))

    def test_faults_stop_before_next_observation(self):
        responses = snapshot(window(), 2)['rows']['h2']['responses']
        for path, value, reason in [
                ('roles.dns.mono_ms', 60001, 'sample_gap'), ('roles.client.synced', False, 'clock_drift'),
                ('roles.edge303.offset_us', -20001, 'clock_drift'), ('roles.ctrl.instance', digest(1), 'restart'),
                ('roles.edge304.totals.cpu_us', 0, 'counter_reset'), ('roles.origin.gauges.disk_free_bytes', 1, 'disk_budget'),
                ('roles.origin.totals.cpu_us', 30000000, 'cpu_us_budget'), ('roles.client.gauges.fd', 5000, 'fd_budget'),
                ('roles.shield.gauges.queue', 129, 'queue_budget'), ('roles.ctrl.gauges.rss_bytes', 2**30, 'rss_bytes_budget'),
                ('roles.dns.totals.delivered_bytes', 9999999, 'delivery_bytes'), ('checks.lost_revisions', 1, 'business_failure'),
                ('rows.h1.requests', 1, 'request_denominator'), ('rows.h1.unit', 'query/s', 'unit'),
                ('rows.h2.histogram', [0, 0, 0, responses, 0], 'p99_budget'), ('rows.h3.expected_negative', 1, 'response_codes'),
                ('rows.shield.origin_delta', 0, 'origin_mismatch'), ('rows.hot.origin_delta', 1, 'origin_mismatch'),
                ('rows.range.details.range_end', 123, 'object_mismatch'), ('rows.dot.details.ttl', 0, 'dns_mismatch'),
                ('rows.crs-default:form80.details.scores', 0, 'body_mismatch'), ('cache_hits', 0, 'cache_counts'),
                ('revisions.ctrl_dns', 3, 'revision_mismatch'), ('roles', None, 'invalid input')]:
            with self.subTest(path=path):
                w = simulate(window(), 1)
                data = snapshot(w, 2)
                parent = data
                *parts, key = path.split('.')
                for part in parts:
                    parent = parent[part]
                parent[key] = value
                self.assertFalse(feed(w, data))
                self.assertFalse(feed(w, snapshot(w, 2)))
                self.assertEqual((w.stop, w.valid), (reason, 1))

    def test_timeout_and_rolling_drift(self):
        w = simulate(window(), 1)
        data = snapshot(w, 2)
        cold = data['rows']['cold']
        cold.update(timeouts=1, responses=cold['requests']-1, correct=cold['requests']-1)
        self.assertFalse(feed(w, data))
        self.assertEqual(w.stop, 'business_failure')
        w = simulate(window(), 10)
        self.assertFalse(feed(w, snapshot(w, 11, shift=20)))
        self.assertEqual(w.stop, 'load_drift')

    def test_bad_ack_gap_and_missing_snapshot(self):
        for patch, reason in [(dict(generation=12), 'tick_unconfirmed'), (dict(phase='isolated'), 'tick_unconfirmed'),
                              (dict(seq=1), 'tick_unconfirmed'), (dict(mono_ns=10002000000), 'heartbeat_gap')]:
            w = simulate(window(), 0)
            self.assertFalse(w.observe(dict(event(w, 5001), **patch)))
            self.assertEqual(w.stop, reason)
        w = simulate(window(), 0)
        self.assertFalse(feed(w, None))
        self.assertEqual(w.stop, 'sample_gap')

    def test_unrounded_endpoints_and_no_backfill(self):
        for skew in (-1, 1, -30_000_000_000, 30_000_000_000):
            w = simulate(window(), 1)
            for _ in range(5):
                self.assertTrue(w.observe(event(w, w.last_tick+5000)))
            endpoint = event(w, w.last_tick+5000, snapshot(w, 2))
            self.assertFalse(w.observe(dict(endpoint, mono_ns=endpoint['mono_ns']+skew)))
            self.assertFalse(w.observe(endpoint))
            self.assertEqual((w.valid, w.timing[-1]['jitter_ns']), (1, skew))
        w = window()
        coarse = event(w, 0, snapshot(w, 0))
        coarse['mono_ms'] = coarse.pop('mono_ns') // 1_000_000
        self.assertFalse(w.observe(coarse))
        self.assertEqual(w.valid, 0)

    def test_pipe_loss_and_truncated_input(self):
        for line, reason in [(b'', 'lost'), (b'{\n', 'snapshot_unreadable')]:
            w = window()
            reader, writer = os.pipe()
            with os.fdopen(writer, 'wb') as pipe:
                pipe.write(json.dumps(event(w, 1, snapshot(w, 0))).encode()+b'\n'+line)
            with os.fdopen(reader, 'rb') as pipe:
                self.assertFalse(live.collect_local(w, pipe))
            self.assertEqual((w.ticks, w.stop), (1, reason))

    def test_fast_replay_is_not_local_elapsed_time(self):
        w = window()
        reader, writer = os.pipe()
        with os.fdopen(writer, 'wb') as pipe:
            pipe.write(json.dumps(event(w, 1, snapshot(w, 0))).encode()+b'\n')
            for i in (2, 3):
                tick = dict(event(w, 1+(i-1)*5000), seq=i)
                pipe.write(json.dumps(tick).encode()+b'\n')
        with os.fdopen(reader, 'rb') as pipe:
            self.assertFalse(live.collect_local(w, pipe))
        self.assertEqual(w.stop, 'observer_clock')

    def test_local_journal_projection_requires_both_rechecks(self):
        w = simulate(window(generation=1), 0)
        binding = w.binding
        w.abort('lost')
        run = binding['run_id']
        with sandbox(run) as root:
            journal = Journal(root)
            token = journal.claim(run)
            journal.apply(token, 1, 'edge')
            token = journal.takeover(token, confirmed_stopped=True)
            self.assertEqual([journal.restore(token), journal.restore(token)], [1, 0])
            observation = dict(baseline(), residue=0, edge=dict(ctrl=3, agent=3), dns=dict(ctrl=1, agent=1))
            for i in (1, 2):
                journal.recheck(token, observation)
                status = journal.status()
                projected = {k: status[k] for k in ('run', 'generation', 'phase', 'checks', 'head', 'pending')}
                args = receipt(w, projected)
                if i == 1:
                    with self.assertRaisesRegex(ValueError, 'journal_unreleased'):
                        live.recovery(*args)
                else:
                    self.assertEqual(live.recovery(*args)['generation'], 2)
        self.assertEqual(w.stop, 'lost')

    def test_recovery_is_separate_from_original_failure(self):
        w = simulate(window(), 1)
        w.abort('lost')
        _, raw, expected, evidence = receipt(w)
        self.assertEqual(live.recovery(w, raw, expected, evidence)['generation'], 12)
        for key, value in [('confirmed_control', False), ('owner_exited', False), ('children_stopped', False),
                           ('generation', 12), ('takeover_confirmed', False), ('rechecks', [])]:
            alt = encode(dict(json.loads(raw), **{key: value})).encode()
            with self.assertRaises(ValueError):
                live.recovery(w, alt, sha256(alt), evidence)
        for patch in [dict(residue=1), dict(queue=1), dict(mono_ms=w.last_tick+1), dict(generation=11)]:
            doc, files = json.loads(raw), deepcopy(evidence)
            path = 'raw/recheck-2.json'
            files[path] = encode(dict(json.loads(files[path]), **patch)).encode()
            doc['rechecks'][1]['sha256'] = sha256(files[path])
            alt = encode(doc).encode()
            with self.assertRaises(ValueError):
                live.recovery(w, alt, sha256(alt), files)
        self.assertEqual(w.stop, 'lost')


SCRIPT = Path(__file__).resolve().parents[1] / 'sample_307.sh'


class Sampler307(unittest.TestCase):
    def sampler(self, stdin=subprocess.PIPE):
        proc = subprocess.Popen(['/bin/bash', SCRIPT, '11'], stdin=stdin, stdout=subprocess.PIPE,
                                text=True, env={'LC_ALL': 'C'})
        self.addCleanup(proc.__exit__, None, None, None)
        return proc

    def test_real_manager_disappears(self):
        writer = subprocess.Popen([sys.executable, '-B', '-c',
                                   'import time; print("11 held 1", flush=True); time.sleep(20)'], stdout=subprocess.PIPE)
        self.addCleanup(writer.__exit__, None, None, None)
        proc = self.sampler(writer.stdout)
        writer.stdout.close()
        try:
            kind, gen, seq, now, rss, ticks = proc.stdout.readline().split()
            self.assertEqual([kind, gen, seq], ['sample', '11', '1'])
            self.assertGreater(int(rss), 0)
        finally:
            start = time.monotonic()
            writer.kill()
            writer.wait(timeout=2)
        self.assertEqual(proc.wait(timeout=3), 3)
        self.assertEqual(proc.stdout.read(), '')
        print('manager killed; observer stopped in %.3fs, exit=3' % (time.monotonic()-start))

    def test_silent_open_pipe_expires(self):
        proc = self.sampler()
        proc.stdin.write('11 held 1\n11 held 2\n')
        proc.stdin.flush()
        self.assertTrue(proc.stdout.readline().startswith('sample 11 1 '))
        self.assertTrue(proc.stdout.readline().startswith('tick 11 2 '))
        start = time.monotonic()
        self.assertEqual(proc.wait(timeout=12), 3)
        elapsed = time.monotonic()-start
        self.assertLess(elapsed, 10)
        print('silent pipe; observer stopped in %.3fs, exit=3' % elapsed)

    def test_second_interruption_never_resumes_old_sequence(self):
        for generation in (11, 12):
            proc = self.sampler()
            data = f'{generation} held 1\n{generation} isolated 2\n{generation} held 3\n'
            out, _ = proc.communicate(data, timeout=2)
            self.assertEqual(proc.returncode, 3)
            self.assertEqual(len(out.splitlines()), int(generation == 11))

    def test_stale_and_malformed_no_sample(self):
        for line in ('12 held 1', '11 isolated 1', '11 held 2', '11 held 1 extra'):
            proc = self.sampler()
            out, _ = proc.communicate(line+'\n', timeout=2)
            self.assertEqual((proc.returncode, out), (3, ''))


class TieredP99BusinessTests(unittest.TestCase):
    def test_business_tiered_p99_pass_and_failures(self):
        from collect import ROOT
        raw_frozen = (ROOT / 'scenarios/mixed_frozen.json').read_bytes()
        spec = m.frozen(raw_frozen, sha256(raw_frozen))
        rates = dict(http=160000, dns=60000, large=1200, events=12)
        target = m.delta(m.cumulative(spec, rates, 0), m.cumulative(spec, rates, 1))
        rows = {}
        for k, n in target.items():
            r = row(k, n)
            tier_us = m.p99_budget(spec, scope='simultaneous', key=k)
            hist = [0] * (len(spec['histogram_us']) + 1)
            hist[spec['histogram_us'].index(tier_us)] = n
            r['histogram'] = hist
            rows[k] = r
        sent, _ = live.business(rows, target, spec)
        self.assertEqual(sent['full'], target['full'])

        # Ordinary key exceeding 100 ms must fail
        bad_ord = deepcopy(rows)
        bad_ord['h1']['histogram'] = [0, 0, 0, target['h1'], 0, 0, 0]
        with self.assertRaisesRegex(ValueError, 'p99_budget'):
            live.business(bad_ord, target, spec)

        # Tiered key exceeding its tier (full > 300 ms) must fail
        bad_tier = deepcopy(rows)
        bad_tier['full']['histogram'] = [0, 0, 0, 0, target['full'], 0, 0]
        with self.assertRaisesRegex(ValueError, 'p99_budget'):
            live.business(bad_tier, target, spec)
