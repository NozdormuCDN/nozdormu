"""G1.1: stream sanitized observations under a local, fail-closed lease."""
from collections import Counter, deque
from copy import deepcopy
import json
import os
import select
import stat
from statistics import median
import time

from adapters.live_metrics import (COUNTERS, GROUPS, ROLES, WINDOWS, calibration, check,
                                   cumulative, delta, frozen, matrix, reconcile, resources, verify_details)
from adapters.summaries import checksum, counters
from change_journal import run_id
from collect import count, digest, encode, fields, require
from runner import sha256, unique_object

GAUGES = 'rss_bytes fd queue disk_free_bytes connections'
CHECKS = 'wrong_content lost_revisions unexpected_failures invalid_certificates wrong_dns rate_limited residuals'
IDENTITY = 'pair_sha256 freeze_sha256 matrix_sha256 run_id generation'


def contract(raw, binding, inputs, record):
    fields(binding, IDENTITY + ' version window candidate calibration_sha256')
    require(count(binding['version']) == 1 and binding['window'] in WINDOWS and binding['candidate'] == 'B')
    run_id(binding['run_id'])
    require(count(binding['generation']) > 0)
    spec = frozen(raw, binding['freeze_sha256'])
    check(digest(matrix(spec, inputs)) == binding['matrix_sha256'], 'matrix_digest')
    check(sha256(record) == binding['calibration_sha256'], 'calibration_digest')
    rates = calibration(spec, binding, json.loads(record, object_pairs_hook=unique_object))
    return spec, rates


def business(rows, target, spec):
    fields(rows, ' '.join(target))
    sent = Counter()
    origin = 0
    for key, row in rows.items():
        fields(row, 'unit requests responses errors timeouts correct expected_negative codes histogram origin_delta details')
        unit = ('query/s' if key in GROUPS['dns'] else 'object/s' if key in GROUPS['large']
                else 'event/h' if key in GROUPS['events'] else 'req/s')
        check(row['unit'] == unit, 'unit')
        reconcile(row)
        verify_details(spec, key, row, row['details'])
        sent[key] = row['requests']
        codes = row['codes']
        expected = ('NOERROR' if key in GROUPS['dns'] else 'verified' if key in GROUPS['events']
                    else '206' if key == 'range' else '200')
        fields(codes, expected + ' negative')
        negative = count(row['expected_negative'])
        check(count(codes['negative']) == negative and count(codes[expected]) + negative == row['responses'],
              'response_codes')
        # The frozen benign mix does not schedule negative cases.
        check(not negative, 'unscheduled_negative')
        hist = row['histogram']
        bounds = spec['histogram_us']
        require(isinstance(hist, list) and len(hist) == len(bounds) + 1)
        check(sum(map(count, hist)) == row['responses'], 'histogram')
        within = sum(hist[:bounds.index(spec['budget']['p99_us']) + 1])
        check(within * 100 >= 99 * row['responses'], 'p99_budget')
        if key in GROUPS['events']:
            check(sent[key] == target[key], 'event_coverage')
        if key == 'shield':
            check(sent[key] % 64 == 0, 'shield_batch')
        expected_origin = sent[key] if key == 'cold' else sent[key] // 64 if key == 'shield' else 0
        check(count(row['origin_delta']) == expected_origin, 'origin_mismatch')
        origin += expected_origin
    return sent, origin


def role_snapshot(row, prev, spec):
    fields(row, 'mono_ms instance synced offset_us gauges totals')
    checksum(row['instance'])
    count(row['mono_ms'])
    check(row['synced'] is True and type(row['offset_us']) is int and
          abs(row['offset_us']) <= spec['max_offset_us'], 'clock_drift')
    gauges, totals = row['gauges'], row['totals']
    counters(gauges, GAUGES)
    counters(totals, COUNTERS)
    budget = spec['budget']
    check(gauges['disk_free_bytes'] >= budget['disk_free_bytes_min'], 'disk_budget')
    require(gauges['rss_bytes'] > 0)
    for key in ('rss_bytes', 'fd', 'queue'):
        check(gauges[key] <= budget[key], key + '_budget')
    if prev is None:
        return None
    check(row['instance'] == prev['instance'], 'restart')
    check(row['mono_ms'] - prev['mono_ms'] == 30000, 'sample_gap')
    values = delta(prev['totals'], totals)
    reconcile(values)
    for key in ('cpu_us', 'alloc_bytes'):
        check(values[key] <= budget[key + '_per_interval'], key + '_budget')
    check(values['read_bytes'] + values['write_bytes'] <= budget['io_bytes_per_interval'], 'io_budget')
    return values


def cross_check(sent, origin, values):
    http = sum(sent[key] for key in (*GROUPS['http'], *GROUPS['large']))
    dns = sum(sent[key] for key in GROUPS['dns'])
    expected = dict(ctrl=sent['revision'] + sent['rotation'], client=http + dns, origin=origin,
                    dns=dns, shield=sent['shield'])
    for role, total in expected.items():
        check(values[role]['requests'] == total, role + '_denominator')
    check(values['edge303']['requests'] + values['edge304']['requests'] == http, 'edge_denominator')
    check(values['client']['delivered_bytes'] >= sent['full'] * 67108864 + sent['range'] * 2048,
          'object_bytes')
    check(values['client']['delivered_bytes'] == sum(values[k]['delivered_bytes'] for k in
          ('edge303', 'edge304', 'dns')), 'delivery_bytes')
    check(values['origin']['delivered_bytes'] == sum(values[k]['origin_bytes'] for k in
          ('edge303', 'edge304', 'shield')), 'origin_bytes')


class Window:
    """Consume exactly one post-warmup baseline then contiguous interval records."""
    def __init__(self, raw, binding, inputs, a, b, plan_raw, evidence_raw, *, plan_sha256, evidence_sha256):
        from calibrate import replay

        result = replay(raw, inputs, a, b, plan_raw, evidence_raw, plan_sha256=plan_sha256,
                        evidence_sha256=evidence_sha256)
        check(binding['run_id'] != result['run_id'], 'duplicate_run')
        self.spec, self.rates = contract(raw, binding, inputs, encode(result['record']).encode())
        self.plan_sha256 = plan_sha256
        self.evidence_sha256 = evidence_sha256
        self.binding = dict(binding)
        self.limit = WINDOWS[binding['window']]
        self.previous = None
        self.valid = 0
        self.stop = None
        self.series = []
        self.first = []
        self.recent = deque(maxlen=30)
        self.sent = Counter()
        self.totals = {k: Counter() for k in ROLES}
        self.last_tick = None
        self.start = None
        self.start_ns = None
        self.last_tick_ns = None
        self.timing = []
        self.local_elapsed_ms = None
        self.pipe_complete = False
        self.baseline_sha256 = None
        self.ticks = 0
        self.target = cumulative(self.spec, self.rates, 0)

    def abort(self, reason):
        self.stop = self.stop or reason
        return False

    def observe(self, event):
        if self.stop:
            return False
        try:
            check(self.valid < self.limit, 'extra_tick')
            fields(event, 'run_id generation seq mono_ns phase sample')
            actual = count(event['mono_ns'])
            now = actual // 1_000_000  # only for legacy recovery/reporting fields
            check(event['run_id'] == self.binding['run_id'] and
                  count(event['generation']) == self.binding['generation'] and event['phase'] == 'held'
                  and count(event['seq']) == self.ticks + 1, 'tick_unconfirmed')
            if self.start_ns is None:
                self.start_ns, self.start = actual, now
            due = self.start_ns + (self.valid + int(self.previous is not None)) * 30_000_000_000
            sample = event['sample']
            if sample is not None or actual >= due:
                self.timing.append(dict(deadline_ns=due, actual_ns=actual, jitter_ns=actual-due,
                                        sampled=sample is not None))
            if self.last_tick_ns is not None:
                gap = actual - self.last_tick_ns
                check(0 < gap <= self.spec['heartbeat_s'] * 1_000_000_000 and
                      gap < self.spec['lease_s'] * 1_000_000_000, 'heartbeat_gap')
            self.last_tick_ns, self.last_tick = actual, now
            self.ticks += 1
            check(actual <= due and (sample is not None) == (actual == due), 'sample_gap')
            if sample is not None:
                self._sample(deepcopy(sample))
            return True
        except ValueError as exc:
            return self.abort(str(exc) if type(exc) is ValueError else 'invalid_input')
        except (KeyError, TypeError, OverflowError, RecursionError):
            return self.abort('snapshot_unreadable')

    def _sample(self, sample):
        fields(sample, 'roles rows checks revisions cache_hits cache_misses certificate_sha256')
        fields(sample['roles'], ' '.join(ROLES))
        counters(sample['checks'], CHECKS)
        check(not any(sample['checks'].values()), 'business_failure')
        checksum(sample['certificate_sha256'])
        rev = sample['revisions']
        counters(rev, 'ctrl_edge edge303 edge304 shield ctrl_dns dns')
        check(rev['ctrl_edge'] == rev['edge303'] == rev['edge304'] == rev['shield'] and
              rev['ctrl_dns'] == rev['dns'], 'revision_mismatch')
        for key in ('cache_hits', 'cache_misses'):
            count(sample[key])
        prev = self.previous
        values = {k: role_snapshot(row, prev and prev['roles'][k], self.spec)
                  for k, row in sample['roles'].items()}
        if prev is None:
            require(sample['rows'] is None)
            self.baseline_sha256 = digest(sample)
            self.previous = sample
            return
        check(self.valid < self.limit, 'extra_interval')
        increase = delta(prev['revisions'], rev)
        target = cumulative(self.spec, self.rates, self.valid + 1)
        expected = delta(self.target, target)
        sent, origin = business(sample['rows'], expected, self.spec)
        check(increase['ctrl_edge'] >= sent['revision'], 'lost_revision')
        check((sample['certificate_sha256'] != prev['certificate_sha256']) == bool(sent['rotation']), 'certificate')
        check(sample['cache_hits'] - prev['cache_hits'] == sent['hot'] and
              sample['cache_misses'] - prev['cache_misses'] == sent['cold'], 'cache_counts')
        cross_check(sent, origin, values)
        rss = {k: row['gauges']['rss_bytes'] for k, row in sample['roles'].items()}
        row = dict(index=self.valid + 1, tick=self.ticks, sent=dict(sent), target=expected, rss=rss,
                   sample_sha256=digest(sample), mono_ms=self.last_tick, mono_ns=self.last_tick_ns)
        if len(self.recent) >= 9:
            five = list(self.recent)[-9:] + [row]
            for group, keys in GROUPS.items():
                if group == 'events':
                    continue
                for key in keys:
                    planned, actual = [sum(r[name][key] for r in five) for name in ('target', 'sent')]
                    check(abs(actual - planned) * 100 <= 2 * planned, 'load_drift')
                actual = sum(r['sent'][k] for r in five for k in keys)
                rate = self.rates[group]
                check(abs(actual * 20 - rate) * 100 <= 2 * rate, 'group_drift')
        self.recent.append(row)
        if len(self.first) < 30:
            self.first.append(row)
        for role in ROLES:
            self.totals[role].update(values[role])
        self.sent.update(sent)
        self.series.append(row)
        self.valid += 1
        self.target = target
        self.previous = sample

    def result(self):
        if self.valid != self.limit:
            self.abort('incomplete_window')
        if self.valid and not all(self.sent[k] for k in self.target):
            self.abort('missing_coverage')
        review, usage = [], {}
        if self.valid:
            for role in ROLES:
                a, b = [median(r['rss'][role] for r in period) for period in (self.first, self.recent)]
                if 10 * b > 11 * a:
                    review.append(role)
                usage[role] = dict(**resources(dict(self.totals[role])), first_rss_bytes=a, last_rss_bytes=b,
                                   peak_rss_bytes=max(r['rss'][role] for r in self.series))
        return dict(**self.binding, source=self.spec['source'], valid=self.valid, ticks=self.ticks,
                    local_elapsed_ms=self.local_elapsed_ms, pipe_complete=self.pipe_complete,
                    baseline_sha256=self.baseline_sha256, timing=self.timing,
                    plan_sha256=self.plan_sha256, evidence_sha256=self.evidence_sha256,
                    status='stopped' if self.stop else 'review' if review else 'complete',
                    reason=self.stop, rss_review=review, usage=usage, sent=dict(self.sent),
                    series=self.series, measurement='blocked', release_lock=False)


def collect_local(window, pipe):
    """Local pipe only. One bounded line per confirmed tick; no waiting for samples between ticks."""
    check(type(window) is Window, 'unchecked_window')
    fd = pipe.fileno()
    require(stat.S_ISFIFO(os.fstat(fd).st_mode))
    require(not window.ticks)
    buf = bytearray()
    first = None
    last = time.monotonic_ns()
    while window.valid < window.limit and not window.stop:
        deadline = last + min(window.spec['heartbeat_s'], window.spec['lease_s']) * 1_000_000_000
        while b'\n' not in buf:
            left = (deadline - time.monotonic_ns()) / 1e9
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                return window.abort('lease_expired')
            part = os.read(fd, 65536)
            if not part:
                return window.abort('lost')
            buf.extend(part)
            if len(buf) > 262144:
                return window.abort('snapshot_unreadable')
        line, _, buf = buf.partition(b'\n')
        try:
            event = json.loads(line, object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            return window.abort('snapshot_unreadable')
        last = time.monotonic_ns()
        if last >= deadline:
            return window.abort('lease_expired')
        if first is None:
            first = last
        elapsed = last - first
        if not window.observe(event):
            return False
        if abs((window.last_tick_ns - window.start_ns) - elapsed) >= window.spec['heartbeat_s'] * 1_000_000_000:
            return window.abort('observer_clock')
        window.local_elapsed_ms = elapsed // 1_000_000
    if buf:
        return window.abort('extra_input')
    window.pipe_complete = not window.stop and window.valid == window.limit
    return window.pipe_complete


def recovery(window, raw, expected_sha256, evidence):
    """Verify the G4 receipt and separate, indexed rechecks. Never performs recovery."""
    check(sha256(raw) == expected_sha256, 'rollback_digest')
    doc = json.loads(raw, object_pairs_hook=unique_object)
    fields(doc, IDENTITY + ' version journal stopped children_stopped owner_exited '
           'confirmed_control takeover_confirmed expected rechecks released_ms exit_ms')
    require(count(doc['version']) == 1 and count(doc['generation']) > 0)
    for key in IDENTITY.split():
        check(doc[key] == window.binding[key], 'recovery_identity')
    journal = doc['journal']
    fields(journal, 'run generation phase checks head pending')
    checksum(journal['head'])
    require(journal['run'] == doc['run_id'] and count(journal['generation']) >= doc['generation'])
    check(count(journal['checks']) == 2 and count(journal['pending']) == 0 and
          journal['phase'] == 'released', 'journal_unreleased')
    check(all(doc[k] is True for k in ('stopped', 'children_stopped', 'owner_exited', 'confirmed_control')),
          'isolated')
    takeover = journal['generation'] > doc['generation']
    require(doc['takeover_confirmed'] is takeover and (not window.stop or takeover))
    check(window.previous is not None, 'no_baseline')
    expected = doc['expected']
    fields(expected, 'artifact_a policy certificate cache resolution resources edge dns')
    for k in ('artifact_a', 'policy', 'certificate', 'cache', 'resolution', 'resources'):
        checksum(expected[k])
    for k in ('edge', 'dns'):
        counters(expected[k], 'ctrl agent')
        require(expected[k]['ctrl'] == expected[k]['agent'] and
                expected[k]['ctrl'] >= window.previous['revisions']['ctrl_' + k])
    require(isinstance(doc['rechecks'], list) and len(doc['rechecks']) == 2)
    last = window.last_tick
    for index, ref in enumerate(doc['rechecks'], 1):
        fields(ref, 'path sha256')
        require(ref['path'] == f'raw/recheck-{index}.json')
        data = evidence[ref['path']]
        check(sha256(data) == ref['sha256'], 'recheck_digest')
        row = json.loads(data, object_pairs_hook=unique_object)
        fields(row, 'version run_id generation mono_ms state residue queue head')
        require(count(row['version']) == 1 and row['run_id'] == doc['run_id'] and
                count(row['generation']) == journal['generation'] and row['head'] == journal['head'])
        check(count(row['mono_ms']) > last and count(row['residue']) == count(row['queue']) == 0 and
              digest(row['state']) == digest(expected), 'recheck_mismatch')
        last = row['mono_ms']
    require(last < count(doc['released_ms']) < count(doc['exit_ms']))
    return dict(rollback_sha256=expected_sha256, generation=journal['generation'], exit_ms=doc['exit_ms'])


def independent(short, long):
    """Only recomputed Window objects and verified receipt bytes, never declared scores."""
    results = []
    for name, (window, raw, expected, evidence) in zip(WINDOWS, (short, long), strict=True):
        check(type(window) is Window, 'unchecked_window')
        result = window.result()
        check(result['window'] == name and result['status'] == 'complete', 'window_blocked')
        receipt = recovery(window, raw, expected, evidence)
        if results:
            a = results[0]
            for key in ('pair_sha256', 'matrix_sha256', 'freeze_sha256', 'calibration_sha256',
                        'plan_sha256', 'evidence_sha256'):
                check(result[key] == a[key], 'changed_input')
            check(result['run_id'] != a['run_id'] and result['generation'] > a['recovery']['generation']
                  and window.start > a['recovery']['exit_ms'], 'window_reuse')
        results.append(dict(result, recovery=receipt))
    eligible = all(r['source'] == 'frozen' and r['pipe_complete'] and r['local_elapsed_ms'] >= r['valid'] * 30000 for r in results)
    return dict(windows=results, status='needs_verification' if eligible else 'blocked',
                release_lock=False, recommend_release=False)
