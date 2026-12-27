"""Reconcile native local digest events, not live_soak samples."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

STEP = 30_000_000_000
LIMIT = 2_000_000_000  # conservative gap/transport bound for this serial job


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def number(s):
    check(re.fullmatch('0|[1-9][0-9]*', s), 'integer')
    return int(s)


def unique_object(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), 'duplicate receipt field')
    return obj


def natural(value):
    return type(value) is int and value >= 0


def replay(raw: bytes, *, expected_sha256: str) -> dict:
    check(sha256(raw).hexdigest() == expected_sha256, 'untrusted original')
    try:
        return _recount(raw)
    except (KeyError, IndexError, TypeError, RecursionError) as exc:
        raise ValueError('invalid receipt') from exc


def _recount(raw):
    check(raw.endswith(b'\n'), 'truncated')
    header, *rows, result = raw.decode('ascii').splitlines()
    label, run, captured = header.split()
    check(label == 'capture' and re.fullmatch('[0-9a-f]{32}', run), 'capture')
    check(result.startswith('RESULT '), 'missing guard receipt')
    guard = json.loads(result[7:], object_pairs_hook=unique_object)
    check(guard['measurement'] == 'blocked' and guard['release_lock'] is False, 'diagnostic only')
    pid, birth = guard['pid_start']['hash']
    job, job_birth = guard['pid_start']['job']
    check(all(natural(i) and i > 0 for i in (pid, birth, job, job_birth)) and pid != job, 'source identity')
    domain = f'local-CLOCK_MONOTONIC-ns:{run}:{pid}'
    previous = last_read = number(captured)
    issued, done = [0] * 4, [0] * 4
    seals, delays, gaps = [], [], []
    total = 0
    check(rows, 'empty')
    for seq, row in enumerate(rows, 1):
        source, order, kind, count, a, b, r = row.split()
        n, begin, end, read = map(number, (count, a, b, r))
        check(source == domain, 'source or clock')
        check(number(order) == seq, 'sequence')
        check(previous <= begin <= end <= read and last_read <= read, 'time order')
        check(end - previous < LIMIT and read - end < LIMIT, 'continuity')
        gaps.append(end - previous)
        delays.append(read - end)
        previous, last_read = end, read
        check(kind == 'unit' or begin == end, 'point')
        if seq == 1:
            check(kind == 'start', 'baseline')
            start = begin
        elif seq == len(rows):
            check(kind == 'stop' and len(seals) == 3, 'stop or seal')
        elif kind == 'seal':
            due = start + (len(seals) + 1) * STEP
            check(len(seals) < 3 and due <= end < due + LIMIT, 'watermark')
            seals.append(end)
        else:
            check(kind == 'unit', 'unexpected record')
            i, j = (begin - start) // STEP, (end - start) // STEP
            check(i == j, 'in flight at boundary')
            check(i == len(seals), 'unsealed or late event')
            issued[i] += 1
            done[j] += 1
            total += 1
        check(n == total, 'cumulative count')
    check(len(seals) == 3 and all(done[:3]) and issued == done, 'incomplete windows')
    check(isinstance(guard['exits'], dict) and isinstance(guard['stop'], list) and len(guard['stop']) == 7
          and all(map(natural, guard['checks'])) and natural(guard['residual']) and natural(guard['eof_checks'])
          and all(map(natural, guard['exits'].values())), 'guard receipt')
    check(guard['case'] == 'normal' and guard['stop'][:4] == ['stopped', str(job), 'drill_only', str(total)]
          and guard['joined'] == f'joined {job} 0 0' and guard['checks'] == [total, total]
          and guard['exits'] == dict(owner=0, guard=0, sampler=3) and guard['residual'] == 0
          and guard['eof_checks'] == 2, 'guard final')
    gauges = guard['observations']
    check(isinstance(gauges, list) and len(gauges) == 4, 'gauges')
    for i, gauge in enumerate(gauges):
        due, actual, finish = (gauge[k] for k in ('deadline_ns', 'actual_ns', 'finish_ns'))
        check(all(natural(gauge[k]) for k in ('index', 'deadline_ns', 'actual_ns', 'finish_ns',
                                              'jitter_ns', 'cpu_ticks', 'rss_pages')), 'gauge values')
        check(gauge['index'] == i and due == gauges[0]['actual_ns'] + i * STEP
              and due <= actual <= finish and gauge['jitter_ns'] == actual - due < STEP, 'gauge time')
        if i:
            prior = gauges[i-1]['actual_ns']
            check(natural(gauge['start_ns']) and natural(gauge['elapsed_ns'])
                  and gauge['start_ns'] == prior and gauge['elapsed_ns'] == actual - prior
                  and prior <= gauges[i-1]['finish_ns'] <= actual
                  and gauge['exact'] is (prior == due - STEP and actual == due), 'gauge interval')
    return dict(start_ns=start, stop_ns=end, seals_ns=seals, issued=issued, done=done, total=total,
                max_gap_ns=max(gaps), read_delay_ns=[min(delays), max(delays)], gauges=gauges)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('events', type=Path)
    parser.add_argument('--sha256', required=True, help='externally pinned SHA-256 of the complete capture')
    args = parser.parse_args()
    try:
        check(args.events.is_file(), 'expected a local file')
        data = replay(args.events.read_bytes(), expected_sha256=args.sha256)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    start = data['start_ns']
    print('local-CLOCK_MONOTONIC-ns start', start, 'stop', data['stop_ns'])
    for i, seal in enumerate(data['seals_ns']):
        due = start + (i + 1) * STEP
        print(f'[{due-STEP},{due}) issued={data["issued"][i]} done={data["done"][i]}',
              f'seal={seal} seal_lag_ns={seal-due}')
    print('tail', data['issued'][3], data['done'][3], 'total=guard', data['total'])
    print('max_gap_ns', data['max_gap_ns'], 'read_delay_ns min/max', *data['read_delay_ns'])
    for g in data['gauges']:
        print('guard gauge deadline/actual/finish/jitter_ns', g['deadline_ns'], g['actual_ns'],
              g['finish_ns'], g['jitter_ns'])
    print('measurement=blocked release_lock=false')


if __name__ == '__main__':
    main()
