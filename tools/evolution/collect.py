"""E02: strict offline projections, no endpoint or free-text fields."""
import json
import math
from pathlib import Path
import re

from runner import Parser, encode, repositories, sha256, unique_object

ROOT = Path(__file__).resolve().parent
SCHEMA = json.loads((ROOT / 'schema/v1.json').read_bytes())


def require(condition):
    if not condition:
        raise ValueError('invalid input')


def fields(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys.split()))


def count(x):
    require(type(x) is int and 0 <= x < 2**63)
    return x


def number(x):
    require(type(x) in (int, float) and 0 <= x <= 1e30 and math.isfinite(x))
    return x


def digest(value):
    return sha256(encode(value).encode())


def read(path):
    require(not path.is_symlink())
    if not path.is_file():
        raise OSError
    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


def validate(record):
    # Only the keywords used by v1. Each field is present even when unknown.
    require(set(record) == set(SCHEMA['required']) == set(SCHEMA['properties']))
    for key, rule in SCHEMA['properties'].items():
        value = record[key]
        if '$ref' in rule:
            if value is not None:
                (count if rule['$ref'].endswith('/count') else number)(value)
        elif 'pattern' in rule:
            if value is not None or 'null' not in rule['type']:
                require(isinstance(value, str) and re.fullmatch(rule['pattern'], value))
        else:
            options = rule.get('enum', [rule.get('const')])
            require(any(type(value) is type(x) and value == x for x in options))
    return record


def evidence(sample, manifest, **values):
    checksum = digest(sample)
    row = dict.fromkeys(SCHEMA['required'])
    row.update(schema=1, mode='fixture', run_id='run-' + digest([manifest, checksum])[:16],
               manifest_sha256=manifest, release_lock=False, fixture_version=1,
               evidence_path='sample.json', evidence_sha256=checksum, role='client', **values)
    return validate(row)


def duration(start, end, same_clock, skew_ms):
    if start is None or end is None:
        return None
    delta = count(end) - count(start)
    if same_clock:
        return [delta, delta] if delta >= 0 else None
    if skew_ms is None or delta + count(skew_ms) < 0:
        return None
    return [max(0, delta - skew_ms), delta + skew_ms]


def metric(line, name):
    if line is None:
        return None
    match = re.fullmatch(name + r'[ \t]+([0-9]+)', line)
    require(match)
    return count(int(match[1]))


def snapshot(sample):
    fields(sample, 'ms generation edge dns ctrl edge_prom dns_prom sites origin')
    fields(sample['edge'], 'status connected applied_rev')
    require(type(sample['edge']['connected']) is bool)
    for role in ('ctrl', 'dns'):
        fields(sample[role], 'status revision')
        count(sample[role]['revision'])
    for role in ('edge', 'dns', 'ctrl'):
        require(sample[role]['status'] in ('ok', 'down'))
    totals = ['requests_total', 'status_2xx', 'status_3xx', 'status_4xx', 'status_5xx']
    sites = sample['sites']
    if sites is not None:
        require(isinstance(sites, list))
        for site in sites:
            fields(site, ' '.join(totals))
            for value in site.values():
                count(value)
    return dict(ms=count(sample['ms']), generation=count(sample['generation']),
                revision=count(sample['edge']['applied_rev']),
                healthy=all(sample[k]['status'] == 'ok' for k in ('edge', 'dns', 'ctrl'))
                and sample['edge']['connected'],
                edge=metric(sample['edge_prom'], 'nozdormu_edge_requests_total'),
                dns=metric(sample['dns_prom'], 'nozdormu_dns_queries_total'),
                origin=None if sample['origin'] is None else count(sample['origin']),
                **{k: count(sum(s[k] for s in sites)) if sites else None for k in totals})


def collect(doc, manifest):
    fields(doc, 'version config_sha256 client samples interval_ms timing')
    require(count(doc['version']) == 1 and count(doc['interval_ms']) > 0)
    client = doc['client']
    fields(client, 'requests responses errors timeouts warmup_ms target cpu_pct rss_bytes p99_us cleanup')
    timing = doc['timing']
    fields(timing, 'start_ms end_ms same_clock skew_ms')
    require(type(timing['same_clock']) is bool)
    for k in ('start_ms', 'end_ms', 'skew_ms'):
        if timing[k] is not None:
            count(timing[k])
    clock = duration(*[timing[k] for k in ('start_ms', 'end_ms', 'same_clock', 'skew_ms')])
    require(isinstance(doc['samples'], list) and doc['samples'])
    events = []
    names = ('edge', 'dns', 'origin', 'requests_total', 'status_2xx', 'status_3xx',
             'status_4xx', 'status_5xx')
    previous = None
    segment = 0
    for sample in doc['samples']:
        now = snapshot(sample)
        reason = None
        if previous:
            elapsed = now['ms'] - previous['ms']
            if elapsed <= 0:
                reason = 'duplicate' if not elapsed else 'clock_regression'
            elif elapsed > doc['interval_ms']:
                reason = 'gap'
            elif now['generation'] != previous['generation']:
                reason = 'restart'
            elif now['revision'] < previous['revision']:
                reason = 'revision_regression'
            elif any(now[k] is None or previous[k] is None for k in names):
                reason = 'missing'
            elif any(now[k] < previous[k] for k in names):
                reason = 'reset'
            elif not now['healthy'] or not previous['healthy']:
                reason = 'unhealthy'
        if reason:
            segment += 1
        delta = {k: now[k] - previous[k] for k in names} if previous and not reason else None
        events.append(dict(**now, segment=segment, break_reason=reason, delta=delta))
        previous = now
    total = None
    if not segment and len(events) > 1:
        total = {k: events[-1][k] - events[0][k] for k in names}
    ms = events[-1]['ms'] - events[0]['ms'] if total else None
    row = evidence(doc, manifest, task='E02', scenario='hot', tool='collect', tool_version='1',
                   unit='req/s', config_sha256=doc['config_sha256'], window_ms=ms,
                   generation=previous['generation'], revision=previous['revision'],
                   origin_delta=total and total['origin'], **client)
    req, res, err, timeout = (client[k] for k in ('requests', 'responses', 'errors', 'timeouts'))
    if ms and req is not None:
        row['actual'] = req * 1000 / ms
    issues = []
    if total is None or None in (req, res, err, timeout):
        issues.append('unknown_window_or_client')
    else:
        if req != res + err + timeout:
            issues.append('client_denominator')
        if req != total['edge'] or res != total['requests_total']:
            issues.append('client_server_counts')
        if res != sum(v for k, v in total.items() if k.startswith('status_')):
            issues.append('server_status_counts')
    if err or timeout or total and (total['status_4xx'] or total['status_5xx']):
        issues.append('unexpected_failures')
    if total and total['origin']:
        issues.append('hot_origin')
    return dict(record=validate(row), events=events, issues=issues, convergence_ms=clock)


def save_run(directory, sample, result):
    directory.mkdir(mode=0o700)
    index = {}
    for name, data in [('sample', sample), ('events', result.get('events')),
                       ('comparison', result.get('comparison')), ('report', result)]:
        if data is not None:
            text = encode(data).encode()
            with (directory / (name + '.json')).open('xb') as f:
                f.write(text)
            index[name + '.json'] = sha256(text)
    with (directory / 'index.json').open('x') as f:
        f.write(encode(index))


def cli(action):
    parser = Parser(allow_abbrev=False)
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--dev-replay', action='store_true')
    args = parser.parse_args()
    try:
        sample = read(args.fixture)
        repos, blockers = repositories()
        require(not (args.dev_replay and args.output_dir))
        if blockers and (not args.dev_replay or any(v != ['dirty'] for v in blockers.values())):
            print(encode(dict(status='blocked', blockers=blockers, release_lock=False)))
            return 3
        result = action(sample, digest(repos))
        result.update(repositories=repos, manifest_sha256=digest(repos),
                      release_lock=False, fixture_sha256=digest(sample))
        if args.dev_replay:
            result.update(development_only=True, blockers=blockers,
                          offline_status=result.get('status'), status='blocked')
        if args.output_dir:
            save_run(args.output_dir, sample, result)
        print(encode(result), end='')
        return 3 if result.get('status') == 'blocked' else 0
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError, FileExistsError):
        print('{"error":"invalid_input_or_conflict"}')
        return 2
    except OSError:
        print('{"error":"unavailable"}')
        return 3


if __name__ == '__main__':
    raise SystemExit(cli(collect))
