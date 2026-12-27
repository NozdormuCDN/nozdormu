"""Benign synthetic counters only. No fixture can attest to a live measurement."""
import re

from adapters.baselines import summarize
from collect import count, evidence, fields, require

PROFILES = ('crs-default', 'crs-4.25.2')
SHAPES = ('json44', 'form80', 'nested203', 'equal44', 'repeat203')
DNS = ('udp-static', 'udp-gslb', 'udp-dnssec-cold', 'udp-dnssec-hot', 'tcp', 'dot', 'doh')
MATRIX = {
    4: [f'{p}:{s}' for p in PROFILES for s in SHAPES],
    5: ['meas'], 6: ['direct', 'shield'], 7: ['eviction', 'cold'],
    8: ['revision', 'rotation', 'h1', 'h2', 'h3'], 9: DNS,
}
COMMON = 'key warmup_ms window_ms requests responses errors timeouts p99_us metrics'


def counters(obj, names):
    fields(obj, names)
    for value in obj.values():
        count(value)


def checksum(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value))


def bodies(row, seen):
    profile, shape = row['key'].split(':')
    m = row['metrics']
    fields(m, 'input_sha256 rules_sha256 fields files allowed')
    for name in ('input_sha256', 'rules_sha256'):
        checksum(m[name])
    require(count(m['fields']) == (44, 80, 203, 44, 203)[SHAPES.index(shape)])
    require(count(m['files']) > 0 and (profile != PROFILES[1] or m['files'] == 50))
    require(count(m['allowed']) <= row['responses'])
    for key, value in [(shape, m['input_sha256']), (profile, (m['rules_sha256'], m['files']))]:
        require(seen.setdefault(key, value) == value)
    return 'E07', 'fields', m['allowed'] != row['responses'], {}


def polygraph(row, seen):
    m = row['metrics']
    counters(m, 'object_hits bytes byte_hits')
    require((row['warmup_ms'], row['window_ms']) == (20000, 30000))
    require(m['object_hits'] <= row['responses'] and m['bytes'] > 0 and m['byte_hits'] <= m['bytes'])
    return 'E09', 'meas', False, dict(dhr_pct=100 * m['object_hits'] / row['responses'],
                                       bhr_pct=100 * m['byte_hits'] / m['bytes'])


def shield(row, seen):
    m = row['metrics']
    counters(m, 'stub_ms jitter_ms concurrency cold_keys correct origin_delta')
    require((m['stub_ms'], m['jitter_ms'], m['concurrency'], m['cold_keys']) == (50, 10, 64, 1))
    require(row['requests'] == 64 and m['correct'] <= row['responses'])
    require(seen.setdefault('window', row['window_ms']) == row['window_ms'])
    require(0 < m['origin_delta'] <= 64 or row['key'] == 'shield')
    failed = m['correct'] != 64 or (row['key'] == 'shield' and m['origin_delta'] != 1)
    return 'E09', 'shield', failed, {}


def storage(row, seen):
    m = row['metrics']
    if row['key'] == 'eviction':
        fields(m, 'evicted_per_30s')
        curve = m['evicted_per_30s']
        require(row['window_ms'] == 600000 and isinstance(curve, list) and len(curve) == 20)
        for value in curve:
            count(value)
        return 'E09', 'eviction', False, {}
    counters(m, 'objects object_bytes batch passes calibration_ms calibration_keys distinct_keys bytes')
    require((m['objects'], m['object_bytes'], m['batch'], m['passes']) == (16000, 262144, 128, 2))
    require(row['warmup_ms'] > 0 and 0 < m['calibration_ms'] < 20000
            and row['window_ms'] + m['calibration_ms'] == 20000)
    require(0 < m['calibration_keys'] and row['requests'] + m['calibration_keys']
            == m['distinct_keys'] <= m['objects'])
    return 'E09', 'cold', m['bytes'] != row['responses'] * m['object_bytes'], dict(
        logical_bytes=m['bytes'], physical_read_bytes=None, page_cache_excluded=None)


def operations(row, seen):
    key, m = row['key'], row['metrics']
    if key == 'revision':
        fields(m, 'updates')
        require(row['window_ms'] == 30000 and isinstance(m['updates'], list) and len(m['updates']) == 5)
        last = None
        for update in m['updates']:
            counters(update, 'revision commit_ms visible_ms')
            require(0 < update['revision'] and update['commit_ms'] <= update['visible_ms'] <= row['window_ms'])
            if last:
                require(update['revision'] == last['revision'] + 1 and update['commit_ms'] >= last['visible_ms']
                        and update['commit_ms'] - last['commit_ms'] == 5000)
            last = update
        return 'E10', key, False, dict(visibility_ms=[u['visible_ms'] - u['commit_ms'] for u in m['updates']])
    if key == 'rotation':
        fields(m, 'old_sha256 new_sha256 old old_completed new new_valid residual duplicates visible_ms')
        checksum(m['old_sha256'])
        checksum(m['new_sha256'])
        for k in ('old', 'old_completed', 'new', 'new_valid', 'residual', 'duplicates', 'visible_ms'):
            count(m[k])
        require(row['window_ms'] == 20000 and m['old'] and m['new'] and m['old'] + m['new'] == row['requests']
                and m['old_completed'] <= m['old'] and m['new_valid'] <= m['new']
                and m['visible_ms'] <= row['window_ms'])
        failed = (m['old_sha256'] == m['new_sha256'] or m['old'] != m['old_completed']
                  or m['new'] != m['new_valid'] or m['residual'] + m['duplicates'] > 0)
        return 'E12', key, failed, {}
    fields(m, 'switches')
    require(isinstance(m['switches'], list) and len(m['switches']) >= 3)
    total = last = 0
    failed = False
    for switch in m['switches']:
        counters(switch, 'visible_ms existing completed new accepted resets retries timeouts forced misrouted wrong')
        require(last < switch['visible_ms'] <= row['window_ms'])
        last = switch['visible_ms']
        require(switch['existing'] >= 100 and switch['new'] > 0 and switch['completed'] <= switch['existing']
                and switch['accepted'] <= switch['new'])
        total += switch['existing'] + switch['new']
        failed |= (switch['existing'] != switch['completed'] or switch['new'] != switch['accepted']
                   or any(switch[k] for k in ('resets', 'retries', 'timeouts', 'forced', 'misrouted', 'wrong')))
    require(total == row['requests'])
    return 'E08', 'drain', failed, {}


def dns(row, seen):
    m = row['metrics']
    fields(m, 'policy rate_limited wrong_answers invalid_signatures')
    require(m['policy'] == 'default')
    for key in ('rate_limited', 'wrong_answers', 'invalid_signatures'):
        count(m[key])
    require(m['rate_limited'] <= row['requests'] and max(m['wrong_answers'], m['invalid_signatures']) <= row['responses'])
    return 'E11', 'dns', bool(m['wrong_answers'] or m['invalid_signatures']), dict(policy='default', peak_claim=False)


CHECKS = {4: bodies, 5: polygraph, 6: shield, 7: storage, 8: operations, 9: dns}


def parse(doc, manifest):
    fields(doc, 'version sop config_sha256 tool_version runs')
    n = doc['sop']
    require(isinstance(doc['runs'], list))
    version = doc['tool_version']
    require(version is None or re.fullmatch(r'[0-9]{1,3}(\.[0-9]{1,3}){0,2}', version))
    require(n != 5 or version in (None, '4.13.0'))
    missing, records, seen = set(MATRIX[n]), [], {}
    for row in doc['runs']:
        fields(row, COMMON)
        key = row['key']
        require(key in missing)
        missing.remove(key)
        values = {k: count(row[k]) for k in COMMON.split()[1:-1]}
        require(row['window_ms'] and row['responses'] and row['requests'] ==
                row['responses'] + row['errors'] + row['timeouts'])
        task, scenario, failed, extra = CHECKS[n](row, seen)
        unit = 'query/s' if n == 9 else 'conn/s' if n == 8 and key != 'revision' else 'req/s'
        record = evidence(doc, manifest, task=task, sop=n, scenario=scenario, unit=unit,
                          tool='polygraph' if n == 5 else 'simulator', tool_version=version,
                          config_sha256=doc['config_sha256'], actual=row['responses'] * 1000 / row['window_ms'],
                          origin_delta=row['metrics'].get('origin_delta'), **values)
        failed |= bool(row['errors'] or row['timeouts'])
        blocked = version is None or doc['config_sha256'] is None
        records.append(dict(key=key, record=record, metrics=row['metrics'], **extra,
                            status='failed' if failed else 'blocked' if blocked else 'parsed'))
    result = summarize(records, missing)
    required = ['live_business']
    if n == 4:
        required.append('real_ftw_summary')
    if n == 7:
        required.extend(['physical_device_reads', 'page_cache_exclusion'])
    return dict(**result, measurement='blocked', missing_evidence=required, offline=True)
