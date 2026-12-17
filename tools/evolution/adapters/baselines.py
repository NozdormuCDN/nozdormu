"""Sanitized iperf3 and HTTP baseline summaries, never pooled across protocols."""
import re

from collect import count, evidence, fields, require


def summarize(rows, missing):
    states = {row['status'] for row in rows}
    return dict(records=rows, missing=sorted(missing), status='failed' if 'failed' in states
                else 'blocked' if missing or 'blocked' in states else 'parsed')


def iperf(doc, manifest):
    fields(doc, 'version sop config_sha256 tool_version roles runs')
    require(doc['roles'] == ['client', 'edge'] and isinstance(doc['runs'], list))
    evidence(doc, manifest, task='E05', sop=1, tool='iperf3', tool_version=doc['tool_version'],
             scenario='single', unit='bit/s', config_sha256=doc['config_sha256'])
    missing = {1, 8}
    records = []
    for run in doc['runs']:
        fields(run, 'streams warmup_ms window_ms bits_per_second retransmits cpu_pct')
        streams = count(run['streams'])
        require(streams in missing and count(run['window_ms']) > 0)
        missing.remove(streams)
        if run['retransmits'] is not None:
            count(run['retransmits'])
        row = evidence(doc, manifest, task='E05', sop=1, tool='iperf3', tool_version=doc['tool_version'],
                       scenario='single' if streams == 1 else 'parallel', unit='bit/s',
                       config_sha256=doc['config_sha256'], actual=run['bits_per_second'],
                       warmup_ms=run['warmup_ms'], window_ms=run['window_ms'], cpu_pct=run['cpu_pct'])
        blocked = None in run.values() or doc['tool_version'] is None or doc['config_sha256'] is None
        records.append(dict(record=row, streams=streams, retransmits=run['retransmits'],
                            status='blocked' if blocked else 'parsed'))
    return summarize(records, missing)


GROUP = {'classical': 'X25519', 'pqc': 'X25519MLKEM768'}
TOOLS = {'h1': 'curl', 'h2': 'h2load', 'h3': 'h3bench'}


def protocols(doc, manifest):
    fields(doc, 'version sop config_sha256 expected_sha256 h3bench_verified runs')
    require(isinstance(doc['runs'], list) and type(doc['h3bench_verified']) is bool)
    require(re.fullmatch('[a-f0-9]{64}', doc['expected_sha256']))
    missing = {f'{p}:large:pqc' for p in TOOLS}
    missing.update(f'{p}:reuse:{g}' for p in ('h2', 'h3') for g in GROUP)
    missing.update('h1:handshake:' + g for g in GROUP)
    records = []
    for run in doc['runs']:
        fields(run, 'protocol kind profile negotiated tool version warmup_ms window_ms attempts '
               'completed errors timeouts full_handshakes bytes sha256')
        proto, kind, profile = run['protocol'], run['kind'], run['profile']
        key = f'{proto}:{kind}:{profile}'
        require(key in missing and run['negotiated'] in (*GROUP.values(), None))
        missing.remove(key)
        require(run['tool'] == ('h2load' if kind == 'handshake' else TOOLS[proto]))
        ms, attempts, done = (count(run[k]) for k in ('window_ms', 'attempts', 'completed'))
        require(ms and attempts and done <= attempts)
        blocked = (None in (doc['config_sha256'], run['version'], run['negotiated'], run['warmup_ms'],
                            run['errors'], run['timeouts']) or proto == 'h3' and not doc['h3bench_verified'])
        failed = bool(run['errors'] or run['timeouts'] or attempts != done or
                      run['negotiated'] is not None and run['negotiated'] != GROUP[profile])
        unit, rate = 'req/s', done * 1000 / ms
        if kind == 'large':
            require(run['full_handshakes'] is None)
            size, checksum = run['bytes'], run['sha256']
            blocked |= size is None or checksum is None
            if checksum is not None:
                require(re.fullmatch('[a-f0-9]{64}', checksum))
                failed |= checksum != doc['expected_sha256']
            unit, rate = 'bit/s', None
            if size is not None:
                failed |= count(size) != done * 64 * 1024 * 1024
                rate = size * 8000 / ms
        else:
            require(run['bytes'] is None and run['sha256'] is None)
            if kind == 'handshake':
                full = run['full_handshakes']
                blocked |= full is None
                unit, rate = 'conn/s', None
                if full is not None:
                    failed |= count(full) != done
                    rate = full * 1000 / ms
            else:
                require(run['full_handshakes'] is None)
        row = evidence(doc, manifest, task='E05', sop=3, tool=run['tool'], tool_version=run['version'],
                       scenario=kind, config_sha256=doc['config_sha256'], unit=unit, actual=rate,
                       warmup_ms=run['warmup_ms'], window_ms=ms, requests=attempts, responses=done,
                       errors=run['errors'], timeouts=run['timeouts'])
        records.append(dict(record=row, key=key, negotiated=run['negotiated'], bytes=run['bytes'],
                            sha256=run['sha256'], full_handshakes=run['full_handshakes'],
                            status='failed' if failed else 'blocked' if blocked else 'parsed'))
    return summarize(records, missing)
