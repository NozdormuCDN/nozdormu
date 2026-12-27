"""Offline consistency check for a pinned, sanitized normal G3 claim. Never authorize release."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys

NS = 10**9
PHASES = ('held', 'checked', 'released')


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def encode(value):
    # g3-normal-v1 uses compact JSON without a trailing LF for structured pins.
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return sha256(encode(value)).hexdigest()


def fields(value, keys):
    require(type(value) is dict and value.keys() == set(keys.split()), 'missing or unexpected fields')


def count(value):
    require(type(value) is int and 0 <= value < 2**63, 'invalid count or time')
    return value


def registration(reg):
    fields(reg, 'format run_id generation instance registered_ns scope objects stable_sha256')
    require(reg['format'] == 'g3-normal-v1' and reg['scope'] == 'fixture-flat', 'unsupported protocol or scope')
    require(re.fullmatch('[1-9][0-9]{0,14}', reg['generation']) and reg['generation'] != '9'
            and re.fullmatch('[A-Za-z0-9_-]{1,64}', reg['run_id'])
            and reg['run_id'] not in ('init', 'g33-20261216T162627Z'), 'invalid or historical claim')
    require(re.fullmatch('[0-9a-f]{32}', reg['instance']) and count(reg['registered_ns']) > 0, 'registration')
    names = reg['objects']
    require(type(names) is list and all(re.fullmatch('[a-z]{1,16}', name) for name in names)
            and names == sorted(set(names)), 'object registration')
    require(reg['stable_sha256'] == digest(dict.fromkeys(names, 'absent')), 'registered inventory digest')


def inventory(scan, names, binding, index, seq, earliest):
    fields(scan, 'registration_sha256 check after_seq start_ns end_ns extra rows residue')
    require(scan['registration_sha256'] == binding and type(scan['check']) is int
            and scan['check'] == index and count(scan['after_seq']) == seq, 'scan identity or order')
    require(earliest <= count(scan['start_ns']) <= count(scan['end_ns']), 'scan time')
    rows = scan['rows']
    require(count(scan['extra']) == 0 and type(rows) is list and len(rows) == len(names), 'scope incomplete')
    for row, name in zip(rows, names):
        fields(row, 'object expected observed')
        require(row['object'] == name and row['expected'] == 'absent'
                and row['observed'] in ('present', 'absent'), 'invalid object observation')
    residue = sum(row['observed'] != row['expected'] for row in rows)
    # Only the initial creation witness (-1) must find every registered object.
    require(count(scan['residue']) == residue == (len(names) if index == -1 else 0), 'inventory residue')
    return residue


def _replay(trace, binding):
    require('wait' in trace and 'wait_elapsed_ns' in trace, 'missing direct child wait')
    fields(trace, 'case registration created events scans status wait wait_elapsed_ns cleanup removed '
                  'pins_before pins_after')
    reg, events, scans, wait = (trace[k] for k in ('registration', 'events', 'scans', 'wait'))
    registration(reg)
    gen, run, instance, names = (reg[k] for k in ('generation', 'run_id', 'instance', 'objects'))
    inventory(trace['created'], names, binding, -1, 0, reg['registered_ns'])
    last_scan = trace['created']['end_ns']
    earliest = last_scan
    require(type(events) is list and type(scans) is list, 'missing events or scans')
    require(type(trace['case']) is str, 'invalid case label')
    phase, stable = 'held', '-'
    previous = last_ack = gap = 0
    residues, protocol, projection = [], [], []
    for seq, event in enumerate(events, 1):
        require(type(event) is list and len(event) == 6 and phase != 'released', 'incomplete or trailing event')
        request, sent, acked, line, projected, ack = event
        require(last_ack < count(sent) < count(acked) and acked - last_ack < 30*NS, 'ACK timing')
        last_ack = acked
        if seq == 1:
            require(request == 'claim', 'normal claim required')
        elif request != f'{gen} tick':
            index = len(residues)
            require(index < len(scans), 'missing inventory')
            scan = scans[index]
            residue = inventory(scan, names, binding, index, seq-1, max(last_scan + 1, earliest))
            residues.append(residue)
            earliest = last_scan = scan['end_ns']
            stable = digest({row['object']: row['observed'] for row in scan['rows']})
            phase = PHASES[index]
            action = 'baseline' if index == 0 else 'recheck'
            require(stable == reg['stable_sha256'] and request == f'{gen} {action} {stable} {residue}',
                    'generation, action or inventory mismatch')
        require(type(line) is str, 'missing ledger row')
        parts = line.split(' ')
        require(len(parts) == 6 and re.fullmatch('[1-9][0-9]{0,9}', parts[4]), 'ledger row')
        epoch = int(parts[4])
        require(line == f'{gen} {run} CHILD {phase} {epoch} {stable}', 'ledger generation, owner or state')
        require(projected == f'row {seq} {gen} {run} {instance} {phase} {epoch} {stable}',
                'projection sequence, generation or contents')
        require(ack == f'{gen} {phase}', 'ACK generation or phase')
        require(epoch >= earliest // NS, 'early append')
        if previous:
            require(0 <= epoch - previous < 30, 'lease gap')
            gap = max(gap, epoch - previous)
        previous = epoch
        earliest = max(earliest, epoch * NS)
        protocol.append([request, sent, acked, ack])
        projection.append(projected + '\n')
    require(len(events) >= 70 and len(residues) == len(scans) == 3 and phase == 'released',
            'incomplete append history or double recheck')
    require(trace['status'] == line + '\n', 'status differs from final append')
    fields(wait, 'source registration_sha256 ack_ns reaped_ns exit_code')
    require(wait['source'] == 'direct-child-wait' and wait['registration_sha256'] == binding
            and count(wait['exit_code']) == 0 and earliest <= count(wait['ack_ns']) < count(wait['reaped_ns'])
            and last_ack < count(trace['wait_elapsed_ns']), 'missing or invalid direct child wait after ACK')
    inventory(trace['cleanup'], names, binding, -2, len(events), wait['reaped_ns'])
    require(trace['removed'] is True, 'incomplete fixture cleanup')
    pins = trace['pins_before']
    fields(pins, 'ledger projection protocol registration wait')
    # Raw ledger includes the original owner and init prefix, not in this sanitized export.
    require(pins == trace['pins_after'] and re.fullmatch('[0-9a-f]{64}', pins['ledger'])
            and pins['registration'] == binding and pins['wait'] == digest(wait)
            and pins['projection'] == sha256(''.join(projection).encode()).hexdigest()
            and pins['protocol'] == digest([protocol, scans]), 'inconsistent source pins')
    return dict(scope='synthetic-only', status='consistent_records_only', run_id=run, generation=gen,
                registration_sha256=binding, stable_sha256=stable, records=len(events), max_gap_s=gap,
                objects=len(names), residues=residues, rechecks=len(residues)-1,
                recheck_observations=sum(len(s['rows']) for s in scans[1:]), direct_child_reaped=True,
                release_confirmed=False, frozen=False, recommend_release=False)


def review(data, *, evidence_sha256, registration_sha256):
    """Select exactly one claim in the sealed JSONL by its independently pinned registration."""
    require(sha256(data).hexdigest() == evidence_sha256 and data.endswith(b'\n'), 'evidence digest or framing')
    selected = None
    for line in data[:-1].split(b'\n'):
        trace = json.loads(line)
        require(type(trace) is dict and 'registration' in trace, 'missing registration')
        require(encode(trace) == line, 'noncanonical or duplicate JSON fields')
        if digest(trace['registration']) == registration_sha256:
            require(selected is None, 'duplicate registration')
            selected = trace
    require(selected is not None, 'missing pinned registration')
    return dict(_replay(selected, registration_sha256), evidence_sha256=evidence_sha256)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--evidence-sha256', required=True)
    parser.add_argument('--registration-sha256', required=True)
    args = parser.parse_args()
    try:
        require(Path(os.path.abspath(args.evidence)) == args.evidence.resolve() and args.evidence.is_file(), 'regular file required')
        result = review(args.evidence.read_bytes(), evidence_sha256=args.evidence_sha256,
                        registration_sha256=args.registration_sha256)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        print(f'rejected: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
