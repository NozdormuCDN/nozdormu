"""Offline receiver for all 12 stages of a versioned vendor_bridge build."""
import json
from pathlib import Path
import re
import tomllib

from collect import count, digest, fields, read, require
from runner import encode, sha256, unique_object
from release import build_pair as bp, raw_review as rr

# Same crate versions as ci_inventory.verify_allocator; not a metadata or CI replay.
_ALLOCATORS = {'mimalloc': '0.1.52', 'libmimalloc-sys': '0.1.49'}


def _package_ids(raw_lock, source, repo):
    require(sha256(raw_lock) == source['lock_sha256'])
    packages = tomllib.loads(raw_lock.decode('utf-8'))['package']
    external = bp._registry(packages)
    require(external == source['external_packages'])
    for name, version in _ALLOCATORS.items():
        require([p['version'] for p in packages if p['name'] == name] == [version])
        require(f'{name}@{version}' in external)
    ids = {}
    for binary, owner in bp.BINS.items():
        if repo == owner:
            version, = [p['version'] for p in packages if p['name'] == binary and 'source' not in p]
            ids[binary] = f'path+file://{bp.LOGICAL_ROOT}/src/{repo}/crates/{binary}#{version}'
    return ids


def review_capture_pair(capture, builds, pins, *, locks, trees, cargo_locks):
    """Use independent review_builds pins/locks/trees plus original Cargo.lock bytes by side/repo.

    Use only stable, private inputs. This returns sidecar pins, never a provenance or release verdict.
    """
    require(capture is not None and cargo_locks is not None)
    return rr.review_builds(builds, pins, locks=locks, trees=trees,
                            capture=capture, cargo_locks=cargo_locks)['capture']


def _review_bundle(capture, builds, inputs, result, cargo_locks):
    require(inputs['recipe']['vendor_sha256'] is not None)
    bp._absolute(capture)
    require(not capture.is_relative_to(builds) and not builds.is_relative_to(capture))
    slots = {f'{side}-{i}' for side in rr.SIDES for i in (1, 2)}
    require({p.name for p in builds.iterdir()} == {'inputs.json', 'result.json', *slots})
    require(all((builds / name).lstat().st_nlink == 1 for name in ('inputs.json', 'result.json')))
    require({p.name for p in capture.iterdir()} == slots)
    repos = set(bp.BINS.values())
    for slot in slots:
        side, index = slot.split('-')
        fields(result['runs'][side][int(index) - 1], 'root_sha256 target_sha256 features cargo sha256')
        bp._absolute(capture / slot)
        require({p.name for p in (capture / slot).iterdir()} == repos)
    fields(cargo_locks, 'A B')
    receipts = {}
    for side in rr.SIDES:
        require(cargo_locks[side].keys() == repos)
        for repo in sorted(repos):
            source = inputs['sources'][side][repo]
            ids = _package_ids(cargo_locks[side][repo], source, repo)
            active = None
            for i in (1, 2):
                slot = f'{side}-{i}'
                receipt, row, artifacts = rr._capture_stage(capture, inputs, result, slot, repo)
                for b in ids:
                    require(count(row['bins'][b]['bytes']) == (builds / slot / b).stat().st_size)
                for line in artifacts.splitlines():
                    event = json.loads(line, object_pairs_hook=unique_object)
                    package = event['package_id']
                    if event['executable'] is not None:
                        require(package == ids[event['target']['name']])
                    if package.startswith(bp.REGISTRY + '#'):
                        require(package.split('#')[1] in source['external_packages'])
                    else:
                        path = event['manifest_path'].removeprefix(bp.LOGICAL_ROOT + '/src/')
                        owner, manifest = path.split('/', 1)
                        require(manifest in inputs['sources'][side][owner]['manifests'])
                features = {p: row['units'][p]['features'] for p in _ALLOCATORS}
                require(active is None or active == features)
                active = features
                receipts.setdefault(slot, {})[repo] = receipt
    return receipts


def emit_capture_binding_manifest(capture, builds, *, output_path, g33_build_run_id,
                                  approved_inputs_sha256, pair_sha256,
                                  a_candidate=None, b_candidate=None):
    """Seal capture_binding_manifest.json linking pair_sha256 to all 12 sealed capture stages."""
    capture = Path(capture)
    builds = Path(builds)
    output_path = Path(output_path)
    bp._absolute(capture)
    bp._absolute(builds)
    bp._absolute(output_path.parent)
    require(output_path.name not in ('', '..'))
    require(not output_path.is_relative_to(capture) and not output_path.is_relative_to(builds))
    require(isinstance(g33_build_run_id, str) and re.fullmatch(r'run-[A-Za-z0-9-]+', g33_build_run_id))
    approved_pin = bp._pin(approved_inputs_sha256)
    pair_pin = bp._pin(pair_sha256)
    inputs = read(builds / 'inputs.json')
    result = read(builds / 'result.json')
    require(digest(inputs) == approved_pin and result.get('inputs_sha256') == approved_pin)
    require(result.get('byte_identical') is True)
    if a_candidate is not None or b_candidate is not None:
        require(a_candidate is not None and b_candidate is not None)
        a_obj = read(Path(a_candidate)) if isinstance(a_candidate, (str, Path)) else a_candidate
        b_obj = read(Path(b_candidate)) if isinstance(b_candidate, (str, Path)) else b_candidate
        require(digest([a_obj, b_obj]) == pair_pin)
    repos = sorted(set(bp.BINS.values()))
    stages = {}
    for side in rr.SIDES:
        for i in (1, 2):
            slot = f'{side}-{i}'
            for repo in repos:
                receipt, row, _ = rr._capture_stage(capture, inputs, result, slot, repo)
                stages[f'{slot}/{repo}'] = {
                    'slot': slot,
                    'side': side,
                    'repo': repo,
                    'capture_sha256': receipt['capture_sha256'],
                    'artifacts_sha256': row['artifacts_sha256'],
                    'stdout_sha256': row['stdout_sha256'],
                    'lock_sha256': row['lock_sha256'],
                    'target_sha256': row['target_sha256'],
                    'inputs_sha256': approved_pin,
                }
    require(len(stages) == 12)
    manifest = {
        'version': 1,
        'g33_build_run_id': g33_build_run_id,
        'approved_inputs_sha256': approved_pin,
        'pair_sha256': pair_pin,
        'stage_count': 12,
        'stages': stages,
    }
    text = encode(manifest)
    output_path.write_text(text, encoding='utf-8')
    return {
        'manifest': manifest,
        'capture_binding_sha256': sha256(text.encode('utf-8')),
        'path': str(output_path),
    }


def verify_capture_binding_manifest(manifest_path, *, pair_sha256, receipts=None):
    """Verify capture_binding_manifest.json structure, pins, and optional raw build receipts."""
    manifest_path = Path(manifest_path)
    require(manifest_path.is_file() and not manifest_path.is_symlink())
    raw_bytes = manifest_path.read_bytes()
    manifest = json.loads(raw_bytes.decode('utf-8'), object_pairs_hook=unique_object)
    fields(manifest, 'version g33_build_run_id approved_inputs_sha256 pair_sha256 stage_count stages')
    require(count(manifest['version']) == 1 and count(manifest['stage_count']) == 12)
    require(isinstance(manifest['g33_build_run_id'], str) and
            re.fullmatch(r'run-[A-Za-z0-9-]+', manifest['g33_build_run_id']))
    approved_pin = bp._pin(manifest['approved_inputs_sha256'])
    pair_pin = bp._pin(manifest['pair_sha256'])
    require(pair_pin == bp._pin(pair_sha256))
    repos = sorted(set(bp.BINS.values()))
    expected_keys = {f'{side}-{i}/{repo}' for side in rr.SIDES for i in (1, 2) for repo in repos}
    stages = manifest['stages']
    require(isinstance(stages, dict) and set(stages) == expected_keys and len(stages) == 12)
    for key, row in stages.items():
        slot, repo = key.split('/', 1)
        side, _ = slot.split('-', 1)
        fields(row, 'slot side repo capture_sha256 artifacts_sha256 stdout_sha256 lock_sha256 target_sha256 inputs_sha256')
        require(row['slot'] == slot and row['side'] == side and row['repo'] == repo)
        require(row['inputs_sha256'] == approved_pin)
        for field_name in ('capture_sha256', 'artifacts_sha256', 'stdout_sha256', 'lock_sha256', 'target_sha256'):
            bp._pin(row[field_name])
        if receipts is not None:
            rec = receipts[slot][repo]
            require(rec['capture_sha256'] == row['capture_sha256'] and rec['artifacts_sha256'] == row['artifacts_sha256'])
    return {
        'manifest': manifest,
        'capture_binding_sha256': sha256(raw_bytes),
        'stage_count': 12,
        'g33_build_run_id': manifest['g33_build_run_id'],
        'approved_inputs_sha256': approved_pin,
    }
