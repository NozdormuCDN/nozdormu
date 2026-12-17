"""Offline receiver for all 12 stages of a versioned vendor_bridge build."""
import json
import tomllib

from collect import count, fields, require
from runner import sha256, unique_object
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
