"""Convert externally reviewed, lock-pinned .crate bytes without running Cargo or package code."""
import gzip
import io
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import tomllib

from collect import digest
from release import build_pair as bp
from runner import encode, sha256

CHECKSUM = '.cargo-checksum.json'
MAX_ARCHIVE = 128 << 20
MAX_TAR = 512 << 20


def _regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f'not a single regular file: {path.name}')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, stamp):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not os.path.samestat(os.fstat(fd), path.lstat()) or _regular(path) != stamp:
            raise ValueError(f'input changed before read: {path.name}')
        data = stream.read(stamp[2] + 1)
        if len(data) != stamp[2] or _regular(path) != stamp:
            raise ValueError(f'input changed during read: {path.name}')
        return data


def _exact(root, names):
    bp._absolute(root)
    if {p.name for p in root.iterdir()} != set(names):
        raise ValueError(f'expected exactly {sorted(names)} in {root.name}')


def _locks(root):
    _exact(root, ('A', 'B'))
    locks = {}
    for side in ('A', 'B'):
        _exact(root / side, bp.REPOSITORIES)
        for repo in bp.REPOSITORIES:
            directory = root / side / repo
            bp._absolute(directory)
            path = directory / 'Cargo.lock'
            locks[path] = _regular(path)
    return locks


def _proposal(root, locks, provenance):
    sources = {'A': {}, 'B': {}}
    archives = {}
    for path, stamp in locks.items():
        side, repo, _ = path.relative_to(root).parts
        raw = _read(path, stamp)
        try:
            rows = tomllib.loads(raw.decode())['package']
            if not isinstance(rows, list) or not rows or not all(
                    isinstance(p, dict) and isinstance(p.get('name'), str) and isinstance(p.get('version'), str)
                    for p in rows):
                raise ValueError
            packages = bp._registry(rows)
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f'invalid lock, duplicate or unsupported source: {side}/{repo}') from exc
        sources[side][repo] = dict(lock_sha256=sha256(raw), external_packages=packages)
        for key, checksum in packages.items():
            if not re.fullmatch(r'[A-Za-z0-9_-]+@[0-9][0-9A-Za-z.+-]*', key):
                raise ValueError(f'invalid package identity in {side}/{repo}')
            row = dict(filename=key.replace('@', '-') + '.crate', source=bp.REGISTRY, checksum=checksum)
            if archives.setdefault(key, row) != row:
                raise ValueError(f'conflicting lock checksums: {key} in {side}/{repo}')
    if not archives or len({p['filename'] for p in archives.values()}) != len(archives):
        raise ValueError('empty or ambiguous archive set')
    if not isinstance(provenance, dict) or provenance.keys() != archives.keys():
        raise ValueError('provenance keys differ from full lock union')
    for key, row in archives.items():
        row['provenance_sha256'] = bp._pin(provenance[key])
    return dict(sources=sources, archives=archives)


def proposal(root, provenance):
    """Read the original twelve locks; provenance maps name@version to external receipt SHA-256."""
    locks = _locks(root)
    result = _proposal(root, locks, provenance)
    if _locks(root) != locks:
        raise ValueError('locks changed during review')
    return result


def _shipment(directories, required):
    files = {}
    seen = set()
    for directory in directories:
        bp._absolute(directory)
        info = directory.stat()
        identity = info.st_dev, info.st_ino
        if identity in seen:
            raise ValueError('duplicate shipment directory')
        seen.add(identity)
        for path in sorted(directory.iterdir()):
            if path.name not in required or path.name in files:
                raise ValueError(f'unexpected or duplicate archive: {path.name}')
            stamp = _regular(path)
            if stamp[2] > MAX_ARCHIVE:
                raise ValueError(f'archive too large: {path.name}')
            files[path.name] = path, stamp
    missing = sorted(required.keys() - files.keys())
    if missing:
        raise ValueError('missing archives: ' + ', '.join(missing))
    return files


def _unpack(directory, key, row, raw):
    top = row['filename'][:-6]
    package = directory / top
    package.mkdir()
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(MAX_TAR + 1)
    if len(data) > MAX_TAR:
        raise ValueError(f'tar too large: {key}')
    seen = set()
    checks = {}
    # Never delegate paths, ownership, permissions or link handling to tar extraction.
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        for member in archive:
            parts = member.name.split('/')
            if (parts[0] != top or any(p in ('', '.', '..') or '\\' in p for p in parts)
                    or member.name in seen or member.sparse is not None or member.size < 0
                    or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)):
                raise ValueError(f'unsafe or duplicate tar entry: {key}')
            seen.add(member.name)
            if member.isdir():
                if member.size:
                    raise ValueError(f'invalid tar directory: {key}')
                (directory / member.name).mkdir(parents=True, exist_ok=True)
                continue
            relative = '/'.join(parts[1:])
            if not relative or relative == CHECKSUM:
                raise ValueError(f'reserved tar entry: {key}')
            path = package / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open('xb') as dest:
                content = source.read()
                dest.write(content)
            path.chmod(0o755 if member.mode & 0o111 else 0o644)
            checks[relative] = sha256(content)
        if data[archive.offset:archive.offset + 1024] != bytes(1024) or any(data[archive.offset + 1024:]):
            raise ValueError(f'invalid tar ending: {key}')
    if 'Cargo.toml' not in checks:
        raise ValueError(f'missing manifest: {key}')
    meta = tomllib.loads((package / 'Cargo.toml').read_text('utf-8')).get('package', {})
    if not isinstance(meta, dict) or (meta.get('name'), meta.get('version')) != tuple(key.split('@')):
        raise ValueError(f'manifest identity mismatch: {key}')
    checksum = package / CHECKSUM
    checksum.write_bytes(encode(dict(package=row['checksum'], files=checks)).encode())
    checksum.chmod(0o644)


def generate(root, directories, output, *, provenance, approved_sha256):
    """Publish one new vendor directory after material review and builder verification."""
    directories = tuple(directories)
    bp._absolute(output.parent)
    if os.path.lexists(output):
        raise FileExistsError(output)
    if any(output.is_relative_to(p) for p in (root, *directories)):
        raise ValueError('output inside inputs')
    locks = _locks(root)
    plan = _proposal(root, locks, provenance)
    if digest(plan) != bp._pin(approved_sha256):
        raise ValueError('material approval mismatch: locks or provenance changed')
    required = {row['filename']: row['checksum'] for row in plan['archives'].values()}
    files = _shipment(directories, required)
    # Verify the entire shipment before decoding even the first package.
    mismatch = sorted(name for name, entry in files.items() if sha256(_read(*entry)) != required[name])
    if mismatch:
        raise ValueError('archive checksum mismatch: ' + ', '.join(mismatch))
    with tempfile.TemporaryDirectory(prefix='.vendor-incomplete-', dir=output.parent) as work:
        stage = Path(work) / 'packages'
        stage.mkdir()
        for key, row in sorted(plan['archives'].items()):
            raw = _read(*files[row['filename']])
            if sha256(raw) != row['checksum']:
                raise ValueError(f'archive changed: {key}')
            try:
                _unpack(stage, key, row, raw)
            except (gzip.BadGzipFile, EOFError, tarfile.TarError) as exc:
                raise ValueError(f'invalid archive: {key}') from exc
        vendor_sha256 = digest(bp._files(stage, vendor_source=True))
        bp._vendor(stage, vendor_sha256, plan['sources'])
        if _locks(root) != locks or _shipment(directories, required) != files:
            raise ValueError('inputs changed during conversion')
        if os.path.lexists(output):
            raise FileExistsError(output)
        stage.rename(output)
    return dict(materials_sha256=approved_sha256, vendor_sha256=vendor_sha256, packages=len(files))
