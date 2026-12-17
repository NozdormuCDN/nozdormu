"""D6.1: Host orchestrator for coordinator_v2.sh on VM 307 (or local test sandbox)."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import select
import shlex
import subprocess as sp
import time

from collect import count, require
import vm_round as vm

V2_STATE = '/var/lib/nozdormu-evolution-v2'
V1_STATE = '/var/lib/nozdormu-evolution'
MIN_LEASE_SECONDS = 120 * 3600  # 432,000 s (120 hours)
MIN_MAX_EVENTS = 500_000
MAX_HEARTBEAT_TTL_S = 10


def derive_capacity(
    *,
    plan_items: int = 54,
    steps_per_item: int = 3,
    step_seconds: int = 900,
    warmup_seconds: int = 60,
    overhead_seconds_per_item: int = 300,
    margin: int = 2,
    heartbeat_ttl_s: int = 10,
):
    """Derive max_lease_s (>= 120 h) and max_events (>= 500,000) from G5.2 54-item plan with >= 2x margin."""
    require(count(plan_items) > 0 and count(steps_per_item) > 0 and count(step_seconds) > 0)
    require(count(margin) >= 2 and 1 <= count(heartbeat_ttl_s) <= MAX_HEARTBEAT_TTL_S)
    planned_s = plan_items * (warmup_seconds + steps_per_item * step_seconds + overhead_seconds_per_item)
    lease_s = max(MIN_LEASE_SECONDS, planned_s * margin)
    # Heartbeat + business events + checkpoints with >= 2x safety margin
    estimated_events = (lease_s // heartbeat_ttl_s) * 2 + plan_items * steps_per_item * 20
    max_events = max(MIN_MAX_EVENTS, estimated_events)
    return dict(
        lease_s=lease_s,
        max_events=max_events,
        heartbeat_ttl_s=heartbeat_ttl_s,
        planned_s=planned_s,
        margin=margin,
    )


def verify_write_log_chain(log_path: Path):
    """Independently verify write_log_v2.jsonl hash chain from genesis to tail."""
    raw = log_path.read_bytes()
    require(raw.endswith(b'\n'))
    prev = '0' * 64
    rows = []
    migration_committed = False
    for idx, line in enumerate(raw.decode('utf-8').splitlines()):
        prefix, sep, tail = line.rpartition(',"entry_sha256":"')
        require(bool(sep) and tail.endswith('"}'))
        entry_sha = tail[:-2]
        require(re.fullmatch('[0-9a-f]{64}', entry_sha) is not None)
        require(hashlib.sha256(prefix.encode('utf-8')).hexdigest() == entry_sha)
        obj = json.loads(line)
        require(obj['seq'] == idx and obj['prev_sha256'] == prev and obj['entry_sha256'] == entry_sha)
        if obj.get('migration_committed'):
            migration_committed = True
        prev = entry_sha
        rows.append(obj)
    require(len(rows) > 0 and rows[0]['event'] == 'genesis')
    return dict(count=len(rows), head=prev, migration_committed=migration_committed, rows=rows)


def _read_line(stream, timeout=8.0):
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([stream], [], [], left)[0]:
            raise TimeoutError('coordinator_v2 acknowledgement timeout')
        ch = stream.read(1)
        if not ch:
            raise EOFError('coordinator_v2 closed stdout unexpectedly')
        if ch == b'\n':
            return buf.decode('ascii')
        buf.extend(ch)
        if len(buf) > 4096:
            raise ValueError('coordinator_v2 line too long')


@dataclass
class LocalTransport:
    script: Path
    env: dict | None = None

    def run(self, args, timeout=10):
        return sp.run(
            ['bash', str(self.script), *args],
            stdin=sp.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self.env,
        )

    def spawn(self, args):
        return sp.Popen(
            ['bash', str(self.script), *args],
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            stderr=sp.PIPE,
            bufsize=0,
            env=self.env,
        )


@dataclass
class SshTransport:
    ip: str
    script_path: str = f'{V2_STATE}/coordinator_v2.sh'

    def run(self, args, timeout=10):
        cmd = vm.SSH + [f'root@{self.ip}', shlex.join(['timeout', str(timeout), 'bash', self.script_path, *args])]
        return sp.run(cmd, stdin=sp.DEVNULL, capture_output=True, text=True, timeout=timeout + 3)

    def spawn(self, args):
        cmd = vm.SSH + [f'root@{self.ip}', shlex.join(['exec', 'bash', self.script_path, *args])]
        return sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0)


class CoordinatorV2Session:
    def __init__(self, proc, generation, phase, head, *, registration_sha256=None):
        self.proc = proc
        self.generation = int(generation)
        self.phase = phase
        self.head = head
        self.registration_sha256 = registration_sha256
        self.earliest_ns = time.monotonic_ns()
        self.last_ack_ns = self.earliest_ns

    def _send(self, command: str, expected_op: str, timeout: float = 8.0):
        line = f'{self.generation} {command}\n'.encode('ascii')
        self.proc.stdin.write(line)
        self.proc.stdin.flush()
        reply = _read_line(self.proc.stdout, timeout=timeout)
        self.last_ack_ns = time.monotonic_ns()
        parts = reply.split()
        require(len(parts) >= 3 and parts[0] == str(self.generation))
        require(parts[1] == expected_op)
        self.head = parts[-1]
        require(re.fullmatch('[0-9a-f]{64}', self.head) is not None)
        return parts

    def heartbeat(self):
        parts = self._send('tick', self.phase)
        return parts[-1]

    def baseline(self, digest_sha256: str):
        require(re.fullmatch('[0-9a-f]{64}', digest_sha256) is not None)
        self._send(f'baseline {digest_sha256} 0', 'held')
        return self.head

    def checkpoint(self, label: str, digest_sha256: str):
        require(re.fullmatch(r'[a-zA-Z0-9_.:-]{1,64}', label) is not None)
        require(re.fullmatch('[0-9a-f]{64}', digest_sha256) is not None)
        self._send(f'checkpoint {label} {digest_sha256}', 'checkpoint')
        return self.head

    def barrier(self, barrier_id: str, writers: list[str] | tuple[str, ...], digest_sha256: str):
        require(re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', barrier_id) is not None)
        writers_csv = ','.join(writers)
        require(re.fullmatch(r'[a-zA-Z0-9_,-]{1,128}', writers_csv) is not None)
        require(re.fullmatch('[0-9a-f]{64}', digest_sha256) is not None)
        self._send(f'barrier {barrier_id} {writers_csv} {digest_sha256}', 'barrier')
        return self.head

    def intent(self, write_seq: int, target: str, preimage_sha256: str):
        require(count(write_seq) >= 1)
        require(re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', target) is not None)
        require(re.fullmatch('[0-9a-f]{64}', preimage_sha256) is not None)
        parts = self._send(f'intent {write_seq} {target} {preimage_sha256}', 'intent')
        ticket = parts[2]
        require(re.fullmatch('[0-9a-f]{64}', ticket) is not None)
        return ticket, self.head

    def commit(self, write_seq: int, ticket: str, postimage_sha256: str):
        require(count(write_seq) >= 1)
        require(re.fullmatch('[0-9a-f]{64}', ticket) is not None)
        require(re.fullmatch('[0-9a-f]{64}', postimage_sha256) is not None)
        self._send(f'commit {write_seq} {ticket} {postimage_sha256}', 'commit')
        return self.head

    def migration_commit(self, a_prime_sha256: str, checks_digest: str):
        require(re.fullmatch('[0-9a-f]{64}', a_prime_sha256) is not None)
        require(re.fullmatch('[0-9a-f]{64}', checks_digest) is not None)
        self._send(f'migration_commit {a_prime_sha256} {checks_digest}', 'migration_committed')
        return self.head

    def recheck(self, digest_sha256: str):
        require(re.fullmatch('[0-9a-f]{64}', digest_sha256) is not None)
        parts = self._send(f'recheck {digest_sha256} 0', 'checked')
        self.phase = 'checked'
        return int(parts[2]), self.head

    def release(self, *, registration_sha256: str | None = None, timeout: float = 8.0):
        reg = registration_sha256 or self.registration_sha256
        parts = self._send(f'release {self.head}', 'released', timeout=timeout)
        self.phase = 'released'
        self.proc.stdin.close()
        wait_receipt = None
        if reg is not None:
            wait_receipt = vm.reap_direct_child(
                self.proc,
                registration_sha256=reg,
                earliest_ns=self.earliest_ns,
                ack_ns=self.last_ack_ns,
                timeout=timeout,
            )
        else:
            rc = self.proc.wait(timeout=timeout)
            require(rc == 0)
        return dict(generation=self.generation, head=parts[-1], wait_receipt=wait_receipt)

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=3)
            except sp.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream and not stream.closed:
                stream.close()


class CoordinatorV2Client:
    def __init__(self, transport):
        self.transport = transport

    def status(self):
        res = self.transport.run(['status'])
        lines = [l for l in res.stdout.splitlines() if l]
        require(bool(lines))
        kv = dict(item.split('=', 1) for item in lines[0].split())
        return dict(
            exit_code=res.returncode,
            generation=int(kv['gen']),
            run=kv['run'],
            phase=kv['phase'],
            heartbeat=int(kv['heartbeat']),
            lease_s=int(kv['lease_s']),
            max_events=int(kv['max_events']),
            event_count=int(kv['event_count']),
            migration_committed=(kv['migration_committed'] == '1'),
            v1_released=(kv['v1_released'] == '1'),
            head=kv['head'],
        )

    def init(self, v1_gen: int | None = None, v1_sha256: str | None = None):
        args = ['init']
        if v1_gen is not None:
            args.append(str(v1_gen))
        if v1_sha256 is not None:
            args.append(v1_sha256)
        res = self.transport.run(args)
        require(res.returncode == 0)
        return res.stdout.strip()

    def verify_chain(self):
        res = self.transport.run(['verify-chain'])
        require(res.returncode == 0 and res.stdout.startswith('chain_ok '))
        return res.stdout.strip()

    def claim(
        self,
        run_id: str,
        *,
        lease_s: int | None = None,
        max_events: int | None = None,
        heartbeat_ttl_s: int = 10,
        registration_sha256: str | None = None,
    ):
        cap = derive_capacity(heartbeat_ttl_s=heartbeat_ttl_s)
        lease = lease_s if lease_s is not None else cap['lease_s']
        events = max_events if max_events is not None else cap['max_events']
        proc = self.transport.spawn(['claim', run_id, str(lease), str(events), str(heartbeat_ttl_s)])
        try:
            greeting = _read_line(proc.stdout)
            gen, phase, _pid, head = greeting.split()
            require(phase == 'held' and re.fullmatch('[0-9a-f]{64}', head) is not None)
            return CoordinatorV2Session(proc, int(gen), phase, head, registration_sha256=registration_sha256)
        except Exception:
            proc.kill()
            proc.wait(timeout=3)
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s and not s.closed:
                    s.close()
            raise

    def recover(
        self,
        run_id: str,
        generation: int,
        *,
        heartbeat_ttl_s: int = 10,
        registration_sha256: str | None = None,
    ):
        proc = self.transport.spawn(['recover', run_id, str(generation), 'confirmed-stopped', str(heartbeat_ttl_s)])
        try:
            greeting = _read_line(proc.stdout)
            gen, phase, _pid, head = greeting.split()
            require(phase == 'recovering' and int(gen) == generation + 1 and re.fullmatch('[0-9a-f]{64}', head) is not None)
            return CoordinatorV2Session(proc, int(gen), phase, head, registration_sha256=registration_sha256)
        except Exception:
            proc.kill()
            proc.wait(timeout=3)
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s and not s.closed:
                    s.close()
            raise
