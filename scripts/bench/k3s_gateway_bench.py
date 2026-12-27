#!/usr/bin/env python3
"""Automated Traefik v3.8.1 vs Nozdormu v0.1.2 K3s Gateway API benchmark (S1-S8).

Strict fairness controls:
- Both gateways run on Gateway API v1 (`gateway.networking.k8s.io/v1`).
- Pinned to `k3s-agent-1` (VM 304), Guaranteed QoS (`requests == limits: 4 CPU / 2Gi`).
- Load generator pinned to `k3s-agent-2` (VM 305), backends pinned to `k3s-server-1`/`2`.
- Exclusive VIP `192.0.2.51` with `externalTrafficPolicy: Local` (only 1 gateway active at a time).
- Identical ECDSA P-256 TLS cert, access logs off for baseline (separate S1-log sub-test).
- Guaranteed restoration of production `gateway-system/nozdormu-gateway` in `finally`.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

PVE_HOST = "root@10.172.10.20"
VIP = "192.0.2.51"
NS = "bench-gw"
VM_CTRL = 301
VM_GW = 304
VM_LOADGEN = 305
LOCAL_OHA = "/tmp/bench-tools/oha"


def qm_exec(vmid: int, script: str, timeout: int = 180, check: bool = True) -> dict[str, Any]:
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    remote_cmd = f"qm guest exec {vmid} --timeout {timeout} -- bash -lc 'echo {b64} | base64 -d | bash'"
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", PVE_HOST, remote_cmd],
        capture_output=True,
        text=True,
        timeout=timeout + 30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh/qm failed (vm {vmid}, rc={proc.returncode}): {proc.stderr.strip()}")
    raw = proc.stdout.strip()
    if not raw or not raw.startswith("{"):
        raise RuntimeError(f"qm guest exec non-JSON (vm {vmid}): {raw[:400]} stderr={proc.stderr[:400]}")
    res = json.loads(raw)
    rc = res.get("exitcode", 0)
    if check and rc != 0:
        raise RuntimeError(
            f"remote script failed (vm {vmid}, rc={rc})\n"
            f"STDOUT: {res.get('out-data', '')[-1500:]}\n"
            f"STDERR: {res.get('err-data', '')[-1500:]}"
        )
    return res


def kubectl(script: str, timeout: int = 180, check: bool = True) -> str:
    full = "set -euo pipefail\nexport KUBECONFIG=/etc/rancher/k3s/k3s.yaml\n" + script
    res = qm_exec(VM_CTRL, full, timeout=timeout, check=check)
    return res.get("out-data", "")


def loadgen_exec(cmd: str, timeout: int = 180, check: bool = True) -> str:
    script = f"kubectl -n {NS} exec deploy/bench-loadgen -- bash -lc {shell_quote(cmd)}"
    return kubectl(script, timeout=timeout, check=check)


def shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def median_iqr(values: list[float]) -> dict[str, float]:
    if not values:
        return {"median": 0.0, "iqr": 0.0, "min": 0.0, "max": 0.0, "n": 0}
    sv = sorted(values)
    med = float(statistics.median(sv))
    if len(sv) >= 3:
        qs = statistics.quantiles(sv, n=4)
        iqr = float(qs[2] - qs[0])
    elif len(sv) == 2:
        iqr = float(sv[1] - sv[0])
    else:
        iqr = 0.0
    return {"median": round(med, 3), "iqr": round(iqr, 3), "min": round(sv[0], 3), "max": round(sv[-1], 3), "n": len(sv)}


def sample_gw_proc(gw_kind: str) -> dict[str, Any]:
    """Read cgroup CPU, VmRSS, RssAnon, and open_fds for the gateway process on k3s-agent-1 (VM 304)."""
    pattern = "traefik" if gw_kind == "traefik" else "nozdormu-edge"
    script = f"""
set -euo pipefail
pid=$(pgrep -xo '{pattern}' || pgrep -f '/usr/local/bin/{pattern}|^traefik ' | head -n1 || true)
if [ -z "$pid" ]; then
  echo '{{"error":"pid_not_found"}}'
  exit 0
fi
rss_kb=$(awk '/^VmRSS:/ {{print $2}}' /proc/$pid/status 2>/dev/null || echo 0)
anon_kb=$(awk '/^RssAnon:/ {{print $2}}' /proc/$pid/status 2>/dev/null || echo 0)
fds=$(ls -1 /proc/$pid/fd 2>/dev/null | wc -l || echo 0)
cg_rel=$(awk -F: '$1=="0" {{print $3}}' /proc/$pid/cgroup 2>/dev/null || echo "")
cg_dir="/sys/fs/cgroup${{cg_rel}}"
cpu_usec=0
nr_throttled=0
throttled_usec=0
if [ -f "$cg_dir/cpu.stat" ]; then
  cpu_usec=$(awk '$1=="usage_usec" {{print $2}}' "$cg_dir/cpu.stat" || echo 0)
  nr_throttled=$(awk '$1=="nr_throttled" {{print $2}}' "$cg_dir/cpu.stat" || echo 0)
  throttled_usec=$(awk '$1=="throttled_usec" {{print $2}}' "$cg_dir/cpu.stat" || echo 0)
fi
mem_bytes=0
if [ -f "$cg_dir/memory.current" ]; then
  mem_bytes=$(cat "$cg_dir/memory.current" 2>/dev/null || echo 0)
fi
printf '{{"pid":%s,"rss_kb":%s,"anon_kb":%s,"open_fds":%s,"cpu_usec":%s,"nr_throttled":%s,"throttled_usec":%s,"cg_mem_bytes":%s,"ts_ms":%s}}\\n' \
  "$pid" "$rss_kb" "$anon_kb" "$fds" "$cpu_usec" "$nr_throttled" "$throttled_usec" "$mem_bytes" "$(date +%s%3N)"
"""
    res = qm_exec(VM_GW, script, timeout=30, check=False)
    out = res.get("out-data", "").strip()
    try:
        return json.loads(out.splitlines()[-1])
    except Exception:
        return {"error": out[:200]}


def cpu_delta_cores(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    if "error" in before or "error" in after:
        return {"cpu_cores": None, "nr_throttled": None}
    dt_ms = max(1, after["ts_ms"] - before["ts_ms"])
    dusec = max(0, after["cpu_usec"] - before["cpu_usec"])
    return {
        "cpu_cores": round(dusec / (dt_ms * 1000.0), 3),
        "nr_throttled_delta": after["nr_throttled"] - before["nr_throttled"],
        "throttled_ms_delta": round((after["throttled_usec"] - before["throttled_usec"]) / 1000.0, 2),
        "rss_mib_after": round(after["rss_kb"] / 1024.0, 2),
        "anon_mib_after": round(after["anon_kb"] / 1024.0, 2),
        "open_fds_after": after["open_fds"],
        "cg_mem_mib_after": round(after["cg_mem_bytes"] / (1024.0 * 1024.0), 2),
    }


def parse_oha_json(raw: str) -> dict[str, Any]:
    obj = json.loads(raw)
    summary = obj.get("summary", {})
    lat = obj.get("latencyPercentiles", {})
    dist = obj.get("statusCodeDistribution", {})
    total = sum(dist.values()) if isinstance(dist, dict) else 0
    ok_2xx = sum(v for k, v in dist.items() if str(k).startswith("2")) if isinstance(dist, dict) else 0
    err_non2xx = total - ok_2xx
    success_rate = summary.get("successRate", 0.0)
    bps = float(summary.get("sizePerSec", summary.get("bytesPerSec", 0.0)))
    return {
        "rps": round(float(summary.get("requestsPerSec", 0.0)), 2),
        "bytes_per_sec": round(bps, 2),
        "gbps": round(bps * 8.0 / 1e9, 4),
        "total": total,
        "ok_2xx": ok_2xx,
        "non_2xx": err_non2xx,
        "success_rate": round(float(success_rate), 6),
        "p50_ms": round(float(lat.get("p50", 0.0)) * 1000.0, 3),
        "p90_ms": round(float(lat.get("p90", 0.0)) * 1000.0, 3),
        "p99_ms": round(float(lat.get("p99", 0.0)) * 1000.0, 3),
        "p999_ms": round(float(lat.get("p99.9", 0.0)) * 1000.0, 3),
        "avg_ms": round(float(summary.get("average", 0.0)) * 1000.0, 3),
        "status_dist": dist,
    }


def run_oha_in_cluster(
    gw_kind: str,
    url: str,
    host: str,
    c: int,
    dur_s: int,
    warmup_s: int = 5,
    extra_args: str = "",
    repeats: int = 3,
    rate: int | None = None,
) -> dict[str, Any]:
    if warmup_s > 0:
        wcmd = f"oha --no-tui -c {c} -z {warmup_s}s -H 'Host: {host}' {extra_args} '{url}' >/dev/null 2>&1 || true"
        loadgen_exec(wcmd, timeout=warmup_s + 30, check=False)

    rate_flag = f"-q {rate}" if rate else ""
    runs = []
    procs = []
    for i in range(repeats):
        b = sample_gw_proc(gw_kind) if gw_kind != "backend" else {}
        cmd = f"oha --no-tui --output-format json -c {c} -z {dur_s}s {rate_flag} -H 'Host: {host}' {extra_args} '{url}'"
        raw = loadgen_exec(cmd, timeout=dur_s + 60, check=False)
        a = sample_gw_proc(gw_kind) if gw_kind != "backend" else {}
        try:
            parsed = parse_oha_json(raw)
        except Exception as e:
            parsed = {"error": str(e), "raw_head": raw[:300]}
        runs.append(parsed)
        if gw_kind != "backend":
            procs.append(cpu_delta_cores(b, a))
        time.sleep(1)

    valid = [r for r in runs if "rps" in r and r.get("non_2xx", 1) == 0 and r.get("success_rate", 0) >= 0.999]
    src = valid if valid else [r for r in runs if "rps" in r]
    agg: dict[str, Any] = {
        "valid_runs": len(valid),
        "total_runs": repeats,
        "rps": median_iqr([r["rps"] for r in src]),
        "gbps": median_iqr([r["gbps"] for r in src]),
        "p50_ms": median_iqr([r["p50_ms"] for r in src]),
        "p99_ms": median_iqr([r["p99_ms"] for r in src]),
        "p999_ms": median_iqr([r["p999_ms"] for r in src]),
        "avg_ms": median_iqr([r["avg_ms"] for r in src]),
        "runs": runs,
    }
    if procs:
        agg["cpu_cores"] = median_iqr([p["cpu_cores"] for p in procs if p.get("cpu_cores") is not None])
        agg["rss_mib"] = median_iqr([p["rss_mib_after"] for p in procs if p.get("rss_mib_after") is not None])
        agg["anon_mib"] = median_iqr([p["anon_mib_after"] for p in procs if p.get("anon_mib_after") is not None])
        agg["open_fds"] = median_iqr([p["open_fds_after"] for p in procs if p.get("open_fds_after") is not None])
        agg["procs"] = procs
    return agg


def run_oha_external(url: str, host: str, c: int, dur_s: int, repeats: int = 3) -> dict[str, Any]:
    subprocess.run([LOCAL_OHA, "--no-tui", "-c", str(c), "-z", "3s", "-H", f"Host: {host}", url], capture_output=True)
    runs = []
    for _ in range(repeats):
        proc = subprocess.run(
            [LOCAL_OHA, "--no-tui", "--output-format", "json", "-c", str(c), "-z", f"{dur_s}s", "-H", f"Host: {host}", url],
            capture_output=True,
            text=True,
            timeout=dur_s + 30,
        )
        try:
            runs.append(parse_oha_json(proc.stdout))
        except Exception as e:
            runs.append({"error": str(e), "stderr": proc.stderr[:200]})
    src = [r for r in runs if "rps" in r]
    return {
        "rps": median_iqr([r["rps"] for r in src]),
        "p50_ms": median_iqr([r["p50_ms"] for r in src]),
        "p99_ms": median_iqr([r["p99_ms"] for r in src]),
        "p999_ms": median_iqr([r["p999_ms"] for r in src]),
        "runs": runs,
    }


def _dur_to_ms(val: str) -> float:
    val = val.strip()
    if val.endswith("us"):
        return float(val[:-2]) / 1000.0
    if val.endswith("ms"):
        return float(val[:-2])
    if val.endswith("s"):
        return float(val[:-1]) * 1000.0
    if val.endswith("m"):
        return float(val[:-1]) * 60000.0
    return float(val)


def parse_wrk2(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {"percentiles_ms": {}}
    m = re.search(r"Requests/sec:\s+([\d.]+)", raw)
    if m:
        out["rps"] = round(float(m.group(1)), 2)
    m = re.search(r"(\d+)\s+requests in\s+[\d.]+", raw)
    if m:
        out["total"] = int(m.group(1))
    m_err = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", raw)
    out["non_2xx"] = int(m_err.group(1)) if m_err else 0
    m_sock = re.search(r"Socket errors:\s+connect (\d+), read (\d+), write (\d+), timeout (\d+)", raw)
    out["socket_errors"] = sum(int(x) for x in m_sock.groups()) if m_sock else 0
    for pct in ("50.000%", "90.000%", "99.000%", "99.900%", "99.990%", "100.000%"):
        mp = re.search(rf"^\s*{re.escape(pct)}\s+([\d.]+(?:us|ms|s|m))", raw, re.MULTILINE)
        if mp:
            key = pct.rstrip("%")
            out["percentiles_ms"][key] = round(_dur_to_ms(mp.group(1)), 3)
    out["raw"] = raw
    return out


def run_wrk2(gw_kind: str, url: str, host: str, rate: int, c: int = 128, dur_s: int = 20, threads: int = 4, repeats: int = 3) -> dict[str, Any]:
    # warmup
    loadgen_exec(f"wrk2 -t{threads} -c{c} -d5s -R{rate} -H 'Host: {host}' '{url}' >/dev/null 2>&1 || true", timeout=30, check=False)
    runs = []
    procs = []
    for _ in range(repeats):
        b = sample_gw_proc(gw_kind)
        cmd = f"wrk2 -t{threads} -c{c} -d{dur_s}s -R{rate} --latency -H 'Host: {host}' '{url}'"
        raw = loadgen_exec(cmd, timeout=dur_s + 45, check=False)
        a = sample_gw_proc(gw_kind)
        runs.append(parse_wrk2(raw))
        procs.append(cpu_delta_cores(b, a))
        time.sleep(1)

    def pct_med(k: str) -> dict[str, float]:
        return median_iqr([r["percentiles_ms"][k] for r in runs if k in r.get("percentiles_ms", {})])

    return {
        "target_rate": rate,
        "rps": median_iqr([r["rps"] for r in runs if "rps" in r]),
        "non_2xx_total": sum(r.get("non_2xx", 0) for r in runs),
        "socket_errors_total": sum(r.get("socket_errors", 0) for r in runs),
        "p50_ms": pct_med("50.000"),
        "p90_ms": pct_med("90.000"),
        "p99_ms": pct_med("99.000"),
        "p999_ms": pct_med("99.900"),
        "p9999_ms": pct_med("99.990"),
        "max_ms": pct_med("100.000"),
        "cpu_cores": median_iqr([p["cpu_cores"] for p in procs if p.get("cpu_cores") is not None]),
        "runs": [{k: v for k, v in r.items() if k != "raw"} for r in runs],
    }


def parse_h2load(raw: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    mf = re.search(r"finished in [\d.]+(?:ms|s), ([\d.]+) req/s, ([\d.]+)([KMG]?B)/s", raw)
    if mf:
        out["rps"] = round(float(mf.group(1)), 2)
        num = float(mf.group(2))
        unit = mf.group(3)
        mult = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3}.get(unit, 1)
        out["mbps"] = round(num * mult * 8.0 / 1e6, 2)
    mr = re.search(r"requests:\s+(\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, (\d+) failed", raw)
    if mr:
        out["total"] = int(mr.group(1))
        out["succeeded"] = int(mr.group(4))
        out["failed"] = int(mr.group(5))
    ms = re.search(r"status codes:\s+(\d+) 2xx", raw)
    if ms:
        out["ok_2xx"] = int(ms.group(1))
    mt = re.search(r"time for request:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+([\d.]+%)", raw)
    if mt:
        out["min_ms"] = round(_dur_to_ms(mt.group(1)), 3)
        out["max_ms"] = round(_dur_to_ms(mt.group(2)), 3)
        out["mean_ms"] = round(_dur_to_ms(mt.group(3)), 3)
    return out


def run_h2load(gw_kind: str, url: str, host: str, c: int = 64, m: int = 16, dur_s: int = 15, warmup_s: int = 5, repeats: int = 3) -> dict[str, Any]:
    runs = []
    procs = []
    for _ in range(repeats):
        b = sample_gw_proc(gw_kind)
        cmd = f"h2load -D {dur_s} --warm-up-time={warmup_s} -c {c} -m {m} -t 4 -H 'Host: {host}' '{url}'"
        raw = loadgen_exec(cmd, timeout=dur_s + warmup_s + 45, check=False)
        a = sample_gw_proc(gw_kind)
        runs.append(parse_h2load(raw))
        procs.append(cpu_delta_cores(b, a))
        time.sleep(1)
    src = [r for r in runs if "rps" in r]
    return {
        "rps": median_iqr([r["rps"] for r in src]),
        "mbps": median_iqr([r["mbps"] for r in src if "mbps" in r]),
        "mean_ms": median_iqr([r["mean_ms"] for r in src if "mean_ms" in r]),
        "max_ms": median_iqr([r["max_ms"] for r in src if "max_ms" in r]),
        "failed_total": sum(r.get("failed", 0) for r in runs),
        "cpu_cores": median_iqr([p["cpu_cores"] for p in procs if p.get("cpu_cores") is not None]),
        "runs": runs,
    }


def setup_base_resources() -> None:
    log("Setting up bench-gw namespace, backends, loadgen, TLS secret, and GatewayClasses...")
    script = f"""
kubectl create namespace {NS} --dry-run=client -o yaml | kubectl apply -f -

TMPDIR=$(mktemp -d)
trap "rm -rf $TMPDIR" EXIT
cat > "$TMPDIR/openssl.cnf" <<CFG
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = bench.local
[v3_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.bench.local,DNS:bench.local,IP:{VIP}
CFG
openssl ecparam -name prime256v1 -genkey -noout -out "$TMPDIR/tls.key"
openssl req -new -x509 -sha256 -days 365 -key "$TMPDIR/tls.key" -out "$TMPDIR/tls.crt" -config "$TMPDIR/openssl.cnf"
kubectl -n {NS} create secret tls bench-tls --cert="$TMPDIR/tls.crt" --key="$TMPDIR/tls.key" --dry-run=client -o yaml | kubectl apply -f -

cat <<'YAML' | kubectl apply -f -
apiVersion: v1
kind: ConfigMap
metadata:
  name: nginx-bench-conf
  namespace: {NS}
data:
  nginx.conf: |
    worker_processes 2;
    worker_rlimit_nofile 65535;
    pid /tmp/nginx.pid;
    error_log /dev/stderr warn;
    events {{
      worker_connections 8192;
      multi_accept on;
    }}
    http {{
      access_log off;
      sendfile on;
      tcp_nopush on;
      tcp_nodelay on;
      keepalive_timeout 65;
      keepalive_requests 100000;
      open_file_cache max=1000 inactive=60s;
      client_body_temp_path /tmp/client_temp;
      proxy_temp_path /tmp/proxy_temp;
      fastcgi_temp_path /tmp/fastcgi_temp;
      uwsgi_temp_path /tmp/uwsgi_temp;
      scgi_temp_path /tmp/scgi_temp;
      server {{
        listen 8080 backlog=4096 reuseport;
        root /www;
        default_type application/octet-stream;
        add_header Cache-Control "no-store";
        location = /1b {{ return 200 "a"; }}
        location = /1k {{ try_files /1k.bin =404; }}
        location = /64k {{ try_files /64k.bin =404; }}
        location = /1m {{ try_files /1m.bin =404; }}
        location = /healthz {{ return 200 "ok"; }}
      }}
    }}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-backend
  namespace: {NS}
spec:
  replicas: 2
  selector:
    matchLabels:
      app: nginx-backend
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
  template:
    metadata:
      labels:
        app: nginx-backend
    spec:
      affinity:
        nodeAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            nodeSelectorTerms:
              - matchExpressions:
                  - key: kubernetes.io/hostname
                    operator: In
                    values: [k3s-server-1, k3s-server-2]
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
            - weight: 100
              podAffinityTerm:
                labelSelector:
                  matchLabels:
                    app: nginx-backend
                topologyKey: kubernetes.io/hostname
      initContainers:
        - name: gen-payloads
          image: docker.io/library/nginx:1.29-alpine
          imagePullPolicy: IfNotPresent
          command: ["sh", "-c", "dd if=/dev/zero of=/www/1k.bin bs=1024 count=1 2>/dev/null; dd if=/dev/zero of=/www/64k.bin bs=1024 count=64 2>/dev/null; dd if=/dev/zero of=/www/1m.bin bs=1024 count=1024 2>/dev/null"]
          volumeMounts:
            - name: www
              mountPath: /www
      containers:
        - name: nginx
          image: docker.io/library/nginx:1.29-alpine
          imagePullPolicy: IfNotPresent
          command: ["nginx", "-g", "daemon off;", "-c", "/etc/nginx-bench/nginx.conf"]
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
            initialDelaySeconds: 1
            periodSeconds: 2
          lifecycle:
            preStop:
              exec:
                command: ["sh", "-c", "sleep 2"]
          volumeMounts:
            - name: www
              mountPath: /www
            - name: conf
              mountPath: /etc/nginx-bench
      volumes:
        - name: www
          emptyDir:
            medium: Memory
        - name: conf
          configMap:
            name: nginx-bench-conf
---
apiVersion: v1
kind: Service
metadata:
  name: nginx-backend
  namespace: {NS}
spec:
  selector:
    app: nginx-backend
  ports:
    - name: http
      port: 80
      targetPort: 8080
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: delay-server-py
  namespace: {NS}
data:
  server.py: |
    import asyncio, os, socket, multiprocessing
    BODY = b"x" * 64
    RESP = (
        b"HTTP/1.1 200 OK\\r\\n"
        b"Content-Type: text/plain\\r\\n"
        b"Cache-Control: public, max-age=60\\r\\n"
        b"Content-Length: 64\\r\\n"
        b"Connection: keep-alive\\r\\n\\r\\n"
        + BODY
    )
    async def handle(reader, writer):
        try:
            while True:
                data = await reader.readuntil(b"\\r\\n\\r\\n")
                if not data:
                    break
                await asyncio.sleep(0.010)
                writer.write(RESP)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
    async def serve_one():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("0.0.0.0", 8081))
        sock.listen(4096)
        sock.setblocking(False)
        server = await asyncio.start_server(handle, sock=sock)
        async with server:
            await server.serve_forever()
    def worker():
        asyncio.run(serve_one())
    if __name__ == "__main__":
        procs = [multiprocessing.Process(target=worker) for _ in range(2)]
        for p in procs: p.start()
        for p in procs: p.join()
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: delay-backend
  namespace: {NS}
spec:
  replicas: 2
  selector:
    matchLabels:
      app: delay-backend
  template:
    metadata:
      labels:
        app: delay-backend
    spec:
      affinity:
        nodeAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            nodeSelectorTerms:
              - matchExpressions:
                  - key: kubernetes.io/hostname
                    operator: In
                    values: [k3s-server-1, k3s-server-2]
      containers:
        - name: delay
          image: bench-loadgen:trixie
          imagePullPolicy: IfNotPresent
          command: ["python3", "/app/server.py"]
          ports:
            - containerPort: 8081
          volumeMounts:
            - name: app
              mountPath: /app
      volumes:
        - name: app
          configMap:
            name: delay-server-py
---
apiVersion: v1
kind: Service
metadata:
  name: delay-backend
  namespace: {NS}
spec:
  selector:
    app: delay-backend
  ports:
    - name: http
      port: 80
      targetPort: 8081
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-loadgen
  namespace: {NS}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: bench-loadgen
  template:
    metadata:
      labels:
        app: bench-loadgen
    spec:
      nodeSelector:
        kubernetes.io/hostname: k3s-agent-2
      containers:
        - name: loadgen
          image: bench-loadgen:trixie
          imagePullPolicy: IfNotPresent
          command: ["sleep", "infinity"]
          resources:
            requests:
              cpu: "6"
              memory: "4Gi"
            limits:
              cpu: "6"
              memory: "4Gi"
---
apiVersion: v1
kind: Service
metadata:
  name: bench-gateway
  namespace: {NS}
  labels:
    bench.nozdormu.io/vip: "true"
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  selector:
    app: bench-none
  ports:
    - name: http
      port: 80
      targetPort: 80
    - name: https
      port: 443
      targetPort: 443
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: bench-traefik
  namespace: {NS}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: bench-traefik
rules:
  - apiGroups: [""]
    resources: [services, endpoints, secrets, configmaps, namespaces]
    verbs: [get, list, watch]
  - apiGroups: [discovery.k8s.io]
    resources: [endpointslices]
    verbs: [get, list, watch]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gatewayclasses, gateways, listenersets, httproutes, grpcroutes, referencegrants, tcproutes, tlsroutes, udproutes, backendtlspolicies]
    verbs: [get, list, watch]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gatewayclasses/status, gateways/status, listenersets/status, httproutes/status, grpcroutes/status, tcproutes/status, tlsroutes/status, udproutes/status, backendtlspolicies/status]
    verbs: [update, patch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bench-traefik
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: bench-traefik
subjects:
  - kind: ServiceAccount
    name: bench-traefik
    namespace: {NS}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: bench-nozdormu
  namespace: {NS}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: bench-nozdormu
rules:
  - apiGroups: [""]
    resources: [services, secrets, configmaps]
    verbs: [get, list, watch]
  - apiGroups: [""]
    resources: [secrets]
    verbs: [create, update, patch]
  - apiGroups: [discovery.k8s.io]
    resources: [endpointslices]
    verbs: [get, list, watch]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gatewayclasses, gateways, httproutes, grpcroutes, tcproutes, tlsroutes, udproutes, referencegrants, backendtlspolicies]
    verbs: [get, list, watch]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [gatewayclasses/status, gateways/status, httproutes/status, grpcroutes/status, tcproutes/status, tlsroutes/status, udproutes/status]
    verbs: [update, patch]
  - apiGroups: [coordination.k8s.io]
    resources: [leases]
    verbs: [get, list, watch, create, update]
  - apiGroups: [gateway.nozdormu.io]
    resources: [nozdormuwafpolicies, nozdormucachepolicies, nozdormushieldpolicies, nozdormutrafficpolicies]
    verbs: [get, list, watch]
  - apiGroups: [gateway.nozdormu.io]
    resources: [nozdormuwafpolicies/status, nozdormucachepolicies/status, nozdormushieldpolicies/status, nozdormutrafficpolicies/status]
    verbs: [update, patch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bench-nozdormu
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: bench-nozdormu
subjects:
  - kind: ServiceAccount
    name: bench-nozdormu
    namespace: {NS}
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: bench-traefik
spec:
  controllerName: traefik.io/gateway-controller
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: bench-nozdormu
spec:
  controllerName: gateway.nozdormu.io/bench-controller
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: bench-traefik
  namespace: {NS}
spec:
  gatewayClassName: bench-traefik
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      allowedRoutes:
        namespaces:
          from: Same
    - name: https
      port: 443
      protocol: HTTPS
      tls:
        mode: Terminate
        certificateRefs:
          - name: bench-tls
      allowedRoutes:
        namespaces:
          from: Same
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: bench-nozdormu
  namespace: {NS}
spec:
  gatewayClassName: bench-nozdormu
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      allowedRoutes:
        namespaces:
          from: Same
    - name: https
      port: 443
      protocol: HTTPS
      tls:
        mode: Terminate
        certificateRefs:
          - name: bench-tls
      allowedRoutes:
        namespaces:
          from: Same
YAML

kubectl -n {NS} rollout status deploy/nginx-backend --timeout=90s
kubectl -n {NS} rollout status deploy/delay-backend --timeout=90s
kubectl -n {NS} rollout status deploy/bench-loadgen --timeout=90s
"""
    kubectl(script, timeout=180)


def deploy_gateway_configs(access_log: bool = False) -> None:
    al_toml = "true" if access_log else "false"
    traefik_al = "--accesslog=true" if access_log else "--accesslog=false"
    traefik_al_fmt = '\n            - "--accesslog.format=json"' if access_log else ""
    script = f"""
cat <<'YAML' | kubectl apply -f -
apiVersion: v1
kind: ConfigMap
metadata:
  name: bench-nozdormu-cfg
  namespace: {NS}
data:
  edge.toml: |
    mode = "kubernetes"
    log_level = "warn"
    workers = 4
    reuse_port = true
    listeners_per_addr = 4

    [admin]
    listen_addr = "0.0.0.0:9100"

    [features]
    waf = "on-demand"
    cache_l1 = "on-demand"
    cache_l2_nvme = "on-demand"
    origin_shield = "on-demand"
    auto_tls = "off"

    [access_log]
    enabled = {al_toml}
    sink = "stdout"
    format = "json"

    [kubernetes]
    controller_name = "gateway.nozdormu.io/bench-controller"
    lease_namespace = "{NS}"
    lease_name = "bench-nozdormu-leader"
    enable_status_updates = true
    gateway_addresses = ["{VIP}"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-traefik
  namespace: {NS}
spec:
  replicas: 0
  selector:
    matchLabels:
      app: bench-traefik
  template:
    metadata:
      labels:
        app: bench-traefik
    spec:
      serviceAccountName: bench-traefik
      nodeSelector:
        kubernetes.io/hostname: k3s-agent-1
      containers:
        - name: traefik
          image: docker.io/rancher/mirrored-library-traefik:3.8.1
          imagePullPolicy: IfNotPresent
          env:
            - name: GOMAXPROCS
              value: "4"
          args:
            - "--entrypoints.http.address=:80"
            - "--entrypoints.https.address=:443"
            - "--entrypoints.traefik.address=:9100"
            - "--ping=true"
            - "--ping.entrypoint=traefik"
            - "--metrics.prometheus=true"
            - "--metrics.prometheus.entrypoint=traefik"
            - "--providers.kubernetesgateway=true"
            - "--providers.kubernetesgateway.gatewayclass=bench-traefik"
            - "--providers.kubernetesgateway.statusaddress.ip={VIP}"
            - "--providers.kubernetesgateway.qps=200"
            - "--providers.kubernetesgateway.burst=400"
            - "{traefik_al}"{traefik_al_fmt}
            - "--log.level=WARN"
          ports:
            - name: http
              containerPort: 80
            - name: https
              containerPort: 443
            - name: admin
              containerPort: 9100
          securityContext:
            runAsUser: 0
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
              add: [NET_BIND_SERVICE]
          readinessProbe:
            httpGet:
              path: /ping
              port: admin
            initialDelaySeconds: 1
            periodSeconds: 2
          resources:
            requests:
              cpu: "4"
              memory: "2Gi"
            limits:
              cpu: "4"
              memory: "2Gi"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: bench-nozdormu
  namespace: {NS}
spec:
  replicas: 0
  selector:
    matchLabels:
      app: bench-nozdormu
  template:
    metadata:
      annotations:
        bench/access-log: "{al_toml}"
      labels:
        app: bench-nozdormu
    spec:
      serviceAccountName: bench-nozdormu
      nodeSelector:
        kubernetes.io/hostname: k3s-agent-1
      containers:
        - name: nozdormu-edge
          image: ghcr.io/nozdormucdn/nozdormu-edge:0.1.2
          imagePullPolicy: IfNotPresent
          args:
            - "--config"
            - "/etc/nozdormu/edge.toml"
            - "--mode"
            - "kubernetes"
            - "--pod-name=$(POD_NAME)"
            - "--pod-ip=$(POD_IP)"
          env:
            - name: POD_NAME
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
          ports:
            - name: http
              containerPort: 80
            - name: https
              containerPort: 443
            - name: admin
              containerPort: 9100
          securityContext:
            runAsUser: 0
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
              add: [NET_BIND_SERVICE]
          volumeMounts:
            - name: cfg
              mountPath: /etc/nozdormu
              readOnly: true
            - name: tmp
              mountPath: /tmp
          readinessProbe:
            httpGet:
              path: /readyz
              port: admin
            initialDelaySeconds: 1
            periodSeconds: 2
          resources:
            requests:
              cpu: "4"
              memory: "2Gi"
            limits:
              cpu: "4"
              memory: "2Gi"
      volumes:
        - name: cfg
          configMap:
            name: bench-nozdormu-cfg
        - name: tmp
          emptyDir: {{}}
YAML
"""
    kubectl(script, timeout=60)


def apply_base_route(gw_kind: str) -> None:
    gw_name = f"bench-{gw_kind}"
    script = f"""
kubectl -n {NS} delete httproute -l bench=scale --ignore-not-found >/dev/null 2>&1 || true
cat <<YAML | kubectl apply -f -
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: bench-app
  namespace: {NS}
spec:
  parentRefs:
    - name: {gw_name}
  hostnames:
    - "app.bench.local"
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /delay
      backendRefs:
        - name: delay-backend
          port: 80
    - matches:
        - path:
            type: PathPrefix
            value: /
      backendRefs:
        - name: nginx-backend
          port: 80
YAML
"""
    kubectl(script, timeout=60)


def takeover_vip_for_bench() -> None:
    log(f"Temporarily handing VIP {VIP} from gateway-system -> {NS}/bench-gateway...")
    script = f"""
kubectl -n gateway-system scale deploy/nozdormu-gateway --replicas=0
kubectl -n gateway-system patch svc nozdormu-gateway --type merge -p '{{"spec":{{"type":"ClusterIP"}}}}'
kubectl patch ciliumloadbalancerippool nozdormu-gateway-pool --type json -p '[{{"op":"replace","path":"/spec/serviceSelector/matchLabels","value":{{"bench.nozdormu.io/vip":"true"}}}}]'
for i in $(seq 1 30); do
  ip=$(kubectl -n {NS} get svc bench-gateway -o jsonpath='{{.status.loadBalancer.ingress[0].ip}}' 2>/dev/null || true)
  if [ "$ip" = "{VIP}" ]; then
    echo "VIP_OK=$ip"
    exit 0
  fi
  sleep 1
done
echo "TIMEOUT waiting for VIP {VIP} on {NS}/bench-gateway" >&2
exit 1
"""
    kubectl(script, timeout=90)


def restore_production() -> None:
    log(f"Restoring production gateway-system/nozdormu-gateway and VIP {VIP}...")
    script = f"""
kubectl delete namespace {NS} --ignore-not-found --wait=true --timeout=120s || true
kubectl delete gatewayclass bench-traefik bench-nozdormu --ignore-not-found || true
kubectl delete clusterrole bench-traefik bench-nozdormu --ignore-not-found || true
kubectl delete clusterrolebinding bench-traefik bench-nozdormu --ignore-not-found || true
kubectl patch ciliumloadbalancerippool nozdormu-gateway-pool --type json -p '[{{"op":"replace","path":"/spec/serviceSelector/matchLabels","value":{{"io.kubernetes.service.namespace":"gateway-system"}}}}]'
kubectl -n gateway-system patch svc nozdormu-gateway --type merge -p '{{"spec":{{"type":"LoadBalancer"}}}}'
kubectl -n gateway-system scale deploy/nozdormu-gateway --replicas=2
kubectl -n gateway-system rollout status deploy/nozdormu-gateway --timeout=90s
for i in $(seq 1 30); do
  ip=$(kubectl -n gateway-system get svc nozdormu-gateway -o jsonpath='{{.status.loadBalancer.ingress[0].ip}}' 2>/dev/null || true)
  if [ "$ip" = "{VIP}" ]; then
    echo "PROD_VIP_RESTORED=$ip"
    break
  fi
  sleep 1
done
kubectl -n gateway-system get pods,svc,lease,gateway -o wide
kubectl -n dmit-ad get pods
"""
    out = kubectl(script, timeout=240, check=False)
    log("Restoration output:\n" + out.strip())


def activate_gateway(gw_kind: str) -> None:
    other = "nozdormu" if gw_kind == "traefik" else "traefik"
    log(f"Activating {gw_kind} (scaling {other} -> 0, switching VIP selector)...")
    script = f"""
kubectl -n {NS} scale deploy/bench-{other} --replicas=0
kubectl -n {NS} scale deploy/bench-{gw_kind} --replicas=1
kubectl -n {NS} patch svc bench-gateway --type merge -p '{{"spec":{{"selector":{{"app":"bench-{gw_kind}"}}}}}}'
kubectl -n {NS} rollout status deploy/bench-{gw_kind} --timeout=90s
"""
    kubectl(script, timeout=120)
    apply_base_route(gw_kind)
    # Wait for first 200 OK over HTTP and HTTPS VIP
    try:
        loadgen_exec(
            f"for i in $(seq 1 60); do "
            f"h=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 2 -H 'Host: app.bench.local' http://{VIP}/1b || echo 000); "
            f"s=$(curl -sk -o /dev/null -w '%{{http_code}}' --max-time 2 -H 'Host: app.bench.local' https://{VIP}/1b || echo 000); "
            f"if [ \"$h\" = 200 ] && [ \"$s\" = 200 ]; then echo OK; exit 0; fi; sleep 0.5; done; echo FAIL h=$h s=$s >&2; exit 1",
            timeout=60,
        )
    except Exception:
        diag = kubectl(
            f"kubectl -n {NS} get gateway,httproute,svc -o wide; kubectl -n {NS} logs deploy/bench-{gw_kind} --tail=30",
            timeout=30,
            check=False,
        )
        log(f"DIAG for {gw_kind}:\n{diag}")
        raise
    log(f"{gw_kind} is live on http://{VIP} and https://{VIP}")


def measure_s5_routes(gw_kind: str) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for count in (10, 500, 2000):
        log(f"[{gw_kind}] S5: applying {count} HTTPRoutes...")
        gw_name = f"bench-{gw_kind}"
        # Generate routes directly on VM 301 via clean flow-free block YAML
        gen_script = f"""
kubectl -n {NS} delete httproute -l bench=scale --ignore-not-found >/dev/null 2>&1 || true
TMP=$(mktemp)
trap "rm -f $TMP" EXIT
for i in $(seq 1 {count}); do
  mod=$((i % 4))
  if [ "$mod" -eq 0 ]; then
    MATCH_BLOCK=$(printf '        - path:\n            type: PathPrefix\n            value: /p%s' "$i")
  elif [ "$mod" -eq 1 ]; then
    MATCH_BLOCK=$(printf '        - path:\n            type: Exact\n            value: /1k')
  elif [ "$mod" -eq 2 ]; then
    MATCH_BLOCK=$(printf '        - path:\n            type: PathPrefix\n            value: /\n          headers:\n            - name: x-route-id\n              value: "r%s"' "$i")
  else
    MATCH_BLOCK=$(printf '        - path:\n            type: PathPrefix\n            value: /1b')
  fi
  cat >> "$TMP" <<YAML
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: scale-$i
  namespace: {NS}
  labels:
    bench: scale
spec:
  parentRefs:
    - name: {gw_name}
  hostnames:
    - "r-$i.bench.local"
  rules:
    - matches:
$MATCH_BLOCK
      backendRefs:
        - name: nginx-backend
          port: 80
YAML
done
t0=$(date +%s%3N)
kubectl apply -f "$TMP" >/dev/null
t_applied=$(date +%s%3N)
echo "APPLY_MS=$((t_applied - t0))"
echo "T0_MS=$t0"
"""
        apply_out = kubectl(gen_script, timeout=180)
        m_apply = re.search(r"APPLY_MS=(\d+)", apply_out)
        apply_ms = int(m_apply.group(1)) if m_apply else 0

        # Wait until last route (r-<count>.bench.local/1b) returns 200
        # For mod==0 (/p<count>), target /1b returns 404 from nginx unless we hit /1k on mod==1; pick last Exact route
        probe_idx = count if (count % 4) in (1, 3) else count - (count % 4) + 1
        probe_path = "/1k" if (probe_idx % 4) == 1 else "/1b"
        probe_host = f"r-{probe_idx}.bench.local"
        conv_out = loadgen_exec(
            f"t0=$(date +%s%3N); "
            f"for i in $(seq 1 240); do "
            f"code=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 2 -H 'Host: {probe_host}' http://{VIP}{probe_path} || echo 000); "
            f"if [ \"$code\" = 200 ]; then t1=$(date +%s%3N); echo CONV_MS=$((t1 - t0)); exit 0; fi; sleep 0.25; done; echo CONV_MS=-1",
            timeout=90,
            check=False,
        )
        m_conv = re.search(r"CONV_MS=(-?\d+)", conv_out)
        conv_ms = int(m_conv.group(1)) if m_conv else -1
        proc_snap = sample_gw_proc(gw_kind)
        hot_res = run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", c=128, dur_s=10, warmup_s=3, repeats=2)
        results[str(count)] = {
            "apply_ms": apply_ms,
            "convergence_ms_after_apply": conv_ms,
            "total_sync_ms": apply_ms + max(0, conv_ms),
            "rss_mib": round(proc_snap.get("rss_kb", 0) / 1024.0, 2),
            "anon_mib": round(proc_snap.get("anon_kb", 0) / 1024.0, 2),
            "hot_1k_c128": hot_res,
        }
    kubectl(f"kubectl -n {NS} delete httproute -l bench=scale --ignore-not-found >/dev/null 2>&1 || true", timeout=120)
    time.sleep(2)
    return results


def measure_s6_churn(gw_kind: str) -> dict[str, Any]:
    log(f"[{gw_kind}] S6: 5,000 QPS churn (scale 2->4, rollout restart, scale 4->2)...")
    # Start oha in background inside loadgen pod, drive churn from VM 301
    start_out = loadgen_exec(
        f"rm -f /tmp/s6.json && nohup oha --no-tui --output-format json -q 5000 -c 64 -z 35s -H 'Host: app.bench.local' http://{VIP}/1k > /tmp/s6.json 2>&1 & echo $!",
        timeout=30,
    )
    time.sleep(5)
    kubectl(f"kubectl -n {NS} scale deploy/nginx-backend --replicas=4 && kubectl -n {NS} rollout status deploy/nginx-backend --timeout=60s", timeout=90)
    time.sleep(3)
    kubectl(f"kubectl -n {NS} rollout restart deploy/nginx-backend && kubectl -n {NS} rollout status deploy/nginx-backend --timeout=60s", timeout=90)
    time.sleep(3)
    kubectl(f"kubectl -n {NS} scale deploy/nginx-backend --replicas=2", timeout=30)
    # Wait for oha to finish
    raw = loadgen_exec(
        "for i in $(seq 1 60); do if ! pgrep -x oha >/dev/null; then break; fi; sleep 1; done; cat /tmp/s6.json",
        timeout=90,
        check=False,
    )
    try:
        parsed = parse_oha_json(raw)
    except Exception as e:
        parsed = {"error": str(e), "raw_head": raw[:300]}
    return parsed


def measure_s7_cold_start(gw_kind: str, repeats: int = 3) -> dict[str, Any]:
    log(f"[{gw_kind}] S7: measuring idle footprint and cold-start latency...")
    time.sleep(10)
    idle = sample_gw_proc(gw_kind)
    cold_times_ms = []
    for _ in range(repeats):
        t0_out = kubectl(f"t0=$(date +%s%3N); kubectl -n {NS} delete pod -l app=bench-{gw_kind} --wait=false >/dev/null; echo $t0", timeout=30)
        t0 = int(t0_out.strip().splitlines()[-1])
        ready_out = loadgen_exec(
            f"for i in $(seq 1 120); do code=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 1 -H 'Host: app.bench.local' http://{VIP}/1b || echo 000); if [ \"$code\" = 200 ]; then date +%s%3N; exit 0; fi; sleep 0.2; done; echo -1",
            timeout=60,
            check=False,
        )
        t1 = int(ready_out.strip().splitlines()[-1])
        if t1 > t0:
            cold_times_ms.append(float(t1 - t0))
        kubectl(f"kubectl -n {NS} rollout status deploy/bench-{gw_kind} --timeout=60s", timeout=90)
        time.sleep(3)
    return {
        "idle": {
            "rss_mib": round(idle.get("rss_kb", 0) / 1024.0, 2),
            "anon_mib": round(idle.get("anon_kb", 0) / 1024.0, 2),
            "open_fds": idle.get("open_fds", 0),
            "cg_mem_mib": round(idle.get("cg_mem_bytes", 0) / (1024.0 * 1024.0), 2),
        },
        "cold_start_ms": median_iqr(cold_times_ms),
    }


def measure_s8_nozdormu_features() -> dict[str, Any]:
    out: dict[str, Any] = {}
    # S8a: L1 S3-FIFO Cache on 10ms slow backend
    log("[nozdormu] S8a: uncached vs L1 cache on /delay/10ms...")
    out["s8a_delay_uncached"] = run_oha_in_cluster("nozdormu", f"http://{VIP}/delay/10ms", "app.bench.local", c=64, dur_s=12, warmup_s=3, repeats=3)
    kubectl(f"""
cat <<YAML | kubectl apply -f -
apiVersion: gateway.nozdormu.io/v1alpha1
kind: NozdormuCachePolicy
metadata:
  name: bench-l1
  namespace: {NS}
spec:
  targetRef:
    kind: HTTPRoute
    name: bench-app
  l1Enabled: true
  l2NvmeEnabled: false
  defaultTtlSecs: 60
YAML
sleep 2
""")
    out["s8a_delay_l1_cached"] = run_oha_in_cluster("nozdormu", f"http://{VIP}/delay/10ms", "app.bench.local", c=64, dur_s=12, warmup_s=3, repeats=3)
    m_on = kubectl(f"ip=$(kubectl -n {NS} get pod -l app=bench-nozdormu -o jsonpath='{{.items[0].status.podIP}}'); curl -fsS http://$ip:9100/metrics | grep 'feature=\"cache_l1\"'")
    kubectl(f"kubectl -n {NS} delete nozdormucachepolicy bench-l1; sleep 2")
    m_off = kubectl(f"ip=$(kubectl -n {NS} get pod -l app=bench-nozdormu -o jsonpath='{{.items[0].status.podIP}}'); curl -fsS http://$ip:9100/metrics | grep 'feature=\"cache_l1\"'")
    out["s8a_metric_on"] = m_on.strip()
    out["s8a_metric_off"] = m_off.strip()

    # S8b: WAF hot-toggle + 60s timed grace-period reclamation
    log("[nozdormu] S8b: WAF blocking overhead + 60s timed grace reclamation...")
    proc_before = sample_gw_proc("nozdormu")
    kubectl(f"""
cat <<YAML | kubectl apply -f -
apiVersion: gateway.nozdormu.io/v1alpha1
kind: NozdormuWafPolicy
metadata:
  name: bench-waf
  namespace: {NS}
spec:
  targetRef:
    kind: HTTPRoute
    name: bench-app
  mode: blocking
  profileRef: zephrys-fast-semantic
YAML
sleep 2
""")
    sqli_blocked = loadgen_exec(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=1%20UNION%20SELECT%201'").strip()
    waf_metric_on = kubectl(f"ip=$(kubectl -n {NS} get pod -l app=bench-nozdormu -o jsonpath='{{.items[0].status.podIP}}'); curl -fsS http://$ip:9100/metrics | grep 'feature=\"waf\"'").strip()
    out["s8b_waf_1k_c256"] = run_oha_in_cluster("nozdormu", f"http://{VIP}/1k", "app.bench.local", c=256, dur_s=12, warmup_s=3, repeats=3)
    proc_during = sample_gw_proc("nozdormu")

    kubectl(f"kubectl -n {NS} delete nozdormuwafpolicy bench-waf; sleep 1")
    sqli_after_del = loadgen_exec(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=1%20UNION%20SELECT%201'").strip()
    log("[nozdormu] S8b: sleeping 65s with zero K8s mutations to verify automatic WAF grace reclamation...")
    time.sleep(65)
    waf_metric_after_grace = kubectl(f"ip=$(kubectl -n {NS} get pod -l app=bench-nozdormu -o jsonpath='{{.items[0].status.podIP}}'); curl -fsS http://$ip:9100/metrics | grep 'feature=\"waf\"'").strip()
    proc_after = sample_gw_proc("nozdormu")
    out["s8b_sqli_blocked"] = sqli_blocked
    out["s8b_sqli_after_delete"] = sqli_after_del
    out["s8b_waf_metric_on"] = waf_metric_on
    out["s8b_waf_metric_after_65s"] = waf_metric_after_grace
    out["s8b_rss_mib"] = {
        "before": round(proc_before.get("rss_kb", 0) / 1024.0, 2),
        "during": round(proc_during.get("rss_kb", 0) / 1024.0, 2),
        "after_65s": round(proc_after.get("rss_kb", 0) / 1024.0, 2),
        "anon_before": round(proc_before.get("anon_kb", 0) / 1024.0, 2),
        "anon_during": round(proc_during.get("anon_kb", 0) / 1024.0, 2),
        "anon_after_65s": round(proc_after.get("anon_kb", 0) / 1024.0, 2),
    }
    return out


def run_suite_for(gw_kind: str, ref_rate_50: int | None, ref_rate_80: int | None, ckpt_path: Path | None = None) -> tuple[dict[str, Any], int]:
    def save_ckpt(data: dict[str, Any]) -> None:
        if ckpt_path is not None:
            ckpt_path.write_text(json.dumps(data, indent=2))

    activate_gateway(gw_kind)
    res: dict[str, Any] = {}

    log(f"[{gw_kind}] S1: HTTP/1.1 small payloads (/1b, /1k, c=64/256/512)...")
    res["s1"] = {
        "1b_c64": run_oha_in_cluster(gw_kind, f"http://{VIP}/1b", "app.bench.local", 64, 12, 4, repeats=3),
        "1b_c256": run_oha_in_cluster(gw_kind, f"http://{VIP}/1b", "app.bench.local", 256, 12, 4, repeats=3),
        "1b_c512": run_oha_in_cluster(gw_kind, f"http://{VIP}/1b", "app.bench.local", 512, 12, 4, repeats=3),
        "1k_c64": run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 64, 12, 4, repeats=3),
        "1k_c256": run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 256, 12, 4, repeats=3),
        "1k_c512": run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 512, 12, 4, repeats=3),
    }
    save_ckpt(res)
    log(f"[{gw_kind}] S1-ext: external L3 host -> VIP {VIP}/1k (c=128)...")
    res["s1_ext_1k_c128"] = run_oha_external(f"http://{VIP}/1k", "app.bench.local", c=128, dur_s=10, repeats=3)
    save_ckpt(res)

    peak_1k = int(res["s1"]["1k_c256"]["rps"]["median"])
    r50 = ref_rate_50 if ref_rate_50 else max(1000, int(peak_1k * 0.50))
    r80 = ref_rate_80 if ref_rate_80 else max(2000, int(peak_1k * 0.80))

    log(f"[{gw_kind}] S2: wrk2 constant-rate tail latency (50%={r50} RPS, 80%={r80} RPS)...")
    res["s2"] = {
        "r50": run_wrk2(gw_kind, f"http://{VIP}/1k", "app.bench.local", rate=r50, c=128, dur_s=15, threads=4, repeats=3),
        "r80": run_wrk2(gw_kind, f"http://{VIP}/1k", "app.bench.local", rate=r80, c=128, dur_s=15, threads=4, repeats=3),
    }
    save_ckpt(res)

    log(f"[{gw_kind}] S3a: HTTPS TLS 1.3 handshake CPS...")
    res["s3a_tls_cps"] = run_oha_in_cluster(gw_kind, f"https://{VIP}/1b", "app.bench.local", 64, 12, 3, extra_args="--insecure --disable-keepalive", repeats=3)
    log(f"[{gw_kind}] S3b: HTTPS HTTP/2 multiplexing (h2load c=64, m=16)...")
    res["s3b_h2"] = run_h2load(gw_kind, f"https://{VIP}/1k", "app.bench.local", c=64, m=16, dur_s=12, warmup_s=4, repeats=3)
    save_ckpt(res)

    log(f"[{gw_kind}] S4: large payloads (/64k, /1m, c=64)...")
    res["s4"] = {
        "64k_c64": run_oha_in_cluster(gw_kind, f"http://{VIP}/64k", "app.bench.local", 64, 12, 4, repeats=3),
        "1m_c64": run_oha_in_cluster(gw_kind, f"http://{VIP}/1m", "app.bench.local", 64, 12, 4, repeats=3),
    }
    save_ckpt(res)

    res["s5"] = measure_s5_routes(gw_kind)
    save_ckpt(res)
    res["s6"] = measure_s6_churn(gw_kind)
    save_ckpt(res)
    res["s7"] = measure_s7_cold_start(gw_kind, repeats=3)
    save_ckpt(res)

    if gw_kind == "traefik":
        log("[traefik] S8a-ref: uncached /delay/10ms baseline...")
        res["s8a_delay_uncached"] = run_oha_in_cluster("traefik", f"http://{VIP}/delay/10ms", "app.bench.local", c=64, dur_s=12, warmup_s=3, repeats=3)
    else:
        res["s8"] = measure_s8_nozdormu_features()
    save_ckpt(res)

    return res, peak_1k


def run_s1_log_comparison() -> dict[str, Any]:
    out: dict[str, Any] = {}
    deploy_gateway_configs(access_log=True)
    for gw_kind in ("traefik", "nozdormu"):
        activate_gateway(gw_kind)
        log(f"[{gw_kind}] S1-log: JSON access log enabled (/1k, c=256)...")
        out[gw_kind] = run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 256, 15, 5, repeats=3)
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    summary: dict[str, Any] = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    try:
        setup_base_resources()
        deploy_gateway_configs(access_log=False)

        log("Pre-flight: measuring raw nginx-backend ceiling from bench-loadgen...")
        summary["backend_raw_1k_c128"] = run_oha_in_cluster(
            "backend", f"http://nginx-backend.{NS}.svc/1k", "nginx-backend", c=128, dur_s=10, warmup_s=3, repeats=2
        )
        log(f"Backend raw /1k median RPS = {summary['backend_raw_1k_c128']['rps']['median']}")

        takeover_vip_for_bench()

        traefik_res, traefik_peak = run_suite_for("traefik", None, None, out_dir / "ckpt_traefik.json")
        summary["traefik"] = traefik_res
        r50 = max(1000, int(traefik_peak * 0.50))
        r80 = max(2000, int(traefik_peak * 0.80))
        summary["s2_ref_rates"] = {"traefik_peak_1k_c256": traefik_peak, "r50": r50, "r80": r80}

        (out_dir / "results_partial_traefik.json").write_text(json.dumps(summary, indent=2))

        nozdormu_res, _ = run_suite_for("nozdormu", r50, r80, out_dir / "ckpt_nozdormu.json")
        summary["nozdormu"] = nozdormu_res

        summary["s1_json_access_log"] = run_s1_log_comparison()

        out_path = out_dir / "results.json"
        out_path.write_text(json.dumps(summary, indent=2))
        log(f"Saved complete benchmark results to {out_path}")
        return 0
    finally:
        restore_production()


if __name__ == "__main__":
    raise SystemExit(main())
