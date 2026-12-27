#!/usr/bin/env python3
"""Clean 3-way K3s Gateway API re-benchmark (post P0 compression fix, v0.1.3):
  1. traefik       (rancher/mirrored-library-traefik:3.8.1, No WAF)
  2. nozdormu_pure (ghcr.io/nozdormucdn/nozdormu-edge:0.1.3, WAF dormant, compression off)
  3. nozdormu_waf  (ghcr.io/nozdormucdn/nozdormu-edge:0.1.3 + NozdormuWafPolicy blocking zephrys-fast-semantic)

Reuses helpers from k3s_gateway_bench.py, guarantees exact uncompressed byte counts
(1024 B / 65536 B / 1048576 B) even with Accept-Encoding: gzip, br, and guarantees
production restoration to gateway-system/nozdormu-gateway (0.1.3, 2 replicas, VIP 192.0.2.51).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k3s_gateway_bench as base

VIP = base.VIP
NS = base.NS
NOZDORMU_IMAGE = "ghcr.io/nozdormucdn/nozdormu-edge:0.1.3"


def deploy_gateways_v013(access_log: bool = False) -> None:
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
        bench/image: "{NOZDORMU_IMAGE}"
      labels:
        app: bench-nozdormu
    spec:
      serviceAccountName: bench-nozdormu
      nodeSelector:
        kubernetes.io/hostname: k3s-agent-1
      containers:
        - name: nozdormu-edge
          image: {NOZDORMU_IMAGE}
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
            - name: POD_NAMESPACE
              valueFrom:
                fieldRef:
                  fieldPath: metadata.namespace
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
    base.kubectl(script, timeout=60)


def verify_uncompressed_bytes(label: str) -> dict[str, Any]:
    out = base.loadgen_exec(
        f"""
for path in /1k /64k /1m; do
  hdr=$(curl -sS -D - -o /dev/null -H 'Host: app.bench.local' -H 'Accept-Encoding: gzip, br' http://{VIP}$path)
  ce=$(printf '%s' "$hdr" | tr -d '\\r' | awk 'tolower($1)=="content-encoding:" {{print $2}}')
  cl=$(curl -sS -o /dev/null -w '%{{size_download}}' -H 'Host: app.bench.local' -H 'Accept-Encoding: gzip, br' http://{VIP}$path)
  echo "$path size=$cl ce=${{ce:-none}}"
done
""",
        timeout=30,
    ).strip()
    base.log(f"[{label}] Uncompressed byte check:\n{out}")
    parsed: dict[str, Any] = {}
    for line in out.splitlines():
        parts = dict(kv.split("=", 1) for kv in line.split()[1:])
        path = line.split()[0]
        parsed[path] = {"size": int(parts["size"]), "content_encoding": parts["ce"]}
    assert parsed["/1k"]["size"] == 1024 and parsed["/1k"]["content_encoding"] == "none", f"bad /1k: {parsed}"
    assert parsed["/64k"]["size"] == 65536 and parsed["/64k"]["content_encoding"] == "none", f"bad /64k: {parsed}"
    assert parsed["/1m"]["size"] == 1048576 and parsed["/1m"]["content_encoding"] == "none", f"bad /1m: {parsed}"
    return parsed


def set_waf_policy(enabled: bool) -> dict[str, Any]:
    if enabled:
        base.kubectl(
            f"""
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
for i in $(seq 1 40); do
  code=$(kubectl -n {NS} exec deploy/bench-loadgen -- curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=1%20UNION%20SELECT%201' || echo 000)
  if [ "$code" = "403" ]; then break; fi
  sleep 0.25
done
"""
        )
        sqli = base.loadgen_exec(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=1%20UNION%20SELECT%201'"
        ).strip()
        xss = base.loadgen_exec(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=%3Cscript%3Ealert(1)%3C/script%3E'"
        ).strip()
        benign = base.loadgen_exec(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=hello'"
        ).strip()
        metric = base.kubectl(
            f"ip=$(kubectl -n {NS} get pod -l app=bench-nozdormu -o jsonpath='{{.items[0].status.podIP}}'); curl -fsS http://$ip:9100/metrics | grep 'feature=\"waf\"'"
        ).strip()
        assert sqli == "403" and xss == "403" and benign == "200", f"WAF check failed: sqli={sqli} xss={xss} benign={benign}"
        base.log(f"[nozdormu_waf] Verified sqli={sqli} xss={xss} benign={benign} metric={metric}")
        return {"sqli": sqli, "xss": xss, "benign": benign, "metric": metric}
    else:
        base.kubectl(f"kubectl -n {NS} delete nozdormuwafpolicy bench-waf --ignore-not-found")
        time.sleep(1)
        sqli = base.loadgen_exec(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: app.bench.local' 'http://{VIP}/1k?q=1%20UNION%20SELECT%201'"
        ).strip()
        return {"sqli_after_delete": sqli}


def run_mode(label: str, gw_kind: str, waf_on: bool, r50: int | None, r80: int | None, ckpt_path: Path) -> tuple[dict[str, Any], int]:
    res: dict[str, Any] = {"gw_kind": gw_kind, "waf_on": waf_on}

    def save() -> None:
        ckpt_path.write_text(json.dumps(res, indent=2))

    if waf_on:
        res["waf_check"] = set_waf_policy(True)
    else:
        base.activate_gateway(gw_kind)
        if gw_kind == "nozdormu":
            set_waf_policy(False)

    res["uncompressed_check"] = verify_uncompressed_bytes(label)
    save()

    base.log(f"[{label}] R1: HTTP/1.1 small payloads (/1b, /1k)...")
    res["r1"] = {
        "1b_c64": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/1b", "app.bench.local", 64, 12, 4, repeats=3),
        "1b_c256": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/1b", "app.bench.local", 256, 12, 4, repeats=3),
        "1k_c64": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 64, 12, 4, repeats=3),
        "1k_c256": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 256, 12, 4, repeats=3),
        "1k_c512": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/1k", "app.bench.local", 512, 12, 4, repeats=3),
    }
    save()

    base.log(f"[{label}] R1-ext: external 32C host -> VIP {VIP}/1k (c=128)...")
    res["r1_ext_1k_c128"] = base.run_oha_external(f"http://{VIP}/1k", "app.bench.local", c=128, dur_s=10, repeats=3)
    save()

    peak_1k = int(res["r1"]["1k_c256"]["rps"]["median"])
    rate50 = r50 if r50 else max(1000, int(peak_1k * 0.50))
    rate80 = r80 if r80 else max(2000, int(peak_1k * 0.80))

    base.log(f"[{label}] R2: wrk2 constant-rate tail latency (50%={rate50}, 80%={rate80})...")
    res["r2"] = {
        "r50": base.run_wrk2(gw_kind, f"http://{VIP}/1k", "app.bench.local", rate=rate50, c=128, dur_s=15, threads=4, repeats=3),
        "r80": base.run_wrk2(gw_kind, f"http://{VIP}/1k", "app.bench.local", rate=rate80, c=128, dur_s=15, threads=4, repeats=3),
    }
    save()

    base.log(f"[{label}] R3a: HTTPS TLS 1.3 CPS...")
    res["r3a_tls_cps"] = base.run_oha_in_cluster(gw_kind, f"https://{VIP}/1b", "app.bench.local", 64, 12, 3, extra_args="--insecure --disable-keepalive", repeats=3)
    base.log(f"[{label}] R3b: HTTPS HTTP/2 multiplexing (h2load c=64, m=16)...")
    res["r3b_h2"] = base.run_h2load(gw_kind, f"https://{VIP}/1k", "app.bench.local", c=64, m=16, dur_s=12, warmup_s=4, repeats=3)
    save()

    base.log(f"[{label}] R4: Large uncompressed streaming (/64k, /1m, c=64)...")
    res["r4"] = {
        "64k_c64": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/64k", "app.bench.local", 64, 12, 4, repeats=3),
        "1m_c64": base.run_oha_in_cluster(gw_kind, f"http://{VIP}/1m", "app.bench.local", 64, 12, 4, repeats=3),
    }
    save()

    if gw_kind == "nozdormu":
        res["r5_churn"] = base.measure_s6_churn(gw_kind)
        save()

    return res, peak_1k


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    summary: dict[str, Any] = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "nozdormu_image": NOZDORMU_IMAGE}
    try:
        base.setup_base_resources()
        deploy_gateways_v013(access_log=False)

        base.log("Pre-flight: measuring raw nginx-backend /1k ceiling...")
        summary["backend_raw_1k_c128"] = base.run_oha_in_cluster(
            "backend", f"http://nginx-backend.{NS}.svc/1k", "nginx-backend", c=128, dur_s=10, warmup_s=3, repeats=2
        )
        base.log(f"Backend raw /1k median RPS = {summary['backend_raw_1k_c128']['rps']['median']}")

        base.takeover_vip_for_bench()

        t_res, t_peak = run_mode("traefik", "traefik", False, None, None, out_dir / "v013_ckpt_traefik.json")
        summary["traefik"] = t_res
        r50 = max(1000, int(t_peak * 0.50))
        r80 = max(2000, int(t_peak * 0.80))
        summary["r2_ref_rates"] = {"traefik_peak_1k_c256": t_peak, "r50": r50, "r80": r80}

        n_pure, _ = run_mode("nozdormu_pure", "nozdormu", False, r50, r80, out_dir / "v013_ckpt_nozdormu_pure.json")
        summary["nozdormu_pure"] = n_pure

        n_waf, _ = run_mode("nozdormu_waf", "nozdormu", True, r50, r80, out_dir / "v013_ckpt_nozdormu_waf.json")
        summary["nozdormu_waf"] = n_waf

        # R6: WAF removal + 65s timed grace reclamation verification
        base.log("[nozdormu_waf] R6: deleting WAF policy and verifying 65s automatic reclamation...")
        proc_during = base.sample_gw_proc("nozdormu")
        rm_info = set_waf_policy(False)
        time.sleep(65)
        metric_after = base.kubectl(
            f"ip=$(kubectl -n {NS} get pod -l app=bench-nozdormu -o jsonpath='{{.items[0].status.podIP}}'); curl -fsS http://$ip:9100/metrics | grep 'feature=\"waf\"'"
        ).strip()
        proc_after = base.sample_gw_proc("nozdormu")
        summary["r6_waf_reclaim"] = {
            **rm_info,
            "metric_after_65s": metric_after,
            "rss_during_mib": round(proc_during.get("rss_kb", 0) / 1024.0, 2),
            "rss_after_65s_mib": round(proc_after.get("rss_kb", 0) / 1024.0, 2),
            "anon_during_mib": round(proc_during.get("anon_kb", 0) / 1024.0, 2),
            "anon_after_65s_mib": round(proc_after.get("anon_kb", 0) / 1024.0, 2),
        }

        # R1-log: JSON access log comparison (all 3 modes)
        deploy_gateways_v013(access_log=True)
        r1_log: dict[str, Any] = {}
        base.activate_gateway("traefik")
        base.log("[traefik] R1-log: JSON access log (/1k, c=256)...")
        r1_log["traefik"] = base.run_oha_in_cluster("traefik", f"http://{VIP}/1k", "app.bench.local", 256, 12, 4, repeats=3)

        base.activate_gateway("nozdormu")
        base.log("[nozdormu_pure] R1-log: JSON access log (/1k, c=256)...")
        r1_log["nozdormu_pure"] = base.run_oha_in_cluster("nozdormu", f"http://{VIP}/1k", "app.bench.local", 256, 12, 4, repeats=3)

        set_waf_policy(True)
        base.log("[nozdormu_waf] R1-log: JSON access log + WAF (/1k, c=256)...")
        r1_log["nozdormu_waf"] = base.run_oha_in_cluster("nozdormu", f"http://{VIP}/1k", "app.bench.local", 256, 12, 4, repeats=3)
        summary["r1_json_access_log"] = r1_log

        out_path = out_dir / "results_v013_3way.json"
        out_path.write_text(json.dumps(summary, indent=2))
        base.log(f"Saved complete 3-way v0.1.3 results to {out_path}")
        return 0
    finally:
        base.restore_production()


if __name__ == "__main__":
    raise SystemExit(main())
