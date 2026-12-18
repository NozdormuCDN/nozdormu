<div align="center">

```text
 ███╗   ██╗ ██████╗ ███████╗██████╗  ██████╗ ██████╗ ███╗   ███╗██╗   ██╗
 ████╗  ██║██╔═══██╗╚══███╔╝██╔══██╗██╔═══██╗██╔══██╗████╗ ████║██║   ██║
 ██╔██╗ ██║██║   ██║  ███╔╝ ██║  ██║██║   ██║██████╔╝██╔████╔██║██║   ██║
 ██║╚██╗██║██║   ██║ ███╔╝  ██║  ██║██║   ██║██╔══██╗██║╚██╔╝██║██║   ██║
 ██║ ╚████║╚██████╔╝███████╗██████╔╝╚██████╔╝██║  ██║██║ ╚═╝ ██║╚██████╔╝
 ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝
                         ━━━  C O N T R O L   P L A N E  ━━━
```

### 🎛️ 面向后量子时代的纯 Rust CDN 控制面与统一编排中枢

**`ML-DSA-87/65` 后量子集群 PKI · `WatchHub` 增量推送 · 分布式 `lers` ACME 自动签发 · `PostgreSQL 17` & `redb` 双存储 · `mimalloc v3`**

<p>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="PQC Cluster PKI" src="https://img.shields.io/badge/Cluster%20PKI-ML--DSA--87%20%2F%2065-0969da?style=for-the-badge" />
  <img alt="Live Hot Reload" src="https://img.shields.io/badge/Hot%20Reload%20P99%20%CE%94-0.02%20ms%20%40%2050k%20RPS-2ea44f?style=for-the-badge" />
  <img alt="Live ACME Rotation" src="https://img.shields.io/badge/ACME%20DNS--01%20Rotation-2.07s%20Zero%20Drop-blueviolet?style=for-the-badge" />
  <img alt="Unsafe Forbid" src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-success?style=for-the-badge" />
  <img alt="License MIT" src="https://img.shields.io/badge/License-MIT-lightgrey?style=for-the-badge" />
</p>

<p>
  <a href="#-核心架构亮点">核心亮点</a> •
  <a href="#-全局控制拓扑">全局拓扑</a> •
  <a href="#-生产运维实测基准">运维基准</a> •
  <a href="#-工作区结构">工作区结构</a> •
  <a href="#-快速上手">快速上手</a> •
  <a href="#-测试硬件与软件栈">测试环境</a>
</p>

</div>

---

## ✨ 核心架构亮点

`nozdormu-ctrl` 是 **NozdormuCDN** 集群的统一控制面守护进程与声明式 CLI (`nozdormu-cli`)，以 **100% `#![forbid(unsafe_code)]` 纯 Rust + `mimalloc v3`** 构建，负责全网边缘节点 (`nozdormu-edge`) 与权威 DNS/GSLB 节点 (`nozdormu-dns`) 的 **身份签发、配置同步、ACME 证书自动化、WAF 策略分发、缓存刷新/预热与健康拓扑编排**。

<table>
  <tr>
    <td width="50%">
      <strong>🔐 后量子集群 PKI 与加密存储</strong><br/>
      内置 <code>ML-DSA-87</code> 根 CA 与 <code>ML-DSA-65</code> 节点证书签发，支持一次性 Join Token 冷注册；私钥与敏感配置使用 KEK/<code>ML-KEM-1024</code> 信封加密落盘，<code>zeroize</code>/<code>secrecy</code> 全程防内存残留。
    </td>
    <td width="50%">
      <strong>📡 WatchHub 双向 mTLS 增量推送</strong><br/>
      基于 HTTP/2 + <code>postcard</code> 二进制帧的出站双向 mTLS 控制流，以全局单调修订号 (<code>revision</code>) 毫秒级广播站点、上游、WAF、证书、Purge/Prefetch 及 DNS/GSLB 变更，并驱动边缘节点持久化加密离线快照。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>📜 分布式 ACME 全生命周期自动化</strong><br/>
      深度集成 <code>lers</code> ACME 引擎，原生协调 HTTP-01（经 WatchHub 边缘回落）、TLS-ALPN-01 与 DNS-01（直连 <code>nozdormu-dns</code> 动态 TXT 叠加层），支持 ECDSA P-384 / ML-DSA 证书签发、ARI 续期与零断流热轮换。
    </td>
    <td width="50%">
      <strong>🗄️ PostgreSQL 17 & 嵌入式 <code>redb</code> 双引擎</strong><br/>
      单机/轻量部署开箱使用纯 Rust 嵌入式 <code>redb</code>；生产高可用集群无缝切换至 <code>PostgreSQL 17</code>（支持 <code>LISTEN/NOTIFY</code> 实时通知与分布式 Leader 租约抢占），并配套完整 RBAC Bearer REST API 与声明式 <code>nozdormu-cli</code>。
    </td>
  </tr>
</table>

---

## 🏗️ 全局控制拓扑

```mermaid
flowchart TB
    CLI["nozdormu-cli / CI-CD<br/>Declarative YAML/JSON + RBAC Bearer"] --> API["nozdormu-ctrl-api (:8443)<br/>RESTful Control API"]
    API --> Store["nozdormu-ctrl-store<br/>PostgreSQL 17 (LISTEN/NOTIFY) / redb<br/>Monotonic Changelog & Leader Lease"]
    API --> ACME["nozdormu-ctrl-acme (lers)<br/>HTTP-01 · TLS-ALPN-01 · DNS-01 · ARI"]
    PKI["nozdormu-ctrl-pki<br/>ML-DSA-87 CA · Join Token Enroll (:9443)"] --> Hub["nozdormu-ctrl-hub (:9444)<br/>WatchHub PQC mTLS H2 Streams"]
    Store --> Hub
    ACME --> Hub

    Hub -- "Sites / Upstreams / WAF / Certs / Purge" --> Edge1["nozdormu-edge Cluster<br/>(264k H2 / 172k H3 / Zephrys WAF)"]
    Hub -- "Zones / GSLB Pools / Health / ACME TXT" --> DNS1["nozdormu-dns Cluster<br/>(777k UDP / 621k DNSSEC / 474k DoH)"]
    Edge1 -. "Heartbeat · Metrics · WAF Audit" .-> Hub
    DNS1 -. "Health Reports · Sync Ack" .-> Hub
```

---

## 📊 生产运维实测基准

在 7 节点 SR-IOV 40 GbE 集群中，由 `nozdormu-ctrl`（4 vCPU / 8 GiB RAM，PostgreSQL 17.12 + Pebble ACME + `mimalloc v3`）在主边缘节点 `nozdormu-edge-1`（8 vCPU）承载高并发压测流量期间实时下发三类生产变更，验证控制面与数据面的协同收敛与零断流表现：

| 生产变更场景 | 控制面编排动作 | 数据面叠加压测负载 | **变更期间错误率** | 收敛耗时与数据面尾延迟 |
| :--- | :--- | :--- | :---: | :--- |
| **配置连续热更新 (`WatchHub` + `ArcSwap`)** | 每 5s 通过 Admin API 推送 1 次规则修订，共连续 **5 次**（`rev 49 → 53`） | `wrk2 8t/128c -R 50,000` 持续 30s（`150 万` 请求） | **`0` 失败 / `0` 超时** | 数据面 **`49,730 req/s`**，P99 **`2.11 ms`**（较静态基线 `2.09 ms` 波动仅 **`0.02 ms`**），Max `4.55 ms` |
| **在线 ACME DNS-01 证书签发与热轮换** | `nozdormu-cli certs issue --challenge dns-01 --key-algorithm ec-p384`；控制面下发 TXT 至 `nozdormu-dns`、完成 ACME 校验并推送新证书至边缘 | `h2load` 20s 持续 HTTPS H2（`389 万` 请求）+ 同步每 200ms 全握手 `curl` 探针（95 次） | `h2load` **`3,892,885 / 3,892,885` 全 `2xx`**；全握手探针 **`95 / 95` 全通** | 端到端 ACME DNS-01 签发并生效耗时 **`2,067 ms`**，数据面全程维持 **`194,644 req/s`**（均值 `5.22 ms`） |
| **加密离线快照辅助热升级** | 控制面下发加密快照并在新边缘进程冷启时同步校验修订号 | 四路并发（200 次新建探针 + `wrk` H1 + `h2load` H2） | 新建探针 **`200/200` 成功（Max `5 ms`）** | 新边缘实例 **`1.4 ms`** 恢复 `snapshot.enc` 并通过 `WatchHub` 完成 `connected: true` 同步 |

---

## 📦 工作区结构

| Crate | 核心职责 |
| :--- | :--- |
| **`nozdormu-ctrl`** | 控制面主守护进程（`mimalloc v3`、配置校验、Admin Token 引导与全组件生命周期编排） |
| **`nozdormu-cli`** | 声明式运维与 CI/CD 命令行工具（`apply`、`nodes`、`purge`、`prefetch`、`certs`、`waf`、`dns`、`status`） |
| **`nozdormu-proto`** | 全套件共享领域模型、边缘/DNS 投影协议、注册 DTO 与 `postcard` HTTP/2 线缆帧 |
| **`nozdormu-ctrl-store`** | 加密持久化抽象层（`PostgreSQL 17` + `redb`）、单调修订日志与分布式 Leader 租约 |
| **`nozdormu-ctrl-pki`** | 内部后量子 `ML-DSA` 集群 CA、一次性 Join Token 节点注册与 mTLS 证书管理 |
| **`nozdormu-ctrl-hub`** | `WatchHub` 双向 PQC mTLS HTTP/2 流推送、边缘注册端点与 ACME HTTP-01 回落服务 |
| **`nozdormu-ctrl-acme`** | 基于 `lers` 的分布式 ACME 挑战求解器、证书签发、自定义 PEM 校验与 ARI/到期自动续期管理器 |
| **`nozdormu-ctrl-api`** | RESTful JSON 控制面 API（Bearer Token RBAC、TLS 保护与 WatchHub 变更通知触发） |

---

## 🚀 快速上手

### 编译构建（启用 PostgreSQL 后端）

```bash
cargo build --release -p nozdormu-ctrl -p nozdormu-cli --features nozdormu-ctrl/postgres
```

### 控制面配置示例 (`/etc/nozdormu/ctrl.toml`)

```toml
data_dir = "/var/lib/nozdormu-ctrl"
kek_path = "/var/lib/nozdormu-ctrl/ctrl.kek"
kek_kem_path = "/var/lib/nozdormu-ctrl/ctrl.kem.key"
kek_key_id = 1
bootstrap_admin_token_file = "/etc/nozdormu/admin.token"

[store]
kind = "postgres" # 或 "redb"
url = "postgres://nozdormu:password@127.0.0.1:5432/nozdormu_ctrl"
max_connections = 16
enable_listen_notify = true

[hub]
enroll_addr = "0.0.0.0:9443"
mtls_addr = "0.0.0.0:9444"
http01_addr = "0.0.0.0:9080"
ca_algorithm = "ml-dsa87"
hub_cert_algorithm = "ml-dsa65"
node_cert_algorithm = "ml-dsa65"

[api]
listen_addr = "0.0.0.0:8443"
tls_cert_path = "/etc/nozdormu/api.crt"
tls_key_path = "/etc/nozdormu/api.key"

[acme]
default_directory_url = "https://acme-v02.api.letsencrypt.org/directory"
renewal_interval_secs = 300
contact_urls = ["mailto:ops@example.com"]
default_account_key_algorithm = "ec-p256"
default_cert_key_algorithm = "ec-p384"
```

### 常用运维命令

```bash
# 引导首个 Admin API Token
nozdormu-ctrl --config /etc/nozdormu/ctrl.toml bootstrap-token --name admin

# 启动控制面守护进程
nozdormu-ctrl --config /etc/nozdormu/ctrl.toml

# 使用 nozdormu-cli 声明式下发站点/上游/WAF/DNS 清单并在线签发 ACME DNS-01 证书
nozdormu-cli --endpoint https://127.0.0.1:8443 --ca-cert /etc/nozdormu/api-ca.crt \
  --token-file /etc/nozdormu/admin.token apply -f cluster-manifest.toml

nozdormu-cli --endpoint https://127.0.0.1:8443 --ca-cert /etc/nozdormu/api-ca.crt \
  --token-file /etc/nozdormu/admin.token certs issue \
  --tenant prod --cert-id cert-wildcard --subject example.com --subject "*.example.com" \
  --challenge dns-01 --key-algorithm ec-p384
```

---

## 🖥️ 测试硬件与软件栈

- **宿主机**：GIGABYTE `MZ32-AR0-00` · `AMD EPYC 7B13` (64C/128T, `3.54 GHz`) · `224 GiB` DDR4 ECC · `Micron 3400 1.92 TB NVMe SSD` · NVIDIA ConnectX-6 Dx (`40 GbE` SR-IOV VF 直通) · `Proxmox VE 9.3.0` (`QEMU 11.1.3`)
- **控制面测试节点**：`4 vCPU / 8 GiB RAM / 32 GiB NVMe` · `Debian 13.8 (Linux 6.12.121)` · `PostgreSQL 17.12` · `Pebble ACME` · `rustc 1.100.1` (`lto = "thin"`, `codegen-units = 1`) · `mimalloc v3`

---

## 📋 发布演进与离线/实机核验摘要（2026-12-19）

- **架构与演进硬化**：`mimalloc v3`（`0.1.52 -> libmimalloc-sys 0.1.49`，`278` 个激活包策略）、GSLB `WatchHub` 流排序修复、`D2` `64 MiB` 三重帧长硬门禁与 `cache_epoch` 治理（`d2_d3_d4_gates` `3/3`）、`D3` `migration_committed` 兼容围栏、`D4` `/obs/{session_id}` 高水位观测，以及 `tools/evolution`（`458/458` 单测、`build_pair` `5/5` 逐字节一致双冷构建、`coordinator_v2`、`compat.py` `27/27`、`verify_evidence.py` v3 双复算、分层 `p99_us` SLA `100ms / 300ms / 1000ms / 5000ms`）。
- **关键实测数据**：隔离 Docker `postgres:18.6-trixie --network none` `pg_live` `6/6`（`residuals=0`）；`G4.2` `27/27`（`81` 唯一标识）；7-VM `CLOCK_MONOTONIC_RAW` `e_k <= 0.373 ms < 20 ms`、看门狗自停 `2.25s`/`0.13s`；`G5.2` `3 × 5 min` 控制面遥测 `8/revision p99 = 144.97 ms`、`rotation` `2.47 s`。
- **诚实发布状态**：`G5.2` 剩余 `52/54`、`G5.3` `53/53`、`G1.2` `2h`、`G1.3` `24h` 及外部 `cargo-deny` 仍为待闭合前置项。详见 [docs/RELEASE_VERIFICATION_20261219.zh-CN.md](docs/RELEASE_VERIFICATION_20261219.zh-CN.md)。

---

## 📄 License

[MIT](LICENSE) © 2026 NozdormuCDN Contributors
