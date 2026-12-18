<div align="center">

```text
 ███╗   ██╗ ██████╗ ███████╗██████╗  ██████╗ ██████╗ ███╗   ███╗██╗   ██╗
 ████╗  ██║██╔═══██╗╚══███╔╝██╔══██╗██╔═══██╗██╔══██╗████╗ ████║██║   ██║
 ██╔██╗ ██║██║   ██║  ███╔╝ ██║  ██║██║   ██║██████╔╝██╔████╔██║██║   ██║
 ██║╚██╗██║██║   ██║ ███╔╝  ██║  ██║██║   ██║██╔══██╗██║╚██╔╝██║██║   ██║
 ██║ ╚████║╚██████╔╝███████╗██████╔╝╚██████╔╝██║  ██║██║ ╚═╝ ██║╚██████╔╝
 ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝
                    ━━━  A U T H O R I T A T I V E   D N S   &   G S L B  ━━━
```

### 🌐 超高性能纯 Rust 权威 DNS 与全局负载均衡 (GSLB) 智能调度引擎

**`776.6k QPS` UDP · `559.9k QPS` GSLB · `620.5k QPS` 在线 DNSSEC · `656.7k QPS` TCP · `601.9k QPS` DoT · `474.1k QPS` DoH · 全程 `0` 丢包 · 仅 `63.8 MiB` RSS**

<p>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="UDP 776.6k QPS" src="https://img.shields.io/badge/UDP%20Static-776.6k%20QPS-2ea44f?style=for-the-badge" />
  <img alt="Online DNSSEC 620.5k QPS" src="https://img.shields.io/badge/Online%20DNSSEC-620.5k%20QPS-0969da?style=for-the-badge" />
  <img alt="DoT 601.9k / DoH 474.1k QPS" src="https://img.shields.io/badge/DoT%20%2F%20DoH-602k%20%2F%20474k%20QPS-blueviolet?style=for-the-badge" />
  <img alt="RSS 63.8 MiB" src="https://img.shields.io/badge/Memory%20RSS-63.8%20MiB-success?style=for-the-badge" />
  <img alt="License MIT" src="https://img.shields.io/badge/License-MIT-lightgrey?style=for-the-badge" />
</p>

<p>
  <a href="#-核心架构亮点">核心亮点</a> •
  <a href="#-查询解析与调度流水线">调度流水线</a> •
  <a href="#-生产级性能基准8-vcpu-单节点">性能基准</a> •
  <a href="#-工作区结构">工作区结构</a> •
  <a href="#-快速上手">快速上手</a> •
  <a href="#-测试硬件与软件栈">测试环境</a>
</p>

</div>

---

## ✨ 核心架构亮点

`nozdormu-dns` 是 **NozdormuCDN** 的自研权威 DNS 服务器与智能 GSLB 调度器，采用 **零拷贝线缆编解码 (`fast.rs`) + `quinn-udp`/`rustix` 批量 UDP 收发 + `mimalloc v3` + 预编码区域快照**，在单 8 核节点上实现媲美 C 权威 DNS 引擎的极限吞吐，同时原生内置 **GeoIP/ASN/ECS 多级智能路由、在线 DNSSEC 实时签名、动态 ACME DNS-01 挑战叠加层、RFC 7873/9018 DNS Cookie 与全协议后量子 DoT/DoH**。

<table>
  <tr>
    <td width="50%">
      <strong>⚡ 零拷贝快路径与批量 UDP 收发</strong><br/>
      <code>nozdormu-dns-wire/fast.rs</code> 零堆分配直接解析/拼装 DNS 线缆帧；UDP 入口采用 <code>SO_REUSEPORT</code> 多 Worker + <code>quinn-udp</code>/<code>rustix</code> 批量收发与 4 MiB 套接字缓冲；内置防放大 RRL（含随机子域名水刑聚合）与 RFC 7873/9018 DNS Server Cookie。
    </td>
    <td width="50%">
      <strong>🧭 多级 GeoIP / ASN / ECS 智能 GSLB 调度</strong><br/>
      纯 Rust MaxMind MMDB v2 解析器 + <code>ArcSwap</code> 无锁 CIDR/ASN Radix 覆盖树 + Haversine 球面距离计算；结合边缘节点实时健康状态与主动探针自动摘除故障节点，支持 Zone Apex <code>ALIAS</code> 展平与 RFC 9460 <code>HTTPS/SVCB</code> 动态合成。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>🔏 在线 DNSSEC（零预签名膨胀、热缓存零损耗）</strong><br/>
      基于 <code>aws-lc-rs</code> 实现 <code>ECDSAP256SHA256</code> (Algorithm 13) 实时在线签名、紧凑型 NSEC White-Lies 防区域遍历、DS Type 2 导出以及分片 <code>ShardedRrsigCache</code> 微缓存，开启 <code>DO=1</code> 仍达 <code>620.5k QPS</code>。
    </td>
    <td width="50%">
      <strong>🔐 全协议加密通道 + 控制面实时同步</strong><br/>
      单进程同时提供 UDP/TCP <code>:53</code>、后量子 TLS 1.3 DoT <code>:853</code> 与 RFC 8484 HTTP/2 DoH <code>:443</code>；经出站 PQC mTLS WatchHub 实时同步区域记录与 ACME DNS-01 TXT 挑战，并通过 <code>ML-KEM-1024</code> 加密本地离线快照保障断网自治。
    </td>
  </tr>
</table>

---

## 🏗️ 查询解析与调度流水线

```mermaid
flowchart LR
    Q["DNS Query<br/>UDP/TCP :53 · DoT :853 · DoH :443"] --> Net["SO_REUSEPORT Batch I/O<br/>quinn-udp / rustix · Cookie · RRL"]
    Net --> Wire["Zero-Copy Wire Codec<br/>fast.rs · EDNS0 / ECS / DO"]
    Wire --> Geo["GeoIP & Override Engine<br/>Pure-Rust MMDB v2 · Radix Trie"]
    Geo --> GSLB["GSLB & Zone Snapshot (ArcSwap)<br/>Health · Weight · Haversine · ALIAS · HTTPS"]
    GSLB --> ACME["Dynamic ACME DNS-01<br/>TXT Challenge Overlay"]
    ACME --> Sign{"DO=1 DNSSEC?"}
    Sign -- "Yes" --> RRSIG["Online ECDSAP256SHA256<br/>ShardedRrsigCache · NSEC White-Lies"]
    Sign -- "No" --> Enc["Pre-Encoded / Fast Wire Reply"]
    RRSIG --> Enc
    Ctrl["nozdormu-ctrl<br/>PQC mTLS WatchHub"] -. "Zone / GSLB / TXT Delta" .-> GSLB
```

---

## 📊 生产级性能基准（8 vCPU 单节点）

测试节点 `nozdormu-dns` (`302`, 8 vCPU / 8 GiB RAM, `udp_workers = 8`, `mimalloc v3`)，承载权威区域 `cdn.nozdormu.lab`（含 GSLB 池、RFC 9460 `HTTPS` 合成及在线 `ECDSAP256SHA256` DNSSEC 签名；峰值测试期间临时关闭 `[rrl]` 限速以测出单压测 IP 下的引擎真实上限）：

| 测试项 | 协议 / 场景 | 压测参数 | **实测 QPS** | 完成率 / 丢包 | 延迟（min / avg / max） |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **静态 `A` 记录（标准）** | UDP `:53` (`ns1.cdn.nozdormu.lab`) | `dnsperf -T8 -c64 -q1000 -l10` | **`652,239 QPS`** (`652 万` 次) | `100.00%` NOERROR / **`0` 丢包** | **`30 µs`** / **`1.01 ms`** / `12.68 ms` |
| **静态 `A` 记录（峰值）** | UDP `:53` (`ns1.cdn.nozdormu.lab`) | `dnsperf -T12 -c128 -q2000 -l10` | **`776,643 QPS`** (`777 万` 次) | `100.00%` NOERROR / **`0` 丢包** | **`30 µs`** / **`1.34 ms`** / `18.53 ms` |
| **GSLB 智能解析** | UDP `:53` (`A` + `ALIAS` + `HTTPS`) | `dnsperf -T8 -c64 -q1000 -l10` | **`559,925 QPS`** (`560 万` 次) | `100.00%` NOERROR / **`0` 丢包** | **`32 µs`** / **`1.54 ms`** / `10.05 ms` |
| **在线 DNSSEC (`DO=1`)** | UDP `:53` GSLB + `ECDSAP256SHA256` | `dnsperf -D -T8` / `-T12` | **`572,815`** / **`620,549 QPS`** | `100.00%` NOERROR / **`0` 丢包** | **`33 µs`** / `1.50 ms` / `2.88 ms` |
| **TCP DNS (`:53`)** | TCP `:53` GSLB 混合查询 | `dnsperf -m tcp -T8 -c64 -q500 -l8` | **`656,737 QPS`** (`525 万` 次) | `100.00%` NOERROR / **`0` 丢包** | `61 µs` / **`0.68 ms`** / `4.51 ms` |
| **DoT (`:853`)** | TLS 1.3 GSLB 混合查询 | `dnsperf -m dot -T8 -c64 -q500 -l8` | **`601,854 QPS`** (`482 万` 次) | `100.00%` NOERROR / **`0` 丢包** | `66 µs` / **`0.65 ms`** / `3.36 ms` |
| **DoH (`:443`)** | HTTPS HTTP/2 `/dns-query` (TLS 1.3) | `h2load -t8 -c64 -m32 -D10` | **`474,149 QPS`** (`474 万` 次) | `100.00%` `2xx` / **`0` 失败** | **`69 µs`** / **`4.29 ms`** / `16.77 ms` |

> **极低内存占用**：全套测试连续处理超 **`4,000 万`** 次查询后，`nozdormu-dns` 进程常驻内存（RSS）仅 **`63.8 MiB`**。

<details>
<summary><b>📈 查看零拷贝快路径 + 批量 UDP + <code>mimalloc v3</code> 优化前后对比</b></summary>

| 测试项 | 初始版本（标准套接字 + `glibc`） | **当前优化版** | 实测提升 |
| :--- | :---: | :---: | :---: |
| UDP 静态 `A` 记录 | `225,144 QPS` (`avg 4.36 ms`) | **`776,643 QPS`** (`avg 1.34 ms`) | **3.45× (+245%)** |
| UDP GSLB 智能解析 | `208,616 QPS` (`avg 4.70 ms`) | **`559,925 QPS`** (`avg 1.54 ms`) | **2.68× (+168%)** |
| UDP 在线 DNSSEC (`DO=1`) | `207,260 QPS` (`avg 4.76 ms`) | **`620,549 QPS`** (`avg 2.88 ms`) | **2.99× (+199%)** |
| DoH HTTP/2 (`:443`) | `314,100 QPS` (`avg 6.49 ms`) | **`474,149 QPS`** (`avg 4.29 ms`) | **1.51× (+51%)** |

</details>

---

## 📦 工作区结构

| Crate | 核心职责 |
| :--- | :--- |
| **`nozdormu-dns`** | 权威 DNS 与 GSLB 主守护进程（`mimalloc v3`、配置校验、Standalone/Cluster 模式与优雅停机） |
| **`nozdormu-dns-wire`** | 纯 Rust 零 `unsafe` DNS 线缆编解码器（`fast.rs` 零拷贝路径、RFC 1035 压缩、EDNS0/ECS、SVCB/HTTPS、DNSSEC） |
| **`nozdormu-dns-geo`** | 纯 Rust MaxMind MMDB v2 读写器、无锁 `ArcSwap` CIDR/ASN Radix 覆盖树与 Haversine 球面测距 |
| **`nozdormu-dns-gslb`** | 权威区域引擎、动态 ACME DNS-01 TXT 叠加层、Zone Apex `ALIAS` 展平、HTTPS 合成、主动探针与多级 GSLB 调度器 |
| **`nozdormu-dns-dnssec`** | 基于 `aws-lc-rs` 的在线 `ECDSAP256SHA256` DNSSEC 签名器、DS Type 2 导出、NSEC White-Lies 与 `ShardedRrsigCache` |
| **`nozdormu-dns-server`** | 多协议服务端（`SO_REUSEPORT` + `quinn-udp`/`rustix` 批量 UDP、分片 RRL、DNS Cookie、TCP、PQC DoT/DoH、Prometheus） |
| **`nozdormu-dns-agent`** | 集群注册、出站 PQC mTLS WatchHub DNS 流同步与 `ML-KEM-1024` 加密离线自治快照 |

---

## 🚀 快速上手

### 编译构建

```bash
cargo build --release -p nozdormu-dns --bin nozdormu-dns
```

### 配置示例 (`/etc/nozdormu/dns.toml`)

```toml
mode = "cluster"
log_level = "info"
drain_timeout_secs = 5

[listeners]
udp = ["0.0.0.0:53"]
udp_workers = 8
tcp = ["0.0.0.0:53"]
dot = ["0.0.0.0:853"]
doh = ["0.0.0.0:443"]
admin = "0.0.0.0:9153"

[rrl]
enabled = true
responses_per_sec = 50000
burst = 100000
slip_ratio = 2

[geo]
mmdb_path = "/etc/nozdormu/geo.mmdb"

[prober]
enabled = true

[cluster]
node_id = "dns-1"
state_dir = "/var/lib/nozdormu-dns"
enroll_url = "https://198.18.30.11:9443"
watch_url = "https://198.18.30.11:9444"
ctrl_ca_path = "/etc/nozdormu/cluster_ca.pem"
join_token_path = "/etc/nozdormu/join.token"
```

### 启动与验证

```bash
# 校验配置并启动
nozdormu-dns --config /etc/nozdormu/dns.toml --check-config
nozdormu-dns --config /etc/nozdormu/dns.toml

# 验证 GSLB 解析、DNSSEC 签名与健康检查
kdig +dnssec @127.0.0.1 www.cdn.nozdormu.lab A
kdig @127.0.0.1 www.cdn.nozdormu.lab HTTPS
curl -s http://127.0.0.1:9153/healthz
```

---

## 🖥️ 测试硬件与软件栈

- **宿主机**：GIGABYTE `MZ32-AR0-00` · `AMD EPYC 7B13` (64C/128T, `3.54 GHz`) · `224 GiB` DDR4 ECC · NVIDIA ConnectX-6 Dx (`40 GbE` SR-IOV VF 直通) · `Proxmox VE 9.3.0` (`QEMU 11.1.3`, `cpu: host`)
- **DNS 测试节点**：`8 vCPU / 8 GiB RAM / 32 GiB NVMe` · `Debian 13.8 (Linux 6.12.121)` · `rustc 1.100.1` (`lto = "thin"`, `codegen-units = 1`) · `mimalloc v3` · `dnsperf 2.14.0` / `h2load (nghttp2/1.64.0)`

---

## 📋 发布演进与离线/实机核验摘要（2026-12-19）

- **架构与演进硬化**：`mimalloc v3`（`125` 生产包 / `250` 激活包策略）、零拷贝线缆快路径与批量 UDP、DNS Agent 持久化线性化（`19` 项单测全通过）、`D2` 5 切点密钥环/快照落盘与 `64 MiB` 超限隔离（`d2_d3_d4_dns_gates` `2/2`）、`D3` 兼容门禁及 `D4` `/obs/{session_id}` 连续观测跟踪。
- **关键实测数据**：`G4.2` 跨版本快照往返（`5/5` 进程）；`P2.4c` `CLOCK_MONOTONIC_RAW` `e_k = 0.346 ms`；`G5.2` 默认 `50k` RRL 下实机延迟（`DoH p99 = 1.055 ms`、`DoT p99 = 2.508 ms`、`TCP p99 = 1.519 ms`、`UDP DNSSEC cold/hot p99 = 1.136 / 1.228 ms`、`UDP GSLB p50 = 0.570 ms / p99 = 1.106 ms`、`UDP static p50 = 0.533 ms / p99 = 1.035 ms`、`dns` 峰值内存 `68.5 MB` / `65.4 MiB`）。
- **诚实发布状态**：`G5.2` 剩余 `52/54`、`G5.3` `53/53`、`G1.2` `2h`、`G1.3` `24h` 及外部 `cargo-deny` 仍为待闭合前置项。详见 [docs/RELEASE_VERIFICATION_20261219.zh-CN.md](docs/RELEASE_VERIFICATION_20261219.zh-CN.md)。

---

## 📄 License

[MIT](LICENSE) © 2026 NozdormuCDN Contributors
