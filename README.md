<div align="center">

```text
 ███╗   ██╗ ██████╗ ███████╗██████╗  ██████╗ ██████╗ ███╗   ███╗██╗   ██╗
 ████╗  ██║██╔═══██╗╚══███╔╝██╔══██╗██╔═══██╗██╔══██╗████╗ ████║██║   ██║
 ██╔██╗ ██║██║   ██║  ███╔╝ ██║  ██║██║   ██║██████╔╝██╔████╔██║██║   ██║
 ██║╚██╗██║██║   ██║ ███╔╝  ██║  ██║██║   ██║██╔══██╗██║╚██╔╝██║██║   ██║
 ██║ ╚████║╚██████╔╝███████╗██████╔╝╚██████╔╝██║  ██║██║ ╚═╝ ██║╚██████╔╝
 ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝
                         ━━━  E D G E   D A T A   P L A N E  ━━━
```

### ⚡ 面向后量子时代的超高性能纯 Rust 边缘 CDN 数据面节点

**HTTP/1.1 · HTTP/2 · HTTP/3 (QUIC) · 后量子 TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65`) · S3-FIFO + NVMe 分层缓存 · Zephrys WAF · `mimalloc v3`**

<p>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="HTTP/2 PQC 264k req/s" src="https://img.shields.io/badge/HTTP%2F2%20PQC-264.0k%20req%2Fs-2ea44f?style=for-the-badge" />
  <img alt="HTTP/3 QUIC 171.8k req/s" src="https://img.shields.io/badge/HTTP%2F3%20QUIC-171.8k%20req%2Fs-0969da?style=for-the-badge" />
  <img alt="NVMe Cold Read 3.38 GB/s" src="https://img.shields.io/badge/NVMe%20L2%20Cold%20Read-3.38%20GB%2Fs-blueviolet?style=for-the-badge" />
  <img alt="Unsafe Forbid" src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-success?style=for-the-badge" />
  <img alt="License MIT" src="https://img.shields.io/badge/License-MIT-lightgrey?style=for-the-badge" />
</p>

<p>
  <a href="#-核心架构亮点">核心亮点</a> •
  <a href="#-数据面请求流水线">请求流水线</a> •
  <a href="#-生产级性能基准8-vcpu-单节点">性能基准</a> •
  <a href="#-生产运维零断流基准">零断流运维</a> •
  <a href="#-工作区结构">工作区结构</a> •
  <a href="#-快速上手">快速上手</a> •
  <a href="#-测试硬件与软件栈">测试环境</a>
</p>

</div>

---

## ✨ 核心架构亮点

`nozdormu-edge` 是 **NozdormuCDN** 套件的高性能边缘代理数据面，完全基于 Rust 异步运行时（`tokio` + `hyper` + `quinn`/`h3` + `rustls`/`aws-lc-rs`）与 **`mimalloc v3`** 全局分配器构建，在单 8 核节点上同时提供 **亚毫秒级 L1 缓存分发、3.38 GB/s 真物理盘 NVMe L2 冷读、零损耗后量子 TLS 1.3 终结、内嵌 `zephrys` WAF 深度防护以及生产级热更新/热轮换/热升级能力**。

<table>
  <tr>
    <td width="50%">
      <strong>🔐 全栈后量子 TLS 1.3（稳态零损耗）</strong><br/>
      基于 <code>aws-lc-rs</code> 原生支持 <code>X25519MLKEM768</code> 混合密钥交换与 <code>ML-DSA-65</code> 后量子签名证书，支持与经典 <code>ECDSA P-384</code> 证书同 SNI 双栈共存；HTTP/2 与 HTTP/3 QUIC 长连接稳态零吞吐损耗。
    </td>
    <td width="50%">
      <strong>💾 S3-FIFO L1 + 32 MiB 顺序 Region NVMe L2</strong><br/>
      64 分片内存 S3-FIFO 自动过滤“一次访问对象 (one-hit wonders)”防 SSD 写放大；L2 采用 32 MiB 顺序追加 Region + 无锁 <code>read_at</code>，支持 Singleflight 塌陷、SWR/SIE、Origin Shield (<code>KetamaHash</code>) 与实时版本水位线 Purge。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>🛡️ 内嵌 Dredge 规则与 Zephrys WAF 引擎</strong><br/>
      集成 IPv4/IPv6 CIDR Radix ACL、64 分片原子 GCRA 限流、HMAC-SHA256 URL 鉴权、SIMD <code>dredge</code> 改写规则，以及按内容哈希共享的 <code>zephrys</code> WAF 池（支持轻量 <code>crs-default</code> 与全量 29 文件 <code>OWASP CRS v4.25.2</code> 按 Site 粒度热切换）。
    </td>
    <td width="50%">
      <strong>🔄 无锁热更、离线自治与 <code>SO_REUSEPORT</code> 热升级</strong><br/>
      通过 <code>WatchHub</code> PQC mTLS 双向流接收控制面增量配置并 <code>ArcSwap</code> 原子切换；本地持久化加密离线快照（<code>snapshot.enc</code>，1.4 ms 冷启恢复），断网自治；支持 <code>SO_REUSEPORT</code> 双实例热升级与 <code>SIGTERM</code> 优雅排空。
    </td>
  </tr>
</table>

---

## 🏗️ 数据面请求流水线

```mermaid
flowchart LR
    Client["Client<br/>H1 / H2 / H3 (QUIC)<br/>PQC X25519MLKEM768"] --> Ingress["SO_REUSEPORT Ingress<br/>SNI Dual-Cert TLS 1.3"]
    Ingress --> Sec["Security Gate<br/>Radix ACL · GCRA · URL Auth"]
    Sec --> Rules["Dredge Rule Engine<br/>Rewrite · Redirect · Headers"]
    Rules --> WAF["Zephrys WAF Pool<br/>crs-default / OWASP CRS v4"]
    WAF --> Cache{"Tiered Cache<br/>S3-FIFO L1 + NVMe L2"}
    Cache -- "HIT (Fresh / SWR)" --> Resp["Response Pipeline<br/>Brotli/Gzip · AccessLog"]
    Cache -- "MISS (Singleflight)" --> Shield["Origin Shield (KetamaHash)<br/>or Upstream Pool (P2C-EWMA)"]
    Shield --> Origin["Origin Server<br/>H1 LIFO / H2 Mux / mTLS"]
    Origin --> Cache
    Ctrl["nozdormu-ctrl<br/>PQC mTLS WatchHub"] -. "ArcSwap Delta / Certs / Purge" .-> Ingress
    Ctrl -. "Encrypted Snapshot" .-> WAF
```

---

## 📊 生产级性能基准（8 vCPU 单节点）

以下所有实测数据均来自 7 节点 SR-IOV 40 GbE 集群中 **`nozdormu-edge-1`（8 vCPU / 16 GiB RAM / 64 GiB NVMe，全程开启 `zephrys` WAF `On` + JSONL AccessLog `On`，`mimalloc v3`）**。

### 1. HTTP/1.1 峰值与 `wrk2` Coordinated Omission 修正尾延迟（15s 稳态）

| 压测模式 | 目标速率 | 实测速率 | P50 | P90 | **P99** | **P99.9** | **P99.99** | **Max** | 回源穿透 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `wrk` L1 峰值 (`8t/128c`) | 无上限 | **`156,914 req/s`** | `0.79 ms` | `1.18 ms` | **`1.60 ms`** | — | — | **`9.50 ms`** | `0` |
| `wrk2` CO 修正 (`15s`) | `50,000 req/s` | `49,870 req/s` | `1.06 ms` | `1.70 ms` | **`2.09 ms`** | **`2.33 ms`** | **`2.49 ms`** | `2.89 ms` | `0` |
| `wrk2` CO 修正 (`15s`) | `100,000 req/s` | `99,736 req/s` | `1.31 ms` | `2.25 ms` | **`3.19 ms`** | **`4.48 ms`** | **`5.46 ms`** | `6.69 ms` | `0` |
| `wrk2` CO 修正 (`15s`) | `130,000 req/s` | **`129,663 req/s`** | `1.31 ms` | `2.43 ms` | **`4.46 ms`** | **`6.76 ms`** | **`8.54 ms`** | **`10.18 ms`** | `0` |

### 2. HTTP/2 (`h2load`) vs HTTP/3 QUIC (`h3bench`) 与后量子 TLS 1.3 对标

| 协议 / 场景 | TLS 密钥交换与签名 | 并发参数 | 实测吞吐 / 带宽 | 延迟表现 | 错误 / 穿透 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **HTTP/2 热命中（后量子）** | `X25519MLKEM768` + `ML-DSA-65` | `h2load 8t/64c/m=64` | **`263,984 req/s`** (`264 万`/10s) | min `99 µs` / mean `15.51 ms` | `0` / `0` |
| **HTTP/2 热命中（经典）** | `X25519` | `h2load 8t/64c/m=64` | **`259,500 req/s`**（PQC 稳态零损耗） | min `92 µs` / mean `15.67 ms` | `0` / `0` |
| **HTTP/2 流扩展 (`m=1→16`)** | `X25519MLKEM768` | `h2load 8t/64c` | **`115,983`** → **`191,829 req/s`** | `m=1` mean **`529 µs`** (`min 82 µs`) | `0` / `0` |
| **HTTP/3 QUIC 热命中（后量子）** | `X25519MLKEM768` + `ML-DSA-65` | `h3bench 32c×32s` | **`171,772 req/s`** (`172 万`/10s) | P50 `5.60 ms` / P99 **`13.25 ms`** / P99.9 `15.86 ms` | `0` / `0` |
| **HTTP/3 QUIC 低并发极速** | `X25519MLKEM768` | `h3bench 32c×1s` → `32c×8s` | **`78,171`** → **`132,236 req/s`** | `32×1` P50 **`0.40 ms`** / P99 **`0.73 ms`** | `0` / `0` |
| **TLS 1.3 强制全握手 CPS** | `X25519MLKEM768` vs `X25519` | `8t/32c/Connection: close` | **`10,727 CPS`** vs `14,129 CPS` | PQC connect mean `1.11 ms` / max `1.91 ms` | `0` / `0` |
| **64 MiB 大对象三协议带宽** | H1 明文 / H2 TLS 1.3 / H3 QUIC | `8t/16c` / `8c×2s` | **`51.5 Gbps`** / **`41.0 Gbps`** / **`23.8 Gbps`** | `6.44 GB/s` / `5.13 GB/s` / `2.77 GiB/s` | `0` / `0` |

### 3. 内嵌 `zephrys` WAF 双档整机压测（`crs-default` vs 全量 29 文件 `OWASP CRS v4.25.2`）

| 场景 | 报文规格 / 展开 `ARGS` 数 | 响应码 | `crs-default` 峰值 (稳态 P99) | **全量 OWASP CRS v4.25.2 峰值 (P99)** |
| :--- | :--- | :---: | :---: | :---: |
| **静态 GET 命中** | L1 缓存 / `0` 字段 | `200` | **`156,914 req/s`** (`100k`: `3.19 ms`) | **`54,265 req/s`** (`2.13 ms`) |
| **SQLi 攻击拦截** | Query 注入 / `1` 字段 | `403` | **`110,622 req/s`** (`30k`: `1.85 ms`, 0 穿透) | **`15,033 req/s`** (`8.04 ms`, 0 穿透) |
| **扁平 JSON POST** | `4.5 KB` / **`44` 字段** | `200` | — | **`3,156 req/s`** (`31.44 ms`) |
| **扁平 Form POST** | `8.6 KB` / **`80` 字段** | `200` | **`28,052 req/s`** (`5k`: `2.26 ms`) | **`2,033 req/s`** (`48.73 ms`) |
| **嵌套 JSON POST** | `3.9 KB` / **`203` 展开字段** | `200` | **`28,957 req/s`** (`10k`: `2.27 ms`) | **`1,205 req/s`** (`82.20 ms`) |

> 全量 CRS v4 下吞吐与展开的 `ARGS`/`ARGS_NAMES` 字段数严格成反比（`zephrys` Phase 1 已正确识别 `REQBODY_PROCESSOR=JSON`，无 `REQUEST_BODY` 二次扫描）。

### 4. Web Polygraph 真实缓存、慢回源收敛与真·物理盘 NVMe L2 冷读

- **Web Polygraph 4.13.0 标准多对象模型**：`319,136` 次事务 `0` 错误，稳态 `6,394 req/s`，**DHR `63.58%`**（理论上限 `63.48%`，100% 缓存效率）/ **BHR `69.30%`**，均值响应 `0.02 ms`。
- **`50 ms ± 10 ms` 慢源站与 Origin Shield**：跨双边缘 64 并发请求同一冷 URI 在 **`130 ms`** 内完成且源站仅回源 **`1` 次（64:1 完美收敛）**；慢源站 Polygraph 稳态下上游连接池由 `308–380` 收敛至 `58–94`（~4:1 复用），命中均值 `3.13 ms` 不受慢源站拖累。
- **10 分钟 L2 写入与 Region 锯齿淘汰（`256 MiB L1` → `4 GiB L2`）**：40× L1 工作集压测 10 分钟（`359,297` 次事务 `0` 错误），完成两轮 FIFO Region 锯齿淘汰，**后 5 分钟 RSS 恒定锁死在 `727–750 MiB`**，磁盘峰值写利用率仅 **`1.6%`**。
- **绕过 Linux Page Cache 的真·物理盘 NVMe L2 冷读（`64 MiB L1` + `4,021 MiB` / 151 个 Region，`drop_caches` 清空 `buff/cache` 至 `101 MiB`）**：
  - **20s 校准期合规恒压冷读 (`wrk2 -t4 -c32 -d 20s -R 750`，15,006 次 0% 重复读取，0 回源)**：`iostat` 累计物理读 **`4,017 MiB`**（峰值 `531.04 MB/s`、`r_await 0.44–1.55 ms`），端到端 **P50 `1.26 ms` / P99 `2.54 ms` / P99.9 `3.42 ms` / Max `7.27 ms`**，进程 RSS 仅 **`214 MiB`**（支撑 19× 自身内存的冷盘数据集）。
  - **突发物理盘冷读峰值 (`wrk 4t/64c/3s`)**：`/dev/sda` 实测峰值物理读带宽 **`3,377.39 MB/s`**（`4,674 r/s`、`r_await 8.35 ms`、`%util 73.6%`，`0` 回源、`0` 错误）。

<details>
<summary><b>⚡ 查看 <code>mimalloc v3</code> vs 默认 <code>glibc malloc</code> 实测收益对比</b></summary>

| 压测项 | 默认 `glibc malloc` | **`mimalloc v3`** | 提升 |
| :--- | :---: | :---: | :---: |
| HTTP/1.1 `wrk2 -R 130,000` P99 / P99.99 | `12.84 ms` / `27.68 ms` | **`4.46 ms`** / **`8.54 ms`** | **-65.3% / -69.1%** |
| HTTP/2 PQC (`m=64`) 吞吐 | `205,321 req/s` | **`263,984 req/s`** | **+28.6%** |
| HTTP/3 QUIC PQC (`32c×32s`) 吞吐 / P99 | `115,918 req/s` / `20.06 ms` | **`171,772 req/s`** / **`13.25 ms`** | **+48.2% / -34.0%** |
| WAF `crs-default` SQLi 拦截 (`403`) | `59,301 req/s` | **`110,622 req/s`** | **+86.5%** |
| WAF 全量 OWASP CRS v4.25.2 GET / SQLi | `33,590` / `8,850 req/s` | **`54,265`** / **`15,033 req/s`** | **+61.6% / +69.9%** |

</details>

### 5. `0waf/waf-bench` 同机全量多矩阵对比（2026-12-23，`BlazeHTTP v0.3.0`）

> **实测口径**：`VM 307`（`AMD EPYC 7B13` 12 vCPU、`15.6 GiB` RAM、Debian 13），`0waf/waf-bench`（`aa993f7`），`BlazeHTTP v0.3.0` 全量 **`33,877` 样本**（`658` 黑 + `33,219` 白），`workers = 8`，`c = 16 / 64 / 256`（下表为主对标档 **`c = 64`**），合成压测 `warmup = 2s, duration = 10s`。`adaptive v3.2`（`zephrys-semantic`）已同步更新 `100012`/`100108`/`100116`/`100220`/`100221` 通用规则（代码托管/博客站点可按需 `disabled_rule_ids = [100221]` 豁免）。

| 目标 / 模式 | `TPR` (`full` / `eff`) | `FPR` | `Unresolved` | BlazeHTTP `RPS` (`P99 ms`) | `benign_get` | `attack_get` | `body_4k` | `body_64k` | `body_1m` | 合成峰值内存 (`MiB`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`nozdormu-edge` (`adaptive v3.2`)** | **90.27%** / **92.95%** | **0.048%–0.051%** | **0** | **26,801.2** (`10.4`) | **71,453.8** | **122,798.1** | **55,378.1** | **19,484.4** | **2,943.6** | **145.1** |
| `nozdormu-edge` (`adaptive v3`) | 83.59% / 86.05% | 0.045% | **0** | 27,484.3 (`9.8`) | 68,654.7 | 116,691.1 | 54,561.2 | 20,164.0 | 3,214.9 | 142.3 |
| `nozdormu-edge` (`relaxed`, SQLi `130`) | 71.88% / 73.98% | 0.039% | **0** | 29,368.5 (`8.4`) | 69,172.6 | 68,770.9* | 54,994.8 | 20,103.7 | 3,182.0 | 149.6 |
| **`nozdormu-edge` (`strict`, CRS PL1)** | 77.81% / 77.27% | 15.205% | **0** | 11,035.4 (`26.7`) | 36,003.5 | 43,315.2 | 23,843.7 | 9,227.2 | 1,072.1 | 366.8 |
| **`nozdormu-edge` (`no-WAF`)** | 0.00% / 0.00% | 0.000% | **0** | **51,233.2** (`4.2`) | **82,923.4** | 83,005.1 | **69,136.5** | **28,992.1** | **3,667.6** | 90.9 |
| `0waf v0.1.6`（101r） | **96.81%** / 99.69% | **0.000%** | 66 | 14,337.4 (`19.4`) | 57,176.6 | 67,530.5 | 24,748.1 | 3,390.6 | 179.2 | 331.6 |
| `SafeLine CE v9.4.7` | 77.36% / 79.78% | 0.021% | 91 | 2,693.6 (`60.5`) | 6,506.0 | 9,248.3 | 3,409.2 | 539.6 | 38.2 | 1,347.0 |
| `Baota aaWAF 7.8`（热身后） | 79.03% / 81.35% | 0.075% | 66 | 20,502.7 (`12.3`) | 44,600.5 | 17,147.4 | 16,374.5 | 1,877.5 | 114.2 | 2,529.3 |
| `ModSecurity` (`CRS 4.32.0 PL1`) | 78.27% / 77.74% | 14.829% | 66 | 3,179.9 (`86.2`) | 6,843.8 | 6,704.7 | 2,722.4 | 302.2 | 17.0 | 545.8 |
| `Native Nginx 1.30.6` (no-WAF) | 0.00% / 0.00% | 0.000% | 66 | 49,756.8 (`5.1`) | 75,379.5 | 74,587.3 | 62,484.3 | 26,322.4 | 3,198.4 | 89.8 |

*(注：单进程 `nozdormu-edge` 内存口径为 `VmRSS`，Docker 竞品为容器峰值之和；`attack_get` 在 `adaptive`/`strict`/`0waf` 下于 Phase 1 就地短路直返 `403` 免回源，`relaxed` 阈值 `130` 放行了评分为 `120` 的 `1' or 1=1--` 故测得放行路径；`c=256` 下 `nozdormu-edge adaptive v3.2` 为 `30,533.8 RPS`、`body_1m P99 = 186.1 ms`、`RSS = 303.4 MiB`，对比 `0waf v0.1.6` 的 `14,212.5 RPS`、`body_1m P99 = 8,846.3 ms`、`RSS = 547.7 MiB`；`nozdormu-edge (no-WAF)` 在 `c=16/64/256` 全部 5 项合成场景均高于 `Native Nginx 1.30.6`。)*

---

## 🔄 生产运维零断流基准

| 运维场景 | 叠加压测负载 | 实测结果 |
| :--- | :--- | :--- |
| **配置热更新 (`WatchHub` + `ArcSwap`)** | `wrk2 -R 50,000` 持续 30s + 连续 5 次规则变更 | **`0` 错误**，P99 **`2.11 ms`**（较静态基线 `2.09 ms` 波动仅 **`0.02 ms`**），Max `4.55 ms` |
| **在线 ACME DNS-01 证书热轮换** | `h2load` 20s (`194.6k req/s`) + 95 次全握手探针 | **`3,892,885` 请求 `0` 错误**，**`95/95` 新握手探针全通**，`2.07 s` 内热切换新序列号证书 |
| **`SO_REUSEPORT` 双实例热升级 + 优雅排空** | 新建连接探针 + `wrk` H1 + `h2load` H2 + `h3bench` QUIC | 新进程 **`1.4 ms`** 恢复离线快照；旧进程 **`987 ms`** 完成排空；**TCP/H1/H2 零断流**（200/200 探针全通、Max `5 ms`、`wrk` `93.3k req/s` P99 `3.96 ms`、`h2load` `830,029/830,030` `2xx`）* |

> *注：当前 `v0.1` 的 UDP `:443` 使用内核标准四元组 `SO_REUSEPORT`（未挂载 eBPF `BPF_PROG_TYPE_SK_REUSEPORT` 按 QUIC CID Generation ID 路由），因此热升级采取**“TCP/H1/H2 严格零断流 + 存量 QUIC 依赖客户端毫秒级重连或 `Alt-Svc` 透明回退 H2”**的务实策略；eBPF CID 精准路由规划在后续版本实现。

---

## 📦 工作区结构

| Crate | 核心职责 |
| :--- | :--- |
| **`nozdormu-edge`** | 边缘数据面主守护进程（`mimalloc v3`、`SO_REUSEPORT` 监听分片、Standalone/Cluster 模式与优雅排空） |
| **`nozdormu-edge-proxy`** | 协议无关 HTTP/WebSocket 代理管线与 TCP HTTP/1.1 + HTTP/2 入口服务 |
| **`nozdormu-edge-h3`** | 基于 `quinn` + `h3` + `aws-lc-rs` 的原生 UDP HTTP/3 (QUIC) 入口适配器 |
| **`nozdormu-edge-tls`** | SNI/通配符/IP 双栈后量子证书路由与 ACME HTTP-01 / TLS-ALPN-01 挑战响应态 |
| **`nozdormu-edge-cache`** | 64 分片 S3-FIFO L1 + 32 MiB 顺序 Region NVMe L2 分层缓存、Singleflight、SWR/SIE 与水位线 Purge |
| **`nozdormu-edge-waf`** | 内容哈希共享的 `zephrys` WAF 策略池、按 Site 运行时规则豁免叠加层与 5 阶段流式检测 |
| **`nozdormu-edge-rules`** | IPv4/IPv6 Radix ACL、64 分片原子 GCRA 限流、HMAC-SHA256 URL 鉴权与 `dredge` SIMD 规则引擎 |
| **`nozdormu-edge-upstream`** | H1 LIFO / H2 多路复用上游连接池、P2C-EWMA 与 KetamaHash 负载均衡、健康探针、熔断器与回源 mTLS |
| **`nozdormu-edge-agent`** | 集群注册、出站 PQC mTLS WatchHub 同步、加密离线快照自治、Prometheus `/metrics` 与有界异步 AccessLog |

---

## 🚀 快速上手

### 编译构建（Rust 1.99+ / Edition 2024）

```bash
cargo build --release -p nozdormu-edge --bin nozdormu-edge
```

### 生产配置示例 (`/etc/nozdormu/edge.toml`)

```toml
mode = "cluster"
log_level = "info"
drain_timeout_secs = 10
reuse_port = true
listeners_per_addr = 4
h3_listen_addrs = ["0.0.0.0:443"]
h3_pqc_strict = false

[listeners]
http = ["0.0.0.0:80"]
https = ["0.0.0.0:443"]

[cache]
enabled = true
cache_dir = "/var/lib/nozdormu-edge/cache"
l1_max_bytes = 1073741824       # 1 GiB S3-FIFO L1
l1_max_entries = 131072
shards = 64
l2_region_size_bytes = 33554432 # 32 MiB sequential Region
l2_max_total_bytes = 8589934592 # 8 GiB NVMe L2

[admin]
listen_addr = "0.0.0.0:9100"

[cluster]
node_id = "edge-1"
state_dir = "/var/lib/nozdormu-edge/state"
enroll_url = "https://198.18.30.11:9443"
watch_url = "https://198.18.30.11:9444"
ctrl_ca_path = "/etc/nozdormu/cluster_ca.pem"
join_token_path = "/etc/nozdormu/join.token"
```

### 启动与校验

```bash
# 校验配置合法性
nozdormu-edge --config /etc/nozdormu/edge.toml --check

# 启动边缘节点
nozdormu-edge --config /etc/nozdormu/edge.toml

# 查看健康状态与 Prometheus 指标
curl -s http://127.0.0.1:9100/healthz
curl -s http://127.0.0.1:9100/metrics | head -n 20
```

---

## 🖥️ 测试硬件与软件栈

- **宿主机**：GIGABYTE `MZ32-AR0-00` · `AMD EPYC 7B13` (64C/128T, `3.54 GHz`, `VAES`/`AVX2`/`SHA-NI`) · `224 GiB` DDR4 ECC · `Micron 3400 1.92 TB NVMe SSD` · NVIDIA ConnectX-6 Dx (`40 GbE` SR-IOV VF 直通，东-西向 `iperf3` 8 流 `80.7 Gbps`) · `Proxmox VE 9.3.0` (`QEMU 11.1.3`, `cpu: host`)
- **边缘测试节点**：`8 vCPU / 16 GiB RAM / 64 GiB NVMe (Btrfs)` · `Debian 13.8 (Linux 6.12.121)` · `rustc 1.100.1` (`lto = "thin"`, `codegen-units = 1`, `panic = "abort"`) · `mimalloc v3` · `tokio 1.54` / `hyper 1.13` / `rustls 0.23` / `aws-lc-rs 1.20` / `quinn 0.11` / `h3 0.0.9`

---

## 📋 发布演进与离线/实机核验摘要（2026-12-19）

- **架构与演进硬化**：`mimalloc v3`、`D1` 正交 `--role native|front|worker` 与 `lease_epoch` 单写者交接/只读排空中止（`d1_front_worker_handover` `2/2` + 5 租约负向）、`D2` 全量有序 Purge 保留 + `ORD1` + `cache_epoch` `CE-01..CE-11`（`ce_epoch_isolation` `6/6`、`ce_epoch_cluster_gates` `3/3`）+ 5 切点密钥环/快照落盘与 `oversize_isolated`（`d2_d3_d4_edge_gates` `3/3`），以及 `move.patch` Purge 所有权转移优化。
- **关键实测数据**：`G4-retention-mem-261218`（`192` 子进程）`65,536` 水位线更新延迟 **`-43.04% / -41.28%`** 且内存非劣效；`G4.3` 单边缘 `303` `A' -> B' -> A'` 5 次修订 + 在途 `64 MiB` 反向换证 + 零写二次恢复；`G2.3` 实机 **`1,872/1,872`** 无损 `H1/H2/H3` 热切换（`9` 轮 `0` 错误）；`G5.2` `3 × 5 min` `edge303_worker` 峰值 RSS **`-42.8%`**（`256.4 MB -> 146.7 MB`），`data_p99 = 4.80 ms` (`A'`) / `4.28 ms` (`B'`)、`H2 = 1.99 ms`、`H3 = 2.14 ms`、`hot = 1.97 ms`、`range = 5.55 ms`、`64 MiB full = 150.95 ms`。
- **诚实发布状态**：`G5.2` 剩余 `52/54`、`G5.3` `53/53`、`G1.2` `2h`、`G1.3` `24h` 及外部 `cargo-deny` 仍为待闭合前置项。详见 [docs/RELEASE_VERIFICATION_20261219.zh-CN.md](docs/RELEASE_VERIFICATION_20261219.zh-CN.md)。

---

## 📄 License

[MIT](LICENSE) © 2026 NozdormuCDN Contributors
