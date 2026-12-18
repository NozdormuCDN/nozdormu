# `nozdormu-dns` 发布验证与演进核验报告（2026-12-19）

> 本文档汇总 `nozdormu-dns` 在 `B''`（`324d57dda1611a4a6d824b5873e70d97e8b51b0c`）与 `A'`/`A''` 对照基准下的架构变更、离线与 7-VM 实机验证数据及当前诚实的发布就绪状态。所有数值均来自已归档的验证产物与仓库实测记录。

---

## 1. 核心架构与代码变更

1. **内存分配器与生产依赖边界治理 (`mimalloc v3`)**
   - 接入 `crates.io` `mimalloc 0.1.52 -> libmimalloc-sys 0.1.49` 作为全局分配器；
   - `crates/xtask/src/policy.rs` 核验 `8` 个工作区 crate、**`125` 个生产依赖包**（`normal,build`）与 **`250` 个激活目标包**（`normal,build,dev`），严格禁止生产链路出现 `hickory-*`、`trust-dns-*` 及 C GeoIP/TLS 库。

2. **零拷贝线缆快路径与批量 UDP 收发**
   - 通过 `nozdormu-dns-wire/fast.rs` 零堆分配线缆编解码、`quinn-udp`/`rustix` 批量 UDP 收发、`SO_REUSEPORT` 多 Worker、RFC 7873/9018 DNS Cookie 与分片 RRL 维持低尾延迟与低常驻内存。

3. **DNS Agent 持久化线性化与原子落盘**
   - `crates/nozdormu-dns-agent/src/{agent,applier,snapshot,identity}.rs` 实现全量/增量快照原子重命名、连续性校验及失败回退保护（`nozdormu-dns-agent` **`19`** 项单元测试全通过，含 `applier/tests.rs` 3 项、`agent_tests.rs` 5 项、`challenger_agent_probes.rs` 4 项、`snapshot_compat.rs` 4 项、`d2_d3_d4_dns_gates.rs` 2 项、`agent.rs` 1 项）。

4. **`D2` 5 切点密钥环/快照落盘与 `64 MiB` 超限隔离 (`d2_d3_d4_dns_gates` `2/2`)**
   - `crates/nozdormu-dns-agent/tests/d2_d3_d4_dns_gates.rs` 验证密钥环/快照 5 切点崩溃恢复与 `64 MiB`（`67,108,864 B`）超限控制帧隔离能力，不破坏既定可用解析快照。

5. **`D3` 兼容性门禁与 `D4` 连续观测跟踪**
   - 支持 `NOZDNSS2` 与旧版 `O` 帧双向兼容切换（`D3`）；
   - `crates/nozdormu-dns-server/src/{admin,doh,metrics,stream,udp}.rs` 新增 `/obs/{session_id}` 观测会话跟踪与高水位指标，由 `crates/nozdormu-dns-server/tests/d4_obs_dns.rs`（`1/1`）验证。

---

## 2. 已验证实测数据

| 验证项目 | 运行标识 / 环境 | 实测结果 |
| :--- | :--- | :--- |
| **跨版本快照往返与兼容门控 (`G4.2`)** | `run-g42-20261218T125025Z` & `P2.3b_r2` | **`5/5`** 跨代/跨模式进程校验及 `dns_agent` 3 方向（`mixed` / `new_reads_old` / `old_reads_new`）兼容矩阵全通过，`residuals=0` |
| **`CLOCK_MONOTONIC_RAW` 时钟因果界 (`P2.4c`)** | `VM 302` (`dns`) 7-VM 实测 | 误差上界 **`e_k = 0.346 ms`**（`< 20 ms`），`rtt = 0.373 ms` |
| **默认 `50k` RRL 下实机混跑 DNS 延迟 (`G5.2` `simultaneous`)** | `run-g52-20261218T133957Z` (`3 × 5 min`, `A'`) | **DoH** `p99 = 1.055 ms`（`1,055 us`）<br>**DoT** `p99 = 2.508 ms`（`2,508 us`）<br>**TCP** `p99 = 1.519 ms`（`1,519 us`）<br>**UDP DNSSEC cold/hot** `p99 = 1.136 / 1.228 ms`（`1,136 / 1,228 us`）<br>**UDP GSLB** `p50 = 0.570 ms` / `p99 = 1.106 ms`（`570 / 1,106 us`）<br>**UDP static** `p50 = 0.533 ms` / `p99 = 1.035 ms`（`533 / 1,035 us`）<br>`dns` 进程峰值内存 **`68,534,272 B`**（**`68.5 MB`** / `65.4 MiB`） |

---

## 3. 发布就绪状态（诚实边界说明）

- **已闭合项**：`nozdormu-dns-agent` 持久化线性化（`19` 项单测）、`D2/D3/D4` 离线门禁、隔离 `G4.2` 跨版本快照往返（`5/5` 进程 + 3 方向兼容矩阵）及 `G5.2` 真实 `3 × 5 min` 混跑延迟与内存门禁均已实测通过且零残留。
- **待闭合前置发布项**：
  1. `G5.2` 全量矩阵尚余 **`52/54`** 格、`G5.3`（`53/53`）、`G1.2`（`2h` / `240` 区间）及 `G1.3`（`24h` / `2880` 区间）长稳门禁仍保持 **`blocked`**；
  2. 外部联网 `cargo-deny` 实检及完整外部 CI 发布总闸门尚未执行。
