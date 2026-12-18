# `nozdormu-ctrl` 发布验证与演进核验报告（2026-12-19）

> 本文档汇总 `nozdormu-ctrl` 在 `B''`（`821de7d02da8542c8627e2a013ec856e8c0b09da`）与 `A'`/`A''` 对照基准下的架构变更、离线隔离实测数据、7-VM 实机验证数据及当前诚实的发布就绪状态。所有数值均来自已归档的验证产物与仓库实测记录。

---

## 1. 核心架构与代码变更

1. **内存分配器与供应链策略治理 (`mimalloc v3`)**
   - 统一通过 `crates.io` `mimalloc 0.1.52 -> libmimalloc-sys 0.1.49` 接入 `mimalloc v3` 全局分配器。
   - `crates/xtask/src/policy.rs` 强制校验工作区 `#![forbid(unsafe_code)]`、SPDX 许可证白名单、禁用加密/原生 C 库清单及唯一分配器依赖图，核验 **`9` 个工作区 crate** 与 **`278` 个激活目标包**（`--all-features --target x86_64-unknown-linux-gnu --edges normal,build,dev`）。

2. **GSLB WatchHub 推送流顺序与反压修复 (`gslb-order.patch`)**
   - 在 `crates/nozdormu-ctrl-hub/src/hub.rs` 中修复 `WatchHub` 对 DNS/GSLB 订阅流的基线与增量游标竞争问题：
     - `attach_dns_sync_sink` 在采集初始快照前锁定 `last_pushed_dns_rev` 并写入基线修订号；
     - `push_gslb_health` 对繁忙或关闭中的 DNS 流改用 `try_send`，避免周期性健康快照阻塞配置增量流；
     - `push_pending_dns_revisions` 按活跃（非满队列）会话 `queued_rev` 取最小水位线重读增量事件，避免慢流阻塞同伴或跳过未入队修订。

3. **`D2` `64 MiB` 三重序列化长度硬门禁与 `cache_epoch` 治理**
   - 在 `crates/nozdormu-proto/src/framing.rs`（`check_delta_batch_wire_limit`）、`nozdormu-ctrl-store` 与 `nozdormu-ctrl-hub` 落地 `64 MiB`（`67,108,864 B`）帧长上限与边界拒收/恢复；
   - 新增 `POST /api/v1/cache/compact-epoch` 路由推进全局 `cache_epoch` 纪元，由 `crates/nozdormu-ctrl-api/tests/d2_d3_d4_gates.rs`（**`3/3`** 用例通过）完整覆盖。

4. **`D3` `migration_committed` 兼容性写入围栏**
   - 新增 `GET /api/v1/migration/status` 与 `POST /api/v1/migration/commit`，持久化 `migration_committed` 不可逆标志位；
   - 未提交前强制使用兼容旧版 `O` 帧/写入规则，提交后切换至 `v2` 语义并拒绝回退。

5. **`D4` 连续极值观测会话 (`ObservationSessionRegistry`)**
   - 新增 `POST/GET/DELETE /obs/{session_id}` 端点与 `obs_request_middleware`，在不清零累计指标的前提下为每次试验提供独立、单调的高水位观测（含 `inflight_requests`、`open_fds`、`pid`/`boot_id`/`start_time_ticks`）。

6. **`D5/D6` `tools/evolution` 演化协调与 Evidence v3 核验套件**
   - **单元测试**：`tools/evolution/tests` 共 **`458/458`** 项单元测试用例。
   - **双冷构建 (`release/build_pair.py`)**：在 `85482e589a15719156cf88df5bd86d3a233f0c531f2e490962bd9573d6b0be0e`（Round 1）与 `be6717b0c748137a81dc431e478df4f0957629fb50b0f812d20d1962a522c17d`（Round 2）上均完成 `A-1 == A-2` 与 `B-1 == B-2` 各 **`5/5`** 产物逐字节一致冷构建（`capture` `12/12` 阶段全校验，Round 2 的 `ctrl`、`cli`、`dns`、`edge_A`、`edge_B` 发布 ELF 与 Round 1 逐字节一致）。
   - **演进协调器 (`coordinator_v2.py`)**：实现防双持锁/防意图提交崩溃死锁（`11e3982` 在 `recover` 阶段清理 `pending_intent`）及直系子进程自然退出回收验证。
   - **兼容矩阵与双复算 (`release/compat.py`, `release/verify_evidence.py`)**：支持 **`27/27`** 隔离兼容矩阵编排及 Evidence v3 包内+旁路双复算守卫（`821de7d`）。
   - **分层 `p99_us` SLA 契约 (`scenarios/mixed_frozen.json`)**：按业务负载特征建立四档独立阈值——默认稳态 **`100 ms`**（`100,000 us`）、`64 MiB full` 与 `8/revision:events` **`300 ms`**（`300,000 us`）、`8/h{1,2,3}:events` **`1000 ms`**（`1,000,000 us`）、`8/rotation:events` ACME 全周期 **`5000 ms`**（`5,000,000 us`）。

---

## 2. 已验证实测数据

| 验证项目 | 运行标识 / 环境 | 实测结果 |
| :--- | :--- | :--- |
| **隔离 PostgreSQL 实库探针 (`pg_live`)** | `P2.1_r2` (`run-p21-20261218T160520Z`)<br>Docker `postgres:18.6-trixie --network none` | **`6/6`** 全通过（`A`/`B` × `all` / `postgres` / `postgres,embedded-dns`），每格 `tables_created=23`、`after_rev=6`、容器 **`residuals=0`** |
| **27 格隔离跨版本兼容矩阵 (`G4.2`)** | `run-g42-20261218T125025Z`<br>`pair=85482e58...`, `coordinator_v2` Gen `111` | **`27/27`** 全通过（`observed=27, passed=27, failed=0`），**`81`** 个独立 `execution/process/instance` SHA-256 标识，2× 7-VM 复检 **`residuals=0`** |
| **7-VM `O -> A'` 迁移与 `A''` 等价性 (`P2.4a_r2`..`P2.4c_r2`)** | `be6717b0...` & `85482e58...`<br>7-VM `CLOCK_MONOTONIC_RAW` + `watchdog_307_v2` | `ctrl` 时钟因果界误差 **`e_k <= 0.373 ms`**（远低于 `20 ms` 上限）；`P2.4c` 看门狗自停 `heartbeat_expired=2.246 s` (~`2.25 s`) / `manager_eof=0.132 s` (~`0.13 s`)，`/obs/` 关窗延迟 `199.757 ms`（Round 2 `max_obs_close_s=0.1721 s`），`leftover_processes=0` |
| **真实 `3 × 5 min` (`900 s`) 控制面遥测 (`G5.2`)** | `run-g52-20261218T133957Z` (`simultaneous` + `8/revision`) | `8/revision` 修订收敛 `p99 = 144.97 ms`（`144,971 us`, `A'`）/ `141.19 ms`（`141,189 us`, `B'`）；`rotation` ACME DNS-01 轮换 **`2.47 s`**（`2,473,365 us`, `A'`）/ `0.48 s`（`477,758 us`, `B'`）；`ctrl` 峰值 RSS **`38,248,448 B`**（`36.5 MiB`, `A'`）/ `38,608,896 B`（`36.8 MiB`, `B'`） |

---

## 3. 发布就绪状态（诚实边界说明）

- **已闭合项**：离线双冷构建 `5/5` 逐字节一致、`bwrap` 内 `zephrys` OWASP CRS v4.25.2 FTW **`4950/4950`**（`319` 文件、`4956` 阶段、`failed=0, skipped=0`）、隔离 Docker `pg_live` **`6/6`**、7-VM `G4.2` (`27/27`)、`G4.3` 单边缘升回退及 `G2.3` (`1,872/1,872`) 均已实测通过且零残留。
- **待闭合前置发布项**：
  1. `G5.2` 全量矩阵尚余 **`52/54`** 格待续跑（`G5.3` `53/53`、`G1.2` `2h` 240 区间、`G1.3` `24h` 2880 区间依依赖顺序保持 **`blocked`**）；
  2. 外部联网 `cargo-deny` 实检及完整外部 CI 发布总闸门尚未执行（当前保持 `blocked`，未伪造豁免或推荐发布）。
