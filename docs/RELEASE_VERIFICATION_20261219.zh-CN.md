# `nozdormu-edge` 发布验证与演进核验报告（2026-12-19）

> 本文档汇总 `nozdormu-edge` 在 `B''`（`01b9ee863d2783622c8c431853397effb6d5d694`）与 `A'`/`A''` 对照基准下的架构变更、离线内存/延迟实测、7-VM 实机验证数据及当前诚实的发布就绪状态。所有数值均来自已归档的验证产物与仓库实测记录。

---

## 1. 核心架构与代码变更

1. **内存分配器与安全边界 (`mimalloc v3`)**
   - 接入 `crates.io` `mimalloc 0.1.52 -> libmimalloc-sys 0.1.49`，工作区 `10` 个 crate 全量启用 `#![forbid(unsafe_code)]`，`xtask policy` 校验通过 `284` 个激活目标包。

2. **`D1` 正交角色拆分与 `lease_epoch` 单写者交接**
   - 将进程角色 `--role native|front|worker` 与部署模式 `--mode standalone|cluster` 正交解耦（`crates/nozdormu-edge/src/{front,worker,ipc}.rs`）；
   - 引入持久化 `lease_epoch` 单写者租约门控：新 `worker` 接管写入权后自动封锁旧代次写入并执行只读排空同步中止保护（`crates/nozdormu-edge/tests/d1_front_worker_handover.rs` **`2/2`** 通过，含 4 分片切分与 5 项租约负向测试）。

3. **`D2` 全量有序 Purge 保留、`cache_epoch` `CE-01..CE-11` 与 5 切点原子持久化**
   - 取消早期水位线截断上限，完整保留有序 Purge 水位线并引入 `ORD1` 顺序见证；
   - 实现 `cache_epoch` 跨层隔离（`CE-01..CE-11`，覆盖 S3-FIFO/NVMe 存储、T1-T4 `ChunkLock`、`ReadWatcher` 在途防混接与 `304` 复活拒收：`crates/nozdormu-edge-cache/tests/ce_epoch_isolation.rs` **`6/6`** 与 `crates/nozdormu-edge/tests/ce_epoch_cluster_gates.rs` **`3/3`** 通过）；
   - 实现 5 切点密钥环与加密快照 `fsync` 原子落盘与 `oversize_isolated` `64 MiB` 超限隔离（`crates/nozdormu-edge-agent/tests/d2_d3_d4_edge_gates.rs` **`3/3`** 通过，含 `D3` 兼容门禁与 `D4` `/obs/{session_id}` 只读高水位观测）。

4. **`move.patch` Purge 所有权转移优化 (`01b9ee8`)**
   - 在 `crates/nozdormu-edge-agent/src/applier.rs` 中将 Purge 水位线列表更新由逐批克隆重组改为所有权转移（`std::mem::take`），消除 `B'`/`B''` 在高水位线规模下的冗余内存拷贝与延迟放大（同步更新 `state_compat.rs` 回归测试）。

---

## 2. 已验证实测数据

| 验证项目 | 运行标识 / 环境 | 实测结果 |
| :--- | :--- | :--- |
| **Purge 水位线延迟与内存配对试验 (`G4-retention-mem-261218`)** | `run-20261217T204218Z`<br>`8` 格 × `6` 对 × `4` 进程 = **`192`** 独立子进程 | `65,535` 额外水位线（`65,536` 总保留）下站点更新延迟 **`-43.04%`**（`distinct`: `11.00 ms -> 6.35 ms` 中位值，均值 `-43.0363%`）/ **`-41.28%`**（`repeated`: `11.00 ms -> 6.66 ms` 中位值，均值 `-41.2796%`）；全 `8` 格常驻内存均满足 CI95 上界 `<= +5%` 非劣效（`65535_distinct` `ru_maxrss` `-13.81%`）；`B` 见证 `36` 次非零移动、`A` `0` 次 |
| **单边缘 `VM 303` `A' -> B' -> A'` 升级与完整回退 (`G4.3`)** | `run-g43-20261218T125025Z`<br>`coordinator_v2` Gen `112` | `B'` (`90dc456b...`, `inc=42`, `lease_epoch=2`) 连续 `5` 次修订（`delta_batches=4`, `snapshots=4`, `purge_moved=4`, `purge_retained=33`）；在途 `64 MiB`（`67,108,864 B`）流持有期间反向恢复原证书（`rev=158`, `e6c2c694...`）与新握手、H1/H2/H3 全通并完整读至 EOF（`sha256=07f7f902...`）；`inc=43` `A'` 接管后 Step 5 二次恢复 `business_writes=0`、`table_swaps=0`、`residuals=0` |
| **实机同连接多协议无损热切换 (`G2.3`)** | `run-g23-20261218T125025Z`<br>`VM 303`, `H1/H2/H3` 各 `3` 轮 | **`1,872 / 1,872`** 传输全部成功（`9` 次切换，每轮 `104` 在途 + `104` 新建），**`0` 错误 / `0` 异常 / `0` 排空超时**（10 项连接/协议计数器全 `0`） |
| **真实 `3 × 5 min` (`900 s`) 混跑遥测 (`G5.2`)** | `run-g52-20261218T133957Z`<br>`simultaneous` + `8/revision` | `edge303_worker` 峰值 RSS 下降 **`-42.8%`**（`256,442,368 B` (`256.4 MB` / `244.6 MiB`) -> `146,722,816 B` (`146.7 MB` / `139.9 MiB`)）；综合 `data_p99 = 4.80 ms` (`A'`) / `4.28 ms` (`B'`)；分项 `A'` 实测：`H2 = 1.99 ms`（`1,994 us`）、`H3 = 2.14 ms`（`2,140 us`）、`hot = 1.97 ms`（`1,969 us`）、`range = 5.55 ms`（`5,546 us`）、`64 MiB full = 150.95 ms`（`150,949 us`）（`B'` 对应为 `1.81 ms` / `1.99 ms` / `1.87 ms` / `3.06 ms` / `131.86 ms`） |

---

## 3. 发布就绪状态（诚实边界说明）

- **已闭合项**：`D1`~`D4` 单测与集群门禁、`G4-retention-mem-261218`（`192` 进程）、`G4.2`（`27/27`）、`G4.3`（4 项正向执行证明 + 反向换证 + 零写二次恢复）、`G2.3`（`1,872/1,872` 无损切换）及 `bwrap` FTW `4950/4950` 均已实测通过且零残留。
- **待闭合前置发布项**：
  1. `G5.2` 剩余 **`52/54`** 标定矩阵、`G5.3`（`53/53`）、`G1.2`（`2h` / `240` 区间）及 `G1.3`（`24h` / `2880` 区间）长稳门禁仍保持 **`blocked`**；
  2. 外部联网 `cargo-deny` 实检及完整外部 CI 发布总闸门尚未执行。
