# E08 / E09 离线证据

范围：按 `../EVOLUTION_PLAN.zh-CN.md` §5，依赖 E05 离线通过（交接输入，未重跑）。只覆盖 Edge `881f83cb72a9ad3fa7a0d5de47339eb88268c0b7` 加本轮工作树，默认特性、测试构建；不是六仓 A/B。`Cargo.lock` SHA-256 `6554ab09932fe7e3413a4530d1961ce89535ae87875f423ae15b0eac6b7b724c`。没有调整默认分块、预取、配额、监听或运行时配置。

## E08：可以定制签发，尚不能证明跨代分流，保持实验路径关闭

| 本地证据 | 可证明的边界 |
| --- | --- |
| `Cargo.lock`：`quinn` 0.11.12、`quinn-proto` 0.11.19、`quinn-udp` 0.5.16 | Quinn `src/lib.rs` 重导出 `ConnectionId`、`ConnectionIdGenerator`、`EndpointConfig`；`quinn-proto/src/config/mod.rs` 的 `cid_generator` 接受每端点生成器工厂，默认是 `HashedConnectionIdGenerator`。 |
| `quinn-proto/src/cid_generator.rs`；`crates/nozdormu-edge-h3/tests/generation.rs` | 测试编译并注册工厂，直接调用同一工厂生成 CID。trait 有 `generate_cid`、`cid_len`、`cid_lifetime` 及可选 `validate`（默认放行，非归属凭据）。生成方法没有连接或握手上下文；确定性明文字段仅供测试，不符合生产熵和不可关联要求。 |
| `crates/nozdormu-edge/src/{socket,runtime}.rs`、`crates/nozdormu-edge-h3/src/server.rs` | UDP 端口复用，每分片独立端点，当前使用默认配置；停止接收、GOAWAY、等待在途、关闭、限时 `wait_idle` 作用在本端点。四元组或易变槽位均不足以保持迁移后归属。 |

模型显式区分首次 Initial 与未知存量，用原始 DCID 记录重传，把已签发的多个 CID 关联至同一握手，再以代号、唯一进程实例和稳定分片查当前槽。就绪前不切换，回切仅换新连接，完成前拒绝排空；旧进程消失、同号复用、未知或历史 CID 均不得猜作新连接。这里只验证状态机：假设能识别报文类型、有可靠的 Initial 关联和签发登记、保留退役标记，未验证并发同步、容量、时效、碰撞、真实重传或超预算长流。

`BPF_PROG_TYPE_SK_REUSEPORT` 是 Linux 特定候选；现有安全 Rust 工厂不提供内核选择、跨进程同步或可撤回保证。仓库禁止 unsafe，平台能力、权限、独立受审边界和回切一致性均未证实，未加载程序、未改变网络。旧二进制需先兼容升级；管理端、缓存目录及其他可写状态需按实例隔离。保留 TCP 排空和客户端可选 H3 重连/H2 回退，恢复时延未知，不承诺崩溃迁移。尚缺授权窗口 ≥3 次、每次 ≥100 条存量加新建、关闭自动重试，逐连接记录代际、完成、复位、重试、超时、强关和摘要，并核对 H1/H2 和新握手。不能据此宣称无损。

## E09：本地功能口径

`crates/nozdormu-edge-proxy/tests/cache_regression.rs` 的 `evolution::` 五项单独执行 5 通过、0 失败、0 忽略，3 个原有测试被该过滤器排除。`ProxyPipeline::handle` 使用实际缓存、上游连接池及临时 `127.0.0.1:0` HTTP 桩。修复来自代码核对，以下为修复后结果，未取得修复前运行对照。

| 用例 | 结果与分母 |
| --- | --- |
| `full_64_mib_and_hot_ranges_have_exact_digests_and_no_refetch` | 64 MiB 按递增 `u64` 小端字填充；默认 1 MiB 分块，L1 64 块 / 67,108,864 B。首次 200 MISS 回源 1 次、67,108,864 B；再读完整 200、3 个 206（跨块、尾块、末字节）、1 个越界 416，新增回源 0。对 200/206 验长度、Content-Range、逐字节和整体及分段 SHA-256。 |
| `ignored_range_and_three_aligned_chunks_reconstruct_the_same_slice` | 同一 2,097,153 B 对象，冷 `bytes=1048575-`；三次对齐 206 或一次忽略 Range 的 200，均取回 2,097,153 B，交付 1,048,578 B。随后 Range、全量各 HIT，新增回源 0。 |
| `cold_cross_chunk_rejects_changed_etag_bad_extent_and_short_read` | 7 个负例：ETag 变化、补块错位、短体、首块错位、意外 416、503、忽略 Range 且版本变化。均拒绝拼接，返回 502；无效块未登记，不把已知总长改短。 |
| `purge_during_refill_cannot_publish_old_chunk_over_new_version` | 在旧补块挂起时发本地 Delete 并填入新首块，释放旧响应后旧读失败，新版跨块连续 MISS、HIT 均正确，共 4 次回源。 |
| `shield_coalesces_64_overlapping_cold_requests_and_serves_a_hot_hit` | 前层仅转发，Shield 使用默认缓存。以第 64 个同键请求到达后放行首个源站响应的离线门闩代替延迟模型。前层 64 → Shield 64（核对 hop=1）→ 源站 1，16,384 B；64/64 个 200 内容一致，1 个 MISS。额外热读后 Shield 累计 65，源站仍为 1。 |

`crates/nozdormu-edge-proxy/src/cache_fsm.rs` 现在核对首块及补块区间、响应状态、实体总长与实收长度；强 ETag 补发 If-Range，拒绝变更或弱 ETag 拼接；检查当前元数据、失效水位和位图，再发布补块，避免直接复用上个版本的块或用旧位图覆盖先前补块。缺少 ETag 的既有兼容路径不能识别等长静默换版；上述并发用例不能证明所有多线程交错下元数据和块原子切换。

未做协议分栏带宽、Web Polygraph、netem、设备读、10 分钟淘汰或 16,000 键冷读；未测首字节、锁等待、淘汰耗时，不推断吞吐或物理盘读量。回退时恢复先前代理制品与参数，测试使用进程内状态和专用临时目录，不清空现有缓存。

## 复算与缺口

已执行（从 Edge 仓根运行）：

```sh
flock /tmp/nozdormu-evolution-cargo.lock cargo test --locked --offline -p nozdormu-edge-h3 --test generation
flock /tmp/nozdormu-evolution-cargo.lock cargo test --locked --offline -p nozdormu-edge-proxy --test cache_regression evolution:: -- --test-threads=1
cargo fmt -p nozdormu-edge-cache -p nozdormu-edge-proxy -p nozdormu-edge-h3 -- --check
git diff --check
```

模型 3/3、代理新增 5/5，限定三包格式和 diff 通过；`cargo fmt --all -- --check` 包含仓外 path 依赖，在 Dredge、Zephrys 上有格式差异，未改。共享锁长时间占用，后续回归排队取消，**以下尚未执行**。`crates/nozdormu-edge-cache/tests/cache_engine_tests.rs` 中半开 SWR/SIE 窗口和 2 MiB L1 + Always 准入的 64 MiB 重开检查点仅已编写，逻辑读取量、既有断读恢复和 SWR/SIE 端到端结果仍待核对。E09 不作整体验收通过结论。

```sh
flock /tmp/nozdormu-evolution-cargo.lock cargo test --locked --offline -p nozdormu-edge-proxy -p nozdormu-edge-cache --lib --tests -- --test-threads=1
flock /tmp/nozdormu-evolution-cargo.lock cargo test --locked --offline -p nozdormu-edge --test stage2_e2e -- --test-threads=1
```
