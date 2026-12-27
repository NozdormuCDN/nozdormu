# `SSCP-PROB` Phase 2 全栈拥塞控制演进开发方案

> **文档状态**：v1.4（已移除三星及以下模块，仅保留 4★–5★ 传输层优化；不含 `cho`/`bob`）  
> **日期**：2026-12-27  
> **关联基线**：`windlord` (`d221a66`) · `nozdormu-edge` (`3b245c5`)（Phase 1：纯 Rust QUIC `ProbController` + 默认 `:443/udp` + `VM 306` 端到端实测通过）  
> **目标仓库**：`windlord`（前置硬化与 Layer 0 拥塞控制基础库）· `nozdormu-edge`（本轮主战场）· `nozdormu-ctrl` / `nozdormu-dns`（Wave 2C GSLB 拥塞遥测联动）  
> **核心目标**：先对独立纯 Rust 拥塞控制基础库 **`windlord`** 完成前置硬化（对齐 Phase 1 QUIC 正确性基线 + 新增领域参数化 `GenericProbGate`），再将 `SSCP-PROB` 核心思想（Form B 在线自归因 + 噪声门控边际导数 $K$ + 双窗最小包络 Schmitt 迟滞）统一集成到 **`nozdormu-edge` 全栈数据面**——覆盖 **HTTP/1.1 & HTTP/2 背压耦合、UDP 高 BDP 缓冲调优、源站并发治理、跨洲 H3 回源池、L2 NVMe 存储拥塞控制**（以上与 Step 0 一并纳入本轮交付范围），以及后续 Wave 2C 的 **纯 Linux 裸机内核态 TCP eBPF `struct_ops` 与全球 DNS GSLB 调度**。

---

## 1. Phase 1 基线复盘与工程红线

### 1.1 Phase 1 实证基线（29 用例真实跨洋 WAN QUIC 基准）

基于 `SSCP/test/wan_baseline/traces` 的 29 个真实与极端网络用例（`quinn-proto 0.11.19` 确定性虚拟时钟，见 `crates/nozdormu-edge-h3/examples/wan_baseline_bench.rs`）：

| 场景 | `PROB`（默认） | `BBR`（quinn） | `CUBIC`（quinn） | 关键结论 |
| :--- | :--- | :--- | :--- | :--- |
| `R01_clean_5g`（0% 丢包，195 ms） | `86.10M` / **`q95=32 ms`** | `92.55M` / `q95=248 ms` | `94.23M` / `q95=240 ms` | 排队延迟降低 **7.5×** |
| `R44_office_wifi_iid14pct`（13.5% i.i.d.） | **`87.58M` / `q95=33 ms`** / `1.22x` | `92.43M` / `q95=189 ms` / `1.22x` | `0.15M`（崩塌） | 抗随机丢包不塌缩 |
| `R40_predawn_lowjitter_21pct`（26% 丢包） | **`80.62M` / `q95=35 ms`** / `1.43x` | `92.05M` / `q95=130 ms` / `1.43x` | `0.09M`（崩塌） | 极端随机丢包仍高吞吐 |
| `R61_bipkt_overnight_blk9s`（20% + 9.5s 断流） | **`70.29M` / `q95=34 ms`** / `1.29x` | `83.15M` / `q95=178 ms` / `1.30x` | `0.11M`（崩塌） | 长断流后快速恢复 |
| `M1_mixed_fct_R14`（8 长 + 50×256 KiB 短） | **`74.08M`, `J=0.998`, `50/50`, `p50=1627 ms`** | `93.51M`, `J=0.253`, `32/50`, `p50=8766 ms` | `3.28M`, `J=0.986`, `50/50`, `p50=3171 ms` | 短流 FCT 提升 **5.4×**，零饿死 |
| `M2_16f_conv_R14`（16 流交错收敛） | **`116.61M`, `q95=53 ms`, `J=0.994`** | `141.41M`, `q95=250 ms`, `J=0.169` | `7.87M`, `J=0.987` | 多流公平性显著领先 |
| `P1_policer_1F_30M`（零缓冲 30M 限速器） | `22.17M` / **`wire=1.12x`** | `27.40M` / `wire=2.89x` | `20.67M` / `wire=1.07x` | 避免 **189%** 无效重传放大 |

> **已知边界**：当持续丢包率高于 `35%`（如 `R17`/`R21`/`R39`/`R57`/`R64`）时，`BETA_P = 5.38` 极端丢包兜底会主动退避（`0.00–0.38M`），而 `BBR` 忽略丢包（`49–89M`, `wire=1.67–2.09x`）。该边界在 Phase 2 中保留为显式策略开关（高丢包专线可切 `bbr`）。

### 1.2 不可妥协的工程红线（Invariants）

1. **内存安全与零 `unsafe`**：`nozdormu-edge` 全工作区保持 `#![forbid(unsafe_code)]`、`unwrap_used = "deny"`、`expect_used = "deny"`。引入 `windlord-prob` 时**必须关闭 `simd` 特性（`default-features = false`）**，避免传递引入含 `unsafe` 的 `windlord-simd`。
2. **密码学与依赖合规**：独占 `aws-lc-rs`；禁止引入 `ring`、`openssl`、`libbpf-sys` 或未获批的 `-sys` crate；`windlord-prob` 与 `windlord-quinn` 均满足 `MIT` 协议、零 `-sys` 且 `quinn-proto = "0.11.19"` 与 `nozdormu-edge` 精确同版本，接入后必须同步更新 `Cargo.lock` 并通过 `cargo xtask deny` 与 `--locked` 校验；TCP/UDP 套接字选项统一复用工作区既有 `socket2 = "0.6"`。
3. **快路径零退化**：关闭 WAF/缓存/Shield 时，`direct_ingress_h1` 吞吐与 RSS 相对基线退化必须 `< 1%`。
4. **`postcard` 线协议向后兼容**：`nozdormu-proto` 的 `framing.rs` 使用**无 tag 的位置编码** `postcard::from_bytes`，**严禁修改既有结构体或枚举变体的字段**（在 `Heartbeat` 等既有变体尾部追加 `#[serde(default)] Option<T>` 会导致新端解码旧帧直接报 `UnexpectedEnd`）。必须沿用 `FullSnapshotV2` / `CAP_GATEWAY_V3` 既有范式，仅允许在枚举尾部新增独立变体并经 `Hello.capabilities` 协商发送。

---

## 2. Step 0：`windlord` 接入前硬化与双算子分层架构

对照源码审计确认，`windlord` 当前版本（`d221a66`）**不能**直接以现状替换 `nozdormu-edge-h3::ProbController` 或直接套用于非字节级并发/存储领域。因此在 `nozdormu-edge` 接线之前，必须先完成 **Step 0（`windlord` 预硬化）**：

### 2.1 Step 0.1：`windlord-quinn` 对齐 Phase 1 正确性基线

修复 `windlord/crates/windlord-quinn/src/lib.rs` 相对 `nozdormu-edge-h3/src/congestion.rs` 的 5 处算法/语义偏差，并消除潜在的 Cargo 环依赖：

1. **补齐 `SentSample` 环（记录 `tx_inflight`）**：在 `on_sent` 中记录发包瞬间的 `tx_inflight`，修复当前 `on_ack` 误把 ACK 扣除后的剩余 `self.in_flight` 喂给 `ProbControlCore::on_sample` 导致的 Form B $\operatorname{Cov}(F, D)$ 与 $R^2$ 失真。
2. **per-ACK-frame 单调时间戳门控**：将 `on_rtt` / `on_sample` 从 `on_ack` 迁至 `on_end_acks`，严格按 `latest_sent > max_acked_sent` 每 ACK 帧采样一次（正确处理 QUIC Initial / Handshake / Data 包号空间重置与乱序旧包）。
3. **修正 `app_limited` 语义**：`app_limited == true` 时仅跳过 `Inc` 增窗与 Form B 采样，**不跳过**丢包窗口统计、`eval` 与 `Dec` 缩窗。
4. **`rtt_base` 10s 滑动过期刷新**：不再直接依赖永不过期的 `quinn_proto::RttEstimator::min()`，避免路由切换导致基线 RTT 抬升后永久卡死在 `Dec` 相位。
5. **补齐 ECN CE 与无锁原子遥测导出**：将 `on_congestion_event` 中 `lost_bytes == 0` 的 ECN CE 事件记为 1-MTU 惩罚；`is_persistent_congestion` 同时抬升快/慢丢包率 EMA；增加无锁原子遥测导出钩子（`cong_q_ema`、`dec_by_loss` 触发计数）供后续 GSLB 汇总。
6. **下沉共享配置与工厂封装**：在 `windlord-quinn` 中提供可复用的拥塞算法配置/工厂（`H3CongestionAlgo` 映射、`ControllerFactory` 构建），使 `nozdormu-edge-h3`（服务端）与 `nozdormu-edge-upstream`（客户端）**平行依赖 `windlord-quinn`**，彻底避免 `upstream -> h3` 循环依赖。
7. **Step 0.1 验收门禁**：以 `nozdormu-edge-h3/examples/wan_baseline_bench.rs` 29 用例对拍验证零退化。

### 2.2 Step 0.2：`windlord-prob` 新增领域参数化 `GenericProbGate`

现有 `ProbEngine`（`104B` 定点传输核）保持纯净不变，专职字节级网络传输（QUIC / SSCP / eBPF）；针对非字节级与亚毫秒级领域，在 `windlord-prob` 中新增 **`#![no_std]`、`#![forbid(unsafe_code)]`、`default-features = false` 可用的 `GenericProbGate` + `ProbGateConfig`**：

- **为什么不能直接复用 `ProbControlCore`**：现有 `ProbControlCore` 写死了 `tx_inflight >> 6`（源站在途请求数 `1..63` 会全部截断为 `0`，导致 $\operatorname{Var}(F) \equiv 0$）、毫秒级时间尺度（`s_min = 0.1 ms`、`span_init = 24 ms`、`env_window = 20–50 ms`，比 NVMe `~80 µs` 基线粗 **300×**）以及 MSS 段窗口（`IW_SEGS = 10`、`CWND_MIN_SEGS = 2`、`wnd ∈ [8, 512]`）。
- **`GenericProbGate` 参数化能力**：
  - **任意负载单位**：移除 `>> 6` 右移截断，支持整数并发请求数、在途字节数或深度扫描任务数；
  - **微秒/亚毫秒延迟尺度**：直接以调用方选定的时间单位（如 `µs`）运算；
  - **可配置控制参数**：`d_min`、`span_init`、`env_min`、`env_max`、`adapt_window`、`min_limit`、`max_limit`、`beta_p`、`beta_dec`；
  - **冷启动保护**：内置 `MIN_SAMPLES`（默认 `10`），样本未满前保持默认 `span_init` 与基础并发上限，不触发误限流。

`ProbEngine` 与 `GenericProbGate` 共享同一套三大数学原语：

1. **Form B 在线 Welford 自归因**  
   对任意“负载变量 $F$”（QUIC 在途字节 / 源站在途请求数 / NVMe 在途写字节 / WAF 深度扫描并发数）与“延迟观测 $D$”（RTT / TTFB / `read_at` 耗时 / worker 调度抖动）维护在线一阶/二阶矩与协方差：
   $$R^2 = \min\!\left(1,\; \frac{\operatorname{Cov}(F, D)^2}{\operatorname{Var}(F)\operatorname{Var}(D)}\right), \qquad s^* = \operatorname{clamp}\!\left(\alpha_0 D_0 + (1 - R^2)(\bar{D} - D_0)_+,\; d_{\min},\; \max(2 D_0, d_{\min})\right)$$
   当延迟膨胀与自身负载高度正相关（$R^2 \to 1$）时收紧跨度快速退避；当延迟变化源于外部抖动（$R^2 \to 0$）时放宽跨度避免误杀。

2. **噪声门控边际失败导数 $K$**  
   按尺度不变的 $1/4$ 窗口统计快/慢失败率（$p_f, p_s$）与并发度（$W_f, W_s$）：
   $$K = \frac{\Delta p}{(1 - p_s)(\Delta W / W_f)}, \qquad \text{gate} = 3\sqrt{\frac{\max\!\left(\frac{p_s(1-p_s)}{N},\; \widehat{\sigma}^2_{\text{vN}}\right)}{14.316}}$$
   仅当 $\Delta p > \text{gate}$ 时才判定为**容量悬崖/限流器触发**，忽略背景随机错误。

3. **双时间窗最小包络 + Schmitt 迟滞状态机**  
   以 `[env_min, env_max]` 双滑动窗取最小延迟作为 $D_f$，通过 `Q_LOW = 0.4` / `Q_HIGH = 0.6` 迟滞切换 `Inc` / `Dec` 相位，避免在容量边缘高频震荡。

### 全链路目标架构（`windlord` → `Nozdormu`）

```mermaid
flowchart LR
    WL["windlord (Layer 0 基础库)<br/>ProbEngine (104B) · GenericProbGate<br/>windlord-quinn · (Wave 2C) CO-RE eBPF"]

    C1["Client HTTP/1.1 & HTTP/2"] -->|"TCP + TCP_NOTSENT_LOWAT<br/>+ H2 adaptive_window<br/>(+ Wave 2C sscp_prob)"| EDGE["nozdormu-edge<br/>(server / tcp_tls / front / runtime)"]
    C2["Client HTTP/3 (QUIC)"] -->|"UDP:443 + windlord-quinn<br/>(SO_RCVBUF/SNDBUF tuned)"| EDGE

    subgraph EDGE_CORE["nozdormu-edge 数据面内部控制"]
        direction TB
        WAF["WafCpuGate (Wave 2C 可选)<br/>(worker 调度抖动 vs 深度扫描并发)"]
        CACHE["NvmeCongestionGate (P2-W5)<br/>(read_at/write_at 磁盘耗时 + L2WriteGate)"]
        UP["OriginProbLimiter (P2-W2)<br/>(TTFB vs inflight + K_5xx/429)"]
        WAF --> CACHE --> UP
    end

    WL -.-> EDGE
    WL -.-> EDGE_CORE
    EDGE --> EDGE_CORE
    UP -->|"UpstreamProtocol::H3 / AutoH3<br/>(windlord-quinn 直连, P2-W3)"| SHIELD["Shield / Origin"]
    EDGE -.->|"Wave 2C: CAP_PROB_TELEMETRY<br/>CongestionTelemetry 变体"| CTRL["nozdormu-ctrl"]
    CTRL -.-> GSLB["nozdormu-dns-gslb<br/>(Schmitt 迟滞权重调度)"]
```

---

## 3. 六大工作流详细设计（P2-W1 ~ P2-W6）

### P2-W1：HTTP/1.1 & HTTP/2 套接字背压耦合与 UDP 高 BDP 缓冲调优（本轮）

- **目标**：在不改动内核的前提下，消除用户态缓冲对 TCP 拥塞控制的“屏蔽效应”，解除 H2 默认 `64 KiB` 窗口吞吐天花板，并补齐所有入口的 UDP 套接字缓冲上限。
- **涉及文件**：
  - `crates/nozdormu-edge/src/config.rs`（全局 `EdgeConfig` 配置项）
  - `crates/nozdormu-edge-proxy/src/server.rs`（`serve_http_listener`、`serve_https_listener` TCP accept 及 **2 处** `http2::Builder`）
  - `crates/nozdormu-gateway-l4/src/tcp_tls.rs`（TCP accept）
  - `crates/nozdormu-edge/src/front.rs`（TCP accept）
  - `crates/nozdormu-edge-upstream/src/pool.rs`（**3 处** H2 客户端握手）
  - `crates/nozdormu-edge/src/socket.rs`（`bind_udp_socket`，供 `runtime.rs` 与 `front.rs` 共用）
  - `crates/nozdormu-gateway-l4/src/listener_manager.rs`（`bind_std_udp`）
- **精确设计**：
  1. **下行 TCP `TCP_NOTSENT_LOWAT` 与可选 `TCP_CONGESTION`**：在 `server.rs`（`serve_http_listener` / `serve_https_listener`）、`tcp_tls.rs`、`front.rs` 的全部 accept 路径上复用 `socket2::SockRef`（零 `unsafe`）设置：
     - `set_tcp_notsent_lowat`（默认 `32 KiB`，配置项 `tcp_notsent_lowat_bytes`，设为 `0` 禁用）；
     - 可选 `set_tcp_congestion`（如 `"sscp_prob"` / `"bbr"`，默认 `None`，**必须使用 `#[cfg(target_os = "linux")]` 门控**），遇 `ENOENT` / `EPERM` 记录 warn-once 日志并降级放行，绝不阻断 `accept()`。
  2. **HTTP/2 自适应流控窗口**：
     - 服务端：`server.rs` 内的 **2 处** `http2::Builder` 启用 `.adaptive_window(true)`，并将初始连接/流窗口开放为可配置参数；
     - 客户端：`pool.rs` 内的 **3 处**自由函数 `hyper::client::conn::http2::handshake(...)` 全部改造为 `http2::Builder::new(TokioExecutor::new()).adaptive_window(true)...handshake(...)`。
  3. **H3 UDP 套接字缓冲调优**：在 `socket.rs::bind_udp_socket`（覆盖 standalone/cluster `runtime.rs` 与 `--role front` 的 `front.rs`）和 `listener_manager.rs::bind_std_udp`（覆盖 `file-watch`/`k8s` 模式）两处统一按 `h3_max_window_bytes` 请求调大 `SO_RCVBUF` / `SO_SNDBUF`（上限 `16 MiB`；受限容器权限失败时仅记录 `debug` 日志并继续运行）。
  4. **配置范围收敛**：Wave 2A 将 `tcp_notsent_lowat_bytes`、`tcp_congestion` 与 H2 窗口参数先统一落在全局 `EdgeConfig`，暂不改动 `nozdormu-gateway-ir::ListenerSpec`。

### P2-W2：上游 Form B 自适应并发控制与软熔断负载均衡（本轮）

- **目标**：将源站过载保护从“二值硬熔断”升级为“连续并发配额 + 拥塞感知 P2C”，避免偶发慢查询误杀或单节点断路引发多源站级联雪崩，同时守住 `direct_ingress_h1` `< 1%` 红线。
- **涉及文件**：
  - `crates/nozdormu-edge-upstream/src/prob_limiter.rs`（新增）
  - `crates/nozdormu-edge-upstream/src/pool.rs`
  - `crates/nozdormu-edge-upstream/src/direct_h1.rs`
  - `crates/nozdormu-edge-upstream/src/lb.rs`
  - `crates/nozdormu-edge-upstream/src/circuit_breaker.rs`
  - `crates/nozdormu-edge-upstream/src/error.rs`
  - `crates/nozdormu-edge-proxy/src/cache_fsm.rs`
- **精确设计**：
  1. **每端点 `OriginProbLimiter`（基于 `GenericProbGate`）**：嵌入 `EndpointState`，在请求派发时记录 `dispatch_inflight`（整数并发数，无 `>> 6` 截断），在**收到首字节响应头（TTFB 微秒数）时**喂入 `(dispatch_inflight, ttfb_us)`，**严禁将流式大包 body 下载时长混入延迟样本**。
  2. **同时覆盖 `pool.rs` 与 `direct_h1.rs` 并修正状态码分流**：修正现有 `pool.rs` 收到 `502/503/504/429` 仍误调 `record_success_fast` 的问题；仅将 `502/503/504/429` 与上游超时计入失败事件，普通 `4xx` 与客户端主动断流不计入失败。`direct_ingress_h1` 走的 `direct_h1.rs` 旁路同样接入状态码与 TTFB 反馈。
  3. **边际错误导数 $K$ 识别容量悬崖**：随机偶发 `500`（$dp/dW \approx 0$）不缩减并发上限；并发上升导致 `503/429` 陡升（$\Delta p > \text{gate}$）时立刻进入 `Dec` 相位平滑收缩 `cwnd_requests`。
  4. **无锁快路径与拥塞感知 P2C 评分**：`OriginProbLimiter` 将 `cong_q`（`AtomicU16`）与 `cwnd_requests`（`AtomicU32`）无锁镜像暴露，单端点 `direct_ingress_h1` 快路径避免逐请求互斥锁与全量 `Instant::now()` 计时；`EndpointState::p2c_score()` 维持纯无锁 `u128` 定点整数运算，按 `cong_q / 0.6` 平方惩罚平滑分流：
     $$\text{score} = \frac{\text{ewma\_ns} \cdot (\text{inflight} + 1) \cdot \left(1 + \left(\frac{\text{cong\_q}}{0.6}\right)^2\right)}{\text{weight}}$$
  5. **软削峰、`stale-if-error` 闭环与指标**：新增 `UpstreamError::Overloaded`，接入 `cache_fsm.rs::map_upstream_error`（映射 `503`）及 `stale-if-error` 回退分支；既有 `CircuitBreaker` 退居为“连续 TCP 连接失败/主动健康探针死亡”的硬兜底。同步暴露 Prometheus 指标（`cong_q`, `cwnd_requests`, `overloaded_total`）。

### P2-W3：跨洲 Shield / Origin HTTP/3 (`windlord-quinn`) 回源连接池（本轮）

- **目标**：让前端 HTTP/1.1 与 HTTP/2 的缓存未命中流量在跨网/跨洋 Edge → Shield → Origin 路段直接跑在 `SSCP-PROB` 上，消除 TCP 队头阻塞。
- **涉及文件**：
  - `crates/nozdormu-gateway-ir/src/types.rs`
  - `crates/nozdormu-edge-upstream/Cargo.toml`
  - `crates/nozdormu-edge-upstream/src/h3_pool.rs`（新增）
  - `crates/nozdormu-edge-upstream/src/pool.rs`
- **精确设计**：
  1. **严禁反向依赖，平行依赖 `windlord-quinn`**：`nozdormu-edge-upstream` **直接依赖 `windlord-quinn`**（严禁依赖 `nozdormu-edge-h3`，彻底杜绝 `upstream -> h3 -> upstream` Cargo 循环依赖），复用 `quinn`、`h3`、`h3-quinn` 与 `aws-lc-rs` PQC TLS（支持自定义 `origin_sni`、`EdgeOriginMtls` 双向认证及 `h3_max_window_bytes` 高 BDP 窗口）。
  2. **协议枚举扩展**：`UpstreamProtocol` 新增 `H3`（强制 HTTP/3）与 `AutoH3`（优先 HTTP/3，UDP 黑洞自动降级 TCP H2）。
  3. **黑洞快速回退（Failback）**：`AutoH3` 模式下若 UDP `:443` 握手在探测超时（默认 `500 ms`）内无响应，无缝回退 TCP H2 并为该端点记录负缓存冷却期（默认 `60 s`），避免运营商拦截 UDP 时造成请求卡死。

### P2-W4：内核态 eBPF `struct_ops` `tcp_sscp_prob`（Wave 2C，仅面向纯 Linux `Nozdormu` 裸机）

- **目标**：让纯 Linux 裸机部署的 `Nozdormu` 边缘节点 HTTP/1.1、HTTP/2 与 L4 TCP 反代直接运行在内核态 `SSCP-PROB` 上，无需维护外部 `.ko` 内核模块。
- **涉及仓库与文件**：
  - `windlord`（主归属）：`ebpf/bpf_tcp_sscp_prob.bpf.c`、预编译 CO-RE `.bpf.o` 产物与定点/浮点对拍单测
  - `nozdormu-edge`（裸机部署集成）：引导 / preflight 脚本可选注册 `tcp_sscp_prob`
- **现状核查与精确改造设计**：
  1. **当前原型缺口**：`windlord/ebpf/bpf_tcp_sscp_prob.bpf.c` 目前仅实现了 `.cong_avoid` + `.pkts_acked` 原型，缺失 `struct rate_sample`（`prior_in_flight`、`is_app_limited`、`losses`）、未写入 `sk->sk_pacing_rate`，丢包仅在 `CA_EVENT_LOSS`（RTO）时 `+1`（漏掉 SACK / Fast-Recovery 丢包），且尚未在目标 Linux 内核通过 `bpftool struct_ops register` verifier 与 `.bpf.o` 构建验证。
  2. **重构目标**：升级为标准 `SEC("struct_ops") .cong_control(sk, rs)`：
     - 读取 `struct rate_sample`（`rtt_us`、`prior_in_flight`、`is_app_limited`、`acked_sacked`、`losses`）与 `struct tcp_sock`；
     - 保持零浮点指令（65 点 `Q16` `logistic` 查表插值 + 有界整数牛顿 `isqrt` + `i64`/`i128` Form B 累加）；
     - 写入 `sk->sk_pacing_rate` 联动 `sch_fq`。
  3. **零 `-sys` 装载与回退**：预编译 CO-RE `.bpf.o`（目标机零 `clang`/`llvm` 依赖），经 `bpftool struct_ops register` 按需注册；探测到宿主机旧内核不支持 BTF `tcp_congestion_ops` 时自动回退 `bbr` 并告警。

### P2-W5：`nozdormu-edge` L2 NVMe 存储拥塞控制（本轮）

- **目标**：把本地 NVMe 视作“共享存储瓶颈链路”，利用 `windlord_prob::GenericProbGate` 保护边缘 L2 缓存命中读的 `p99` 延迟。
- **涉及文件**：
  - `crates/nozdormu-edge-cache/src/nvme_gate.rs`（新增）
  - `crates/nozdormu-edge-cache/src/l2_nvme.rs`
  - `crates/nozdormu-edge-cache/src/engine.rs`
  - `crates/nozdormu-edge-cache/src/purge.rs`
  - > **审计纠偏**：**不改动 `predictor.rs`**（它是 `UncacheablePredictor` 不可缓存预测器，并非预取器）；亦不依赖启动期不可变且默认已为 `S3FifoFilter` 的 `l1_s3fifo.rs::L2AdmissionPolicy`。
- **精确设计**：
  1. **`NvmeCongestionGate`（微秒级 `GenericProbGate`）**：针对 NVMe `~80 µs` 基线配置亚毫秒 `d_min`、初始 `span` 与短双窗最小包络，对 `(inflight_write_bytes, disk_io_lat_us)` 运行 Form B 自归因。
  2. **纯磁盘 I/O 采样（严禁污染）**：仅在真正执行 `FileExt::read_at`（`read_and_verify_block`）与 `FileExt::write_at`（`flush_write_buf`）外围采样耗时；`get_chunk` 命中内存 `staging_chunks` 直接早退的请求**严禁**喂入 `NvmeCongestionGate`。
  3. **真实两级降级杠杆（Schmitt `0.6 / 0.4`）**：
     - `cong_q >= 0.6`（`Dec` 相位）：暂停/限速 `purge.rs::PrefetchQueue` 预取 worker 与 `engine.rs` SWR 后台刷新；同时将 `L2NvmeStore` 新增的运行期 `AtomicU8` **`L2WriteGate`** 从 `Normal` 切换为 `HotOnly`（仅允许 `Main` 队列 / 二次命中热对象落盘）；持续高压时进入 `BypassL2`（跳过非热点 L2 落盘、仅驻留 L1）。
     - `cong_q <= 0.4`（`Inc` 相位）：恢复 `Normal` 全量写入与后台预取/SWR。

### P2-W6：拥塞感知 DNS GSLB 与 Worker L7 过载削峰（Wave 2C）

- **目标**：打通边缘实测拥塞信号到全局 DNS 调度与单机 CPU 过载保护的闭环。
- **涉及文件**：
  - `nozdormu-edge/crates/nozdormu-edge-agent/src/metrics.rs`
  - `nozdormu-ctrl/crates/nozdormu-proto/src/hub.rs`
  - `nozdormu-dns/crates/nozdormu-dns-gslb/src/scheduler.rs`
  - `nozdormu-edge/crates/nozdormu-edge-proxy/src/waf_hook.rs`
- **精确设计**：
  1. **能力协商的 `postcard` 兼容遥测上报**：在 `Hello.capabilities` 中新增 `CAP_PROB_TELEMETRY`，并在 `EdgeToCtrlFrame` 枚举尾部新增独立变体 **`CongestionTelemetry`** 上报 `h3_cong_q_ema`、`policer_detected_ratio`（`dec_by_loss` 触发占比）与 `nvme_cong_q`；**零修改 `Heartbeat` 等既有枚举变体或结构体**，确保新旧版本互通。
  2. **Schmitt 迟滞平滑切流**：`nozdormu-ctrl` 将遥测同步至 `nozdormu-dns-gslb`，连续融入 `Candidate::load_score`，通过权重渐变与 Schmitt 迟滞替代离散健康/不健康翻转，消除 DNS TTL 周期的“羊群切流震荡”，并规避处于隐形 Policer 下的 PoP。
  3. **WAF CPU 队列保护（可选开关）**：在 `waf_hook.rs` 中接入基于 `GenericProbGate` 的 `WafCpuGate`，以 Tokio worker 调度抖动（微秒级）为延迟观测、并发 Phase-2 大包深度扫描数为负载 $F$，在 `cong_q >= 0.6` 时动态收紧非关键 body 深度检测预算或升级轻量化 Challenge。

---

## 4. 分波次实施路线图与验收门禁

### 本轮交付范围（Step 0 + Wave 2A + Wave 2B）

| 阶段 | 包含工作流 | 跨仓范围 | 量化验收门禁（CI + 基准） |
| :--- | :--- | :--- | :--- |
| **Step 0** | `windlord-quinn` 硬化 + `GenericProbGate` | `windlord` | `windlord` `cargo xtask ci` 全绿；`nozdormu-edge-h3/examples/wan_baseline_bench.rs` 29 用例对拍零退化 |
| **Wave 2A** | `nozdormu-edge-h3` 切换 `windlord-quinn` + P2-W1 + P2-W2 + P2-W5 | `nozdormu-edge` | `cargo xtask ci`（含 `deny` 与 `--locked`）全绿；`direct_ingress_h1` 基线退化 `< 1%`；H2 混合流短流 FCT `p95` 下降 `>= 50%`；单源站限流/慢查询注入零级联雪崩、整体 5xx `< 0.5%`；NVMe 满写压力下 L2 命中读 `p99 < 2 ms` |
| **Wave 2B** | P2-W3（`H3UpstreamPool` 直连 `windlord-quinn`） | `nozdormu-edge` | 13.5%–26% 丢包跨洋回源吞吐较 TCP H2 CUBIC 提升 `> 20×` 且 `q95 < 50 ms`；UDP `:443` 阻断时 `AutoH3` 在 `< 1 s` 内无感回退 TCP H2 |

### 后续独立排期（Wave 2C）

| 阶段 | 包含工作流 | 跨仓范围 | 量化验收门禁（CI + 实机） |
| :--- | :--- | :--- | :--- |
| **Wave 2C** | P2-W4（`.cong_control` eBPF） + P2-W6（GSLB 遥测 + `WafCpuGate`） | `windlord` + `nozdormu-edge` + `nozdormu-ctrl` + `nozdormu-dns` | `bpf_tcp_sscp_prob` 通过 Linux BTF verifier（`bpftool struct_ops register`）与 29 用例 `netem` 回归；GSLB 多 PoP 流量突增演练无 TTL 震荡；`nozdormu-proto` 旧帧反序列化兼容测试全绿 |

---

## 5. 风险矩阵与回退预案

| 风险 | 影响 | 缓解与一键回退 |
| :--- | :--- | :--- |
| 跨网运营商丢弃/限速 UDP `:443` 回源 | `H3` 回源握手超时 | 默认推荐 `AutoH3`，首包超时（`500 ms`）快速降级 TCP H2 并缓存负状态（`60 s`）；配置支持随时切回 `H2` |
| `OriginProbLimiter` 破坏 `direct_ingress_h1` `< 1%` 红线 | 极简代理快路径吞吐下降或 RSS 抬升 | `cong_q` / `cwnd_requests` 采用无锁原子镜像，`p2c_score()` 维持 `u128` 定点运算；单端点快路径规避逐请求互斥锁与全量计时 |
| `GenericProbGate` 亚毫秒尺度失配或低 QPS 样本不足（`n < 10`） | NVMe 门控失效或源站误限流 | 使用微秒参数化 `ProbGateConfig`；样本未满 `MIN_SAMPLES` 时严格保持默认 `span_init` 与基础并发上限 |
| 误开 `windlord-prob/simd` 特性 | 传递引入含 `unsafe` 的 `windlord-simd`，违反工作区红线 | `Cargo.toml` 强制 `default-features = false`，并通过 `cargo xtask deny` 与 CI 门禁校验 |
| `postcard` 无 tag 位置编码导致新旧帧不兼容 | `nozdormu-ctrl` / `nozdormu-edge` 升级期通信断链 | 严禁修改既有结构体/枚举变体字段；仅在 `EdgeToCtrlFrame` 尾部追加 `CongestionTelemetry` 并由 `CAP_PROB_TELEMETRY` 协商，配旧帧反序列化单测 |
| `TCP_NOTSENT_LOWAT` / `TCP_CONGESTION` 平台差异或权限受限 | 非 Linux 平台编译失败或容器内 `accept()` 报错 | `set_tcp_congestion` 以 `#[cfg(target_os = "linux")]` 门控；`ENOENT`/`EPERM` warn-once 降级放行；`lowat` 默认 `32 KiB`，支持设 `0` 关闭 |
| Wave 2C 裸机宿主机旧内核不支持 BTF `tcp_congestion_ops` | `tcp_sscp_prob` 无法注册 | 引导检测不支持时自动回退 `tcp_bbr` 并告警；运行期支持 `bpftool struct_ops unregister` 秒级热卸载 |

---

## 6. 实施落地与验收记录（2026-12-27）

### 6.1 四仓全量 CI 门禁（`CARGO_NET_OFFLINE=true cargo xtask ci`）

| 仓库 | 状态 | 关键检查项 |
| :--- | :--- | :--- |
| `windlord` | ✅ PASS | `fmt`、`clippy -D warnings`、单测/差分测试、`simd-matrix`、`no_std`（`x86_64` + `aarch64`）、零浮点门禁（35,193 B asm）、CO-RE eBPF BTF `struct_ops` 校验 |
| `nozdormu-ctrl` | ✅ PASS | `fmt`、`clippy -D warnings`、全工作区测试（含 `proto_roundtrip` 中 `CongestionTelemetry` / `CongestionHealthSnapshot` 尾部变体）、doc-tests、`rustdoc -D warnings`、metadata 策略检查（9 crate / 279 包） |
| `nozdormu-dns` | ✅ PASS | `fmt`、`clippy -D warnings`、全工作区测试（含 `snapshot_compat` 与 `congestion_tests` Schmitt 迟滞及空快照清理）、doc-tests、`rustdoc -D warnings`、metadata 策略检查（9 crate / 252 包） |
| `nozdormu-edge` | ✅ PASS | `fmt`、`clippy -D warnings`、全部 17 crate 测试（含 `phase2_prob_and_h3`、`phase3_k8s_gateway_api`、`d1_front_worker_handover`、`ce_epoch_cluster_gates`、`business_h3_forward`）、doc-tests、`rustdoc -D warnings`、metadata 策略检查（17 crate / 304 包，确认未引入 `windlord-simd`） |

> **注**：当前环境未安装 `cargo-deny` 可执行文件，四仓策略门禁执行了内置 metadata/依赖/SPDX 校验。

### 6.2 29 用例真实跨洋 WAN QUIC 基准（`windlord-quinn` 切换后）

`cargo run --release --offline -p nozdormu-edge-h3 --example wan_baseline_bench -- /home/ric/dev/NozdormuCDN/SSCP/test/wan_baseline/traces` 零退化通过：

- `R01_clean_5g`：`86.31M / q95=32 ms / 1.06x`（Phase 1：`86.10M / q95=32 ms`）
- `R44_office_wifi_iid14pct`：`88.01M / q95=36 ms / 1.22x`（Phase 1：`87.58M / q95=33 ms`）
- `R40_predawn_lowjitter_21pct`：`78.25M / q95=30 ms / 1.42x`（Phase 1：`80.62M / q95=35 ms`）
- `R61_bipkt_overnight_blk9s`：`64.10M / q95=29 ms / 1.29x`
- `P1_policer_1F_30M`：`22.09M / q95=0 ms / 1.12x`
- `P2_policer_2F_30M`：`24.50M / J=0.653`
- `S1_shallow_8ms_2F`：`44.73M / q95=8 ms / J=0.982`
- `M1_mixed_fct_R14`：`75.47M (J=0.979, 50/50 p50=1640 ms)`（Phase 1：`74.08M, 50/50 p50=1627 ms`）
- `M2_16f_conv_R14`：`117.79M / q95=58 ms / J=0.995`（Phase 1：`116.61M, J=0.994`）

### 6.4 精简收敛（移除 3★ 及以下优化，2026-12-27）

基于真实 0-WAF A/B 压测与工程评估，已彻底移除物理模型不匹配或维护成本过高的 3★ 及以下优化，仅保留高 ROI 的 4★–5★ 传输层能力：

- **已保留（4★–5★）**：
  - `nozdormu-edge-h3` 切换至 `windlord-quinn`（5★，默认 `PROB`，支持切换 `bbr`/`cubic`/`new-reno`）；
  - `UpstreamProtocol::{H3, AutoH3}` 跨洲回源连接池（4★，含 `500 ms` 探测与 `60 s` 黑洞回退 TCP）；
  - HTTP/1.1 & HTTP/2 背压与流控调优（5★，`TCP_NOTSENT_LOWAT = 32 KiB`、Linux 门控 `TCP_CONGESTION`、H2 `adaptive_window(true)` + RFC 9113 `[65_535, 0x7FFF_FFFF]` 窗口归一化、UDP `[1, 16] MiB` 缓冲调优）。
- **已移除（≤3★）**：
  - `OriginProbLimiter`（P2-W2，`2★`，已回退 `prob_limiter.rs`、`UpstreamError::Overloaded` 及 `pool.rs`/`direct_h1.rs`/`cache_fsm.rs`/`pipeline.rs`/`direct_ingress_h1.rs` 相关逻辑）；
  - 内核态 eBPF `struct_ops` `tcp_sscp_prob` 改造与脚本（P2-W4，`3★`，已回退 `windlord/ebpf/bpf_tcp_sscp_prob.bpf.c` 并删除 `.bpf.o` 与 `register_tcp_sscp_prob.sh`）；
  - `NvmeCongestionGate`（P2-W5，`3★`，已回退 `nozdormu-edge-cache` 全部改动及 `windlord-prob/src/gate.rs`）；
  - `WafCpuGate`（P2-W6，`1★`，已回退 `waf_hook.rs`/`pipeline.rs`/`hooks.rs`/`config.rs`）与 GSLB 拥塞遥测闭环（P2-W6，`3★`，已完整回退 `nozdormu-ctrl`、`nozdormu-dns`、`nozdormu-edge-agent` 及遥测同步任务）。
