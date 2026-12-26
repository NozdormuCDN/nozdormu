# `SSCP-PROB` Phase 2 全栈拥塞控制演进开发方案

> **文档状态**：Draft v1.0  
> **日期**：2026-12-26  
> **关联基线**：`nozdormu-edge` [`3b245c5`](../) · `nozdormu-k3s` `f61d3a1`（Phase 1：纯 Rust QUIC `ProbController` + 默认 `:443/udp` + `VM 306` 端到端实测通过）  
> **目标仓库**：`nozdormu-edge`（主战场）· `nozdormu-k3s`（eBPF `struct_ops` 底座）· `nozdormu-dns` / `nozdormu-ctrl`（GSLB 拥塞遥测联动）  
> **核心目标**：将 Phase 1 在 HTTP/3 QUIC 中验证成功的 `SSCP-PROB` 核心思想（Form B 在线自归因 + 噪声门控边际导数 $K$ + 双窗最小包络 Schmitt 迟滞），扩展到 **HTTP/1.1 & HTTP/2、源站并发治理、跨洲 H3 回源池、内核 TCP eBPF `struct_ops`、L2 NVMe 存储队列及全球 DNS GSLB 调度**，形成一套从内核到应用层的统一拥塞控制体系。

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

1. **内存安全**：所有用户态 Rust crate 保持 `#![forbid(unsafe_code)]`、`unwrap_used = "deny"`、`expect_used = "deny"`。
2. **密码学与依赖策略**：独占 `aws-lc-rs`；禁止引入 `ring`、`openssl`、`libbpf-sys` 或未获批的 `-sys` crate；TCP/UDP 套接字选项统一复用工作区既有 `socket2 = "0.6"`。
3. **快路径零退化**：关闭 WAF/缓存/Shield 时，`direct_ingress_h1` 吞吐与 RSS 相对基线退化必须 `< 1%`。
4. **协议向后兼容**：`nozdormu-proto` 的 `postcard` 线上/落盘帧仅允许尾部追加带默认值的可选字段，不得破坏旧版 `nozdormu-ctrl` / `nozdormu-edge` 互通。

---

## 2. 通用控制内核抽象：`ProbControlCore`

Phase 2 将从 `crates/nozdormu-edge-h3/src/congestion.rs` 抽离出与传输协议解耦、零堆分配、可复用的 **`ProbControlCore`** 三大原语，统一服务 QUIC、源站并发池与 NVMe 存储队列：

1. **Form B 在线 Welford 自归因**  
   对任意“负载变量 $F$”（QUIC 在途字节 / 源站在途请求数 / NVMe 在途写字节）与“延迟观测 $D$”（RTT / TTFB / `read_at` 延迟）维护在线一阶/二阶矩与协方差：
   $$R^2 = \min\!\left(1,\; \frac{\operatorname{Cov}(F, D)^2}{\operatorname{Var}(F)\operatorname{Var}(D)}\right), \qquad s^* = \operatorname{clamp}\!\left(\alpha_0 D_0 + (1 - R^2)(\bar{D} - D_0)_+,\; d_{\min},\; \max(2 D_0, d_{\min})\right)$$
   当延迟膨胀与自身负载高度正相关（$R^2 \to 1$）时收紧跨度快速退避；当延迟变化源于外部路由抖动（$R^2 \to 0$）时放宽跨度避免误杀。

2. **噪声门控边际失败导数 $K$**  
   按尺度不变的 $1/4$ 窗口统计快/慢失败率（$p_f, p_s$）与并发度（$W_f, W_s$）：
   $$K = \frac{\Delta p}{(1 - p_s)(\Delta W / W_f)}, \qquad \text{gate} = 3\sqrt{\frac{\max\!\left(\frac{p_s(1-p_s)}{N},\; \widehat{\sigma}^2_{\text{vN}}\right)}{14.316}}$$
   仅当 $\Delta p > \text{gate}$ 时才判定为**容量悬崖/限流器触发**，忽略背景随机错误。

3. **双时间窗最小包络 + Schmitt 迟滞状态机**  
   以 `[env_min, env_max]` 双滑动窗取最小延迟作为 $D_f$，通过 `Q_LOW = 0.4` / `Q_HIGH = 0.6` 迟滞切换 `Inc` / `Dec` 相位，避免在容量边缘高频震荡。

### 全链路目标架构

```mermaid
flowchart LR
    C1["Client HTTP/1.1 & HTTP/2"] -->|"TCP + bpf_tcp_sscp_prob<br/>+ TCP_NOTSENT_LOWAT"| EDGE["nozdormu-edge"]
    C2["Client HTTP/3 (QUIC)"] -->|"UDP:443 + ProbController<br/>(SO_RCVBUF/SNDBUF tuned)"| EDGE

    subgraph EDGE_CORE["nozdormu-edge 数据面内部控制"]
        direction TB
        WAF["WafCpuGate<br/>(worker 调度延迟 d_q)"]
        CACHE["NvmeCongestionGate<br/>(read_at 延迟 vs write_inflight)"]
        UP["OriginProbLimiter<br/>(TTFB vs inflight + K_5xx/429)"]
        WAF --> CACHE --> UP
    end

    EDGE --> EDGE_CORE
    UP -->|"UpstreamProtocol::H3 / AutoH3<br/>(QUIC + SSCP-PROB)"| SHIELD["Shield / Origin"]
    EDGE -->|"cong_q_ema / policer_ratio / nvme_cong_q"| CTRL["nozdormu-ctrl"]
    CTRL --> GSLB["nozdormu-dns-gslb<br/>(Schmitt 迟滞权重调度)"]
```

---

## 3. 六大工作流详细设计（P2-W1 ~ P2-W6）

### P2-W1：HTTP/1.1 & HTTP/2 套接字背压耦合与 UDP 高 BDP 缓冲调优

- **目标**：在不改动内核的前提下，立刻消除用户态缓冲对 TCP 拥塞控制的“屏蔽效应”，解决 H2 大文件阻塞同连接小流及默认 64 KiB 窗口卡吞吐问题，并补齐 Phase 1 遗留的 UDP 套接字缓冲上限。
- **涉及文件**：
  - `crates/nozdormu-gateway-l4/src/tcp_tls.rs`
  - `crates/nozdormu-gateway-l4/src/listener_manager.rs`
  - `crates/nozdormu-edge-proxy/src/server.rs`
  - `crates/nozdormu-edge-upstream/src/pool.rs`
  - `crates/nozdormu-edge/src/config.rs`
- **精确设计**：
  1. **下行 TCP `TCP_NOTSENT_LOWAT` 与可选 per-listener `TCP_CONGESTION`**：复用 `socket2::SockRef`（零 `unsafe`）在 accept 后的 TCP 流上设置 `set_tcp_notsent_lowat`（默认 `32 KiB`，配置项 `tcp_notsent_lowat_bytes`，设为 `0` 禁用）与可选 `set_tcp_congestion`（如 `"sscp_prob"` / `"bbr"`，配置项 `tcp_congestion`）。当内核 `cwnd` 收缩时，写事件背压实时传导至 `hyper` H2 调度器，防止数 MB 响应滞留于 `sk_write_queue`。
  2. **HTTP/2 自适应流控窗口**：在 `server.rs` 与 `pool.rs` 的 `http2::Builder` 中启用 `.adaptive_window(true)`，并将初始连接/流窗口开放为可配置参数（解除默认 `65,535 B` 在 `200 ms` RTT 下 `2.6 Mbps` 的单流天花板）。
  3. **H3 UDP 套接字缓冲调优**：在 `listener_manager.rs::bind_std_udp` 中按 `h3_max_window_bytes` 请求调大 `SO_RCVBUF`/`SO_SNDBUF`（上限对齐 `nozk3s` sysctl 的 `16 MiB`；在受限容器权限下失败则记录 `debug` 日志并继续运行）。

### P2-W2：上游 Form B 自适应并发控制与软熔断负载均衡

- **目标**：将源站过载保护从“二值硬熔断”升级为“连续并发配额 + 拥塞感知 P2C”，避免偶发慢查询误杀或单节点断路引发多源站级联雪崩。
- **涉及文件**：
  - `crates/nozdormu-edge-upstream/src/prob_limiter.rs`（新增）
  - `crates/nozdormu-edge-upstream/src/pool.rs`
  - `crates/nozdormu-edge-upstream/src/lb.rs`
  - `crates/nozdormu-edge-upstream/src/circuit_breaker.rs`
- **精确设计**：
  1. **每端点 `OriginProbLimiter`**：嵌入 `EndpointState`，在请求派发时记录 `dispatch_inflight`，收到首字节响应头（TTFB）时向 `ProbControlCore` 喂入 `(dispatch_inflight, ttfb_ns)`；将 `502/503/504/429` 及上游超时视为失败事件，普通 `4xx` 与客户端主动断流不计入失败。
  2. **边际错误导数 $K$ 识别容量悬崖**：随机偶发 `500`（$dp/dW \approx 0$）不缩减并发上限；并发上升导致 `503/429` 陡升（$\Delta p > \text{gate}$）时立刻进入 `Dec` 相位平滑收缩 `cwnd_requests`。
  3. **拥塞感知 P2C 评分**：`EndpointState::p2c_score()` 演进为：
     $$\text{score} = \frac{\text{ewma\_ns} \cdot (\text{inflight} + 1) \cdot \left(1 + \left(\frac{\text{cong\_q}}{0.6}\right)^2\right)}{\text{weight}}$$
     节点在真正触顶前即平滑将新流量分流至健康节点。
  4. **软削峰与硬熔断分层**：当所有可用端点均达到 `cwnd_requests` 时，优先返回缓存 `stale-if-error`/`stale-while-revalidate` 或快速 `503` 保护源站队列；既有 `CircuitBreaker` 退居为“连续 TCP 连接失败/主动健康探针死亡”的硬兜底。

### P2-W3：跨洲 Shield / Origin HTTP/3 (`quinn` + `SSCP-PROB`) 回源连接池

- **目标**：让前端 HTTP/1.1 与 HTTP/2 的缓存未命中流量在最恶劣的跨网/跨洋 Edge → Shield → Origin 路段直接跑在 `SSCP-PROB` 上，消除 TCP 队头阻塞。
- **涉及文件**：
  - `crates/nozdormu-gateway-ir/src/types.rs`
  - `crates/nozdormu-edge-upstream/src/h3_pool.rs`（新增）
  - `crates/nozdormu-edge-upstream/src/pool.rs`
- **精确设计**：
  1. **协议枚举扩展**：`UpstreamProtocol` 新增 `H3`（强制 HTTP/3）与 `AutoH3`（优先 HTTP/3，UDP 黑洞自动降级 TCP H2）。
  2. **`H3UpstreamPool`**：复用 `nozdormu-edge-h3` 暴露的 `ProbConfig` / `build_controller_factory`、`quinn`、`h3-quinn` 及 `aws-lc-rs` PQC TLS（支持自定义 Origin SNI、`EdgeOriginMtls` 双向认证及 `h3_max_window_bytes` 高 BDP 窗口），按端点维护多连接并发流复用池。
  3. **黑洞快速回退（Failback）**：`AutoH3` 模式下若 UDP `:443` 握手在探测超时（默认 `500 ms`）内无响应，则无缝回退 TCP H2 并为该端点记录负缓存冷却期（默认 `60 s`），避免运营商拦截 UDP 时造成请求卡死。

### P2-W4：内核态 eBPF `struct_ops` `tcp_sscp_prob`（`nozdormu-k3s` 底座）

- **目标**：让 `nozk3s` 裸金属节点的客户端 HTTP/1.1、HTTP/2 及 L4 TCP 反代直接运行在内核态 `SSCP-PROB` 上，无需维护外部 `.ko` 内核模块。
- **涉及文件**：
  - `nozdormu-k3s/ebpf/bpf_tcp_sscp_prob.bpf.c`（新增）
  - `nozdormu-k3s/crates/nozk3s/src/{preflight.rs, config.rs, lifecycle.rs, main.rs}`
- **精确设计**：
  1. **纯定点 `tcp_congestion_ops` 实现**：针对 Linux `>= 6.1` CO-RE BTF 编写 `SEC("struct_ops") struct tcp_congestion_ops sscp_prob`：
     - 直接读取内核 `struct tcp_sock`（`delivered`、`lost`、`snd_cwnd`、`mss_cache`、`srtt_us`）与 `struct rate_sample`（`rtt_us`、`tx_in_flight`、`is_app_limited`），无需用户态 `SentSample` 环。
     - **零浮点指令（满足 BPF verifier）**：`logistic` 采用 65 点 `Q16` 查表线性插值；$\sqrt{\text{MSS}/W}$ 与 $3\sigma$ 门控采用有界整数牛顿迭代 `isqrt`；Form B Welford 协方差采用 `i64`/`i128` 定点累加；输出直接写入 `sk->sk_pacing_rate` 联动 `sch_fq` / Cilium EDT。
  2. **零新增 Rust `-sys` 依赖装载**：预编译 CO-RE `.bpf.o` 内嵌或随包发布，由 `nozk3s` 生成并管理 `nozdormu-tcp-prob.service`（调用系统 `bpftool struct_ops register` / `unregister`），保持 `nozk3s` Rust 代码 `#![forbid(unsafe_code)]` 且零 `libbpf-sys` 依赖。
  3. **CLI 与回退策略**：`nozk3s init` / `join-pop` 新增 `--tcp-cc <prob|bbr|cubic>`；`preflight` 探测内核 BTF `tcp_congestion_ops` 支持情况，若不支持（如旧内核 `< 5.13`）自动回退 `bbr` 并打印明确告警。

### P2-W5：L2 NVMe 存储拥塞控制（写入准入与推测预取限速）

- **目标**：把本地 NVMe 视作“存储瓶颈链路”，防止回源风暴期间大并发顺序写与 SSD GC 挤垮缓存命中读 `p99` 延迟。
- **涉及文件**：
  - `crates/nozdormu-edge-cache/src/l2_nvme.rs`
  - `crates/nozdormu-edge-cache/src/engine.rs`
  - `crates/nozdormu-edge-cache/src/predictor.rs`
- **精确设计**：
  1. **`NvmeCongestionGate`**：以缓存命中 `FileExt::read_at` 的双时间窗最小延迟作为 $D_0$（典型 `~80 µs`），对 `(inflight_write_bytes, read_lat_us)` 运行 `ProbControlCore` Form B 自归因。
  2. **两级降级（Schmitt `0.6 / 0.4`）**：
     - `cong_q >= 0.6`（`Dec` 相位）：立即暂停 `predictor.rs` 推测分片预取；L2 写入准入切换为频次门控（仅 `l1_s3fifo.rs` 晋升 `main` 队列或二次命中的热对象允许落盘，单次冷对象仅驻留 L1 或流式直通）。
     - `cong_q <= 0.4`（`Inc` 相位）：恢复全量准入与预取。

### P2-W6：拥塞感知 DNS GSLB 与 Worker L7 过载削峰

- **目标**：打通边缘实测拥塞信号到全局 DNS 调度与单机 CPU 过载保护的闭环。
- **涉及文件**：
  - `nozdormu-edge/crates/nozdormu-edge-agent/src/metrics.rs`
  - `nozdormu-ctrl/crates/nozdormu-proto`（尾部可选字段，保持 `postcard` 兼容）
  - `nozdormu-dns/crates/nozdormu-dns-gslb/src/scheduler.rs`
  - `nozdormu-edge/crates/nozdormu-edge-proxy/src/waf_hook.rs`
- **精确设计**：
  1. **零额外探测的 GSLB 拥塞遥测**：边缘节点定期汇总 `h3_cong_q_ema`、`policer_detected_ratio`（`dec_by_loss` 触发占比）与 `nvme_cong_q`，随既有心跳上报 `nozdormu-ctrl` 并同步至 `nozdormu-dns-gslb`。
  2. **Schmitt 迟滞平滑切流**：将拥塞评分连续融入 `Candidate::load_score`，通过权重渐变替代离散健康/不健康翻转，消除 DNS TTL 周期的“羊群切流震荡”，并天然规避处于运营商隐形 Policer 下的 PoP。
  3. **WAF CPU 队列保护（可选开关）**：在 `waf_hook.rs` 中以 Tokio worker 调度抖动为 $d_q$、并发 Phase-2 大包深度扫描数为 $F$，当 `cong_q >= 0.6` 时动态收紧非关键 body 深度检测预算或升级轻量化 Challenge，保护同核正常连接基线延迟。

---

## 4. 分波次实施路线图与验收门禁

| 波次 | 包含工作流 | 预估周期 | 跨仓范围 | 量化验收门禁（CI + 实机） |
| :--- | :--- | :--- | :--- | :--- |
| **Wave 2A** | P2-W1 + P2-W2 + P2-W5 | 1–2 周 | 仅 `nozdormu-edge` | `direct_ingress_h1` 基线退化 `< 1%`；H2 混合流短流 FCT `p95` 下降 `>= 50%`；单源站限流/慢查询注入零级联雪崩、整体 5xx `< 0.5%`；NVMe 满写压力下 L2 命中读 `p99 < 2 ms` |
| **Wave 2B** | P2-W3 | 1–2 周 | 仅 `nozdormu-edge` | 13.5%–26% 丢包跨洋回源吞吐较 TCP H2 CUBIC 提升 `> 20×` 且 `q95 < 50 ms`；UDP `:443` 阻断时 `AutoH3` 在 `< 1 s` 内无感回退 TCP H2 |
| **Wave 2C** | P2-W4 + P2-W6 | 2 周 | `nozdormu-k3s` + `nozdormu-ctrl` + `nozdormu-dns` + `nozdormu-edge` | `bpf_tcp_sscp_prob` 通过 Debian 13 Linux `6.12` BPF verifier 及 29 用例 `netem` 回归；GSLB 多 PoP 流量突增演练无 TTL 震荡；`nozdormu-proto` 旧帧反序列化兼容测试全绿 |

---

## 5. 风险矩阵与回退预案

| 风险 | 影响 | 缓解与一键回退 |
| :--- | :--- | :--- |
| 跨网运营商丢弃/限速 UDP `:443` 回源 | `H3` 回源握手超时 | 默认推荐 `AutoH3`，首包超时快速降级 TCP H2 并缓存负状态；配置支持随时切回 `H2` |
| 宿主机旧内核不支持 eBPF `struct_ops` BTF | `tcp_sscp_prob` 无法加载 | `nozk3s preflight` 自动检测并回退 `tcp_bbr` 告警；运行期可执行 `bpftool struct_ops unregister` 秒级热卸载 |
| 源站低 QPS 场景 Form B 样本不足（`n < 10`） | 自归因方差估计失真 | 样本未满 `MIN_SAMPLES` 时严格保持默认 `SPAN_INIT` 与基础并发上限，不触发误限流 |
| `TCP_NOTSENT_LOWAT` 设置过小增加 syscall 次数 | 极端高吞吐单流 CPU 微升 | 默认取 `32 KiB`（经验甜蜜点），支持按 Listener 调大或设 `0` 关闭 |
| eBPF 程序纯定点与浮点参考实现数值漂移 | `tcp_sscp_prob` 收敛曲线偏差 | 在 `nozdormu-edge-h3` 基准中新增定点/浮点对拍单测，锁定 `Q16` 查表与 `isqrt` 误差 `< 1%` |
