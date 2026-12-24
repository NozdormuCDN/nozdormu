# `nozdormu-edge` 新一代云原生 L4/L7 网关架构设计 RFC 与实施路线图

> **文档状态**：Draft v1.1（纳入三部署形态与六仓库长期演进战略）  
> **日期**：2026-12-25  
> **目标仓库**：`nozdormu-edge`（Wave 1 主战场）· `nozdormu-ctrl` / `nozdormu-dns`（Wave 2 协同升级）· `lers` / `zephrys` / `dredge`（保持零 K8s 侵入）  
> **核心目标**：将 `nozdormu-edge` 演进为可替代 **Caddy / NGINX / HAProxy / Traefik / Envoy Gateway** 的纯 Rust 云原生 L4/L7 统一网关，以**同一套不可变网关 IR 与单个全功能二进制**同源交付**纯网关 / Kubernetes 云原生网关 / 裸金属分布式 CDN** 三种部署形态，并提供 **WAF / L1+L2 NVMe 缓存 / Origin Shield / Auto-TLS** 运行期零开销按需热开关。

---

## 目录

- [1. 执行摘要与产品定位](#1-执行摘要与产品定位)
- [2. 现有代码基线审计与 8 大核心差距矩阵](#2-现有代码基线审计与-8-大核心差距矩阵)
- [3. 核心架构选型、六仓库长期边界与三形态矩阵](#3-核心架构选型六仓库长期边界与三形态矩阵)
- [4. 统一网关 IR 与高性能 L7 路由引擎设计](#4-统一网关-ir-与高性能-l7-路由引擎设计)
- [5. 单二进制运行期三级热开关（WAF / L1+L2 NVMe / Origin Shield / Auto-TLS）](#5-单二进制运行期三级热开关waf--l1l2-nvme--origin-shield--auto-tls)
- [6. L4 代理、动态监听、gRPC/h2c 与上游治理](#6-l4-代理动态监听grpch2c-与上游治理)
- [7. Kubernetes 生态深度集成与跨仓协同](#7-kubernetes-生态深度集成与跨仓协同)
- [8. 两波次分阶段实施路线图与验收门禁（Wave 1 ~ Wave 2）](#8-两波次分阶段实施路线图与验收门禁wave-1--wave-2)
- [9. 风险矩阵与最终拍板清单](#9-风险矩阵与最终拍板清单)

---

## 1. 执行摘要与产品定位

### 1.1 产品定位与三种同源部署形态

`nozdormu-edge` 已经具备极强的纯 Rust 数据面底座：在同机 `8 vCPU` 实测中，无 WAF 纯代理场景达到 **`92,920 RPS`（`c=64`，峰值 RSS `26.2 MiB`，空载 RSS `15.1 MiB`）**，全面领先同批 `H2O` 与 `Native Nginx 1.30.6`；全协议栈后量子 TLS 1.3 场景实现 **`264.0k req/s`（HTTP/2 PQC）** 与 **`171.8k req/s`（HTTP/3 QUIC PQC）**；并原生内嵌 `zephrys` WAF（OWASP CRS v4.25.2 100% 兼容）、`S3-FIFO` L1 + `32 MiB` 顺序 Region NVMe L2 分层缓存及 `KetamaHash` Origin Shield。

本 RFC 的核心目标是**在不牺牲纯代理直通性能与内存安全基线的前提下**，通过 **统一网关中间表示（IR）+ 可插拔 `ConfigProvider` + 双层 L7 路由 + L4 统一复用监听 + 三级运行期懒加载热开关**，无需维护多套分叉二进制，以**同一个 `nozdormu-edge` 全功能二进制**同源交付以下三种部署形态：

1. **形态 1：纯网关（对标 Caddy / NGINX / HAProxy）**
   - `nozdormu-edge --mode file-watch`，监听本地 TOML/YAML 文件或目录热重载（支持 `SIGHUP`），裸机需进程级零断流升级时可启用 `--role front/worker`。
   - 通过懒加载内嵌 **`nozdormu-edge-acme`（`lers-core` + `FsStore`）** 实现写域名即自动 HTTPS（HTTP-01 / TLS-ALPN-01 / DNS-01 + ARI + 后量子 PQC + H3），达到 **Caddy 级开箱体验**。
   - 提供 L4 `TCPRoute` / `TLSRoute` SNI 透传 / `UDPRoute` 与 PROXY Protocol v1/v2 对标 HAProxy；一行配置按需热启停 WAF / L1 / L2 NVMe 缓存。
2. **形态 2：Kubernetes 云原生网关（对标 Traefik / Envoy Gateway）**
   - 默认以**单二进制内置控制器**运行（`nozdormu-edge --mode kubernetes` + `Lease` 选主写 `Status`），提供 Traefik 级零依赖开箱部署；百节点/多集群规模下可复用 `nozdormu-gateway-k8s` + 既有 PQC mTLS `WatchHub` 拆出无状态 `nozdormu-k8s-ctrl`（Envoy Gateway 级架构）。
   - 原生支持 Gateway API v1.2+、`EndpointSlice` 直连 Pod IP 绕过 `kube-proxy`、4 个 Policy Attachment CRD、`cert-manager` 与零外部 Operator 的 `KubeSecretLersStore` 双轨证书，以及 Wave 2 联动 **`nozdormu-dns`** 实现 ExternalDNS / 跨集群 GSLB / 零云密钥 DNS-01 通配符闭环。
3. **形态 3：裸金属分布式 CDN（NozdormuCDN 原生强项）**
   - `nozdormu-edge --mode cluster` + `nozdormu-ctrl`（PG17/`redb` + `WatchHub` PQC mTLS）+ `nozdormu-dns` + `snapshot.enc` 离线自治，通过 `LegacyCdnAdapter` 100% 保持既有 `EdgeClusterSnapshot` 与 `O <-> A'` 协议兼容。
   - Wave 2 通过 `nozdormu-proto` 向后兼容 V3 帧同步获得全套 L4/L7 网关能力，打通 **“全球裸金属 PoP（抗攻击 + NVMe 缓存）+ K8s 业务集群”** 混合云一体架构。

> **范围边界说明**：按需求对齐结果，传统 `networking.k8s.io/v1` `Ingress` **不纳入核心运行时支持范围**（可作为后续独立的离线 CLI 迁移转换工具将存量 `Ingress` 导出为 Gateway API YAML）。

### 1.2 竞品能力对标矩阵

| 维度 | `nozdormu-edge` 网关（目标态） | Caddy | Envoy Gateway | Traefik | HAProxy | NGINX / OpenResty |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **内存安全与运行时** | **纯安全 Rust** + `mimalloc v3`，零 GC | Go（GC 停顿） | C++（手动内存） | Go（GC 停顿） | C（手动内存） | C + LuaJIT（GC） |
| **纯代理吞吐 / RSS 基线** | **`92.9k RPS @ c=64`**, 空载 **`15.1 MiB`** | 中等（Go 运行时） | 强，但控制+数据面双组件内存高 | 中等 | 强（C 底座） | 中高（同机 `75.4k RPS`） |
| **零配置 Auto-HTTPS** | **内置 `lers-core`（HTTP-01 / ALPN-01 / DNS-01 + ARI）** | **极强（标杆）** | 依赖 `cert-manager` | 内置 ACME | 需外部工具 | 需 `certbot` |
| **H2 / H3 (QUIC) PQC** | **原生 H1/H2/H3 + `X25519MLKEM768` + `ML-DSA-65`** | H3 支持，无默认全栈 PQC | 依赖 BoringSSL 配置 | H3 较新，无默认 PQC | 无默认全栈 PQC | 无默认全栈 PQC |
| **内置 WAF 能力** | **原生 `zephrys`（CRS v4 100% + 语义引擎，零 FFI）** | 需第三方插件 | 需 ext_authz / WASM | 需插件（损耗大） | 需 SPOA 外置进程 | 需 C 模块 / 商业版 |
| **分层缓存与 NVMe** | **原生 `S3-FIFO` L1 + `32 MiB` 顺序 NVMe L2** | 无内置分层缓存 | 仅基础内存缓存 | 无内置分层缓存 | 无内置分层缓存 | 基础文件缓存 |
| **Origin Shield** | **原生 `KetamaHash`（独立层 + K8s Peer-Ring）** | 无 | 需手工编排 | 无 | 无 | 无 |
| **L4 / SNI 透传 / PROXY** | **TCPRoute / TLSRoute / UDPRoute + PROXY v1/v2** | 需插件扩展 | 支持 | 支持 | **极强（标杆）** | Stream 模块 |
| **功能按需零开销启停** | **单二进制三级热开关 + 懒加载/热卸载** | 插件编译期集成 | 需重配 filter chain | 插件全局加载 | 配置静态绑定 | 模块静态加载 |
| **K8s 控制面形态** | **默认内置单二进制 + 可选 WatchHub 独立扩展** | 社区插件 | 强制控制/数据面分离 | 默认内置单二进制 | 单二进制内置 | 单二进制内置 |

### 1.3 不可妥协的工程红线（Invariants）

所有新设计与代码落地必须严格遵守当前仓库既有的工程契约：

1. **内存安全与静态门禁**：所有新 crate 继承 `[workspace.lints]`，强制 `#![forbid(unsafe_code)]`、`unwrap_used = "deny"`、`expect_used = "deny"`、`dbg_macro = "deny"`、`print_stdout = "deny"`、`print_stderr = "deny"`。
2. **独占 `aws-lc-rs` 密码学栈与依赖白名单**：严格通过 [`deny.toml`](../deny.toml) 与 [`crates/xtask/src/policy.rs`](../crates/xtask/src/policy.rs) 校验：
   - 严禁引入 `openssl`、`openssl-sys`、`ring`、`rsa`、`native-tls`、`rustls-pemfile`、`prost-build`、`tonic-build`、`protoc` 系列及未获批的 C/C++ `-sys` crate；
   - 允许的 `-sys` crate 仅限 `aws-lc-sys`、`linux-raw-sys` 以及锁定的 `mimalloc 0.1.52 -> libmimalloc-sys 0.1.49`。
3. **纯代理快路径零退化**：当 WAF / 缓存 / Origin Shield 均关闭时，[`direct_ingress_h1.rs`](../crates/nozdormu-edge-proxy/src/direct_ingress_h1.rs) 的 `c=64` 吞吐与 RSS 相对当前基线（`92,920 RPS` / `26.2 MiB`）退化不得超过 **`1%`**。
4. **CDN 集群协议零破坏**：不得破坏 `nozdormu-proto` 的 `postcard` 线上/落盘格式及既有 `nozdormu-ctrl` / `O <-> A'` 兼容性。

---

## 2. 现有代码基线审计与 8 大核心差距矩阵

基于对 `nozdormu-edge` 当前源码的逐文件核查，现有 CDN 数据面演进为通用 K8s 网关存在以下 8 个关键架构耦合点与能力差距：

| # | 差距 / 耦合点 | 现有代码位置与实证 | 对 K8s 网关与按需开关的影响 | 目标改造方向 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **仅支持 Host 级路由** | [`site_table.rs`](../crates/nozdormu-edge-proxy/src/site_table.rs) 仅建立 `Host -> 1 EdgeSiteConfig -> 1 upstream_pool` 映射；[`rules.rs`](../crates/nozdormu-edge-rules/src/rules.rs) 仅支持路径改写/重定向/头改写/缓存覆写，无多后端分流与权重选择 | 无法承载 Gateway API `HTTPRoute` 的 Path/Method/Header/Query 匹配与 `Weighted BackendRef` 灰度分流 | 引入双层 L7 `GatewayRouter`（Radix 前缀快路径 + `dredge` SIMD 正则与完整优先级匹配） |
| 2 | **`direct_ingress_h1` 全局一刀切开关** | [`pipeline.rs`](../crates/nozdormu-edge-proxy/src/pipeline.rs) 的 `recompute_pure_passthrough` / `is_direct_h1_eligible` 与 [`server.rs`](../crates/nozdormu-edge-proxy/src/server.rs) 仅在“全部站点都满足条件”时启用直通引擎 | 只要集群内**任意一条**路由开启缓存、压缩、规则或响应期 WAF，所有纯代理流量都会退回 Hyper | 下沉为**监听器入口准入 + 路由级 `DIRECT_H1_ELIGIBLE` 位掩码**，扩展 `CachedRoute` 缓存路径级路由 |
| 3 | **上游缺少 `h2c` 与 gRPC 支持** | [`pool.rs`](../crates/nozdormu-edge-upstream/src/pool.rs) 的 `dispatch_to_endpoint` 仅在 `ep.tls == true` 时协商 HTTP/2；明文 TCP 强制走 HTTP/1.1 | 无法对接 K8s 集群内常见的明文 `h2c` gRPC Pod（`GRPCRoute`），缺少 gRPC Trailers 与健康检查 | 新增显式 `UpstreamProtocol`（含 `H2c` prior knowledge）、多连接池化防 HOL 阻塞、Trailers 透传与 gRPC/TCP 探针 |
| 4 | **无 L4 代理、TLS 透传与 PROXY Protocol** | [`runtime.rs`](../crates/nozdormu-edge/src/runtime.rs) 仅静态绑定 HTTP/HTTPS/H3 监听；[`ingress.rs`](../crates/nozdormu-edge-tls/src/ingress.rs) 直接使用 `LazyConfigAcceptor` 消费 ClientHello 字节，且未配置客户端 mTLS | 无法支持 `TCPRoute`、`TLSRoute`（同 `:443` 端口按 SNI 分流透传与终结）、`UDPRoute` 及 LB 前置 PROXY Protocol v1/v2 | 新增 `nozdormu-gateway-l4`、`ListenerManager`、PROXY v1/v2 解析/注入、纯安全 Rust `ClientHello` Peeker 与下游 mTLS |
| 5 | **配置重载全量重建连接池与死 FD 滞留风险** | [`manager.rs`](../crates/nozdormu-edge-upstream/src/manager.rs) 的 `reload` 重建全部 `UpstreamPool` / `EndpointState`（丢失热连接与 EWMA/熔断态）；[`direct_h1.rs`](../crates/nozdormu-edge-upstream/src/direct_h1.rs) 的 `LOCAL_H1_POOL` 仅在每 256 次 `pop()` 时清理失效 `Weak<EndpointState>` | K8s `EndpointSlice` 高频滚动扩缩容时会引发连接风暴、短时 502 及空闲 Worker 线程残留死 TCP FD | 实现 Diff 感知 `reconcile_endpoints`、支持 `Draining` 优雅排空态，并引入全局 `endpoint_gc_epoch` 与空闲池周期清扫 |
| 6 | **子系统启动期急切初始化** | [`runtime.rs`](../crates/nozdormu-edge/src/runtime.rs) 启动时无条件调用 `CacheEngine::open(...)`（即使 `cache.enabled = false` 也分配 16 分片 `ShardedS3Fifo`、`ChunkLockTable`、`VaryIndex`、`PrefetchQueue`）；[`pipeline.rs`](../crates/nozdormu-edge-proxy/src/pipeline.rs) 无条件扫描 `SHIELD_HOP_HEADER` | 关闭缓存/WAF/Shield 时仍占用内存、锁表与热路径判断开销 | 全部改为 `ArcSwapOption` 懒加载 + 可安全排空的热卸载，并由 IR 编译期计算 `RouteFeatureFlags(u32)` |
| 7 | **K8s 探针语义不完整** | [`admin.rs`](../crates/nozdormu-edge-agent/src/admin.rs) 的 `GET /healthz` 即使在 `data_plane_ready == false` 或 `oversize_isolated == true` 时仍返回 `200 OK`，且无独立 `/readyz` | K8s `readinessProbe` 无法区分“进程存活但未完成首次同步/正在排空”，滚动更新易丢包 | 拆分 `/healthz`（liveness）与 `/readyz`（readiness：首次同步前及 `SIGTERM` 排空期返回 `503`） |
| 8 | **缺少文件热重载与 K8s 控制器入口** | 当前仅支持启动读取静态 TOML 或连接 `nozdormu-ctrl` 的 `WatchHub` | 无法作为独立网关热重载本地规则，也无法直接监听 K8s APIServer | 新增 `ConfigProvider` 抽象、`nozdormu-gateway-file` 与 `nozdormu-gateway-k8s` |

---

## 3. 核心架构选型、六仓库长期边界与三形态矩阵

### 3.1 为什么“统一 IR + 双形态可插拔”最适合 Nozdormu？

在评估 K8s 控制面形态时，行业主要有两种极端模式：纯 All-in-One（如 Traefik）与纯分离式（如 Envoy Gateway）。结合 `nozdormu-edge` 已具备 `WatchHub` PQC mTLS 双向流、`ArcSwap` 原子热更、加密离线快照 `snapshot.enc` 与 `Front/Worker` 架构的独特资产，**推荐采用“统一不可变 IR（`nozdormu-gateway-ir`）+ 默认内置控制器 + 预留 `WatchHub` 扩展”的双形态架构**：

| 对比维度 | 纯 All-in-One（Traefik 式） | 纯控制/数据面分离（Envoy Gateway 式） | **推荐：统一 IR + 双形态（内置默认 + WatchHub 扩展）** |
| :--- | :--- | :--- | :--- |
| **中小集群部署复杂度** | 极低（单二进制） | 高（Controller + Envoy + Certs） | **极低（默认 `nozdormu-edge --mode kubernetes` 单二进制开箱即用）** |
| **超大规模（50–500+ Pod）APIServer 压力** | 高（每个 Pod 各自 List/Watch） | 低（Controller 统一聚合推送） | **低（规模扩大后可复用 `nozdormu-gateway-k8s` 编译为独立 `nozdormu-k8s-ctrl`，经既有 PQC mTLS `WatchHub` 推送）** |
| **K8s RBAC 暴露面** | 每个网关 Pod 需 Watch 权限 | 仅 Controller 持有 Watch 权限 | 小规模按需最小权限；高安全/多租户场景可平滑切换分离形态 |
| **离线容灾与跨平面统一** | 仅内存态 | 依赖控制面 | **天然复用 `snapshot.enc` 离线冷启恢复与 `nozdormu-ctrl` CDN 生态** |
| **长期代码维护成本** | 易与 CDN 逻辑分叉 | 需双倍运维组件 | **1 套 IR、1 套 translator、1 套 data plane `GatewayApplier`，零逻辑重复** |

### 3.2 全套件六仓库长期演进边界（严防过度耦合与大爆炸重构）

从长期主义出发，核心原则是：**底层三引擎保持 100% 纯粹与 K8s 解耦，核心 IR 与 K8s 基础客户端一次定清边界；但工程落地严禁 4 仓同步大爆炸重构，必须按 Wave 1（`nozdormu-edge` 闭环三形态）→ Wave 2（`nozdormu-ctrl` / `nozdormu-dns` 精准接入）分波次演进**。

| 仓库 | 长期定位 | 是否引入 K8s 依赖？ | 演进策略与关键边界 |
| :--- | :--- | :--- | :--- |
| **`dredge` / `zephrys` / `lers`** | 通用底层纯 Rust 基础库 | **绝对禁止** | 保持零 K8s 依赖的纯净库形态。以 [`lers-storage/src/lib.rs`](../../lers/crates/lers-storage/src/lib.rs) 为例，其 `AccountStore` / `CertStore` / `RenewalStateStore` 与 `ChallengeSolver` 抽象已足够清晰，只需在消费端编写薄适配器即可同时赋能纯网关与 K8s |
| **`nozdormu-edge`** | 统一 L4/L7 数据面与网关本体 | **Wave 1 核心主战场** | 单二进制通吃三形态：新增 `nozdormu-edge-acme`（Caddy 级自动 HTTPS）、`nozdormu-gateway-file`（热重载）、`nozdormu-gateway-k8s`（K8s Gateway API）、三级零开销热开关，并 100% 保留 `WatchHub` CDN 模式 |
| **`nozdormu-ctrl`** | 多租户控制面与 `WatchHub` 分发总线 | **Wave 2（不强制绑定 K8s）** | **核心避坑：绝不强迫 K8s 用户部署 PostgreSQL + `nozdormu-ctrl`**（K8s 中 APIServer/`etcd` 才是唯一真相源）。Wave 2 在 `nozdormu-proto` 增加向后兼容 V3 帧，一举支持裸金属 CDN 升级 L4/L7 网关、复用 `nozdormu-ctrl-hub` 派生无状态 `nozdormu-k8s-ctrl` 及混合云联邦 |
| **`nozdormu-dns`** | 权威 DNS 与多级 GSLB | **Wave 2（切勿抄 CoreDNS）** | **核心避坑：不替代 CoreDNS 做集群内部解析**。真正王炸定位是复用 `nozdormu-k8s-client` 替代 **`external-dns` + `k8gb`**：监听 `Gateway`/`HTTPRoute` 自动发布 `A`/`AAAA`/`HTTPS(alpn=h3,h2)`、跨集群 GSLB 故障转移，并闭环免云厂商 API 密钥的通配符 DNS-01 签发 |

```mermaid
flowchart TB
    subgraph L0["Layer 0: 纯通用基础库 (100% 零 K8s / 零业务依赖)"]
        D["dredge (SIMD 多模)"]
        Z["zephrys (纯 Rust WAF)"]
        L["lers (ACME / FsStore / Solver 抽象)"]
    end

    subgraph L1["Layer 1: 共享契约与极简基础设施 (单向无环)"]
        IR["nozdormu-gateway-ir (纯不可变 IR)"]
        PROTO["nozdormu-proto (Wire 协议 / V3 兼容帧)"]
        K8SC["nozdormu-k8s-client (hyper + aws-lc-rs 极简客户端)"]
    end

    subgraph L2["Layer 2: 可独立部署的三平面产品"]
        EDGE["nozdormu-edge (Wave 1: 纯网关 / K8s / CDN 三形态)"]
        CTRL["nozdormu-ctrl & nozdormu-k8s-ctrl (Wave 2: V3 / WatchHub)"]
        DNS["nozdormu-dns (Wave 2: ExternalDNS / GSLB / DNS-01)"]
    end

    D --> Z
    D --> EDGE
    Z --> EDGE
    L --> EDGE
    L --> CTRL
    IR --> EDGE
    PROTO --> EDGE
    PROTO --> CTRL
    PROTO --> DNS
    K8SC --> EDGE
    K8SC --> CTRL
    K8SC --> DNS
```

### 3.3 总体分层架构图

```mermaid
flowchart TB
    subgraph Providers["可插拔配置源层 (ConfigProvider)"]
        P_K8S["KubeEmbeddedProvider (默认 K8s 单二进制 / Lease 选主)"]
        P_HUB["WatchHubProvider (PQC mTLS H2 / 规模化 k8s-ctrl 与 CDN)"]
        P_FILE["FileWatchProvider (TOML / YAML 本地热重载 / SIGHUP)"]
        P_CDN["LegacyCdnAdapter (100% 兼容 nozdormu-ctrl)"]
    end

    subgraph IR["统一中间表示层 (nozdormu-gateway-ir)"]
        SNAP["GatewaySnapshot (不可变版本化快照 + RouteFeatureFlags)"]
        DIFF["EndpointDelta (高频 Pod IP 扩缩容轻量增量)"]
    end

    subgraph Applier["事务性热更协调层 (GatewayApplier)"]
        APP["staged_copy -> validate -> publish (ArcSwap + Epoch 递增)"]
    end

    subgraph DataPlane["零锁高性能数据面 (nozdormu-edge)"]
        LM["ListenerManager (动态端口绑定 / SO_REUSEPORT)"]
        L4["nozdormu-gateway-l4 (PROXY v1/v2 / ClientHello Peek / TCP / TLS / UDP)"]
        ROUTER["GatewayRouter (Tier 1 Radix 前缀快路径 + Tier 2 dredge 匹配)"]
        PIPE["ProxyPipeline & direct_ingress_h1 (路由级快路径直通)"]
        UP["UpstreamPoolManager (Diff 重建 / Draining / h2c / gRPC / P2C / Ketama)"]
    end

    subgraph Lazy["三级热开关懒加载子系统 (关闭时 0 内存 / 0 FD / 0 协程)"]
        WAF["WafSubsystem (ArcSwapOption<WafRuntime> / zephrys)"]
        CACHE["CacheSubsystem (ArcSwapOption<CacheEngine> / L1 S3-FIFO + L2 NVMe)"]
        SHIELD["ShieldSubsystem (Dedicated 或 K8s Peer-Ring KetamaHash)"]
        AUTOTLS["AutoTlsSubsystem (nozdormu-edge-acme / lers-core)"]
    end

    P_K8S --> SNAP
    P_K8S --> DIFF
    P_HUB --> SNAP
    P_HUB --> DIFF
    P_FILE --> SNAP
    P_CDN --> SNAP
    SNAP --> APP
    DIFF --> UP
    APP --> LM
    APP --> L4
    APP --> ROUTER
    APP --> UP
    APP --> Lazy
    LM --> L4
    L4 --> ROUTER
    ROUTER --> PIPE
    PIPE --> UP
    PIPE -. "仅当 RouteFeatureFlags 置位" .-> WAF
    PIPE -. "仅当 RouteFeatureFlags 置位" .-> CACHE
    PIPE -. "仅当 RouteFeatureFlags 置位" .-> SHIELD
    LM -. "仅当 auto_tls 开启" .-> AUTOTLS
```

### 3.4 Workspace Crate 拆分与依赖拓扑

保留现有 9 个 crate 职责不变，新增 **6 个职责单一、严格无环** 的 crate（全部隶属 `nozdormu-edge` workspace，且 `nozdormu-k8s-client` 设计为未来跨仓直接复用）：

| Crate（新增 / 既有） | 核心职责 | 关键依赖边界 |
| :--- | :--- | :--- |
| **`nozdormu-gateway-ir`**（新增） | 定义 `GatewaySnapshot`、`ListenerSpec`、`L7RouteSpec`、`L4RouteSpec`、`RouteFeatureFlags`、`EndpointDelta`、`ConfigProvider` trait 及 `LegacyCdnAdapter` | 纯领域模型，仅依赖 `serde`、`http`、`nozdormu-proto`；**零网络/运行时重依赖** |
| **`nozdormu-k8s-client`**（新增，可跨仓复用） | 独立零冗余纯安全 Rust K8s API 客户端（List/Watch/`allowWatchBookmarks`/`410 Gone` Relist/Token+CA 热轮换/`Lease` 选主/SSA Status 去重） | 仅依赖 `hyper 1.13`、`tokio-rustls (aws-lc-rs)`、`rustls-pki-types`、`serde_json`；Wave 1 供 `nozdormu-gateway-k8s` 使用，Wave 2 供 `nozdormu-dns` 与 `nozdormu-k8s-ctrl` 直接复用 |
| **`nozdormu-edge-acme`**（新增） | 懒加载嵌入式 `lers-core` 自动 HTTPS 管理器（HTTP-01 / TLS-ALPN-01 / DNS-01 + ARI 续期 + PQC 证书）；提供 `FsStore` 与 `KubeSecretLersStore` 两种存储后端适配 | 依赖 `lers-core`、`lers-storage`、`lers-solver`、`nozdormu-edge-tls`；`auto_tls.enabled = false` 时零内存/零协程 |
| **`nozdormu-gateway-l4`**（新增） | PROXY Protocol v1/v2 编解码与可信 CIDR 校验、纯安全 Rust `ClientHello` Peeker、`PrefixedIo`、`TCPRoute`/`TLSRoute`/`UDPRoute` 转发引擎与 `ListenerManager` | 依赖 `nozdormu-gateway-ir`、`nozdormu-edge-tls`、`nozdormu-edge-upstream`、`tokio`、`socket2` |
| **`nozdormu-gateway-k8s`**（新增） | Gateway API 资源翻译器与 4 个 Nozdormu Policy Attachment CRD 解析器 + `KubeSecretLersStore` 适配器（可同时嵌入 `nozdormu-edge` 与未来独立 `nozdormu-k8s-ctrl`） | 依赖 `nozdormu-gateway-ir`、`nozdormu-k8s-client`、`lers-storage` |
| **`nozdormu-gateway-file`**（新增） | 本地 TOML/YAML 文件与目录 Watcher（防抖合并、Schema 预校验、失败回滚旧快照、支持 `SIGHUP` 触发） | 依赖 `nozdormu-gateway-ir`、`serde`、`toml`、`tokio` |
| 既有 9 个 data-plane crate | 按 RFC 要求做最小侵入重构（懒加载生命周期、双层路由接入、`h2c`/gRPC、Diff `reconcile_endpoints`、`/readyz`） | 严禁反向依赖 `nozdormu-gateway-k8s`、`nozdormu-k8s-client` 或 `nozdormu-gateway-file` |

### 3.5 三种部署形态全景对照表（`--mode` × `--role` 正交模型）

| 部署形态 | 对标对象 | `--mode` / `--role` | ConfigProvider | TLS / ACME 证书来源 | 默认特性开关策略（Global） |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **形态 1：纯网关** | **Caddy / NGINX / HAProxy** | `file-watch`（或 `standalone`） / `native` 或 `front`/`worker` | `FileWatchProvider`（TOML/YAML + `SIGHUP`） | 静态 PEM 或 **`nozdormu-edge-acme` + `FsStore`**（Caddy 式零配置自动 HTTPS） | `WAF/L1/L2/Shield = OnDemand`（未配置则全关，保最低 RSS） |
| **形态 2：K8s 云原生网关** | **Traefik（默认）/ Envoy Gateway（大规模）** | `kubernetes`（或大规模 `cluster`） / `native` | `KubeEmbeddedProvider`（默认）或 `WatchHubProvider`（接 `nozdormu-k8s-ctrl`） | 双轨：**`cert-manager` Secret** 或显式开启 **`KubeSecretLersStore`** | `WAF/L1/L2/Shield/AutoTLS = OnDemand`（由 Policy CRD 或全局参数按需激活） |
| **形态 3：裸金属分布式 CDN** | **Cloudflare / Fastly 自建边缘** | `cluster` / `native` 或 `front`/`worker` | `WatchHubProvider` + `LegacyCdnAdapter`（兼容 `nozdormu-ctrl`） | 集中由 **`nozdormu-ctrl-acme`** 签发并经 WatchHub 下发（本地自动签发恒关） | 严格保持现有 `nozdormu-ctrl` / `snapshot.enc` CDN 默认行为 |

---

## 4. 统一网关 IR 与高性能 L7 路由引擎设计

### 4.1 核心 IR 数据结构蓝图（`nozdormu-gateway-ir`）

```rust
/// IR 编译期计算的路由特性位掩码：热路径仅需一次位与运算，零层级遍历开销。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RouteFeatureFlags(pub u32);

impl RouteFeatureFlags {
    pub const WAF_ACTIVE: u32         = 1 << 0;
    pub const WAF_INBOUND_ONLY: u32   = 1 << 1;
    pub const CACHE_L1: u32           = 1 << 2;
    pub const CACHE_L2_NVME: u32      = 1 << 3;
    pub const ORIGIN_SHIELD: u32      = 1 << 4;
    pub const COMPRESSION: u32        = 1 << 5;
    pub const GOVERNANCE_ACTIVE: u32  = 1 << 6;
    pub const HAS_FILTERS: u32        = 1 << 7;
    pub const HAS_WEIGHTED_SPLIT: u32 = 1 << 8;
    pub const HAS_RETRY_TIMEOUT: u32  = 1 << 9;
    pub const IS_GRPC: u32            = 1 << 10;
    /// 置位时允许直接留在 zero-HeaderMap `direct_ingress_h1` 引擎内执行。
    pub const DIRECT_H1_ELIGIBLE: u32 = 1 << 11;
}

/// 不可变、完整校验后的网关运行时快照（经 ArcSwap 原子发布）。
pub struct GatewaySnapshot {
    pub generation: u64,
    pub revision: u64,
    pub features: GlobalFeatureGates,       // 全局总闸门（WAF / L1 / L2 NVMe / Shield）
    pub listeners: Vec<ListenerSpec>,       // 动态端口、协议、PROXY v1/v2、TLS/mTLS
    pub http_routes: Vec<L7RouteSpec>,      // HTTPRoute / GRPCRoute 归并结果
    pub l4_routes: Vec<L4RouteSpec>,        // TCPRoute / TLSRoute / UDPRoute
    pub upstreams: Vec<UpstreamPoolSpec>,   // 含 EndpointStatus (Ready / Draining)
    pub certificates: Vec<CertBundleSpec>,  // SNI 多证书（含 client mTLS CA）
    pub waf_profiles: Vec<WafProfileSpec>,  // 仅当存在启用 WAF 的路由时编译
    pub shield_ring: Option<ShieldRingSpec>,// Dedicated Service 或 Peer-Ring
}

/// 轻量级高频 Endpoint 变更事件（绕过全量路由树/WAF/证书重编）。
pub enum EndpointDelta {
    UpsertPoolEndpoints {
        pool_id: UpstreamPoolId,
        endpoints: Vec<UpstreamEndpointSpec>, // 含 Ready / Draining 标记
    },
    UpdateSelfEndpoints(Vec<String>), // Peer-Ring POD_IP / 成员变化
}
```

### 4.2 `RouteMatch`、`RouteFilter` 与流量治理模型

| 结构 | 支持能力 | 对齐标准 |
| :--- | :--- | :--- |
| `RouteMatch` | `hostnames`（精确 / 单级通配符 / `*`）、`path`（`Exact` / `PathPrefix` / `RegularExpression`）、`method`、`headers`（`Exact` / `RegularExpression`）、`query_params`（`Exact` / `RegularExpression`） | K8s Gateway API v1.2+ |
| `RouteFilter` | `RequestHeaderModifier`、`ResponseHeaderModifier`、`UrlRewrite`（`ReplaceFullPath` / `ReplacePrefixMatch` / `Hostname`）、`RequestRedirect`、`Cors`、`RequestMirror`（异步镜像流量，背压丢弃不阻塞主链路）、`ExtAuthz`（预留扩展接口） | Gateway API Core + Extended |
| `WeightedBackendRef` | 多后端按 `weight` 加权随机/一致性哈希分流；单后端权重为 0 时返回 `500` 或按规范剔除 | Gateway API Core |
| `RetryPolicy` / `TimeoutPolicy` | 请求总超时 `request_timeout`、后端响应头超时 `backend_timeout`、幂等方法/状态码/连接重置有界重试（带退避与最大重试次数，避免重试风暴） | Gateway API GEP-1742 / GEP-1731 |

### 4.3 双层 L7 `GatewayRouter` 与优先级规则

为了同时满足 **Gateway API 严格匹配语义** 与 **`nozdormu-edge` 极致吞吐**，`GatewayRouter` 在编译期将路由规则分流为两层结构：

1. **Tier 1 零分配快路径（覆盖 95%+ 常规 `HTTPRoute` / `GRPCRoute`）**
   - 仅针对无 `method` / `header` / `query` 约束且路径为 `Exact` 或 `PathPrefix` 的路由。
   - 查找流程：`Host`（`FxHashMap` 精确表 -> 单级通配符表 -> `*` 默认表） -> `Path Exact`（`FxHashMap<&[u8], RouteEntry>`） -> **压缩 Radix 前缀树**（按字节切片 `&[u8]` 遍历，**严格遵守 Gateway API 路径段边界语义**，即 `/foo` 匹配 `/foo` 和 `/foo/bar`，不匹配 `/foobar`）。
   - **全程零堆分配、零正则引擎调用**。
2. **Tier 2 完整 Gateway API 匹配器**
   - 处理含 `RegularExpression` 路径、`method`、`headers`、`query_params` 的复杂路由。
   - 正则路径统一编译进 **`dredge::Database<Block>`**（SIMD 多模一次扫描命中全部候选正则，避免 O(N) 线性逐条 regex 匹配）。
   - 若某路径同时命中 Tier 1 与 Tier 2，编译期预计算**最高确定性优先级键**，严格遵循 Gateway API 规范排序：
     `Exact > 最长 PathPrefix > RegularExpression` → `Header 匹配数多者优先` → `Query 参数匹配数多者优先` → `指定 Method 优先` → `creation_timestamp 更早者优先` → `namespace/name 字典序`。

### 4.4 保全 `92.9k RPS`：`direct_ingress_h1` 路由级准入机制

现有实现中，[`server.rs`](../crates/nozdormu-edge-proxy/src/server.rs) 使用全局 `pipeline.is_direct_h1_eligible()` 决定连接是否进入直通引擎。重构后调整为**“监听级入口探测 + 路由级精准准入”**：

1. **监听级入口**：只要当前监听器存在**至少一条** `DIRECT_H1_ELIGIBLE` 路由，新到达的明文 HTTP/1.1 连接即可进入 `direct_ingress_h1`。
2. **扩展连接级 `CachedRoute`**：

   ```rust
   struct CachedRoute {
       routes_epoch: u64,
       pools_epoch: u64,
       waf_epoch: u64,
       is_single_catchall: bool,
       host: String,
       matched_path: PathCacheKey, // Exact 全匹配或 PathPrefix 命中的边界前缀
       route_id: RouteId,
       pool: Arc<UpstreamPool>,
       inbound_waf: Option<InboundWafHandle>,
   }
   ```

3. **逐请求无缝混跑**：
   - 假设同一 Gateway 下：`/api/*` 纯透传（置位 `DIRECT_H1_ELIGIBLE`）、`/static/*` 开启 L1+L2 NVMe 缓存、`/admin/*` 开启全量 OWASP CRS 响应期 WAF。
   - 发往 `/api/*` 的 keep-alive 流量始终留在**零 `HeaderMap`、非缩容缓冲、响应零拷贝直通**的 `direct_ingress_h1` 引擎内跑满 `~93k RPS`；
   - 一旦同条连接上的某个请求命中 `/static/*`、`/admin/*`、带 `HAS_FILTERS`/`HAS_WEIGHTED_SPLIT`/`HAS_RETRY_TIMEOUT` 或 `Upgrade` 的路由，立即通过现有 `PrefixedIo`（`handoff_to_hyper`）**零字节丢失**平滑回落到完整 `ProxyPipeline`。

---

## 5. 单二进制运行期三级热开关（WAF / L1+L2 NVMe / Origin Shield / Auto-TLS）

### 5.1 三级继承与仲裁矩阵（`Global -> Gateway -> Route`）

采用单全功能二进制 + 三级热开关设计，全部开关规则在 **`GatewaySnapshot` IR 编译期一次性求值**，固化为 `RouteFeatureFlags(u32)` 与预解析的 `Arc` 引用：

| 层级 | 可选状态 | 仲裁与语义 |
| :--- | :--- | :--- |
| **Global 总闸门**（启动配置 / 热更） | `Off` / `OnDemand`（默认推荐）/ `On` | `Global = Off` 为集群硬熔断开关（强制覆盖下层，用于紧急排障或极简纯网关模式）；`OnDemand` 允许下层按需懒加载激活 |
| **Gateway / Listener 级** | `Inherit` / `Enabled(Policy)` / `Disabled` | 为该 Gateway 下挂接的所有 Route 提供默认安全/缓存/回源汇聚策略 |
| **Route 级**（Policy CRD / 规则） | `Inherit` / `Enabled(Override)` / `Disabled` | 最细粒度覆盖，支持如“全站开启缓存，仅 `/api/private/*` 关闭缓存”或“仅 `/login` 启用严格 WAF” |

> **零开销保证**：在请求热路径上，当 `Global = Off` 或某路由对应 bit 未置位时，代码只执行单条位测试（`flags & RouteFeatureFlags::CACHE_L1 == 0`），不访问 `ArcSwapOption`、不查锁表、不分配任何临时对象。

### 5.2 三大特性懒加载与无竞态热卸载状态机

```mermaid
stateDiagram-v2
    [*] --> Dormant: "启动时无启用路由 (0 RAM / 0 FD / 0 协程)"
    Dormant --> Initializing: "新快照中至少 1 条路由激活该特性"
    Initializing --> Active: "后台 spawn_blocking 完成初始化并原子发布"
    Initializing --> Dormant: "初始化失败 (告警并保留原路由可用)"
    Active --> Updating: "策略变更 / L1 <-> L1+L2 动态升降级"
    Updating --> Active: "原子替换句柄并递增 epoch"
    Active --> Draining: "所有路由均关闭该特性 (进入防抖宽限期)"
    Draining --> Active: "宽限期内重新被路由激活 (零冷启抖动)"
    Draining --> Dormant: "宽限期到期 -> 排空写入/checkpoint/关闭 FD/释放内存"
```

#### 5.2.1 `WafSubsystem`（`ArcSwapOption<WafRuntime>`）

- **Dormant 态**：`waf_runtime == None`。零编译态 `HotReloadableWaf`、零 `zephrys` 事务工作区/Scratch 池、零 `WafSpoolGovernor` 临时目录、零异步审计刷盘任务。
- **动态开启**：在 `tokio::task::spawn_blocking` 中异步编译 `WafProfilePool`（跨 Gateway / Route 按 `content_sha256` 全局去重，避免重复占用数百 MB 内存；同时支持内置 `zephrys-fast-semantic`、`zephrys-semantic-v3`、`crs-default` 及全量 `owasp-crs-v4`）。编译成功后先原子替换 `ArcSwapOption<WafRuntime>`，再发布包含 `WAF_ACTIVE` / `WAF_INBOUND_ONLY` 的新 `GatewayRouter` 并递增 `waf_epoch`。
- **动态关闭**：当新快照中无任何路由启用 WAF 时，先发布已清除 `WAF_ACTIVE` 的路由表（新请求立刻绕过 WAF），启动可配置防抖宽限期（默认 `60s`，防配置抖动反复重编 CRS）；到期后确认仍无引用，停止审计刷盘协程并将 `ArcSwapOption` 置 `None`，RSS 回落至纯代理基线。

#### 5.2.2 `CacheSubsystem`（`ArcSwapOption<CacheEngine>`，L1 与 L2 NVMe 独立启停）

支持三档运行态平滑切换：`Off` ↔ `L1-Only`（纯内存 `S3-FIFO`，适合无盘无状态 K8s Pod）↔ `L1 + L2 NVMe`（挂载 Local PV / NVMe 盘的 `32 MiB` 顺序 Region 存储）。

为防止运行期热关闭或卸载 L2 NVMe 盘时与在途 `put_chunk_for_t1` / 后台 `SWR` 刷新发生竞态、FD 泄漏或数据损坏，必须严格执行以下 **5 步无竞态热卸载协议**（直接复用 [`engine.rs`](../crates/nozdormu-edge-cache/src/engine.rs) 既有原语）：

1. **摘除路由入口**：发布清除 `CACHE_L1` / `CACHE_L2_NVME` 位的新 `GatewayRouter`，确保不再有任何新请求进入 `CacheEngine`。
2. **只读围栏隔离**：调用既有 `cache.set_draining_readonly(true)`，立即阻断所有在途 `put_chunk_for_t1` 写入及后台 `SWR` 异步回源落盘。
3. **停止后台预热**：触发 `PrefetchQueue` Worker 的 shutdown 信号并 `await` 其安全退出。
4. **刷盘与卸载 L2**：在 `spawn_blocking` 中调用既有 `cache.detach_l2()`，顺序完成写入缓冲刷盘、原子分片 checkpoint（`tmp -> sync_all -> rename`）及全部 Region 文件描述符关闭。
5. **原子释放句柄**：
   - 若降级为 `L1-Only`：保持内存 L1 实例并解除只读围栏（或按需重设配额）；
   - 若完全关闭为 `Off`：将 `ArcSwapOption<CacheEngine>` 置 `None`。在途只读 Hit 消费者持有各自局部 `Arc<CacheEngine>` 安全读完最后一个 chunk 后自动释放，**零锁阻塞、零 use-after-free、零 FD 泄漏**。

> **动态挂载 L2 NVMe**：从 `L1-Only` 升级到 `L1 + L2 NVMe` 时，在 `spawn_blocking` 中校验目录可写性与可用空间后调用既有 `cache.attach_l2(cache_dir)`，并校验/推进 `cache_epoch`，成功后原子置位 `CACHE_L2_NVME`。

#### 5.2.3 `ShieldSubsystem`（`RouteFeatureFlags::ORIGIN_SHIELD`）

- **关闭态**：热路径直接跳过 `SHIELD_HOP_HEADER` 头部解析/注入、`self_endpoints` 查询及 `KetamaHash` 环分配。
- **开启态**：原生支持两种 K8s 拓扑：
  1. **Dedicated Shield 层**：`NozdormuShieldPolicy` 指向一个独立的、挂载大容量 NVMe 盘的 K8s `Service`，边缘网关 Pod 按 `KetamaHash(host + uri)` 将回源流量收敛至固定 Shield Pod。
  2. **Peer-Ring 自组网分片（推荐云原生无额外层架构）**：同一 `StatefulSet` / `DaemonSet` 内的 `nozdormu-edge` Pod 通过自身的 Headless `Service` `EndpointSlice` 组成 `KetamaHash` 环，并利用 K8s Downward API 注入 `POD_IP` 到 `self_endpoints`。每个 Pod 收到 MISS 时计算一致性哈希：若归属自身则直接回源 Origin，否则转发给对应 Peer Pod（携带 `x-nozdormu-shield-hop: 1` 防环）。**无需额外部署 Shield 层即可将一组网关 Pod 变为分布式 NVMe 缓存集群**。

#### 5.2.4 `AutoTlsSubsystem`（`nozdormu-edge-acme` / 嵌入式 `lers-core` 懒加载）

目前 `nozdormu-edge` 仅依赖 `lers-solver` 被动响应 `nozdormu-ctrl` 下发的挑战，未嵌入主动签发与续期循环。新增独立懒加载子系统 `nozdormu-edge-acme` 后，实现按形态按需激活：

- **Dormant 态（`auto_tls.enabled = false`）**：零 ACME 后台协程、零账号密钥驻留、零存储锁、零网络请求。
- **形态 1（纯网关 / Caddy 体验）**：绑定 `lers_storage::FsStore`（`0o600` 私钥权限 + 版本化原子目录切换），自动完成 HTTP-01 / TLS-ALPN-01 / DNS-01 签发、ARI 智能续期与后量子 `ML-DSA` + `ECDSA` 双栈热替换。
- **形态 2（K8s 云原生 / 显式启用时）**：绑定 `KubeSecretLersStore` 适配器，实现 `lers-storage` 的 `AccountStore` / `CertStore` / `RenewalStateStore` trait，仅在 **`Lease` Leader** 副本内执行签发与续期，写回带 `gateway.nozdormu.io/managed-by: lers` 归属注解的标准 `kubernetes.io/tls` `Secret`，其余副本通过既有 Secret Watch 无缝热重载；**默认关闭以防与存量 `cert-manager` 冲突**。
- **形态 3（CDN 集群）**：本地自动签发恒关，继续由 `nozdormu-ctrl-acme` 集中管理并经 `WatchHub` 分发。

---

## 6. L4 代理、动态监听、gRPC/h2c 与上游治理

### 6.1 `ListenerManager` 动态端口协调

将现有 [`runtime.rs`](../crates/nozdormu-edge/src/runtime.rs) 中启动期静态绑定监听器的逻辑替换为 `ListenerManager`：

- 监听 `GatewaySnapshot.listeners`，按 `(bind_addr, protocol)` 计算 Diff；
- 新增端口：通过 `socket2` 创建 `SO_REUSEPORT` 多分片 TCP/UDP 监听并拉起 worker 任务；
- 变更协议/证书/Route 集合：复用现有监听 socket，仅原子替换其路由快照与 `TlsIngressState`（**不断开已有长连接**）；
- 移除端口：触发该监听器的独立 `watch::Sender<bool>`，执行优雅排空（最长 `drain_timeout_secs`）后关闭 socket。

### 6.2 单端口复用分流流水线（同 `:443` 混合 HTTPS 终结与 TLS SNI 透传）

Gateway API 明确允许在同一端口（如 `:443`）上，针对**互不重叠的 hostname** 同时挂接 `HTTPS`（终结 TLS）与 `TLSRoute`（SNI 透传，不终结 TLS）监听器。为此设计如下零 `unsafe` 分流管线：

```mermaid
flowchart LR
    Acc["TCP Accept (SO_REUSEPORT)"] --> PP["可选: PROXY Protocol v1/v2 解析 (校验 trusted_proxy_cidrs)"]
    PP --> Peek["纯安全 Rust TLS ClientHello Peeker (<=16KiB / 超时保护)"]
    Peek --> Match{"按 SNI + ALPN 匹配监听路由"}
    Match -- "命中 TLSRoute (Passthrough)" --> L4TLS["PrefixedIo(peeked) -> L4 UpstreamPool -> copy_bidirectional"]
    Match -- "命中 HTTPS / TLS-Terminated / acme-tls/1" --> Term["PrefixedIo(peeked) -> TlsIngressState (PQC + 可选 Client mTLS)"]
    Match -- "无匹配 / 明确 TCPRoute" --> TCP["TCPRoute 转发 (CIDR ACL / 连接限速 / 半关闭)"]
    Term --> L7["GatewayRouter -> direct_ingress_h1 或 ProxyPipeline (H1/H2)"]
```

关键工程细节：

- **PROXY Protocol v1/v2 安全约束**：仅当 TCP peer IP 命中 `trusted_proxy_cidrs` 时才信任并覆盖真实客户端 IP（防止源 IP 伪造绕过 IP ACL / WAF / 限流）；同时支持向后端出站注入 PROXY Protocol v2 头（对齐 HAProxy）。
- **ClientHello Peeker 抗 Slowloris**：限制最大窥探字节 `16 KiB`（支持分片 ClientHello 记录）、独立握手超时（默认 `5s`），且全程基于 `BytesMut` 切片解析 SNI 扩展 (`0x0000`) 与 ALPN 扩展 (`0x0010`)，**零 `unsafe`、不污染 `rustls` 状态**。
- **下游客户端 mTLS**：在 `TlsIngressState` 内按 Gateway / SNI 配置可选 `WebPkiClientVerifier`（支持 `RequireAndVerifyClientCert` 与 `VerifyClientIfGiven`），将客户端证书验证结果注入请求上下文/可选头。
- **`TCPRoute` 增强**：支持 CIDR ACL、连接速率限制、半关闭传播（`shutdown()` 正确透传 FIN 而不提前撕裂对向流）、连接与空闲超时。
- **`UDPRoute` 引擎**：采用 `SO_REUSEPORT` 多分片 UDP 监听 + **64 分片 5 元组 NAT 会话表**（有界最大会话数 + 空闲 TTL LRU 回收，抵御 UDP 泛洪），与 QUIC HTTP/3 监听端口严格隔离。

### 6.3 上游 `h2c`、gRPC 与健康探测增强

1. **显式 `UpstreamProtocol`**：
   - 新增枚举：`Auto` / `Http1` / `H2c` / `H2Tls` / `Tcp` / `Udp`。
   - 在 K8s 模式下自动从 `Service.spec.ports[].appProtocol`（`kubernetes.io/h2c`、`grpc`、`http`、`https`）及 `BackendTLSPolicy` 推导。
2. **`h2c`（Prior Knowledge）连接池**：
   - 在 [`pool.rs`](../crates/nozdormu-edge-upstream/src/pool.rs) 中解除“仅 `ep.tls == true` 才启用 HTTP/2”的限制。
   - 支持单 Endpoint 多条并行 `h2c` 连接（当活跃并发流超过水位线时自动扩容连接，避免 K8s 高 QPS gRPC 单连接队头阻塞）。
3. **gRPC Trailers 完整保留**：
   - 确保 `ProxyPipeline`、`direct_h1` 回退路径及响应体流式封装完整透传 HTTP/2 Trailing HEADERS（`grpc-status`、`grpc-message`、`grpc-status-details-bin`）。
4. **多协议主动健康探测**：
   - 保留既有 HTTP 探针，新增 **TCP Connect 探针**（面向 `TCPRoute` / `TLSRoute`）与 **gRPC 标准健康检查（`grpc.health.v1.Health/Check`）**（零 `prost-build` 依赖：仅需手动编码极简的 5 字节 gRPC length-prefixed 空/服务名 protobuf 帧，100% 满足 `deny.toml`）。
5. **会话亲和性与被动异常摘除**：
   - 除既有 `P2cEwma` 与 `KetamaHash` 外，增加 `RoundRobin`、`LeastConn` 及基于 Cookie / Client-IP / Header 的会话亲和路由，并补齐被动连续 5xx / 建连失败的 Outlier Detection 摘除冷却。

### 6.4 Diff 感知 `EndpointSlice` 协调与零 FD 泄漏

针对 K8s 频繁滚动更新与 Pod 扩缩容场景，对 [`manager.rs`](../crates/nozdormu-edge-upstream/src/manager.rs) 与 [`direct_h1.rs`](../crates/nozdormu-edge-upstream/src/direct_h1.rs) 实施两项关键加固：

1. **Diff 感知 `UpstreamPool::reconcile_endpoints`**：
   - 以 `(addr, tls, protocol, weight)` 为稳定身份键比对新旧端点列表；
   - **未变更的 Pod 严格复用原有 `Arc<EndpointState>`**（保留 `DirectH1GlobalPool` 热连接、H2 多路复用流、EWMA 延迟均值与熔断器状态）；
   - 将 K8s `EndpointSlice` 的 `conditions.terminating == true && conditions.serving == true` 映射为 `EndpointStatus::Draining`：**存在 Ready 端点时不再被选中承接新请求**，同时允许存量在途请求优雅完成，实现滚动发布 **0 个 502**。
2. **根治空闲 Worker 死 FD 滞留**：
   - 在 `UpstreamPoolManager` 维护单调递增的 `endpoint_gc_epoch`，每次移除 Pod 端点时递增；
   - 在 `LOCAL_H1_POOL`（[`direct_h1.rs`](../crates/nozdormu-edge-upstream/src/direct_h1.rs)）中，除现有的每 256 次 `pop()` 清理外，为 I/O Worker 增加低频定时器（例如每 `5s` 检查 `endpoint_gc_epoch`），一旦发现变更立即清扫 `weak_ep.strong_count() == 0` 的缓存桶并关闭底层 socket，确保即使在低流量 Worker 线程上也不残留 `CLOSE_WAIT` / 死 TCP FD。

---

## 7. Kubernetes 生态深度集成与跨仓协同

### 7.1 独立共享 `nozdormu-k8s-client` 与 `deny.toml` 合规策略

经核查 [`deny.toml`](../deny.toml) 与 [`crates/xtask/src/policy.rs`](../crates/xtask/src/policy.rs)，当前仓库对第三方依赖实施极严安全基线（禁 `ring` / `openssl` / `rustls-pemfile` / `prost-build` / 额外 `-sys` crate）。因此，将 **极简纯安全 Rust `nozdormu-k8s-client`** 抽离为独立 crate，一次建设、三处复用（Wave 1 供 `nozdormu-gateway-k8s`，Wave 2 直接供 `nozdormu-dns` 与 `nozdormu-k8s-ctrl`）：

- **零新增密码学/系统依赖**：直接基于 workspace 已有的 `hyper 1.13` + `tokio-rustls 0.26 (aws-lc-rs)` + `rustls-pki-types::PemObject` + `serde_json` 实现，编译体积小、100% 保证通过 `cargo xtask deny` 与 `#![forbid(unsafe_code)]`。
- **备选路径**：仅当后续团队有强诉求复用 `kube-rs` 时，先在 Phase 0 独立验证 `cargo xtask deny` 是否零违规（关闭默认 feature、禁用 `openssl`/`ring`）；若存在任何违规传递依赖，仍以自研精简客户端为准。

必须内置的生产级 K8s 控制器可靠性机制：

- **认证与证书热轮换**：支持 In-Cluster ServiceAccount（**定期重载 projected JWT Token 与 `ca.crt`**，防止 Token 过期导致 Watch 断连）及标准 `kubeconfig` 本地调试；
- **标准 Reflector 状态机**：`List`（获取 `resourceVersion`）→ `Watch?allowWatchBookmarks=true`（周期性更新书签避免重放风暴）→ 捕获 **`410 Gone`** 自动回退全量 Relist + 指数退避抖动；
- **首次同步就绪屏障（Initial-Sync Barrier）**：全部必要资源（`GatewayClass`、`Gateway`、`HTTPRoute`/`GRPCRoute`、`Service`、`EndpointSlice`、`Secret`、Policy CRDs）完成首轮 List 并成功发布首帧 `GatewaySnapshot` 后，`/readyz` 才从 `503` 切换为 `200`；
- **`Lease` 选主与 Status 去重写入**：仅持有 `coordination.k8s.io/v1` `Lease` 的 Leader 副本负责回写 Gateway API `Status`（`Accepted` / `ResolvedRefs` / `Programmed`），并按 `observedGeneration` 与 condition 哈希去重，使用 Merge Patch / Server-Side Apply，杜绝大规模集群下的 APIServer 写放大。

### 7.2 Kubernetes Gateway API 资源映射表

| K8s 资源 | 支持层级 | 在 `nozdormu-edge` 中的映射与行为 |
| :--- | :--- | :--- |
| `GatewayClass` | 核心 | 标识 `controllerName: gateway.nozdormu.io/controller`，支持 `parametersRef` 绑定全局默认网关配置 |
| `Gateway` | 核心 | 驱动 `ListenerManager` 动态端口监听、TLS 终结/透传模式、关联 `Secret` 与 `allowedRoutes` 命名空间约束 |
| `HTTPRoute` | 核心 | 编译为 `L7RouteSpec`（Tier 1 Radix + Tier 2 `dredge`），支持全部核心 Match、Filter 与权重分流 |
| `GRPCRoute` | 核心 | 编译为 `L7RouteSpec`（`IS_GRPC` 置位），支持 Service/Method 匹配、Headers 匹配与 `h2c` / gRPC Trailers |
| `TCPRoute` / `TLSRoute` / `UDPRoute` | L4 | 编译为 `L4RouteSpec`，支持同 `:443` 端口 SNI 透传与零拷贝双向转发 |
| `ReferenceGrant` | 核心安全 | 严格校验跨 Namespace 引用 `Secret` 或后端 `Service` 的授权；未授权时置 `ResolvedRefs=False` 并拒接流量 |
| `BackendTLSPolicy` | 扩展安全 | 配置回源 TLS 校验 CA、SNI 覆写、`pqc_strict` 及可选回源客户端 mTLS |
| `EndpointSlice` | 核心数据面 | 直连 Pod IP 绕过 `kube-proxy`，映射 `terminating && serving` -> `Draining` 并走 `EndpointDelta` 增量快路径 |
| `Secret` (`kubernetes.io/tls`) | 核心 TLS（双轨） | **轨道 A**：无缝兼容 **`cert-manager`** 签发与热轮换；**轨道 B**：显式开启 `nozdormu-edge-acme` + `KubeSecretLersStore`（零外部 Operator，Leader 续期写回带 `gateway.nozdormu.io/managed-by: lers` 归属注解的标准 Secret，原生支持后量子 `ML-DSA` 与 ARI） |

### 7.3 4 个 Nozdormu Policy Attachment CRD（`gateway.nozdormu.io/v1alpha1`）

严格遵循 Gateway API Policy Attachment 规范（通过 `targetRef` 挂载至 `Gateway`、`HTTPRoute`、`GRPCRoute` 或 `Service`），与三级热开关语义天然对齐：

```yaml
# 1. NozdormuWafPolicy — 按需启用/关闭 zephrys WAF 与规则豁免
apiVersion: gateway.nozdormu.io/v1alpha1
kind: NozdormuWafPolicy
metadata:
  name: api-waf
  namespace: prod
spec:
  targetRef:
    group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: public-api
  enabled: true                 # false 时该路由零 WAF 开销
  mode: On                      # Off | DetectionOnly | On
  profile: zephrys-semantic-v3  # 内置或引用 ConfigMap 规则包
  inboundOnly: true             # 允许继续命中 direct_ingress_h1 快路径
  skipOnCacheHit: true
  exemptions:
    disabledRuleIds: [942100]
    disabledRuleRanges: [[930000, 930199]]
    disabledTags: ["attack-disclosure"]
  bodySpool:
    inMemoryLimitBytes: 1048576
    overflowMode: temp-file     # temp-file | cut-through
---
# 2. NozdormuCachePolicy — L1 S3-FIFO 与 L2 NVMe 独立热启停
apiVersion: gateway.nozdormu.io/v1alpha1
kind: NozdormuCachePolicy
metadata:
  name: static-cache
  namespace: prod
spec:
  targetRef:
    group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: static-assets
  enabled: true
  tiers:
    l1:
      enabled: true
      maxBytes: 268435456       # 256 MiB
    l2Nvme:
      enabled: true             # 无盘 Pod 可单独设为 false，仅用 L1
      path: /var/cache/nozdormu
      regionSizeBytes: 33554432 # 32 MiB 顺序 Region
      maxTotalBytes: 21474836480
  defaultTtlSecs: 300
  swrSecs: 60
  sieSecs: 300
  respectVary: true
  varyHeaders: ["Accept-Encoding"]
  bypassCookies: ["session_id"]
  maxObjectBytes: 67108864
---
# 3. NozdormuShieldPolicy — 独立 Shield 层或 K8s Peer-Ring 自组网
apiVersion: gateway.nozdormu.io/v1alpha1
kind: NozdormuShieldPolicy
metadata:
  name: edge-peer-shield
  namespace: gateway-system
spec:
  targetRef:
    group: gateway.networking.k8s.io
    kind: Gateway
    name: public-gw
  enabled: true
  mode: peer-ring               # dedicated | peer-ring
  serviceRef:
    name: nozdormu-edge-headless
    port: 8080
  maxHops: 4
---
# 4. NozdormuTrafficPolicy — 限流、ACL、鉴权、压缩、重试、PQC 与客户端 mTLS
apiVersion: gateway.nozdormu.io/v1alpha1
kind: NozdormuTrafficPolicy
metadata:
  name: public-traffic
  namespace: prod
spec:
  targetRef:
    group: gateway.networking.k8s.io
    kind: Gateway
    name: public-gw
  rateLimit:
    requestsPerSec: 1000
    burst: 200
    keyBy: client-ip            # client-ip | header:<name>
  ipAcl:
    denyCidrs: ["198.51.100.0/24"]
    defaultAllow: true
  compression:
    gzip: true
    brotli: true
    minBytes: 1024
  pqcStrict: false
  clientMtls:
    enabled: false
    verifyMode: Optional        # Optional | Require
```

### 7.4 云原生运维与可观测性

- **探针语义分离（`admin.rs`）**：
  - `GET /healthz`（Liveness）：事件循环正常即返回 `200 OK`；
  - `GET /readyz`（Readiness）：初始同步未完成、`oversize_isolated` 或收到 `SIGTERM` 进入排空阶段时立即返回 `503 Service Unavailable`（配合 K8s `preStop` sleep 消除摘流窗口丢包）。
- **K8s 证书双轨互斥防冲突**：轨道 A（默认）仅只读 Watch `cert-manager` 维护的 `Secret`；轨道 B（`autoTls.enabled = true`）仅操作携带 `gateway.nozdormu.io/managed-by: lers` 注解的 `Secret` 并受 `Lease` 单写者保护，严禁覆盖外部管理的证书。
- **日志与追踪**：访问日志支持 `stdout` JSON/CLF 输出（原生对接 FluentBit / Vector / Promtail，保留有界异步背压丢弃保护）；支持 W3C `traceparent` 透传与可选 OpenTelemetry 导出。
- **监控指标**：Prometheus `/metrics` 增加 `gateway`、`namespace`、`route`、`protocol`（H1/H2/H3/gRPC/TCP/TLS/UDP）与 `feature_state`（WAF/L1/L2/Shield/AutoTLS 开关态）维度标签，并提供标准 Helm Chart、RBAC、CRD YAML 与 `ServiceMonitor` 模板。
- **非 K8s `FileWatchProvider`**：支持监听本地 TOML/YAML 文件或配置目录（`d.conf` 风格），热更前先编译校验新 `GatewaySnapshot`，校验失败则告警并保留上一版可用快照。

### 7.5 Wave 2 跨仓库生态协同（`nozdormu-ctrl` V3 与 `nozdormu-dns` ExternalDNS/GSLB）

Wave 1 在 `nozdormu-edge` 内闭环三形态后，Wave 2 将精准打通另外两个核心仓库，形成完整的云原生 + 边缘一体化生态：

1. **`nozdormu-ctrl` / `nozdormu-proto` V3 向后兼容升级**
   - 在 `nozdormu-proto` 中**增量扩展** `GatewaySnapshotV3` 与 `EndpointDeltaV3` 帧（严格保留既有 `EdgeClusterSnapshot` / `EdgeClusterSnapshotV2` 与 `O <-> A'` 线上/落盘兼容性）；
   - **收益一（裸金属 CDN 同步进化）**：存量裸金属 CDN 集群原地获得完整 L4/L7 网关路由、灰度权重、`h2c`/gRPC 与按需功能开关；
   - **收益二（大规模 `nozdormu-k8s-ctrl`）**：复用 `nozdormu-gateway-k8s` + `nozdormu-ctrl-hub` PQC mTLS `WatchHub` 派生无状态控制面（不依赖 PostgreSQL/`redb`），支撑 50–500+ K8s 网关 Pod 毫秒级 `EndpointDelta` 分发；
   - **收益三（混合云联邦）**：同一套控制面可协同编排“全球裸金属 PoP（抗攻击 + NVMe 缓存）+ K8s 业务集群（Gateway API）”。
2. **`nozdormu-dns` K8s 模式（替代 `external-dns` + `k8gb`）**
   - 保持 `nozdormu-dns` 权威解析与 GSLB 的核心优势（**绝不改造为 CoreDNS 集群内部 DNS 替代品**）；
   - 直接复用独立 `nozdormu-k8s-client`，监听 K8s `Gateway` / `HTTPRoute` 的 LoadBalancer VIP 与 `dns.nozdormu.io/v1alpha1` CRD（`NozdormuDnsZone`、`NozdormuGslbPool`）；
   - 自动同步外网 `A` / `AAAA` 与 **RFC 9460 `HTTPS(alpn=h3,h2)`** 记录，执行多集群 GSLB 健康探测与 GeoIP/ASN/ECS 故障转移，并与 `nozdormu-edge-acme` / `lers` 联动实现**免云厂商 DNS API 密钥的通配符 DNS-01 自动签发闭环**。

---

## 8. 两波次分阶段实施路线图与验收门禁（Wave 1 ~ Wave 2）

### 8.1 路线图总览（严控范围，禁止 4 仓同步大爆炸）

| 波次 / 阶段 | 核心主题 | 涉及仓库与模块 | 里程碑交付物 | 核心验收门禁 |
| :--- | :--- | :--- | :--- | :--- |
| **Wave 1 · Phase 0** | IR 底座、三级热开关与探针规范化 | `nozdormu-edge`（`gateway-ir`、`cache`、`waf`、`agent`） | `GatewaySnapshot` + `RouteFeatureFlags` + `ArcSwapOption` 懒加载（WAF/L1/L2 NVMe）+ 5 步 `detach_l2` + `Shield` 门控 + `/readyz` + `LegacyCdnAdapter` | 全关闭态空载 RSS **`<= 16 MiB`**、零 cache 分配与零 NVMe FD；`direct_ingress_h1` 零退化；形态 3 既有 CDN E2E 全过 |
| **Wave 1 · Phase 1** | 双层 L7 路由、`h2c`/gRPC 与连接池韧性 | `nozdormu-edge`（`proxy`、`rules`、`upstream`） | Tier 1 Radix + Tier 2 `dredge` `GatewayRouter`、路由级 `DIRECT_H1_ELIGIBLE` + 扩展 `CachedRoute`、Filter/权重/重试/超时、Diff `reconcile_endpoints` + `Draining` + `endpoint_gc_epoch`、`h2c` + gRPC Trailers + TCP/gRPC 探针 | 混跑（纯透传+缓存+WAF）下透传路由仍达 **`>= 92k RPS @ c=64`**；滚动摘流 `0` 502、无死 FD 残留；gRPC `h2c` E2E 通过 |
| **Wave 1 · Phase 2** | **完整交付形态 1：纯网关（Caddy / NGINX / HAProxy 替代）** | `nozdormu-edge`（`gateway-l4`、`gateway-file`、`edge-acme`、`tls`） | `ListenerManager`、PROXY v1/v2（`trusted_proxy_cidrs`）、纯安全 Rust `ClientHello` Peeker（同 `:443` HTTPS + `TLSRoute`）、下游 Client mTLS、`TCPRoute`/`UDPRoute`、TOML/YAML 热重载、**`nozdormu-edge-acme`（`lers-core` + `FsStore` 自动 HTTPS）** | 同 `:443` 混合终结/透传压测通过；PROXY 伪造源 IP 拦截通过；Caddy 体验自动签发/续期与热更失败回滚通过 |
| **Wave 1 · Phase 3** | **完整交付形态 2 核心：K8s Gateway API** | `nozdormu-edge`（独立 `nozdormu-k8s-client`、`gateway-k8s`、`deploy/helm`） | 纯安全 Rust `nozdormu-k8s-client`（List/Watch/Bookmark/410 Relist/Token 轮换/Lease 选主/Status 去重）、Gateway API 核心翻译、`EndpointSlice`、`cert-manager` 与 **`KubeSecretLersStore`** 双轨、`ReferenceGrant`、`BackendTLSPolicy`、Helm Chart | `cargo xtask deny` 零违规；Kind/k3s 集群通过 **Gateway API Core Conformance**；双轨证书热续期零断流且无覆盖冲突 |
| **Wave 1 · Phase 4** | **完整交付形态 2 差异化壁垒** | `nozdormu-edge`（`gateway-k8s`、`agent`） | 4 个 `gateway.nozdormu.io/v1alpha1` Policy CRD、K8s Headless Peer-Ring Origin Shield（`POD_IP`）、NVMe Local PV 热挂载/热卸载 E2E、`stdout` JSON 访问日志 + `traceparent`/OTel + `ServiceMonitor` | 动态开关 WAF / L1 / L2 NVMe / Shield 压测无竞态、无 Panic、无 FD/RSS 泄漏；Peer-Ring 回源收敛率验证 |
| **Wave 2 · Phase 5a** | `nozdormu-ctrl` / `nozdormu-proto` V3 与规模化/混合云控制面 | `nozdormu-ctrl`、`nozdormu-edge` | `nozdormu-proto` V3 兼容帧（`GatewaySnapshotV3` / `EndpointDeltaV3`）、裸金属 CDN 原地升级 L4/L7、无状态 `nozdormu-k8s-ctrl` 经 `WatchHub` PQC mTLS 扩展至 100+ 节点及混合云联邦 | 既有 `O <-> A'` 兼容测试 100% 通过；百节点 `EndpointDelta` 推送延迟 `< 50 ms` |
| **Wave 2 · Phase 5b** | `nozdormu-dns` ExternalDNS/GSLB 联动与行业矩阵对标 | `nozdormu-dns`、benchmark 套件 | `nozdormu-dns` 复用 `nozdormu-k8s-client` 实现 `dns.nozdormu.io/v1alpha1`、自动同步 `Gateway`/`HTTPRoute` VIP + `HTTPS(h3)` + 跨集群 GSLB + 零密钥 DNS-01 闭环；发布对标 Caddy / NGINX / HAProxy / Traefik / Envoy Gateway 全矩阵基准报告 | 多集群故障转移与 DNS-01 端到端闭环通过；输出完整基准报告 |

### 8.2 量化性能与质量红线表

| 指标 | 红线目标 | 测量口径 |
| :--- | :--- | :--- |
| **纯代理吞吐（特性全关）** | **`>= 92,000 RPS`**（相对于基线 `92,920 RPS` 退化 `< 1%`） | 同机 `8 vCPU`、`c=64`、`benign_get` Keep-Alive |
| **纯代理空载 RSS（特性全关）** | **`<= 16 MiB`**（L1/L2 Cache、WAF、Shield 均未初始化） | 启动完成 30s 后 `/proc/<pid>/status` `VmRSS` |
| **混跑快路径隔离度** | 旁路路由开启 CRS WAF / L2 缓存时，纯透传路由吞吐下降 **`< 3%`** | 同 Gateway 下 `/api/*`（直通）与 `/admin/*`（WAF）并存 |
| **L2 NVMe 热卸载一致性** | 卸载后 `/proc/<pid>/fd` 中 L2 Region FD 数为 **`0`**，磁盘 checkpoint CRC32 校验 100% 合法 | 满压下执行 `l2Nvme: true -> false` |
| **滚动扩缩容可用性** | Pod 连续滚动发布 20 次，`502/503` 错误率为 **`0%`**，空闲 Worker 死 FD 为 **`0`** | `EndpointSlice` `Terminating+Serving` 演练 |
| **安全与合规门禁** | `cargo clippy --workspace -- -D warnings` = 0、`cargo xtask deny` = 0、`#![forbid(unsafe_code)]` 全覆盖 | CI 全量静态校验 |

---

## 9. 风险矩阵与最终拍板清单

### 9.1 主要技术风险与缓解措施

| 风险 | 严重度 | 缓解措施 |
| :--- | :---: | :--- |
| **多仓库同步大爆炸重构导致交付失控与回归面扩大** | 高 | 严格遵循 Wave 1（`nozdormu-edge` 优先闭环三形态）→ Wave 2（`nozdormu-ctrl` / `nozdormu-dns` 协同）节奏；底层 `dredge` / `zephrys` / `lers` 保持 100% 零 K8s 侵入 |
| **K8s Pod 高频扩缩容引发连接池重建风暴或死 FD 泄漏** | 高 | Wave 1 · Phase 1 落地 Diff 感知 `reconcile_endpoints`（复用未变更 `EndpointState`）+ `endpoint_gc_epoch` 定时清理 `LOCAL_H1_POOL` |
| **运行期热关闭 L2 NVMe 与在途写入/SWR 发生竞态** | 高 | 严格执行第 5.2.2 节 5 步卸载协议（先摘路由 -> `set_draining_readonly(true)` -> 停 prefetch -> `detach_l2` -> 原子清句柄） |
| **`KubeSecretLersStore` 与 `cert-manager` 并发写同一 `Secret` 冲突** | 中 | K8s 模式下默认关闭嵌入式 `autoTls`，强制显式开启；仅 `Lease` Leader 写入，并校验 `gateway.nozdormu.io/managed-by: lers` 归属注解，绝不覆盖外部 `Secret` |
| **同 `:443` 端口 `ClientHello` Peek 遭遇 Slowloris 或分片攻击** | 中 | 强制 `16 KiB` 缓冲上限 + 独立 `5s` 窥探超时 + 纯安全 Rust 边界检查解析器 |
| **K8s 大规模集群下 APIServer `Status` 写入放大与 Watch 断流** | 中 | `Lease` Leader 选主单一写入者 + `observedGeneration` 去重 + `allowWatchBookmarks=true` + `410 Gone` 全量 Relist + Token 自动重载 |
| **引入 K8s 客户端破坏 `deny.toml` / `xtask/src/policy.rs` 基线** | 中 | 统一复用零额外 TLS/sys 依赖的纯 `hyper + aws-lc-rs` 独立 `nozdormu-k8s-client`；任何外部 crate 必须先过 `cargo xtask deny` |

### 9.2 最终拍板清单（确认后即启动 Wave 1 · Phase 0）

1. **边界与共享 crate**：确认保持 `dredge` / `zephrys` / `lers` 零 K8s 依赖，并在 `nozdormu-edge` workspace 内新增 `nozdormu-gateway-ir`、`nozdormu-k8s-client`（独立可跨仓复用）、`nozdormu-edge-acme`（懒加载 `lers-core`）、`nozdormu-gateway-l4`、`nozdormu-gateway-k8s`、`nozdormu-gateway-file`？
2. **CRD API Group 命名**：确认网关 Policy CRD 使用 `gateway.nozdormu.io/v1alpha1`，Wave 2 DNS/GSLB CRD 使用 `dns.nozdormu.io/v1alpha1`？
3. **三形态默认特性开关**：确认纯网关与 K8s 模式下 `WAF / L1 / L2 NVMe / Shield / AutoTLS` 均为 `OnDemand`（未显式开启时零内存/零协程/零 FD），K8s 默认只读兼容 `cert-manager`（需显式开启才启用 `KubeSecretLersStore`），CDN 集群模式保持既有默认不变？
4. **启动时机**：确认以上 v1.1 RFC 定稿后，是否直接开启 **Wave 1 · Phase 0** 编码实施？
