<div align="center">

```text
 ███╗   ██╗ ██████╗ ███████╗██████╗  ██████╗ ██████╗ ███╗   ███╗██╗   ██╗
 ████╗  ██║██╔═══██╗╚══███╔╝██╔══██╗██╔═══██╗██╔══██╗████╗ ████║██║   ██║
 ██╔██╗ ██║██║   ██║  ███╔╝ ██║  ██║██║   ██║██████╔╝██╔████╔██║██║   ██║
 ██║╚██╗██║██║   ██║ ███╔╝  ██║  ██║██║   ██║██╔══██╗██║╚██╔╝██║██║   ██║
 ██║ ╚████║╚██████╔╝███████╗██████╔╝╚██████╔╝██║  ██║██║ ╚═╝ ██║╚██████╔╝
 ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝
                ━━━  M I T N C - 1 . 0   C D N   G A T E W A Y  ━━━
```

### 面向 CDN 场景优化的下一代全功能纯 Rust 网关

**`nozdormu-edge`（L4/L7/H3/缓存/WAF）· `nozdormu-ctrl` & `nozdormu-cli`（后量子控制面）· `nozdormu-dns`（权威 DNS & GSLB）· `nozdormu-k8s-ctrl`（Gateway API）**

<p>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="Unsafe Forbid" src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-success?style=for-the-badge" />
  <img alt="License MITNC-1.0" src="https://img.shields.io/badge/License-MITNC--1.0-lightgrey?style=for-the-badge" />
</p>

</div>

---

## 定位与设计原则

**Nozdormu** 是面向 CDN 与边缘场景优化的下一代全功能纯 Rust 网关单一仓库（Monorepo）：

- **MITNC-1.0 协议**：采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（`LicenseRef-MITNC-1.0`），全工作区当前保留 `publish = false`。
- **零外部运维底座依赖**：不依赖 `bob`、`cho`、`hearthstone` 等外部组件；支持独立文件热更、Cluster WatchHub 集群模式及标准 Kubernetes Gateway API v1.2+。
- **单一无环工作区**：合并了原 `nozdormu-edge`、`nozdormu-ctrl`、`nozdormu-dns` 三个仓库并保留完整 Git 历史，彻底消除跨仓三角路径依赖。
- [Edge dependencies](docs/edge-dependencies-261229.md) use crates.io exclusively for the MITNC-1.0 packages `windlord`, `dredge-ng`, `lers-acme` and `zilliax`, with zero private Git dependencies. Proprietary WAF engines (such as `zephrys`) plug in out-of-tree via the Pingora-style `WafEngine` SPI in downstream distributions (e.g. `nozdormu-pro`).

---

## 架构与工作区结构（34 个 Crate）

### 核心二进制产物

| 二进制 | 所在 Crate | 职责 |
| :--- | :--- | :--- |
| `nozdormu-edge` | `crates/nozdormu-edge` | 边缘数据面（H1/H2/H3 PQC TLS 1.3、S3-FIFO + NVMe L2 分层缓存、Zephrys WAF、L4 TCP/UDP/SNI 代理、文件/K8s/集群模式） |
| `nozdormu-ctrl` | `crates/nozdormu-ctrl` | 后量子控制面（`ML-DSA-87/65` 集群 PKI、`WatchHub` 增量推送、`lers` ACME、`PostgreSQL` & `redb` 双存储、可选 `embedded-dns`） |
| `nozdormu-cli` | `crates/nozdormu-cli` | 声明式运维 CLI（站点、上游、WAF、证书、DNS、缓存刷新与预热） |
| `nozdormu-dns` | `crates/nozdormu-dns` | 高性能权威 DNS 与 GSLB 引擎（UDP/TCP `:53`、DoT `:853`、DoH `:443`、在线 `ECDSAP256SHA256` DNSSEC、GeoIP MMDB v2、K8s ExternalDNS） |
| `nozdormu-k8s-ctrl` | `crates/nozdormu-k8s-ctrl` | 无状态 Kubernetes Gateway API 控制器 |

### 共享与分层库 Crate

- **共享协议与 K8s 基础**：`nozdormu-proto`、`nozdormu-k8s-client`、`nozdormu-gateway-ir`
- **边缘数据面层**：`nozdormu-edge-tls`、`nozdormu-edge-rules`、`nozdormu-edge-static`、`nozdormu-edge-cache`、`nozdormu-edge-upstream`、`nozdormu-edge-proxy`（含可插拔 `waf` SPI）、`nozdormu-edge-agent`、`nozdormu-edge-h3`、`nozdormu-edge-acme`、`nozdormu-gateway-l4`、`nozdormu-gateway-file`、`nozdormu-gateway-k8s`、`nozdormu-mesh-te`
- **控制面层**：`nozdormu-ctrl-store`、`nozdormu-ctrl-pki`、`nozdormu-ctrl-hub`、`nozdormu-ctrl-acme`、`nozdormu-ctrl-api`
- **权威 DNS / GSLB 层**：`nozdormu-dns-wire`、`nozdormu-dns-geo`、`nozdormu-dns-dnssec`、`nozdormu-dns-gslb`、`nozdormu-dns-server`、`nozdormu-dns-agent`、`nozdormu-dns-k8s`
- **自动化门禁**：`xtask`（`fmt`、`lint`、`test`、`doc`、`deny`、`ci`）

---

## 构建与质量门禁

要求 Rust `1.99.0+`（Edition `2024`），全部依赖来自 `crates.io`，无需任何私有 SSH 密钥：

```bash
# 运行完整 CI 门禁（格式、Clippy、全工作区单测/E2E/文档测试、Rustdoc、协议/依赖/Git来源/DNS纯净度审计）
cargo xtask ci

# 构建全部生产二进制
cargo build --release -p nozdormu-edge -p nozdormu-ctrl -p nozdormu-cli -p nozdormu-dns -p nozdormu-k8s-ctrl
```

历史基准与发布验证报告已归档在 [`docs/`](docs/)：
- [`docs/RELEASE_VERIFICATION_EDGE_20261219.zh-CN.md`](docs/RELEASE_VERIFICATION_EDGE_20261219.zh-CN.md)
- [`docs/RELEASE_VERIFICATION_CTRL_20261219.zh-CN.md`](docs/RELEASE_VERIFICATION_CTRL_20261219.zh-CN.md)
- [`docs/RELEASE_VERIFICATION_DNS_20261219.zh-CN.md`](docs/RELEASE_VERIFICATION_DNS_20261219.zh-CN.md)
- [`docs/GATEWAY_ARCHITECTURE_RFC.zh-CN.md`](docs/GATEWAY_ARCHITECTURE_RFC.zh-CN.md)
- [`docs/SSCP_PROB_PHASE2_PLAN.zh-CN.md`](docs/SSCP_PROB_PHASE2_PLAN.zh-CN.md)

---

## 协议与版权

本项目采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（`LicenseRef-MITNC-1.0`）协议，Copyright (c) 2026 NozdormuCDN Contributors。
