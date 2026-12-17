# G3.3 · prefreeze 离线诊断接口

`T` 指 `nozdormu-ctrl/tools/evolution/`。无 CLI、无在线入口。不写 `A.json`、`B.json` 或 `pair_sha256`，永不冻结、授权或推荐发布。**A/B 只是待审输入槽位，非在役证明。**

## 调用与输入

从 `T` 导入 `from release import build_pair as bp`。Python ≥3.11，Debian x86_64、可用 `bwrap --unshare-all`、系统 Git/GCC、用户安装的固定 Rust 1.99.0，缺一即阻塞。路径均为已核准的本地绝对 `Path`，不允许符号链接。`root` 仅含 `A/`、`B/`，每版仅含六个并列的独立 Git 目录（不接收 `.git` 指针、子模块、硬链接、任何未跟踪或忽略文件、`target` 或 `.cargo/config*`，唯一例外为 Ctrl、Edge、DNS、lers 源码仓根已跟踪、仅定义 `alias.xtask = "run --package xtask --"` 的 `.cargo/config.toml`，其原字节仍纳入整树摘要）。Git 对象格式可逐仓为 SHA-1 或 SHA-256。只允许责任人独立审核过的良性源码、依赖和工具；不接收命令或环境参数。Cargo 仍可执行源码内的构建脚本和宏，沙箱不能代替来源审计。

- `prepare(root, scope, *, vendor=None, vendor_sha256=None)`：只读核对 Git HEAD 树、暂存索引、工作文件、跨仓相对路径、锁、工具并提出清单。`scope` 严格为 `origin`（`fixture` 或 `owner-reviewed-offline`）和 `change switches policy corpus sop resources recovery source_review` 八项外部文档 SHA-256。标签、摘要不认证身份或证明单一变量；责任人须在包外核实后独立传入 `collect.digest(清单)`，禁止自签作证。
- 六仓两版锁的 crates.io 包并集非空时，需包外钉住独立 `vendor`，无目录即阻塞。`vendor_sha256 = collect.digest({相对 POSIX 文件名: [Git 模式字符串 100644/100755, 文件 SHA-256]})`，含 `.cargo-checksum.json`。每包单目录，名称+版本唯一，锁与 package checksum 一致且所有文件逐项核对。拒绝其他 registry、Git 源、重复/多余/缺失包。构建器不重取原始 `.crate`，不能以 vendor 自报 checksum 代替独立来源证明。下述转换接口独立于 `prepare`。
- `build_pair(root, output, scope, *, approved_sha256, vendor=None, vendor_sha256=None, capture=None)`：`output` 必须在输入外、父目录已存在且自身全新。串行 A1/A2/B1/B2，临时只读源码和 vendor 副本、独立随机绝对路径、空 target 与 Cargo home，禁网、无增量、环境白名单。沙箱各自将不同的物理目录绑定在相同逻辑根 `/build`，统一路径映射参数，固定 LLVM RNG 种子 20260401、线程参数 1 与 Cargo 单作业；不改源码 profile。只跑内置 `cargo build --locked --offline --release --jobs=1 --target x86_64-unknown-linux-gnu`：Ctrl + CLI 同命令、`nozdormu-ctrl/postgres`，不启用 `embedded-dns`；DNS、Edge 默认。两槽用同一拟定配方做诊断，不推定它适用于在役 A。Shield 共用 Edge。仅核对 Cargo 新链接的四件原件，不执行、不事后剥离。失败保留已产出的文件与 `result.json` 并抛异常；缺依赖或字节不同时返回显式阻塞结果。不得复用旧输出。

## Private build evidence

For `owner-reviewed-offline`, pass `capture=private_path` explicitly. After the usual approval and dependency checks, omission returns `capture-required` before any build. `fixture` keeps its original call without capture. The implementation digest has changed: obtain a new independent approval. Never amend an old result or backfill missing stages.

Use a new absolute `Path` outside sources, vendor, tools and build output. Its existing parent must be private, owned by the operator, stable and exclusively controlled. Keep the entire capture private. Each `A-1`, `A-2`, `B-1`, `B-2` has one directory per main repository (CLI with Ctrl, Shield with Edge). Before the next Cargo invocation or target cleanup, save exactly two files per stage (directories 0700, files 0400):

- `compiler-artifact.jsonl` retains the accepted artifact lines in order, including original whitespace and line endings. A successful terminal event is required. Diagnostics, build-script environment, stderr and the terminal line are excluded. Unsupported streams are rejected as a whole.
- `stage.json` binds input, lock, command, physical target digest, stdout and filtered byte counts and hashes, binary sizes, hashes and active features. It records the same-target fingerprint projections and hashes for each binary → mimalloc → libmimalloc-sys, including library freshness, short fingerprints and dep-info hashes. No complete target or raw fingerprint JSON is exported.

A sealed `cargo[repo]` receipt adds `stdout_bytes`, `capture_sha256` and `capture_missing`. Missing evidence returns `incomplete-capture` without `byte_identical`; write failures and nonzero builds retain the original exception path. Treat partial files as diagnostics only. Require [full pair review](EVIDENCE.zh-CN.md#private-capture-review) before relying on any stage.

Use independently verified versioned vendor directories. Only vendor verification and snapshot checks allow `cc-1.14.0/src/target` with exactly `apple.rs`, `generated.rs`, `llvm.rs` and `parser.rs` as regular files under the normal checksum checks. `vendor_bridge.generate` still rejects this directory in its earlier generic scan. Affected conversion remains blocked pending separate review.

## 已审原件 → 离线目录

从 `T` 导入 `from release import vendor_bridge as vb`。仅处理稳定、只读、无链接的受控原件。使用与 `prepare` 相同的绝对 `root`，只读取 A、B 各六仓的根 `Cargo.lock`。不根据当前平台、特性或构建目标裁剪。无 source 的 path/工作区项仍由构建器另核。不要从单树复制出两版。

1. [旧接收单](../../../../release-gaps/prefreeze/G3-materials/archive-intake/README.zh-CN.md)与 `receive.py` 仅用于原单树 29 件补缺。按实际两版全锁重新备齐完整并集；`directories` 是一个或多个独立平铺目录的绝对 `Path` 列表，合计每个 `name-version.crate` 恰一份，不能直接给混有其他包的缓存。每项另交可追溯的来源与交接凭据，凭据放在输入目录外。
2. `plan = vb.proposal(root, provenance)`。`provenance` 是 `name@version → 外部来源凭据 SHA-256`，键须恰好覆盖并集。用 `collect.read` 读 JSON 以拒绝重复字段。`plan.sources[版][仓]` 含 `lock_sha256` 和 `external_packages`，`plan.archives[键]` 含 `filename source checksum provenance_sha256`。只允许标准 crates.io，单锁重复、跨锁同键异摘要、归档名歧义均拒收。材料责任人在包外核对每条凭据和对应原件、来源、版本及所有锁归属，独立传入 `collect.digest(plan)`。程序只核对摘要绑定关系，不能鉴定凭据、确认审批者身份或自行授信。
3. `result = vb.generate(root, directories, output, provenance=provenance, approved_sha256=materials_pin)`。`output` 为输入外的全新绝对 `Path`，父目录已存在、受控且独占。重新求审批清单；全量核原始字节后，逐件对将解析的字节再核一次。仅 Python 标准库读 gzip/tar，每件压缩上限 128 MiB、解压上限 512 MiB；只接收指定单包前缀下的普通文件和目录，拒绝路径越界、重复、链接、特殊类型、自带根校验表和清单身份不符。保留可执行位语义，不执行任何包内代码。按文件内容生成 `.cargo-checksum.json`，用原 `_files` 和 `_vendor` 复核，在复查锁与归档集合、文件身份及时间戳后才从私有临时目录同盘改名。异常中止不交付目录，已存在路径拒绝重入，另轮用新路径；强制杀进程遗留的 `.vendor-incomplete-*` 不得取用。
4. 返回 `materials_sha256 packages vendor_sha256`；`output` 本身就是 Cargo 目录。保留清单、结果和外部审核记录。独立重核目录摘要和 `prepare` 的逐仓锁、逐项来源后，传 `vendor=output, vendor_sha256=外部固定的目录摘要`，按原流程另审构建提案。**材料审批、目录固定和构建审批三者不可替代。** 未核齐干净源码、原生依赖和授权前不得执行实际构建。

`/usr/bin/python3 -B -m unittest -v tests.test_vendor_bridge` 只用临时手写锁槽和两个 metadata 小项目。隔离的 Cargo `metadata --locked --offline` 读取同一生成目录，既不构建也不运行依赖。见[本次阻塞和夹具复算](../../../../release-gaps/prefreeze/G3-materials/vendor-bridge/README.zh-CN.md)。

## 宿主链接器与配方变化

显式 `--target` 时，目标 `RUSTFLAGS` 不覆盖宿主构建脚本。固定 host 与 target 均为 `x86_64-unknown-linux-gnu`，增加 `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc`，沿用 `_tools` 校验的 GCC。`CC`、目标链接参数、原 profile（含 thin LTO）、隔离及漂移拒收规则不变。硬编码调用 `cc` 的外部脚本仍可能失败。

[独立回归](../../../../release-gaps/prefreeze/G3-build-dev/cc-fix/README.zh-CN.md)对应实现 SHA-256 从 `5ef9d909dc0dc20f24a6ea553ca10a1a98c0fe6809aa1c2f2dacabbefe1d5282` 变为 `5a1930da23e461e6ae886dc4721239152f3c6a0ce47f23364aeef7c2ce1a177d`。`collect.digest(bp._environment(bp.LOGICAL_ROOT))` 从 `ccb567606a424ce0745cda3b66a298e73513dfba2c46d9cd74e41eb75f67a36d` 变为 `1050eb256c33be13f23192d55e7aa2d62f666b244882406fc5c39e75f2f9c9ae`。完整配方还取决于实际 vendor 等输入，旧提案和原产物不可改签，须重提审。

## 终审字段

- `inputs.json`：`mode scope sources recipe tools`。`sources[A|B][仓]` 为 `head files_sha256 lock_sha256 release_profile external_packages manifests path_dependencies`，分别含整树内容/模式摘要、锁摘要、release 配置、外部包名@版本→校验值、各清单摘要和 `[源清单,包名,目的清单]`。`recipe` 含 `target profile features feature_source logical_root environment commands archive implementation_sha256 vendor_sha256`。`tools.versions` 保留实际 rustc/Cargo `-vV` 和 gcc/ld/ar 版本；`tools.files` 为工具及部分原生库哈希，非完整闭包。历史 1.100.1 报告与本机 1.99.0 不混用。
- `result.json`：`mode frozen recommend_release blockers inputs_sha256 runs differences byte_identical`；失败时后几项可能不完整，子进程失败另记 `exit_code`。`runs[A|B][0|1]` 为 `root_sha256 target_sha256 features cargo sha256`；前两者为不同物理临时根和空 target 绝对路径的 `collect.digest`，不记录宿主目录明文，`features` 来自 Cargo `compiler-artifact`，`cargo[仓]` 为 `exit_code stdout_sha256`，`sha256` 对应 `{A,B}-{1,2}/` 下 `nozdormu-ctrl nozdormu-cli nozdormu-dns nozdormu-edge distribution.tar`。包为排序 USTAR，固定 0755、uid/gid 0、mtime 946684800。按版独立比 SHA-256 与原始字节。`byte_identical` 不表示发布通过。
- `check_preimage(output, record, *, approved_sha256, record_sha256)`：只做外部脱敏回执的一致性检查。`record_sha256=collect.digest(record)` 也须独立提供。回执字段 `origin inputs_sha256 result_sha256 exclusive_generation evidence_sha256 hard_failures ctrl_dns_revision dns_revision roles recovery_sha256`；`roles[301…307]` 严格含 `artifact instance_sha256 running_sha256 expected_sha256 feature_sha256 policy_sha256 switches_sha256 preimage_sha256 readback_sha256`。核对唯一实例、摘要、A 两份磁盘文件、Cargo 特性、策略/开关、同域终修订及无硬失败。306 要 `origin-script`，307 要 `client-tools`，两者摘要分别绑定脚本/工具集，不接受仅解释器。此处只比对回执中前像与读回摘要，**不读取敏感前像、不核实采集者身份、实际独占、进程、脚本、工具或恢复动作**。即使 `receipt_consistent=true`，`live_verified` 与 `recovery_verified` 仍为 false。真实映射、可恢复性、CI、原生闭包及范围审核始终另行阻塞。

## 本地假仓验证

从 `T` 用 `python3 -B -m unittest discover -s tests -p test_build_pair.py -v`。仅创建并清理临时假仓，不使用真实仓构建。双链接打包正例用 `lto="thin"`、`codegen-units=1`、`strip="symbols"`、`panic="abort"`；独立的负例故意将 B2 逻辑根改为 `/drift` 并嵌入 `CARGO_MANIFEST_DIR`，须检出二进制和包不一致。合成 vendor 与回执测试使用非 LTO 微型输入，不替代 thin 对照。

**负结果保留**：原暂存工具曾见 A 的 DNS 和包不同，原临时产物已清理。集成时先用原工具复跑同形假仓：A 的 Ctrl 及包不同，DNS 反而相同；见 [原始差异及配方](../../../../release-gaps/prefreeze/integration-20261216-1618/original/)。固定逻辑路径、种子和并行条件后重验仅是排查，不足以把偶发差异归因于某一项，也不证明真实版本可复现。真实构建仍须两处不同绝对物理路径、隔离 target、完整 release 参数和所有原件逐字节一致。
