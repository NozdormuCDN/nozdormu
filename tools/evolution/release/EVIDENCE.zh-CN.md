# G3 离线核验入口与实证合同

在 `tools/evolution` 下用 Python ≥3.11。`python3 -B -m release.ci_inventory --run-id run-新编号`（编号用 ASCII 字母、数字、短横线）只写新的 `release-gaps/prefreeze/G3.2/<run_id>/`。要求 Linux x86_64、bwrap 非特权命名空间、Rust 1.99.0 全工具链及现成离线 registry；不能隔离则不回退到宿主执行。源码选取见 `cargo_build.sources`；不是 Git 全树锁，不含 tools、现有 target、个人 Cargo 配置或运行参数。快照前后两次比内容，构建后对活树另记 `drift`，不得挪用漂移前的证据。仅按 Cargo metadata 实际特性及 dev/test profile 构建，不假定发布特性。

`python3 -B -m release.verify_evidence <run目录> --index-sha256 <包外可信摘要>`：输入/摘要错误退出 2；证据可复算但阻塞退出 3。不得以待验包自行算出的摘要作可信根。摘要只证明登记后未改，不能代替登记人核对采集来源。按原字节核对文件 SHA-256，结构摘要用 `collect.digest`。未提交、未签名的开发包只用于诊断，不能转换为冻结证据。

- v1 / G3.2：`index.json` 固定 `version,task,run_id,source,files`，`files` 为相对路径到原字节摘要的映射。`inputs.json` 绑六仓源、锁、清单、工具链、矩阵和早退位置。`raw/<repo>.json` 保存各格 Cargo 元数据投影、构建命令/退出/时间、逻辑目标、可执行文件摘要、普通及 ignored 清单、逐例准确匹配的 libtest 结果、doctest 清单、检查与策略记录，不保留用例自由输出。`inventory.json` 按仓/特性/目标/全名唯一，`result.json` 和 `report.md` 必须逐字节复算一致。`conditional_return` 是已知缺输入、未启动的守卫，不是观测到进程早退；`filtered` 为未入良性白名单。`ignored`、超时、未启动、条件早退和过滤均不算通过；doctest 分列。构建或清单不可用时不得用旧产物代替。只选明列的常规功能；即使全过也不抵工作区回归。
- v2 / G3.4：`index.json` 固定 `version,task,run_id,pair_sha256,freeze_sha256,files`；`files` 只含 `A.json,B.json,freeze.json,raw/<任务ID>.json`，任务集与逐项门槛见 `verify_evidence.GATES`。`A/B.repositories` 必须各有六仓 `clean,head,source_sha256,lock_sha256,manifest_sha256`，`pair_sha256=digest([A,B])`。冻结参数原件 `freeze.json` 含 `pair_sha256,frozen_ns,runs`（各任务独立运行号）；`freeze_sha256` 取文件原字节。此接口独立于 G3.3 的构建器。
- 任务原件含 `task,run_id,source,pair_sha256,freeze_sha256,exit,gates`。来源限 `frozen-build` 或 `vm307`。每项必须有整数 `listed,passed,failed,skipped,unknown,exit`；额外约束见 `verify_gate`。VM 的 `recovery` 必须给出 `coordinator=307,generation,start_ns,stop_ns,checks,released_ns,state,holder_exited,residuals`；两个 `checks` 各有 `at_ns,exit,residuals,restored_sha256=digest(A)`。时间必须为同一可比时间轴，代次递增，窗口不可交错。缺件、换版、隔离、未知跳过、夹具、零分母、非零退出一律拒收。
- v2 实现的是拒收与阻塞检查，不具备发布批准能力。缺专项原始输入合同的门槛标 `missing_task_contract`；仅有分母、汇总或阶段退出码的项标 `missing_independent_raw_review`。尚须逐项对接双构建与在役映射、真实 CI、兼容、设备业务和长稳等专项原始记录，不能把同包自报全绿、开发树观测或固定 64 份/固定窗口的吞吐差认作通过。旧 `review.py` 的申报入口不变。

### v2 包内 G1/G2.3 分项合同 `version=1`

只收严格字段集，不能以旧汇总补默认值。各项除六个整数计数/退出字段外，必须有整数 `version=1`、本任务 `run_id`、本轮 `recovery.generation` 对应的 `generation`、`clock="vm307-monotonic-ns"`。本轮所有时标（含复检）均由同一观察者在同一单调时域以整数纳秒记录，不能用各自归零、浮点秒或跨机墙钟代替。以下所有计数、时间、代号、分片均用 `collect.count`；摘要为 64 位小写十六进制。`verify_gate` 需要包外层核对过的本任务运行号、恢复记录；终审另外核 A、冻结绑定、不同运行号、严格递增代次与不相交的整轮时间线。

- `soak_2h`/`soak_24h` 另有 `measurement`、`restoration`（各仅 `start_ns,stop_ns`）及 `sample_ns`。整轮开始 `recovery.start_ns` < 预热后测量开始 < 测量结束 ≤ 业务停止 `recovery.stop_ns` ≤ 恢复开始 < 恢复完成 < 第一次复检 < 第二次复检 < 释放。`sample_ns[i] = measurement.start_ns + i × 30000000000`，i=0 是快照，末值严格等于 `measurement.stop_ns`；不计快照的 `listed=passed` 分别为 240、2880。仅核时间和分母，不据此声称负载、RSS 或原始快照已核。5 min ±2% 和同负载首末 15 min RSS 中位数增长 >10% 复查仍须用独立冻结的矩阵、校准、tick 和恢复原件接入 `live_soak`，此包没有这些输入，保留 `missing_independent_raw_review`。
- `h1/h2/h3` 每项另有 `auto_retry,auto_reconnect,allow_fallback`（均为布尔假）及 `switches`。每协议至少三轮，按 `at_ns` 顺序，各轮从首条在途观测到末条完成不可交叠。每轮 `0 < old_generation < new_generation`，后轮旧代不得早于上轮新代。`errors,misroutes,unexpected_closes,resets,forced_closes,timeouts,retries,reconnects,fallbacks,wrong_bodies` 逐轮为零。每轮 `existing = same_connection_and_stream = len(inflight) ≥ 100`，`new = new_completed = len(opened) ≥ 100`，该协议 `listed=passed=Σ(existing+new)`，不认均值或轮数。
- `inflight`、`opened` 每条仅含 `start,finish,expected_bytes,expected_sha256,completed_sha256,retries,errors`。两点各仅含 `at_ns,protocol,connection_sha256,stream_sha256,generation,shard,handshakes,bytes`。连接与流用本次任务内一致的匿名实例摘要，不能交原始标识；跨协议和各轮只计一次连接。两点同协议、同连接、同流、同代同分片，累计握手均为 1；在途在旧代，切换前已有非零进度，切后完成；新建在新代，切后以零进度开始。完成字节严格增加至预期，完成摘要与预期一致，逐条重试和错误均零。此投影只检查内部一致性，不替代独立原件、切换事件与来源核验。

旧版缺字段、非法或缺上下文均拒收（CLI 退出 2）；结构满足也只到待独立核验，终审仍 `blocked`（退出 3），不发锁、不推荐发布。G3.2 v1 不变。

### v2 包外原件复核

从 `tools/evolution` 执行 `python3 -B -m release.verify_evidence "$RUN" --index-sha256 "$INDEX_PIN" --sidecar "$ABS_DIR" --manifest-sha256 "$MANIFEST_PIN"`。两个摘要均由责任人在待验包外独立审核、传入。`ABS_DIR` 是独立只读绝对目录，不与任务目录嵌套，路径不用符号链接。仅 v2 接受旁路参数。外层仍先严格核原文件白名单、所有任务和上文的 G1/G2 分项，非法包退出 2。旁路结果在 `raw_review` 单列；缺独立摘要为 `missing_external_manifest_pin`，已给摘要但缺件或不一致为 `missing_or_inconsistent_raw_evidence`。即使复算吻合也只报告 `blocked`，退出 3，不清除原有分项阻塞。

`manifest.json` 钉原字节，须有 `origin=owner-reviewed-offline`、`pair_sha256=digest([A,B])`、`freeze_sha256`（原字节）、`runs`（冻结登记的 G3.3 和 G4.2）及下列四项。样例见 `tests/test_raw_review.py`；夹具自算清单摘要不能用于验收。

- `trees[A/B][仓]` 是独立全树 `路径:[Git 模式字符串,文件 SHA-256]`。其结构摘要绑定锁 `source_sha256` 和构建 `files_sha256`；`manifest_sha256` 在仓锁中指根 `Cargo.toml`。同时核 HEAD、锁及各级 Cargo 清单。
- `builds` 的 `inputs_sha256,result_sha256` 对应 `builds/{inputs,result}.json`；核预审提案、实现摘要、配方及 `builds/{A,B}-{1,2}/` 内四件与包的原字节、完整 USTAR 流、特性及两次一致性。
- `ci[A/B]` 各含独立 `run_id,index_sha256,inventory`，复算 `ci/<run_id>/` 下 v1 包；运行号不得复用任何冻结任务。`inventory[仓].snapshot` 是独立登记的 `cargo_build.sources` 路径→摘要，逐项核全树；`cells[特性]` 是 `digest({metadata, listings, docs})`。`metadata` 含独立的 `members,expected,filtered_targets,doctests`；`listings[目标]` 含排序 `names,ignored`（含空目标），`docs` 是排序文档用例。不能从待验清单自身派生独立分母。步骤失败、未执行按仓和特性保留。
- `stores[redb/postgres]` 的 `inputs_sha256,result_sha256` 对应 `<后端>/{inputs,result}.json`，另含独立 `schema_sha256` 和 `probes[A/B]` 的 `lock_sha256=digest(该版锁),binary_sha256`。仅复算 distinct 记录的阶段衔接、确认、通知和时间预算。

上述旁路只做冻结前记录一致性复核。缺少冻结实跑、在役来源、真实隔离与清理、混合代、G1 负载和 G2 连接原件等独立证明时继续阻塞。清单摘要不认证提供者，也不能单独证明进程、采集或构建来源。

### Private capture review

Use the Python API on stable, exclusively controlled inputs. Supply independent pins for the original `inputs.json` and `result.json` bytes, approved pair locks and full source trees as above. `cargo_locks` maps each side (`A`, `B`) to the three main repository names and their original `Cargo.lock` **bytes**. Keep the private capture outside `builds` and the public bundle.

```python
from release.capture_review import review_capture_pair

receipts = review_capture_pair(capture, builds, pins, locks=locks, trees=trees, cargo_locks=cargo_locks)
```

The receiver replays `raw_review.review_builds`, checks the exact four rounds × three repositories and returns only stage and artifact pins. It checks versions against locked packages, versioned `/vendor` paths, binary byte lengths against reviewed originals, and active allocator features across repeats of the same side and repository. Library freshness may differ. A single `raw_review.review_capture` is local diagnostics only.

For vendored builds or extended receipts, `raw_review.review_builds` and `raw_review.review` require both `capture=` and `cargo_locks=`. Missing, additional or inconsistent evidence blocks acceptance; the existing CLI cannot supply private inputs. The legacy non-vendored receipt path does not establish capture coverage. Independent CI and provenance checks remain mandatory. The filtered lines cannot reproduce the full stdout digest, recover deleted target files or establish final allocator behavior. No release blocker is cleared.

### G3.3 两版 CI / 工作区申报对账（仅诊断，不定义发布总数）

旧 v2 调用、门级 blocker、外部钉值均不变。`raw_review.ci_gates[ci_<主仓>|workspace_<仓>]` 接收已通过原结构检查的本门申报；`declared` 保留六整数，`totals=unverifiable_unit_unspecified` 指旧申报的计数没有声明计量单位或聚合范围。`exit` 只经包内结构检查。没有依据把 A/B 或特性格累加为门级分母，亦不以仓数、步骤数、默认+发布、历史总数代入。`status` 一律 `blocked`。

- `sides[A/B]` 各只对应一个独立 `run_id,index_sha256`。`raw_review.ci[版].repositories[仓].cells[特性]` 原计数不变；另有 `ordinary_cells[特性]`，只投影已通过 v1 逐项重放、源/构建绑定和独立 cell 清单核对的回执。该投影不是新的可信根。`cell_sha256` 沿用独立登记摘要；`targets[逻辑目标] = collect.digest([run_id,index_sha256,仓,特性,逻辑目标,{普通用例全名:实测或未执行状态}])`，保留空目标、ignored、过滤、按守卫未启动等，特性相同二进制也不并格。同轮普通用例 `listed=passed+failed+unexecuted`；`ordinary_nonpasses` 按格分列原因，`doctests_not_run` 单列，doctest 不入普通分母。`ordinary_all_green=contradicted_for_replayed_ordinary_cells` 只表示**该次 v1 普通用例**并非全过，不推定相同冻结输入、必选范围或后续重跑的结论。
- 可选申报 `gate.ordinary_cells={"A":{...},"B":{...}}`。每版恰含 `run_id,index_sha256,cells`；在 `cells` 中以该仓**这一 v1 运行**的特性格为键（不是批准的发布矩阵）。每格恰含 `cell_sha256,targets,listed,passed,failed,unexecuted`，`targets` 同上，计数均为非布尔整数。声明的对象是这个开发回执的完整普通清单，即使出现在 `ci_*` 里也不是 xtask 测试步骤的回执。按独立原件逐版、逐格、逐目标核 `declaration_issues`；缺或错 side、run/index、特性、目标集、状态摘要、分项总数均不能支持全绿。JSON 重键仍由原解析器拒收；缺一版只保留另一版有效回执，复用运行号不予归属。无可用原件不输出该版各格数字；缺整套锁/构建绑定或 pin 仍受外层 blocker 约束。无可选申报标 `missing_itemized_declaration`，不改变旧入口；即使申报完全吻合也不核准顶层六整数。
- 只有主仓 `ci_*` 比 `steps`。能直接比对的是单独记录的 fmt、全目标全特性 Clippy、doc、policy **退出码**；非零/超时有明确诊断，零仅 `standalone_command_only`。v1 选跑与仅枚举文档没有完整 `tests/doctest` 步骤，`cargo deny --version` 不证 `external_deny` 实检，`cargo check`、各段退出码不能拼成 `xtask_ci` 总退出；相应 `recorded_exit=null`。不得用工作区回归填完整 CI 或相反；旧 `frozen_ci_execution_unverified` 等 blocker 均保留。

包外 CI 段缺失、格式错误或仅一版可核不替代其他门：继续核独立 stores；已登记 PG 的版仅在本版 CI 已绑定时核格，否则 `blocked_ci_unverified`。仍保留全局缺证 blocker；缺整段 stores 也不清空 CI/PG。门申报顶层未识别字段只记 `gate_fields=unexpected_unverified_fields`，不回显或核准其值；有申报无原件时不作吻合比较。单独 Cargo 检查回执只接受 argv、exit、duration_ns，成功的 doctest 列表流必须是字符串数组；普通枚举及执行只接受对应输出和已知可选的公开根记录（不证明真实运行环境）。

### G3.3 `pg_live` 专项旁路（离线核对）

包内只收六个整数及 `isolated,schema_created,committed,notified` 四个真值，`listed=passed=6`。每版只计 `all`、`postgres`、`postgres,embedded-dns`；核 Ctrl 与 store 的实际特性及普通、ignored 枚举，不能按二进制去重。v1 的 `EARLY` 仍禁执行或补填运行记录。旧旁路无 `pg_live` 时各格 `blocked_missing`。

`manifest.pg_live[版][格]` 仅含 `execution_sha256,database_sha256`，分别钉 `pg_live/<版>/<格>/{execution,database}.json` 原始字节。执行原件绑定版本对、冻结文件、G3.3 运行号、本版 CI 索引、快照、测试源、锁、特性格、目标和二进制，核精确单项命令、过滤数与退出。独立库侧记录绑定执行摘要及同一进程和实例，按可比时间核隔离、建表、提交、读回与通知修订、停库、清理与残留。六格不能复用进程、实例或去掉封套后的动作。字段见 `raw_review._pg_live`、`_pg_cell`；只交脱敏投影，不交连接值或自由输出。

已登记后缺件、错绑或重放均拒收；一致仅到 `blocked_origin_unverified`。未独立证明实跑来源，CI `pg_live_unverified`、门级 `missing_independent_raw_review` 与终审阻塞均保留。G4.2 探针不得代替本项。

### v2 G5 统计原件交叉核对（仅离线）

在原 `--sidecar` 入口另传 `--calibration-pins PLAN EVIDENCE --matrix-pins REGISTRATION SEAL`。四个 SHA-256 分别由包外责任人在 G5.2 测前/测后、G5.3 测前/测后独立登记、封存，不能取自待验包、旁路自报或后一次登记。与构建、CI 旁路分开核对；均不解除其他门槛。v1 不接受这些参数。

- 发布 `freeze.json` 另含 `metrics={mixed_sha256,inputs_sha256,matrix_sha256}`，分别钉 `metrics/{mixed,inputs}.json` 原字节及 `collect.digest(live_metrics.matrix(...))`。G5 计划内 `freeze_sha256` 指 `mixed.json`，区别于外层发布冻结文件。冻结的同一 A/B、G5.2/G5.3 运行号分别核对标定和矩阵；逐轮号不得复用冻结任务。两阶段原始时间按同一单调毫秒轴，标定结束后才开始配对预热。
- 旁路 `metrics/{calibration-plan,calibration-evidence,registration,seal}.json` 对应四个外部摘要。`metrics/cells/<scope>/{plan,evidence}.json` 由矩阵登记及封存逐格钉原字节，`scope` 例如 `6/shield`。格式及判定完全沿用 `calibrate.replay`、`performance_matrix.replay`（逐格调用 `performance.replay`），只收脱敏业务统计，逐轮业务、资源、采样和区间不能用自报值代替。
- 原六整数外，`calibration` 加 `replay_sha256=collect.digest(标定完整返回值)`，`listed` 按独立格加同时混跑计。`noninferiority,business` 各加 `replay_sha256=collect.digest(矩阵完整返回值)`，分母分别是所需格数、实际观测轮数；`sop1..9` 只比各分层格数，不核专项。`noninferiority` 另含 `capacity_scopes`，按格名升序只列复算判为峰值的格；恒速仅完成率，固定 64 份/固定窗无吞吐非劣结论。旧六整数及旧 `throughput_scope,capacity_evaluated` 入口保留但不能匹配新核对。

`raw_review.metrics` 缺外部钉值为 `blocked_missing`，缺件或错绑为 `blocked_missing_or_inconsistent_originals`，摘要、分母或全绿结论与复算不符为 `blocked_summary_mismatch`。保留可得的逐格判因、失败与不确定项；吻合也仅 `blocked_origin_unverified`。`fixture` 不是实测；来源、完整性、封存时序、与恢复时钟的映射、设备及 SOP 专项仍待独立核实。终审不发锁、不推荐发布。

### G3 正常同代终态：独立离线复算

从 `tools/evolution` 执行 `python3 -B -m release.terminal_review "$JSONL" --evidence-sha256 "$SEAL" --registration-sha256 "$REG"`。只读受控目录的常规文件，不执行输入。`SEAL` 为封存后整个脱敏 JSONL（含末 LF）的包外 SHA-256；`REG` 是测前另存的 `registration` 规范 JSON 摘要，必须唯一命中一行。每行一份完整轨迹，不拼接。规范 JSON 按键排序、无空白、ASCII 转义，结构摘要不含 LF。不能从待验数据自取两个可信根。仅复现固定样本可用：

```sh
python3 -B -m release.terminal_review tests/fixtures/g3-normal.jsonl \
  --evidence-sha256 3480e9d7ea5c4de0f71902ef2fedd2ef129d0cf1dc8c9de2988148eb99755c43 \
  --registration-sha256 158d6df16f8ee4e72d09e9f436bcf2d34128c4f9eaebdfb160387bb4a88dd6b0
python3 -B -m unittest discover -s tests -p test_terminal_review.py -v
```

- 仅 `g3-normal-v1 / fixture-flat`。登记绑定运行号、初始代次、实例、登记时间、有序不重复的对象全集与预期稳定摘要。`created` 逐件见到；基线、两次复检 `scans` 各自绑定登记、检查序号和上条追加号，核时间、覆盖、额外项、逐项预期与观测。每轮按实际 `{对象:状态}` 重算摘要，逐项求差与申报、请求比对。未知、缺项、复用、额外项或非零残留拒绝。末次 `cleanup` 在回收后另核，不能补缺轮。
- `events` 每项为请求、发送前和收 ACK 后的单调纳秒、六字段脱敏追加、原代投影、ACK。按正常领取与 tick、baseline、recheck 转移逐条比对，至少 70 条，相邻账本秒非递减且差 `<30`。投影须与锁内同步追加相符，另绑连续序号和实例；ACK 仅有代次和阶段。末次 `released` ACK 之后须有同登记的 `direct-child-wait`、自然退出码 0，分别核单调相对时序和同机墙钟顺序；通道退出、`status`、`pid_absent` 或固定零值均不能代替。
- 复算登记、协议、投影、回收四份摘要，核五份摘要前后一致。含真实 owner 和初始化前缀的账本未导出，只能比对其前后摘要与脱敏行，不能独立证明锁、进程身份、真实范围、时钟或来源。`case` 标签不决定结果。缺证、混代、第 9 代、恢复及 G4 `change-v1` 拒收（退出 2）；退出 0 仅表示所选夹具 `consistent_records_only`。`release_confirmed/frozen/recommend_release` 恒假，不接入放行门槛。
