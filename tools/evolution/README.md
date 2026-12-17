# 演进工具：离线回放与评审

在本目录运行，需 Python ≥3.11（含 sqlite3）、本地 Git 和并列六仓。只接受合成、已脱敏的 JSON 摘录，不接原生全量日志，不调用压测工具或服务。`release_lock=false`，常规入口只允许 Ctrl 的 `tools/evolution/` 开发脏树。退出 0 表示动作完成（判定另看 `status`），2 合同或输出冲突，3 前置阻塞。

```sh
python3 -B -m unittest discover -s tests -v
python3 -B runner.py plan --dry-run --fixture fixtures/edge-one.json
python3 -B runner.py replay --fixture fixtures/edge-one.json
python3 -B collect.py --fixture fixtures/collect.json
python3 -B compare.py --fixture fixtures/compare.json
python3 -B scenario.py --catalog
python3 -B scenario.py --fixture fixtures/sop1.json
python3 -B scenario.py --fixture fixtures/sop2.json
python3 -B scenario.py --fixture fixtures/sop3.json
```

默认只输出 JSON。`collect.py`、`compare.py`、`scenario.py --fixture` 可加 `--output-dir 新目录` 保存 `sample.json`、`report.json`、适用的 `events.json` / `comparison.json` 和 `index.json`（SHA-256）。摘要用排序、缩进 2、末尾换行的 JSON；`manifest_sha256` 对应 `repositories`，E01 保留原清单格式。`schema/v1.json` 约束 `record`，未知为 `null`。输入仅用夹具的列、枚举和摘要，不放地址、正文、证书、原始配置或标识标签。

- E02 使用同观察端单调毫秒、无标签 Prometheus 单行、健康字段和同窗口 Ctrl 站点累计值；不确定可比性时用 `null`。`requests = responses + errors + timeouts`（互斥计数）。断段看 `events[].break_reason`，差异看 `issues`。
- E04 固定条件摘要 `fixed`、唯一变量声明 `factor` 与可恢复性均由夹具声明；没有真实 A/B 制品。`aa` 先于 `ab`，每阶段 AB/BA 交替（AA 两侧均基线），各至少 6 有效对。以响应数/有效秒算吞吐，种子 20260401，配对中位数重采样 10000 次；零基线只列绝对差。硬失败含热命中回源，先于负载剔除。`expected_negative` 为响应子集。
- E05 `parsed` 仅说明基线解析；SOP2 独立列峰值，四档恒速 `columns` 按顺序对应每轮行，15 秒中前 10 秒校准，计数和 CO 分位仅取后 5 秒。`comparison` 按目标分组。SOP3 使用合成协商与工具核实标记，64 MiB 字节为完成对象总量、摘要为单对象。4–9 见下文。

同一个已有私有临时目录代表一个模拟集群，SQLite 事务锁和代次只覆盖这一本账本。以下为新空目录中的中断演练，`drill` 可单独跑正常路径。真实的进程终止确认、唯一入口和复检不由离线工具证明。

```sh
python3 -B session.py interrupt --directory "$D"
python3 -B session.py status --directory "$D"
python3 -B session.py recover --directory "$D" --generation 1 --confirmed-stopped
python3 -B session.py drill --directory "$D"
```

心跳期限 30 秒；过期、失联或复检不一致禁止新领取。确认旧执行已停止后用原目录、原 `--run` 和当前代次只接管恢复，逆序撤销本轮模拟对象、连续两次复检，`released` 且 `live={}` 才可继续。勿删账本绕过隔离。纯文件解析不持锁。

## 本地开发回放（SOP 4–9、E13）

工作区含其他源码改动时，`runner.py` 仍按 E01 拦截。共用 `collect.cli` 的工具可显式 `--dev-replay`：只容许 `dirty`，不容许缺仓、工具链或摘要漂移；禁用 `--output-dir`，仅 stdout。即便工作树干净也返回 **3**，保留 `blockers`、`status=blocked`、`release_lock=false`，夹具动作结果另见 `offline_status`。不用这个选项时，`parsed` 仅指解析，`simulated` 仅指模拟，4–9 和 E13 始终 `measurement=blocked`。以下 `3` 是预期的阻塞状态，检查 JSON 中是否实际有记录。

```sh
for i in 4 5 6 7 8 9; do
  python3 -B scenario.py --dev-replay --fixture "fixtures/sop$i.json" || test "$?" = 3
done
python3 -B soak.py --dev-replay --fixture scenarios/soak.json || test "$?" = 3
```

每项仅接受夹具规定的列和单位；缺列、重复子项、非法单位或分母返回 2，缺整行或工具版本未知（`null`）阻塞，非零意外错误/超时失败。所有行的 `requests=responses+errors+timeouts`，分母及响应数须大于零。有效速率按响应数 / `window_ms` 换算每秒，尾延迟 `p99_us`。不导入原始日志、正文、证书或任何攻防数据。版本 `1` 是本地模拟器，不代表压测软件已安装。

|场景|合成摘要口径；真实证据全部另缺|
|---|---|
|4|良性 5 组字段 × 两档，核对每组输入和每档规则的 SHA-256、全量 50 文件及允许数；无真实 FTW 汇总一律阻塞。|
|5|Polygraph 4.13.0 预热 20 s、meas 30 s，DHR 为对象命中 / 响应，BHR 为命中字节 / 总字节，结果 %。|
|6|50±10 ms 时间桩，对照同窗口单冷键直连和 Shield，64 并发均须 64 份正确，Shield 源站增量 1。|
|7|A 10 min 每 30 s 淘汰计数；B 16000 × 256 KiB、128 一批两遍预热，校准 + 有效窗口 20 s，键数含校准且不可重用。逻辑字节不证明设备读或排除页缓存。|
|8|4A 30 s 五次连续修订、每 5 s 提交，同钟可见；4B 20 s 分开旧连接、新握手和匿名指纹；4C H1/H2/H3 每协议至少三次、每次 ≥100 存量及独立新建，无重试等异常。4B/C 一连接一次探测，用 conn/s；没有逐连接真实证据。|
|9|默认策略七子项：UDP 静态/GSLB/DNSSEC 冷热、TCP、DoT、DoH，记录 query/s、P99、限速与错答，拒绝混入历史极限。|

`soak.simulate(doc, manifest)` 用虚拟时钟从预热后到末段线性插值，按申报稳定速率 60% 跑 240 个 30 s 虚拟区间。`unexpected_failures` 为合成总数（放在末段），资源预算检查 RSS/磁盘字节、CPU 百分比及队列。RSS 增长严格超过 10% 复查，不判泄漏。稳定窗口之外依次模拟失联、快照不可读、源站超时和磁盘耗尽。可在夹具副本中设置 `lost_revisions`、`residual`（revision/cache/certificate/dns 或预算键）；恢复不一致则隔离并停止后续故障。模拟无实际负载、时间等待、服务改动或 E03 账本接管。

## 冻结前接口（离线，不含发流入口）

- `adapters.live_metrics.matrix` 用 `scenarios/mixed.json` 和逐格输入展开 53 格；合成权重分组独立，不能相加异单位峰值。SOP 3 全量/Range 以 object/s 核分母，不能把旧 E05 的 bit/s 直接用作对象数；SOP 8 除修订外按连接计。`adapters.sop6_bridge.compare_fixture` 只收夹具，独立计划摘要绑定 E02 全窗与 v2 回源预期，固定次数/窗口不判容量。参见 `tests/test_live_metrics.py:fixture` 与 `tests/test_sop6_bridge.py:prepare`。
- G1.1 仅用 `calibrate.checked_window(binding, raw, inputs, a, b, plan_raw, evidence_raw, *, plan_sha256, evidence_sha256)`。外部钉计划与证据，逐格重放 A 阶梯、同时混合及 B 复验，核标定摘要和不同运行号。旧 `Window(..., record)` 不再可用。`live_soak.collect_local` 仅读本地 FIFO 脱敏 JSONL；同代 `held` 事件用整数 `mono_ns`，起始快照另计，精确边界才带快照。`timing` 留截止、实测和有符号偏差，迟到、早到、重复、漏段即停，角色仍核相邻 30000 ms。`recovery` 核 G4 和两份复检，`independent` 核两窗不重用且同版、同计划、同原件。见 `tests/test_live_soak.py`；夹具及自报时间不能证明实机来源或恢复。
- 仅复算已留存的本机固定摘要事件：`python3 -IB event_windows.py /path/to/events.log --sha256 "$PIN"`。`PIN` 必须是从独立可信渠道预先取得的整件 SHA-256，不能从待验文件或随包清单现算。三段半开窗各需源水位，尾段只核终值；输出保留资源读数的实际偏差，始终 `measurement=blocked release_lock=false`。不生成 `Window` 样本。见[归档比对与限制](../../../release-gaps/prefreeze/integration-cold-events-98c62c9a/README.zh-CN.md)。
- `bash -p sample_307.sh 正整数代次` 仅观察自身。按确认逐条输入 `代次 held 序号`，不得预填。首行 `sample 代次 1 实测厘秒 RSS字节 CPU滴答`，后续确认 `tick 代次 序号 实测厘秒`。独立按首次采样 + n×3000 厘秒唤醒，周期 `sample` 沿用最近确认序号，末尾加 `截止厘秒 读完厘秒`，不续租。错代、EOF、静默 8 s 退出 3。`/proc/uptime` 厘秒值不能转填终审纳秒，也不能直接当作上述 JSONL。
- `bash -p watchdog_307.sh 同一代次` 只接可信本机采样管道，输出和取证两管必须持续排空。仅给固定摘要计数作业逐份许可，最多 480 份、96 s；两钟续报间隔 [4,8) s。关闭许可后等待本轮子树，`drill_only`/退出 0 仅代表固定演练收尾。`tests/test_watchdog_307.py` 用管理侧独立 `monotonic_ns()` 绝对截止读本轮守护的 `/proc`，保留实际读数区间，连续三段约 91 s；见[隔离实测](../../../release-gaps/prefreeze/G1-G5-dev/watchdog-integration/README.zh-CN.md)。尚未接真实协调器、负载或七机采集；不能证明任意进程树自停。
- 另见 [G3 核验合同](release/EVIDENCE.zh-CN.md)、[G3 双构建诊断](release/build_pair.zh-CN.md)、[G4 私有副本演练](G4.zh-CN.md)。全量单测另需 Linux、`bwrap --unshare-all` 和固定工具链，含微型假仓 release 链接。`release/compat.py` 的实库探针只允许预先核准来源和摘要的本地自建 example，Redb 在私有临时目录运行、PG 限离线一次性容器，不能传真实库或连接参数；哈希不能代替可信来源审核，Redb 不隔离任意程序。单测不启动实库。

## E14–15 只读评审

```sh
python3 -B review.py --fixture fixtures/review.json || test "$?" = 3
python3 -B review.py --fixture fixtures/review.json --markdown || test "$?" = 3
```

`release/manifest.schema.json` 是封闭的离线申报合同。`fixtures/review.json` 中 A/B 锁均为合成示例，绝非实际 HEAD。两套六仓、目标、特性和开关摘要、工具链、三主仓制品、兼容矩阵、变更摘要、32 项门槛及回退声明必填；缺结构或有多余字段返回 2。`null` 表示未知证据或跳过数。每项须 `passed`、明确跳过 0、证据 SHA-256 非空并绑定 `digest([A,B])`，回退要求可逆、可读前像、说明摘要和 `digest(A)`。摘要由 `collect.digest` 按规范 JSON 计算。输出 `gates.*.declared_status` 保留申报，`gates.*.status` 为离线判定（申报失败为 `failed`，其余均为 `blocked`）。此版只列声明和阻塞项，不打开外部证据，**即使全部自报通过仍返回 3 且禁止推荐发布**。JSON 和静态 Markdown 使用同一结果，另列本工作树的阻塞和随附黄金夹具的复算值，不用它们填充真实验收。报告只取枚举、数值、仓名和摘要。

## E03 307 只读轮次协调器

`coordinator.sh` 独立于上面的离线入口。只在登记的 307 通过 Bash 运行，不发网络请求。现有 `/var/lib/nozdormu-evolution` 由管理用户独占（0700）；脚本和只追加的 `ledger` 为 0600。首次新建才可 `init`，**已部署，不重复初始化、覆盖、删除或复制账本**。本机 `shellcheck coordinator.sh`、`python3 -B -m unittest discover -s tests -p test_coordinator.py -v` 使用临时私有目录验证进程行为，不连 VM。

1. 先按交接核对已信任管理入口、脚本摘要、其他会话、活动工具与独立协调状态。任何冲突或状态不明即停止。`bash coordinator.sh status` 仅在空闲且末条已释放时退出 0。记录字段：代次、运行号、持有 PID、阶段、心跳 Unix 秒、稳定状态 SHA-256。`busy` 或 `recovery-required` 退出 3；项目互斥不排除未接入的外部作业。
2. 在该目录用一个持续的 SSH 通道运行 `bash coordinator.sh claim RUN`。每行响应 `G PHASE`，首次 `G held`。每个只读动作之前向同一标准输入发 `G tick`，必须等到同代同阶段的确认；30 秒内续报。按[前检记录](../../../VM_PREFLIGHT.zh-CN.md)采样，稳定字段规范化后发 `G baseline SHA256 0`。最后一个数是本轮临时对象残留数。只接受零；此协议没有创建对象的能力。
3. 调用方负责真正执行两次独立复检，包含业务核验和残留盘点；每轮通过才发一次 `G recheck SHA256 0`。应依次得到 `G checked`、`G released` 和退出 0，再查 `status`。禁止复制旧结果充当复检。错误、失联或超时停动作，关闭输入使其隔离；即便进程直接退出，非 released 的末条也阻止新领取。
4. 仅在人工确认原执行及其动作已停止、无外部冲突后，使用原账本 `bash coordinator.sh recover RUN G confirmed-stopped`，核对新代 `recovering` 后仅做复检。已有基线必须匹配；若中断早于基线，只读轮次第一次恢复复检建立比较值。恢复中再退出需重新确认，不能沿用前代。未知残留或账本损坏时保持隔离。该实现不适用于可写场景的逆操作日志。

### 一次双 Edge 只读功能对照（非压测）

先人工确认独占窗口与授权仍有效。会话、负载工具、项目状态或归属不明时**不要运行**，不退出他人会话，不恢复或重置账本。只用已有默认 SSH 身份、已登记的 known_hosts、现有 CA；不接受新密钥。`vm_round.py` 不安装远端脚本，不提供任意命令、URL、速率、重试或目标扩展选项。

在可信管理机准备**不入仓**的 JSON 登记摘录，逐项对照 HANDOFF §2.2、§2.3、§4.1：`management` 是 301…307 顺序的七个管理 IPv4；`data` 是 301…304 顺序的四个 CDN 数据面 IPv4（不能用其他平面）；`demo` 是已登记 demo 小对象的原 DNS 名；`api_ca` 和 `demo_ca` 分别是 301 的 API CA、307 的 CDN 信任包**现有绝对路径**（不传内容）。`body_sha256`、`leaf_sha256` 是 [已核准小对象及叶证书的既有摘要](../../../VM_PREFLIGHT.zh-CN.md)。证书轮换、地址变更或登记不明时停止并独立复核，不从本次响应自动学习参考值。只读这些非敏感登记项，不提供秘密、完整配置或整份交接材料。

```sh
python3 -B -m unittest discover -s tests -p test_vm_round.py -v  # 离线；合成输入
python3 -B vm_round.py "$reviewed_registration"                 # 仅在确认独占的授权窗口
```

仅限本次明确授权的独占窗口：`--exclusive-logins` 将默认的 `who` 零记录要求改为精确匹配本轮应有的 SSH 连接数（单通道 1；307 持锁通道与盘点通道并存时 2）。`who` 记录数不等同于交互终端数。仍独立核对实际 SSH 连接数、负载进程、服务、账本、锁及心跳；计数不符仍停止。不要据此推定其他窗口已获独占授权。

另有源站只读授权时，`--origin-counts` 在每次复检的两次 H2 GET 前后各从 306 回环 GET `/origin-stats`，仅提取 `total_requests`，不复位、不增加业务请求。计数下降则停止，正增量如实报告，不作零回源判定。两个选项默认均关闭。

运行前/领取时在 307 核对脚本固定摘要、目录清单、可见活动和 `released`（状态检查仅取瞬时锁）。持有同一 claim 通道；每个独立动作前确认同代 tick，单次 SSH 操作有界，部分行/失联不是心跳。七机逐台核对身份、资源、时钟粗范围、服务实例、运行指纹和健康修订。在每轮盘点 307 状态目录及可见会话/负载，306 不得有临时 nginx。只允许无创建动作，临时对象清单为空才可报 0；不证明非项目作业不存在。首次串行向 302 发一条 UDP、一条 TCP A 查询，再对 303/304 各做 H1.1/H2/H3-only 各一次 GET。核对 AA、未截断、登记地址池及覆盖 A 的签名记录（不验证链）；固定 Host/SNI、信任包、真实协议、目标地址、69 字节正文与叶摘要。相邻业务动作间隔 ≥1 秒。两次复检**重新**读取七机，每次重查 UDP、重取两 Edge H2；均一致才可 `checked → released`，最后另查账本。该次摘要不与旧脚本的序列化格式互换。

任何缺值、不一致或通信中断立即停止，不在脚本中自动接管/重试。领取前失败不创建新代；领取后失败关闭通道并保留隔离，按上文人工恢复。仅在输出本代最终 `status: … released …` 后才能记完整通过。时钟夹取只用作前检，不报告跨机延迟，不证明同步。不会以离线测试替代在线结果。
