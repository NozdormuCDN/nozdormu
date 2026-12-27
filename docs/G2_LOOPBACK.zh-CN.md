# G2.1 → G2.2｜Edge 回环交接（冻结前）

**首次无损否决；兼容基线的实验通过，不是 G2.3。** G3.1 由上轮交接。Edge `881f83cb72a9ad3fa7a0d5de47339eb88268c0b7` 加保留的工作树；Rust 1.99.0，`Cargo.lock` SHA-256 `6554ab09932fe7e3413a4530d1961ce89535ae87875f423ae15b0eac6b7b724c` 未变。

- `nozdormu-edge/src/{socket,runtime}.rs` 复用端口、按分片独立绑定；`nozdormu-edge-h3/src/server.rs` 用默认端点和限时 GOAWAY 排空。Quinn 0.11.12 / quinn-proto 0.11.19 默认每端点随机键、8 B 哈希 CID；`Incoming::orig_dst_cid`、`Connection::stable_id` 不是在用 CID 清单，`cid_generator` 只管新端点，不能追补旧代全部轮换值。默认端点回环实测：停新握手后 50 ms 等待按预期报超时，不强关；原流收全、自然关闭后才确认空闲。首次须留原监听排空或明确重连，不用四元组、槽序猜归属。
- `experimental-generation` 默认关闭，Unix 专用，未接管 Edge 监听。`src/generation.rs` 仅绑定 `127.0.0.1:0`；按实例与分片分派，每个兼容端点有独立随机种子，HKDF 派生 19 B 不透明 CID。仅支持本轮 Quinn v1、20 B 原始 DCID、无令牌首包。2 s 内同源 CID 重传保持归属，过期保留墓碑；未知、冲突不猜新接入。每轮 ≤60 s、8 个并存端点、256 个 Initial、合计 512 条反向路径。回切只改新入口，原主继续服务，收空闲确认后退出；超时不算成功。

**地址从哪里来。** `src/generation/channel.rs` 用每端点一对匿名 `UnixDatagram::pair`，子代通过继承的标准输入取得专用端，双方信任本次启动者及子进程。没有路径名或额外 UDP 接收口。分派器只从前端 UDP `recv_from` 取得对端，按 CID 选主后，在私有记录里一起发送代实例、分片、方向、IPv4 与端口、完整数据报。来源缺失、非 `127.0.0.1`、零端口、错误分代或方向、空包或超长均拒绝；不从请求头、客户端声明、槽号或上一包补地址。回包只发往该代实际观察过的路径。私有头不出现在 QUIC 线上；不伪装地址，不需特权或更改网络。

**验证层级。** `AsyncUdpSocket::poll_recv` 将实测对端交给 Quinn 的 `RecvMeta.addr`，本地地址为前端监听，QUIC 校验仍由 Quinn 负责。实验编译时 `server.rs` 在接收每条新请求流时直接读取同一 `Connection::remote_address()`，作为该请求 `ConnContext.client_addr`；已在途请求保留当时的快照。测试专用 `ProxyHooks::after_upstream` 从真实 `ProxyPipeline` 上下文回报完整地址，逐次比对客户端套接字和前端地址，另核 `client_ip` 与自建 TCP 源站收到的 `X-Forwarded-For`。后两者只能核同一回环 IP，区分来源靠端口。地址是传输路径观测，不证明用户身份或独立的路径验证完成事件，不推及公网、跨 IP 迁移、ACL/WAF 或生产可信代理策略。

**原同制品回环实测（合入配对用例前）。** `tests/generation_loopback.rs` 用同一制品启动两代真实服务子进程，每代一个分片、不同受信证书和回环源站，走 `serve_h3_endpoint` 与 `ProxyPipeline`。每场限 15 s；表内为单次完整复跑，未叠加修正前的运行。

| 场景 | 原请求流 | 其中换端口后同连接另开 GET |
| --- | ---: | ---: |
| A→B，排空 A 时换端口，A 退出后 B 原流完成 | 2/2 | 1/1 |
| A→B→A，模拟发布失败，回切后 B 原流继续 | 3/3 | 1/1 |
| A、B 同分片号各 3 条在途，6 个端口同时存在；A 排空中、B 槽位重排后分别逐条换端口 | 6/6 | 6/6 |

共 11 条兼容连接、19 个 GET，均核 200、完整响应及 EOF；原流前后 6+6 B 逐字节、客户端同一连接与流 ID，换端口核 CID 退役、路径质询和不同流 ID 的 2 B 响应。每连接客户端一次握手，逐代核服务端接受总数、拒绝及忽略 0，收发流复位 0；未开自动重试、重连或降级。兼容实验外另测默认端点 1 条。回环顶层 4 通过、1 ignored 是私有子进程入口，三场显式启动共 6 次并核退出码。路由/通道单测 6/6（含内存模拟 Initial 重传、冲突、过期、容量、错误代与来源、回切、未知回程拒绝并释放通道和前端端口）；默认编译旧 E08 模型 3/3 不计真实连接，H3 回归 2/2。Clippy、fmt、diff 均通过。

**G2.2 跨测试制品回环（Linux，单独计数）。** `tests/generation_loopback/pair.rs` 新增默认忽略的 `pair::pinned_cutover`。原四个场景和私有 `generation_worker` 入口保留。隔离快照 A、B 在独立目标目录构建，只有这两份测试源不同，服务库源码和子进程协议相同。它们不是两个发布版本。以下复用 `../release-gaps/prefreeze/G2-pair-dev/` 中的隔离实测；本次合入只做离线核对，未重跑回环。

- 在可信私有目录中，标准输入只传两份预审 SHA-256，读到 EOF 后缺项、多项或相同即失败。程序固定为 `./previous` 和 `/proc/self/exe`，核对文件后从已打开的描述符启动固定的 `generation_worker`，就绪后再核子进程映像。需可读 procfs；摘要不替代制品信任。原隔离实测拒绝同摘要、旧件漂移、新件漂移共 3/3；缺输入仅静态核对。
- 一次切换、两个子进程：A 在途 1/1（6→12 B），B 切后新建 1/1（0→12 B）。每条 H3 GET 均在同一连接和流上读完 `before-after` 并确认 EOF。起止点核对端证书，记录加盐的连接和流标识、实收正文长度与客户端握手数；代号来自就绪确认，分片取注册值。服务端接受计数在排空时取得，仅因每代各一条连接才可逐条对应。重试和错误为成功路径常量 0；任一断言失败不输出成功记录。
- `cutover.json` 两条样本共用去重集，Ctrl `verify_transfer` 通过 2/2，配套离线复核拒绝篡改 10/10。另两项原场景回归各 1/1，不并入配对计数。首次默认端点仍须保留原监听、停新并自然排空；超时记失败，不能宣称首次无损。此单次 H3 结果不计入 G2.3 的 `verify_switches` 分母。

**成本与边界。** 每方向多一次进程间数据报、17 B 私有头及复制，按端点数匹配；每分片一对通道，反向路径只占有界集合，退出即释放。单包上限沿用所钉 Quinn 的 1472 B；未传递 ECN、未启用批分段，未测背压、吞吐、尾延迟、恢复时延或真实握手丢包。平台选择器可能省转发，但权限、可移植性和回撤未证，未加载或改网。不承诺崩溃迁移。停止实验即撤销；保留 TCP 排空、H3 重连/H2 回退。G3.3 另核在役 A，兼容过渡后再冻结独立版本对；无授权不做 G2.3。

运行前确认无并行重构建，复用现有 `target`；以下 Cargo 命令逐条加 `flock -w 15 /tmp/nozdormu-evolution-cargo.lock timeout 47s env CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true`，未取得锁即退出等待。首次重编相邻库限时退出，沿缓存续跑；Clippy 指出隐式环境读取后，测试源站端口改走独立私有控制流并重跑。

```sh
cargo test --locked --offline -p nozdormu-edge-h3 --test generation --test h3_unit -- --test-threads=1
cargo test --locked --offline -p nozdormu-edge-h3 --features experimental-generation --lib --test generation_loopback -- --test-threads=1
cargo clippy --locked --offline -p nozdormu-edge-h3 --features experimental-generation --lib --test generation_loopback --no-deps -- -D warnings
cargo fmt -p nozdormu-edge-h3 -- --check
git diff --check && git diff --cached --exit-code
```
