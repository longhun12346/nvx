# NVX 产品运行时上游迁移

优先在候选分支验证新版 NVX API、OpenVMM 和产品 guest 的冷启动组合，再接入网络规则和静态导出。上游内核配置工具、guest 挂载检查、Ubuntu builder 和发布校验可分别验收。engine 通过 stdio v1 接入，`nvxd` 和 `nvxd-guest` 继续负责共享 VM 的会话调度、隔离和工作负载控制。

## 复核基线

2026 年 11 月 30 日在 Windows 上复核。上游 API 仍是预览版，迁移分支应锁定确认过的完整提交和 OpenVMM 修订。本轮复核发现上游 `dev` 已从上一版记录的 `a82a9623` 前进到 `a6ec7d47`，OpenVMM 修订未变。上一轮的定向测试结果仍对应 `a82a9623`，不能直接作为新提交的测试结果。

| 组件 | 复核修订 |
| --- | --- |
| NVX 上游 `dev` | `a6ec7d47ab00c056ebbec573365d69f8c978685c`，crate `0.2.0-alpha.1` |
| 上游 NVX 锁定的 OpenVMM | `78536a30a9252d24343fb8419017d20a6d5f8b6a` |
| NVX fork `productization` | `aa86d8583651e95f6d8cb09e9cd2f9401b66f1c5` |
| engine 验收脚本和锁所在提交 | `4dc83210a7ec55402d9a43e45e05de17c05a026b` |
| 复核时 engine 锁定的 NVX | `dbe041c9bc242411c10d5ca47c2de99b68857031` |
| fork 锁定的 OpenVMM | `283a3add445adc292f233355bef5218c3294548d` |

## 迁移步骤

### 当前工作树进度（2026-12-01）

- `tools/nvxd-guest` 的 host 适配已切换到新版 `nvx::host::vm::Connection`，并新增本地错误类型，将新版 `nvx::Error` 的只读错误信息转换为 adapter 自己的错误分类。
- `runtime` 已使用新版 `host::runtime::Runtime`、`RuntimeIdentity` 和 `LaunchOptions`。运行时身份由 OpenVMM、内核和实际组装的 initramfs 的 SHA-256 （包括注入的产品 guest agent）以及 guest agent build 组成，`sha2` 已加入 guest adapter 的锁定依赖。
- 旧版 `capture`、`clone`、`generations`、`layered`、`sharing`、`staged` 和 `hook` 模块不再由默认 host feature 编译，避免旧模板 store 和 sandbox API 阻塞新版 host adapter。快照和模板能力仍是独立迁移项。
- `cargo check --locked --features host --manifest-path tools/nvxd-guest/Cargo.toml` 和 `cargo check --locked --features cli --manifest-path nvx/Cargo.toml` 已通过。
- `tools/nvxd` 的 VM 启动层已切换到 `host::config::VmConfig`、`host::vm::create`、`host::vm::spawn` 和 `host::vm::Connection`。产品仍保留自己的 guest root 配置、MAPS 映射、session、动态挂载和执行调度，静态 anchor export 由新版 `ExportPlan` 承载。
- `tools/nvxd-guest` 的 host 单元测试已恢复为完整测试集，当前 host feature 测试为 299 项通过。测试辅助、NVXS/OpenVMM 向量和 root token fixture 已随适配器保存，`proptest` 与 `tempfile` 已加入独立锁文件。`guest`、`fault-observer` 变体可完成当前宿主的 Rust 编译检查，Linux musl 目标上的 `session-probe` 库也已完成编译检查。`session-probe` 的 Unix 二进制不在 Windows 宿主目标上构建。
- Linux musl 目标的 guest 测试代码已通过 `cargo check --tests`。仍依赖 NVX 0.1 clone 激活状态机的复制测试和旧 capture fixture 已从默认 guest 测试构建隔离。测试专用的进程隔离辅助和 `serde_json` dev-dependency 已补回适配器本地边界。

### 1. VM 启停和 vCPU

**先编译产品的宿主端和 guest 端。** 两个 Cargo 清单现在都引用 `../../nvx`。guest 的根组装、凭据切换、资源限制及子进程回收继续由产品 adapter 承接，控制通道和运行时身份已切换到新版 API。用 `--locked` 构建 Windows `nvxd`、Linux musl `nvxd-guest`，以及 P8 使用的 `session-probe` 和 `fault-observer` 变体。诊断变体只进入验收环境。 [宿主清单](../tools/nvxd/Cargo.toml) · [guest 清单](../tools/nvxd-guest/Cargo.toml) · [guest worker](../tools/nvxd-guest/src/worker.rs) · [上游 Linux 公共 API](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/public-api/linux.txt)

- 在 `nvxd` 的启动适配层使用 `host::runtime::Runtime` 描述运行时资产与身份，用 `host::config::VmConfig` 描述 VM。源码和 Windows 公共 API 快照确认冷启动支持 `1/2/4/8` vCPU。现用 `host::supervisor`、`host::session` 和 `nvx::exec` 已退出上游公共 API，连接和执行逻辑需要分别适配。上游最新提交把 CLI 的处理器数量解析集中到 crate 内部的 `host::config::PROCESSOR_COUNTS`，该常量不属于公共 API。产品应在自己的配置层集中维护相同的档位，避免测试、发布策略和启动校验各自维护 `(1, 2, 4, 8)`。
- `vm.rs` 已使用 `Runtime.cpu_profile` 与 `VmConfig.processors`，由上游统一生成 OpenVMM 参数。EROFS、RAM upper、根启动参数和静态 anchor export 已迁到 `RootConfig::Layered`、`UpperConfig::Ram`、`VmConfig::kernel_command_line` 与 `ExportPlan`。产品配置继续保留镜像身份、overlay 模式、工作负载限额和动态挂载控制通道。上游冷启动按路径打开镜像，产品在打开前负责路径解析和资产校验，产品私有的 virtio-fs 控制参数通过 `LaunchOptions::vmm_arguments` 注入，并由上游完整命令行检查覆盖。 [启动适配](../tools/nvxd/src/vm.rs) · [上游配置](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/config/mod.rs) · [长度检查](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/config/command_line.rs)
- 每台 VM 的私有运行目录使用 `vm::create_private_dir` 和 `VmDir::open`，`vm::create` 生成控制凭据并准备输出，`vm::spawn` 启动后由 `Launched::connect` 建立认证连接，退出时由 `vm::stop` 确认 VMM 已结束。产品仍负责启动记录、生成号和遗留 VM 回收。 [上游 VM 准备](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/vm.rs) · [目录契约](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/vm_directory.rs)
- `vm::create`、`vm::spawn` 和 `Launched::connect` 已组成冷启动闭环。产品把 `--microvm-virtiofs-control` 作为 `LaunchOptions::vmm_arguments` 传给上游渲染器，并继续用 live 控制通道处理动态导出。退出时调用 `vm::stop` 确认进程已结束。候选组合仍需在 Win10 WHP 上验证参数、控制通道和动态导出。
- 继续由 `nvxd` 校验资产、组装 initramfs、处理 guest Ready 并管理执行协议。`RuntimeIdentity` 只比较调用方提供的身份。上游 `probe_hypervisor` 在 Windows 上查询 `WHvGetCapability`，可用于前置检查。保留使用产品资产和所选 vCPU 数的 128 MiB 实际启动探针及缓存。在 `vm::stop` 返回 `StillRunning` 时保留进程及运行记录，确认退出后再回收。

依据见 [上游库指南](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/library.md)、[Windows 公共 API 快照](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/public-api/windows.txt)、[当前启动适配层](../tools/nvxd/src/vm.rs)及[产品探针](../tools/nvxd/src/server.rs)。

`memory.stats` 和 `memory.trim` 只能部分迁移。用 `host::process::ProcessRef` 和 `Process::open` 核验宿主启动标识、PID 和进程启动时间，取代 `winmem.rs` 对旧私有 API `platform::process_start_time` 的依赖。Windows 工作集读取和裁剪仍用产品的 Win32 实现，需在执行操作的句柄上核对身份。上游 `Process::bytes_read` 是 I/O 计数。 [产品内存控制](../tools/nvxd/src/winmem.rs) · [上游进程 API](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/process.rs)

### 2. 网络规则和端口

- 复用上游 `NetworkPolicy` 以及 IPv4/IPv6 CIDR、排除规则和 TCP/UDP 转发的参数生成。产品层继续把 `--network`、`--private-networks` 和 `--ingress` 翻译成明确的策略，覆盖私网和链路本地地址的默认拦截、网关 DNS 例外及完全关闭网络的场景。
- 保持 localhost-only 发布。上游 `network-ingress=allow` 会向宿主机私网接口发布，`host-loopback=allow` 同时开放 guest 到宿主机 loopback 的路径。候选策略需显式禁止私网接口发布，并验证宿主机 loopback 可访问预期的 guest 服务、宿主私网接口不可访问，以及 guest 到宿主 loopback 仅能走策略允许的路径。
- **自动发布可以沿用上游整条路径。** fork 的 `/init` 已在启动 `nvx-ingress`。候选可继续使用上游 helper 和 OpenVMM，在禁用对外 ingress、启用 host-loopback 的策略下把 guest 运行期间新出现的 TCP/UDP 监听发布到宿主 loopback 同号端口。显式 `PROTOCOL:HOST_PORT:GUEST_PORT` 另用于启动时指定端口映射。产品只需维护发布策略、`port.check` 的宿主 PID 归属诊断和 `port.allocate` 的空闲端口选择。用 TCP 和持续绑定的 UDP 验证同号自动发布、宿主占用后释放、guest 只绑定 loopback 时保持私有，以及隔离会话和无 NIC 的预期行为。 [上游自动发布语义](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/run.md#host-loopback-access) · [fork 端口判断](../tools/nvxd/src/ports.rs)

依据见 [上游网络选项](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/usage.md#sandbox)、[产品策略转换](../tools/nvxd/src/network.rs)及[端口处理](../tools/nvxd/src/server.rs)。

### 3. Ubuntu EROFS 构建

- **Ubuntu 通用构建改动可以成组迁回上游。** 共同基点 `4f9a3214` 已有 `build-distro-layer`。逐项对比 fork 在 `ubuntu.py` 添加的行为，上游已支持 `Architecture: all` 包、存在 `python3` 时创建 `python` 链接、保留 supplemental 包安装的 `wget`、探测工作目录能否保留 POSIX 权限，以及按固定 guest 路径和优化级别预编译 Python 标准库。以上改动可随上游 builder 一起采用。上游还拒绝会改变字节码的 `-X no_debug_ranges` 和 `PYTHONNODEBUGRANGES`。产品锁含 Python 时，在 Linux 上用与 guest 相同次版本的正式版解释器构建。 [上游 builder](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/scripts/nvx_tools/ubuntu.py) · [fork builder](../scripts/nvx_tools/ubuntu.py)
- 在上游 builder 上保留 `workloads.configure_trust`、`workloads.install`、包清单的 `workloads` 字段，并把工作负载锁、安装脚本和验证脚本继续计入镜像构建输入摘要。直接覆盖整个 `ubuntu.py` 会丢失这些产品行为。 [产品安装逻辑](../scripts/nvx_tools/workloads.py)
- 使用产品 supplemental 包锁及独立的 Python、Node 工作负载锁。复核基线的上游 supplemental 锁有 7 项，fork 有 82 项。镜像继续通过产品安装逻辑提供 Python/Node 工具、CA、字体和其他依赖，生成对应的 EROFS、包清单和 SHA-256。
- 先在相同锁和工具链下用两套独立工作目录重建，比较 EROFS SHA-256，再用新镜像启动 guest，运行产品工作负载检查和发布资产校验。

依据见 [上游 Ubuntu 构建文档](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/guests/ubuntu-guest.md)、[当前 EROFS 构建入口](../scripts/nvx_tools/build.py)及[产品工作负载清单](../ubuntu/WORKLOADS.md)。

### 4. OpenVMM 管道与 guest 启动补丁

- **Windows 命名管道补丁具备替换候选。** 上游锁定版已包含 OpenVMM `03e8ae741`（#4585）。`PipeEventControl` 用独立完成事件处理 `STATUS_PENDING`，读取最终 I/O 状态，并在 `STATUS_NOT_SUPPORTED` 时回退到 `FSCTL_PIPE_EVENT_SELECT_OLD`。事件枚举也通过该实现。当前 fork pin 尚未包含 `03e8ae741`。在含 `03e8ae741` 的候选版本上验证 fork `a3b03508a` 的空读唤醒用例，以及目标 Win10 的控制台认证、挂载管道的连续连接和重连，再移除 `a3b03508a` 的生产补丁。保留该回归用例及独立的 Win10 CPUID 回退和 doorbell 探测。 [上游管道实现](https://github.com/microsoft/openvmm/blob/78536a30a9252d24343fb8419017d20a6d5f8b6a/support/pal/src/windows/pipe.rs) · [上游提交](https://github.com/microsoft/openvmm/pull/4585)
- **`/proc`、`/sys` 启动检查已进入上游。** 提交 `6c612758` 已包含在复核基线。上游 `mount_pseudo` 校验已有挂载的文件系统类型，失败时调用 `nvx-exit`，并处理 `/dev/port` 尚未就绪的情况。可单独移植此函数，分别验收正常启动和挂载失败时的错误及退出。采用新基础 initramfs 时还要适配入口。上游在 `nvx_sandbox=1` 时执行 `/sbin/nvx-init`，传入时间服务 PID 及可选的端口公告服务 PID。fork 的附加归档替换 `/sbin/nvx-init-agent`，由启动脚本选用 `/dev/hvc2` 和 `layered` 模式。应验证候选 `/init` 实际选中产品 agent，并以 sidecar 收到 Ready、第一条命令成功退出作为证据。另验当前 `/dev/kmsg` 补建。 [上游 init](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/guest/common/init) · [fork init](../guest/common/init) · [产品 initramfs 注入](../tools/nvxd-guest/src/initramfs.rs)

### 5. 控制通道和静态文件导出

- **保留共享 VM 的并行 exec 和按执行取消。** 一次只接受一个 exec 是上游 CLI 对每个 sandbox 的 `exec.lock` 策略。CLI 的 `--wait` 限制排队时间，`--exec-timeout-ms` 限制 guest 执行时间，Ctrl-C 会请求取消当前任务并返回 130，`sandbox exec` 会留下 VM。上游参考 init 用进程组清理任务，隔离和限额以整台 VM 为主。产品可以借用超时、取消和 reset 的测试语义，仍需保留 `execId`、会话 namespace 和 cgroup，并验证取消被背压阻塞的执行时，同机其他执行继续输出。每个 agent 会话是否独占 VM 是另一项容量选择。若评估独占模式，应在同一客户端、相同并发和负载下对比两种拓扑的宿主提交内存、工作集及首条命令延迟。 [上游 exec 契约](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/usage.md#sandbox) · [上游 guest 执行与清理](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/guest-agent-guidelines.md) · [产品并行测试](../tools/nvxd/tests/parallel_exec.py) · [容量采样](../tools/nvxd/tests/capacity_matrix.py)
- **先验证公共控制 API 与现有调度的兼容性。** 宿主机 `host::vm::Connection` 和 Linux guest `guest::control::Connection` 封装 NVXS、流控与重置。guest 公共 API 要求阻塞流，现有 worker 用非阻塞 I/O 和 `poll` 同时管理执行、输出及取消。先验证控制 I/O 的接入方式能在输出背压时继续处理取消，并覆盖消息跨数据帧及连接重置，再替换 guest 传输层。保留产品消息格式。上游要求 guest 在确认 Reset 前清理上一连接的任务，`vm::attach` 提供已验证进程的重新连接，业务会话恢复需要独立的状态与清理设计。`host::report::read` 读取 VMM 退出和清理结果，命令终态由产品协议提供。 [控制连接 API](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/guest/control.rs) · [库指南](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/library.md) · [现有协议客户端](../tools/nvxd-guest/src/host.rs)
- **可复用静态 `ExportPlan::check` 和映射表。** 公共 API 支持目录、单文件、只读及可写子路径检查。当前 `HostFsSharing::plan` 所调用的旧版上游 planner 已收为 CLI 私有实现，迁移时由产品构造计划、核验宿主路径和对象身份，并在 OpenVMM 打开路径前及再次启动时维护授权。`ExportPlan::check` 只校验计划结构。上游 microVM 聚合导出在启动时确定，产品按会话或按命令动态授权及严格撤权仍需现有的 OpenVMM 控制通道与 guest 实现。将上游 `filesystem-policy`、逗号路径和只读测试用于静态路径，动态路径沿用 P8。 [上游文件导出 API](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/filesystem/mod.rs) · [上游 CI 场景](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/ci.md) · [当前导出适配](../tools/nvxd-guest/src/sharing.rs) · [隔离与撤权契约](../tools/nvxd-guest/ISOLATION.md)

静态映射可沿用 fork 已使用的 MAPS 分片编解码和顺序检查。新版入口为 `protocol::maps` 和 `guest::mappings::MappingTable::apply`，实际挂载由调用方提供的回调执行。动态导出仍需携带 fork 补丁。上游 OpenVMM 的通用 `add_child`、`remove_child` 在 microVM aggregate 上都返回 `EINVAL`，且通用删除只移除名字，已有 inode 可继续有效。产品需继续验证同一目录的独立授权和严格撤权。 [上游 MAPS 编码](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/protocol/maps.rs) · [guest 映射表](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/guest/mappings/table.rs) · [OpenVMM aggregate 实现](https://github.com/microsoft/openvmm/blob/78536a30a9252d24343fb8419017d20a6d5f8b6a/vm/devices/virtio/virtiofs/src/aggregate.rs)

### 6. 内核配置、发布和测试

- **采用上游内核功能清单和配置检查。** `kernel-config` 可生成配置及派生符号记录，`check-kernel-config` 可在无内核源码时校验。把产品的 `CONFIG_CGROUP_SCHED`、`CONFIG_FAIR_GROUP_SCHED`、`CONFIG_CFS_BANDWIDTH` 和 `CONFIG_IPC_NS` 声明纳入清单，保留并验证 `CONFIG_VETH`。上游默认配置关闭 CPU cgroup 调度和 IPC namespace。候选内核用 `cpu.max` 及跨会话 SysV IPC 用例验收。 [上游内核构建说明](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/build.md#kernel-configuration) · [产品内核配置](../kernel/config-microvm)
- **复用发布校验与 WHP 场景。** 上游 `package` 校验构建来源并生成文件摘要，`archive-release` 校验待归档目录与 `SHA256SUMS`。`verify` 检查源码及子模块输入。产品的 `nvx-release-metadata.json` 和 engine 依赖锁负责绑定 `nvxd`、guest agent、工作负载及 OpenVMM。可先将上游的校验逻辑用于产品发布目录，保持 engine 消费契约，并将 `smp`、`host-loopback-policy` 和 `filesystem-policy` 加到迁移候选的 WHP smoke。产品 P8 继续覆盖共享 VM、强制撤权、并行和资源限制。 [上游发布文档](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/distribution.md) · [上游 WHP 测试说明](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/doc/ci.md) · [产品发布元数据](../scripts/release_metadata.py)

### 7. 快照恢复评估

先处理旧模板代码的编译依赖。fork 的 `host` feature 会编译 `capture`、`clone`、`generations` 等模块，Linux guest worker 也引用旧 `guest::clone`。首期若只交付冷启动，应隔离旧模板依赖及其调用点，或完成对应 API 适配。新的快照格式、持久化和锁需要独立验证。 [fork feature 与模块](../tools/nvxd-guest/src/lib.rs) · [guest capture 路径](../tools/nvxd-guest/src/worker/capture.rs)

`nvxd --capture DIR` 启动独立的 blockless VM。捕获时关闭文件导出，并对配置的 NIC 使用 deny-all 策略。产品把工作负载 UID/GID、内存和 PID 限额、会话容量写入捕获 initramfs，并在兼容性键中记录这些配置的 SHA-256。`finish_capture` 在 VMM 退出后核对退出报告和 OpenVMM 清单。`publish_capture` 在同一文件系统暂存、验证三个条目，再通过不可覆盖的重命名发布目录。

`--snapshot DIR` 核对启动配置，把随机事务的记录放入恢复包，再等待 OpenVMM 的 restore-ready 事件。每次连接的第一帧都是空 `Activate`。guest 回报相同事务后才发送 MAPS 和 Start。Ready 前断线允许在同一截止时间内重连，最多尝试三次。128 MiB 能力探针独立冷启动。[捕获与恢复实现](../tools/nvxd/src/vm.rs) · [WHP 快照验收](../tools/nvxd/tests/snapshot.py)

**2026-12-01 本机 WHP 实测。** 使用从当前子模块 `2e29010618d44bec82ebc0970c2d92ac3fcadafc` 编译的 OpenVMM，在本机 Alpine 基础归档追加当前 `/init` 和 guest 工具。完成一次捕获和两次恢复。共享模式第一条 `id -u` 返回 `65534`，隔离模式的首个会话返回 `100000`。`processors.py` 在 `1/2/4/8` vCPU 的共享、隔离模式均通过。`parallel_exec.py`、`isolated_shared_authorization.py` 和 `isolated_boundaries.py` 已通过。现有 strict-workloads EROFS 通过 `workloads.py` 的 512 和 4096 MiB 用例。`check-kernel-config` 通过。另一次检查证实旧 OpenVMM 写出的 v6 清单被拒绝，候选 VMM 配旧基础归档的捕获返回 guest 状态 193。

随后在 WSL Linux 用固定源码重建内核、Alpine initramfs 和 Ubuntu EROFS。两个独立工作目录生成的 EROFS 均为 837963776 字节，SHA-256 均为 `7c36a4e40bb0c1f839e492ed02addfb624ad1c5d149aedc27d3c9750f32cc473`。固定版本的 CA 包下载地址返回 404，重建使用经原锁 SHA-256 验证的缓存。重建的整组资产在 WHP 上通过快照双模式恢复和 512/4096 MiB 产品工作负载测试。新内核通过跨会话 SysV IPC 探针，用 50% CPU 配额测得 0.51 核，无配额测得 1.00 核。

发布门禁仍待验证。现有 engine C++ smoke 在启动前报告 `E_NVX_ASSET_HASH_MISMATCH`，其编译时 Authenticode 锁对应旧资产，尚未进入该程序的网络测试。当前 engine 锁仍指向 `dbe041c9bc242411c10d5ca47c2de99b68857031`。Win10 管道、受限令牌启动及正式发布 P8 需要匹配的候选 CI 产物、锁和 engine 验收程序。

**2026-12-01 追加验收。** 宿主 Windows `10.0.26300.0`，NVX 基于 `a9d0147dcace67946479ca9ad0f6daed48b58e73` 的工作树，OpenVMM 为 `2e29010618d44bec82ebc0970c2d92ac3fcadafc`。以下 SHA-256 对应本机运行的文件，可用于比对后续 CI 的产物。

| 文件 | SHA-256 |
| --- | --- |
| nvxd.exe | `4d2ae23f96bdb8aa42ebeb5e1e54e4eca844e8d79651646886662414b0293c70` |
| openvmm.exe | `37c9c0e61e6a8624df9fd49c74f59461698fc4a3979dc7d0b91d213037e7feda` |
| vmlinux | `299269c9b53a09e5bd2a2c87eb68c9f5f91a86558a75ab667d21e0e344ade1b3` |
| initramfs.cpio.gz | `10bb811d7c2872aa54004dc9607e77fed732ba62db4a4ec088ea6c5219e72a63` |
| nvxd-guest | `dd081c0f8ee7f6cf6182f0202fa9b5ef0cad4bd4ac940f3c8f126557adaeb7d3` |
| ubuntu-distro.erofs | `7c36a4e40bb0c1f839e492ed02addfb624ad1c5d149aedc27d3c9750f32cc473` |

- sidecar 71 项单测、快照捕获与发布 12 项单测、guest 全 feature 的 musl 测试编译检查通过。双模式快照捕获和恢复复测通过。运行目录内保存经过验证的 VMM 进程身份，在能够确认每台 VMM 已退出后回收运行目录。
- 网络在共享和隔离两种模式下分别验证私网允许及拒绝，共四种组合。网关返回 DNS 应答，guest 访问宿主 loopback 非 DNS 监听被拒绝。两种传输协议均通过冲突 PID 检查、占用释放和宿主 loopback 实际收发。另验证 guest 只绑定 loopback 的 TCP 服务保持私有、宿主私网接口没有发布 TCP 服务。私网连通性的对照使用宿主自己绑定的 RFC 1918 接口。[网络验收](../tools/nvxd/tests/network_policy.py)
- `faults.py` 的故障矩阵通过。杀掉用例持有的 VMM 后，新会话进入新一代 VM，guest OOM 后仍能执行命令，输出背压解除后完整收到 8,388,608 字节。
- guest CI 的推送触发输入已包含 `nvx/**` 和固定 Rust 工具链，归档包含基础 initramfs provenance。CI 从 Ubuntu 快照 `20261103T100329Z` 补齐固定版本的 CA 包。本机运行相同下载步骤并校验了原锁摘要。
- NVX 运行时代码和测试已固定在本地候选 `ff12bd682c2763901cce4832ac1de47be7d05cf8`。engine 的独立候选 `e4c0f136bde3fe722d073815fb92734d76d250cf` 更新了 P8 输入记录。本机从候选树枚举出 740 个受版本控制的输入，报告校验器的 12 个负向用例通过。OpenVMM 的命名管道空读唤醒回归在 Windows build 26300 通过，目标 Win10 22H2 仍待验收。
- 在 Windows WHP 上将基础归档中的 `/proc`、`/sys` 分别替换为普通文件。两个用例均从产品 `/init` 收到对应挂载错误，VMM 报告 `guest-exit`，退出码为 1。WSL 的 5 项挂载分支测试通过。[WHP 挂载失败验收](../tools/nvxd/tests/init_mounts.py)
- 发布清单校验的 7 项测试通过。使用上一版 `dbe041c9` 的两组正式 CI 产物回放，成功验证并生成 15 个文件的摘要。新版候选的两组资产仍待 CI 构建。
- 两个 fork 已推送 `codex/nvx-02-acceptance` 候选分支。远端 NVX 为 `448c83b0c2f807a9db435848f0dd8a64dd36a1c3`，OpenVMM 为 `2e29010618d44bec82ebc0970c2d92ac3fcadafc`。`Fork CI` 和 `Fork guest assets` 手动触发均收到 HTTP 422 `Actions has been disabled for this repository.`。仓库权限查询返回 `enabled: true`，两个工作流均为 `active`，按 NVX 提交查询有 0 次运行。GitHub 请求编号为 `F9B6:3337EC:10C4DA:33FCA3:6B0EDCDA`。恢复 Actions 调度后，在同一候选分支重新触发并记录两次 run ID。
- 随后将 VMM 进程退出和容量矩阵修复推送到同一候选分支，NVX 修订为 `46b35e24c884996c494f135f6742480548e32a3a`。本地从该提交构建的 engine smoke、受限令牌启动和完整 P8 均通过。P8 报告记录 59 个必需用例、0 个缺失用例和 0 个运行期间变更的输入。修复内容是关闭 sidecar 时唤醒等待启动回复的执行线程，以及明确使用 UTF-8 读取 PowerShell 主机信息。
- 受限启动报告确认 `sandboxhost.exe`、`nvxd.exe`、OpenVMM 和其 console 子进程都在受限令牌和同一 Job 中运行，第二个隔离会话成功执行。P8 使用的本地 Win10 兼容包 SHA-256 为 `20aef940f0b5823c5b3609f6005f854d12d171723de147e0fb2938f56e52ce00`，大小 651,033,462 字节。包已通过 SSH 复制到 `win10-22h2` 来宾的 `C:\NVX-Acceptance\46b35e24`。2026-12-02 在该来宾内执行 `verify-candidate.ps1`，命名管道空读唤醒回归通过，8/8 Win10 smoke 模式通过。结果目录为 `C:\NVX-Acceptance\46b35e24\run-83c765d830a449788123879979d69e9f\nvx-win10-verify-46b35e24\results\20261202-101408`。
- 候选分支已创建 GitHub PR [#1](https://github.com/longhun12346/nvx/pull/1)。为避免只支持 `productization` push 的 guest 工作流漏掉候选评审，`fork-guest.yml` 现在同时声明 `productization` push 路径和 `productization` base 的 pull request 触发。PR 创建后仓库仍未产生 workflow run，Actions API 继续报告 0 次候选运行。2026-12-02 通过 `gh` 复查历史 `productization` 成功运行、仓库工作流状态和权限接口，并重新写入 `enabled=true`、`allowed_actions=all`，手动触发 `Fork CI` 和 `Fork guest assets` 仍返回 HTTP 422 `Actions has been disabled for this repository.`。仓库级配置与工作流均为 active，现象仍指向仓库或上级账户的 Actions 调度限制，需在 GitHub 设置界面解除后再触发候选构建。

## 本轮上游增量的迁移影响

从上一版基线 `a82a9623` 到本轮 `a6ec7d47`，上游没有新增可直接替代共享 VM 调度、动态导出或产品工作负载安装的公共机制。需要纳入候选适配评估的增量主要是：

- CLI 将 `--processors` 的档位解析集中到内部常量。产品仍需自己的配置校验。
- 磁盘路径的逗号、分号、不平衡方括号，以及会触发 OpenVMM 容器后端的扩展名拒绝逻辑已拆成独立模块。产品凡是把 scratch、upper 或其他路径传入 OpenVMM 的 raw block 参数，都应复用同等拒绝规则或覆盖对应测试。只使用 EROFS 文件和 virtio-fs 参数的路径不应据此宣称已经迁移。 [上游路径校验](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/config/disk_path.rs)
- SHA-256 文本统一使用小写十六进制，快照和发布元数据的路径解析也补充了链接与 `..` 的边界处理。产品发布校验应保持小写摘要比较，并为状态目录、快照目录和清单路径补充链接及父目录穿越测试。 [上游摘要校验](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/artifacts/identity.rs) · [上游路径解析](https://github.com/microsoft/nvx/blob/a6ec7d47ab00c056ebbec573365d69f8c978685c/nvx/src/host/cli/sandbox/lifecycle/directory.rs)

## engine 配合范围

engine 当前通过 `nvxd` 的 stdio v1 协议工作，不直接链接 NVX Rust 公共 API。因此，单纯把 fork 内部的启动、网络、文件映射和 guest 实现迁到上游 API，且保持协议版本、请求字段、事件字段、sidecar 参数和“一个 sidecar 共享一台 VM”的语义时，不需要重写 `NvxExecBackend` 的执行流程。engine 仍需做依赖和发布侧的配合：

- 更新 `sandbox/tools/nvx-runtime/nvx_dependency.json` 的 NVX/OpenVMM 修订、CI/release 资产哈希和 `protocolVersion`，重新生成 `nvx_source_lock.h`，并用新资产组运行发布校验。`nvx_runtime_manifest.cpp` 会校验清单版本、源码修订、策略字段和资产摘要。
- 更新构建和验收脚本对源码布局的假设。当前 `build-nvxd.ps1`、`make-nvx-release.ps1`、`verify-nvx-vm.ps1`、`verify-nvx-release-p8.ps1`、Win10 打包脚本和锁定清单仍把旧 checkout、Cargo lock、CI 构件和 guest 输入作为固定来源。NVX 从 `nvx-rs/` 移到 `nvx/` 时，至少检查缓存键、输入哈希清单、源码变更触发路径和 `--manifest-path`。
- 重新跑 C++ manifest、launch-args、sidecar smoke、受限启动和 P8。`NvxExecBackend` 的协议单测可以保留，但必须用新 sidecar 和新 guest 资产跑真实 VM，确认 `probe`、`session.open`、`exec`、`signal`、`session.close`、端口和故障回收语义没有变化。

只有下列产品决策会要求 engine 的功能代码同步修改：

- **改为上游串行 exec。** 当前 engine 按 `parallelExec`、队列深度、多个 `execId` 和同机并发输出工作。改成每个 sandbox 一次一个 exec 后，需要调整并发准入、排队、超时、取消、能力报告和相关 C++ 测试。
- **改为每个 agent 会话一台 VM。** 当前 engine 和 sidecar 契约是一台 VM 承载多个逻辑会话，预算在第一个会话建立、最后一个会话关闭时结算。改成独占 VM 后，需要重做 session 到 sidecar/VM 的绑定、内存与 vCPU 预算、故障影响范围、启动缓存和 `session.close` 的回收逻辑。
- **改变 stdio v1 协议或请求语义。** 需要同步修改 `nvx_protocol.h`、`NvxExecBackend`、协议夹具以及 engine 上层对取消、超时、终态和输出背压的处理。

因此，当前推荐的迁移顺序是先保持 engine 契约不变，只替换 nvxd 内部实现并更新锁和资产。串行 exec、每会话独立 VM 和协议升级应作为单独的 engine 变更评审，不能混入一次上游 API 迁移。

## 验收和切换

**切换依据为候选产品的验收报告。** 下列定向测试对应固定的上游源码。首次产品冷启动要使用同组 CI 资产中的 Alpine 基础 initramfs、产品 guest agent 和 Ubuntu EROFS。在新状态目录中禁用能力缓存（`--capability-cache none`），验证探针、会话 Ready 和首次执行。

上一轮曾从 `a82a9623` 在 Windows 运行定向测试。VM 测试 64 通过、5 忽略，VM 配置 44 通过，网络 30 通过，EROFS 输入摘要与 Python 预编译 7 通过。补充复核通过文件导出 9 项、VM 退出报告 3 项、内核配置 26 项以及发布清单、归档和来源校验 8 项，`check-kernel-config` 也通过。Linux guest 控制通道和 Win10 管道的运行验证仍待完成。下列项目需要在迁移候选上补齐端到端证据。

| 阶段 | 验收条件 |
| --- | --- |
| VM 候选 | 单独运行 `processors.py` 覆盖 `1/2/4/8` vCPU 的共享及隔离模式。在产品资产组的副本上运行 engine 的 `nvx_restricted_launch_test`，记录受限令牌下的启动和会话结果。发布策略的 `MaxProcessors` 默认是 4，按实际配置验证 engine 可选档位。 |
| 网络候选 | 在真实 VM 验证默认私网拦截、DNS、localhost TCP/UDP 发布、端口冲突检测及隔离模式网络策略。 |
| 镜像候选 | 完整构建产品 Ubuntu EROFS，验证可复现性、工作负载和资产清单。 |
| OpenVMM 和 guest 启动候选 | 验证 Win10 命名管道空读唤醒、认证、断开和重连，覆盖正常 guest 启动及 `/proc`、`/sys` 挂载失败。 |
| 控制通道和导出候选 | 验证消息跨帧、背压、取消和 reset 后清理。分别验证静态只读映射与动态授权、撤权。 |
| 内核候选 | 运行 `check-kernel-config`，构建产品内核并在 guest 检查 `cpu.max` 和跨会话 IPC 隔离。 |
| 发布候选 | 将含 CI `release` 信息和产物摘要的 `nvx_dependency.json` 提交到 engine 候选分支。用干净的候选检出和匹配修订的 NVX/OpenVMM 源码，按发布 `Mode` 组装资产，通过 `check-nvx-release.ps1`。在匹配 NVX 修订的独立克隆中跑 P8，覆盖取消、并行、资源限制、挂载撤权和故障回收。通过后合入已验收的锁，以该组产物发布。 |

**上线和回退采用相同的排空顺序。** 停止接收新会话，排空或取消已有执行，由当前版本关闭 sidecar 并确认 VMM 退出。再切换到已验收的 engine 锁与完整资产组，用新的运行状态目录执行真实探针、打开会话并运行首条命令。任一步失败就暂停新会话准入。回退时先回收候选 VM，再用上一个已验收组合重新启动会话。保留两组资产哈希、`stage-P8.json`、Win10 smoke 和受限启动报告，以便核对实际运行版本。

仓库内验收入口见 [nvxd 验收说明](../tools/nvxd/README.md)、[vCPU 测试](../tools/nvxd/tests/processors.py)及[工作负载测试](../tools/nvxd/tests/workloads.py)。engine 的 `sandbox/tools/nvx-runtime/verify-nvx-release-p8.ps1` 使用脚本同目录的候选锁。直接运行 `verify-nvx-vm.ps1` 时可用 `-DependencyManifest` 指定候选锁。P8 核对指定的 VM 资产，并在报告中记录实际使用的 sidecar 和 C++ smoke 程序摘要。组装后的发布清单、sidecar 和 OpenVMM helper 由 `check-nvx-release.ps1` 校验。
