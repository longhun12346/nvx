# NVX 0.2 迁移评审修复

本次修复基于候选 `d9f067621005055bb38fd2630e46a8ca75138992`，保持 stdio v1、
共享 VM、会话隔离和 engine 参数契约不变。不修改、不提交 engine。

## 修复方案

- **关闭超时仍持有清理责任。** isolated close 等待执行结束超过五秒后，保留原 guest
  session、工作区导出、动态导出、执行 ID 和 VM generation。维护线程只等待该次关闭的
  原始执行，不等待其他会话，也不会清理同名重开的新 namespace。先销毁 namespace，再
  撤回导出；无法证明清理成功则使整个 generation 失效。正常关闭和后台清理均保护 VM
  不被执行线程抢先退休；VM 丢失及 shutdown 则强制退休失效 generation。
- **停机不复用正常请求的长等待。** 最终 guest Stop 使用一秒回复窗口，之后通过 NVX
  公共 VM API，在五秒进程退出窗口内强制停止并确认原 VMM 的退出。失败仍保留进程记录，
  不把“请求停止”当成“已经退出”。
- **缓存使用内容身份。** 每次 warm lookup 并行计算五个输入资产的 SHA-256，拒绝仅按
  大小和 mtime 复用。缓存键包含 guest build 和输出目录；不同输入组使用不同 composed
  initramfs 路径，不覆盖旧 runtime 引用的文件。组合结束重新检查输入摘要。后台预热
  使用实际 workload/probe launch 的输出目录。该方案优先保证正确性，增加了完整 distro
  哈希的开销；原候选冷启动性能数字不代表修复后的性能。
- **恢复错误保留类型。** `apply_packet` 将失败的 `ApplyError` 原样交给 `GuestRestore`，
  不再转换成字符串，保证 root/workload/export/network 的终止状态分类。成功结果仍保留
  identity 和 view，直到 Ready 才开放 workload admission。
- **统计及测试迁移。** 每次源导出只增加一次 `sharesAdded`。host/guest doctest 使用
  本地公开路径；进程隔离测试使用迁移后的精确测试名，并要求子进程确实执行一个测试，
  加入“找不到测试必须失败”的负例。关键 packet restore 和 admission 测试在真实
  x86_64 Linux 配置运行，而不是依赖已禁用的旧 0.1 协议测试。Fork CI 与 guest assets
  分别加入 host 和 Linux guest adapter 测试。
  release 测试还发现 UDP 用例错误地假定“相同端口号没有 TCP listener”；改为同时持有
  两种协议、不同地址的测试 socket，直接验证独立查询及关闭，不依赖主机其他进程的端口状态。
  首次 guest CI 又暴露了旧背压测试的固定 200ms 等待和默认管道容量假设；改为显式限制
  测试管道容量、等待 stderr 就绪屏障、排空迟到控制事件，保留全部背压及无丢失断言。
  Linux adapter 测试独立为前置 CI job；测试失败时不启动昂贵的 kernel/distro 资产构建，
  也不跳过或自动重试失败用例。

## 2026-12-02 本地验证

| 验证 | 结果 |
| --- | --- |
| `nvxd` 单元测试 | 81 通过 |
| host adapter release 单元测试 / doctest | 299 / 4 通过 |
| WSL Linux guest adapter 单元测试 / doctest | 682 / 17 通过，原有 12 个忽略 |
| 发布元数据 Python 测试 | 7 通过 |
| `isolated_close_timeout.py`，真实 WHP、新 host 和 production guest | peer / last / shutdown 三种情形通过 |
| `isolated_shared_authorization.py` | 独立 ro/rw 授权、精确导出计数、失败 bind 回滚通过 |
| `isolated_boundaries.py` | 进程/环境/网络边界、取消及 active close 保留 peer 通过 |
| `snapshot.py` | 真实 WHP 捕获及 shared / isolated 恢复通过 |
| `isolated_cleanup_faults.py`，新诊断 guest | keeper / strict-revoke / source-unmap / close-directory / close-export 五种故障通过 |

WHP 使用新构建的 `nvxd.exe`、新 production guest，以及原候选 `64f4b783` 的
OpenVMM、内核、基础 initramfs 和 Ubuntu EROFS；故障套件单独使用
`fault-observer` 构建，诊断 agent 不混入 production agent。新关闭超时回归只暂停其自身
sidecar 的已核实 VMM 进程，覆盖清理前同名重开、动态挂载、66 轮重开回收、最后会话关闭
和待清理时断开。

执行命令和契约见 `tools/nvxd/README.md`。本地日志在 `build/review-*.log`，
故障结果在 `build/review-cleanup-faults-final/`。这些结果不是新的发布锁，也不替代完整
engine P8、受限启动和 Win10 22H2 验收。上一版 `64f4b783` 的正式发布及验收记录保持
原样；修复后的版本要重新构建、验收和锁定，不能沿用上一版资产哈希。
