# 阶段 1 测试记录（进行中）

## 主机测试：状态机（proxyinsp_core）

- 工具链：临时目录中的 w64devkit gcc 16.2（未写入仓库、未安装到系统；会话结束即删除）
- 命令：`sh tools/host_test.sh`（PATH 中带 gcc）
- 结果：`state_machine: 90 checks, 0 failures`

覆盖的契约（见 `test_state_machine.c`）：

| 契约 | 测试 |
|---|---|
| 上电必 IDLE、不允许工作 | test_boot_is_idle / test_boot_event_only_from_boot |
| RUNNING 时掉电 → 重新上电 IDLE、不恢复 | test_power_loss_while_running_never_resumes |
| 停止中掉电 → 重新上电 IDLE | test_power_loss_during_pausing |
| 启动→停止→收敛→停止态，可再启动 | test_start_stop_drain_cycle |
| IDLE/重复事件被拒绝 | test_stop_ignored_when_idle / test_idle_rejects_start_duplicate_and_drain |
| 停止超时兜底强制收敛 | test_drain_timeout_forces_stop |
| 同步往返、同步中收到停止 → 收敛到 STOPPED | test_sync_round_trip / test_stop_during_sync_wins |
| 源耗尽 → READY（不再触发复检） | test_source_exhausted |
| 错误恢复不自动运行 | test_error_recovery_never_autoruns |
| 未 armed 时任何状态都不得工作 | test_work_never_allowed_without_arming |

开发中发现并修复的缺陷：

1. `STOP` 在 `SYNCING` 状态下把状态置为 `PAUSING` 但未置 `stop_pending`，导致 `SYNC_DONE` 被拒 → 增加 `stop_pending` 字段并在 `SYNC_DONE` 中处理。
2. `STOP` 未在 `SYNCING` 分支 disarm → 现在任何 stop 都会 disarm 本次启动。

### 尚未验证（需用户在 IDF 环境执行）

- `idf.py build`（见 `docs/testing/phase-1-build.md`）
- 板上运行：`/api/state` 输出、Wi-Fi、Flash/PSRAM 实测（见 `docs/testing/phase-1-board.md`）
