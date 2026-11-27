# 分阶段口令摘要迁移的崩溃一致性

题面见 `task/PROMPT.txt`。仓库附本地合成输入及其格式检查（根包 `fixture_test.go`）。

## 目录

- `idmig/` —— 仅用 Go 标准库的离线校验/迁移内核：
  - `kdf.go` 旧版 SHA-256 与新版 PBKDF2-HMAC-SHA256，派生前准入闸门；
  - `wal.go` 帧编码（CRC32+HMAC）、内存/文件磁盘、落盘故障与半条写入注入、钥匙环换代；
  - `records.go` / `state.go` 记录类型、三代数 CAS 状态机与配额账本；
  - `service.go` 验证、惰性迁移、重置、政策/钥匙换代与崩溃点 C/V/R/M/P/K；
  - `recover.go` 全量恢复与分桶增量恢复、悬挂意图与中断预算结算；
  - `experiment.go` 全量 vs 增量的规模对照；
  - `idmig_test.go` 覆盖准入、配额、幂等、三代数 CAS、政策回滚、钥匙换代、崩溃矩阵、半条日志、确定性重放、规模实验、FileDisk。
- `cmd/idmig-demo/` —— 合成夹具端到端演示，打印短操作序列、持久化边界、重启动作与崩溃点证据。
- `DESIGN.md` —— 线性化顺序、提交/恢复协议与崩溃点证据的完整说明。

## 运行

```powershell
go test ./...            # 全部测试（含根包合成输入格式检查）
go run ./cmd/idmig-demo  # 中文证据报告
```
