# 分阶段口令摘要迁移：崩溃一致性设计

仅依赖 Go 标准库。口令参数、HMAC 密钥材料、时钟、崩溃点、落盘故障全部由合成夹具注入，
离线可重放。代码位于 `idmig/`，演示在 `cmd/idmig-demo/`。

## 1. 凭据编码与派生前准入

| 版本 | 标签 | 结构 | 派生 |
|------|------|------|------|
| 旧版 | `0x01` | `tag || SHA256(secret)` | 单次 SHA-256，工作量计 1 单位 |
| 新版 | `0x02` | `tag || iter || saltLen || salt || keyLen || key` | PBKDF2-HMAC-SHA256（标准库自实现，RFC 8018），工作量=迭代数 |

准入闸门 `AdmitSecret` / `AdmitBlob` 在**账本预留之前**执行，三类输入禁止进入派生：

- 未知编码（标签既非 `0x01` 也非 `0x02`）→ `ErrUnknownEncoding`
- 工作量超限（`iter==0` 或 `iter > 政策 MaxIter`）→ `ErrWorkExceeded`
- 无效长度（空/超长口令、salt、key、blob 截断）→ `ErrInvalidLength`

被拒操作不写任何日志、不预留预算、不触发派生（`TestAdmissionGate` 断言三者均为零变动）。
密钥比对走 `subtle.ConstantTimeCompare`，避免时序侧信道。

## 2. 日志段、帧与钥匙换代

帧布局（大端）：

```
magic "ID" | ver | keyID(4) | lsn(8) | type(1) | bodyLen(4) | body | CRC32(4) | HMAC-SHA256(32)
```

- CRC 覆盖 `ver..body`，HMAC 覆盖 `magic..CRC`。半条写入必然在 CRC/HMAC/长度处暴露，
  `ParseFrames` 返回此前全部完好帧 + `TornReport`（段名、偏移、坏字节数、原因）。
- LSN 全局单调、跨段连续。段按字节阈值滚动，文件名 `seg-%08d.log` 字典序即时间序。
- 钥匙环只增不删：换代 `KeyRotate` 携带新 `keyID`，旧钥匙保留核验历史帧；
  缺新钥匙的环在遇到新帧时得到损坏报告（`TestKeyRotationAcrossSegments`）。
- 清单与桶快照用“临时文件 + Rename”原子替换，自身不会出现半条。

记录类型：`Account / Reserve / Outcome / Intent / Committed / Policy / KeyRotate / Audit / Checkpoint`。
审计事件经 `SanitizeAudit` 拒绝 `password/secret/key/salt/blob/digest/...` 等敏感键，
可与迁移、重置记录落在不同日志段。

## 3. 线性化顺序（可独立重放）

所有写操作只经 `Service.append` 一条持久化路径，顺序固定：

```
前置业务校验(precheck) → 分配 LSN → 编码签名 → 滚动段 → AppendFrame(fsync) → 推进内存状态
```

- 线性化点 = 该记录被分配并持久化的 **LSN**。同一本日志重放得到唯一全序。
- **前置校验在落盘前**：配额不足、opID 重复、三代数 CAS 失败、政策回滚、钥匙回退
  都在写字节前拒绝，因此日志里只有合法记录，恢复重放走同一 `Apply` 路径不会中止。
- 内存状态完全由日志重放得到，进程崩溃不丢已确认结果。
- `ReplayDeterminismCheck` 对同一日志跑两次全量恢复，断言账户 blob、三代数、账本逐字节一致。

### 3.1 验证（含旧线程晚返回）

```
AdmitSecret → RecReserve(线性化点) → [崩溃点 C] → Derive → 恒定时间比对
   成功: RecOutcome(consumed) → [崩溃点 V] → Audit
   失败: RecOutcome(released)（预算退回）
```

opID 是全局限幂等键。晚返回线程带同一 opID 时命中幂等快路径，直接回放已记录结论，
**零二次派生、零二次预留**（`TestIdempotentReplay`、崩溃点 V 子测试）。

### 3.2 重置 / 惰性迁移（意图 + 提交两段）

```
RecReserve → RecIntent(携带完整新 blob 与观察到的三代数) → [R/M] → RecCommitted(提交点 CAS) → Outcome → Audit
```

提交点要求账户**状态代数、凭据代数、迁移政策代数三者仍与意图观察值相同**：

- 并行重置先提交 → 状态/凭据代数十1 → 在途迁移提交被 `ErrStateGenMoved/ErrCredGenMoved` 拒，
  已确认重置不被回滚。
- 政策换代 → 当前生效政策代数前进 → 在途迁移提交被 `ErrPolicyGenMoved` 拒（与账户绑定代数无关）。
- 仅三代数都未变时提交成功，账户状态/凭据代数各 +1 并绑定当前政策代数。
- 意图携带**完整新凭据**，恢复前滚不需要重跑 KDF —— 这是“重复派生恒为 0”的根因。

政策代数只能单调递增，回滚申请（同代或降代）在落盘前拒绝并留审计。

## 4. 配额账本与“不重复消费”

- `Reserve` 预扣工作单位，`Outcome` 决定归宿：`consumed`（计入 Used）、`released`（退回可复用）、
  `interrupted`（崩溃恢复结算，计入 Used，不可再用）。
- 同 opID 重放命中幂等，不二次扣减。
- 恢复时区分两类未闭合操作：
  - **无意图的悬空预留** → 结算 `interrupted`，预算封口，重放不会重复消费。
  - **有意图无提交** → 列为悬挂 `PendingIntent`，预留保持在途，旧凭据仍生效，
    由管理员用同 opID + 原 IntentLSN 经 `AppendCommitForTest` 决策补提交（仍过提交点 CAS）或放弃。

## 5. 恢复协议

### 5.1 全量恢复 `OpenServiceFull`

1. 列出全部段并顺序 `ParseFrames`，收集半条 `TornReport`，坏帧不进入重放。
2. 跨段校验 LSN 连续（1,2,3,...），断洞报 `ErrFrameGap`。
3. 逐帧 `decodeBody` + `State.Apply`，与在线路径完全相同。
4. `finishRecovery` 结算悬空预留、登记悬挂意图、汇总账本与派生对照数。
5. `nextLSN = 最后完好 LSN + 1`，重启后续写严格接续，不覆盖历史。

### 5.2 分桶增量恢复 `OpenServiceIncremental`

- 账户按 FNV 风格确定性 `BucketOf` 路由到 N 个桶；全局记录（政策/钥匙）归 0 号桶。
- 每桶定期写 `Checkpoint`：一条进日志，一份原子替换的 `bucket-*.snap.json`（含桶内账户
  快照与桶级已结算用量）；`bucket-manifest.json` 记录全局 `GlobalUpToLSN` 与各桶恢复点。
- 重启先**逐桶流式水合快照**（一次只展开一个桶，峰值按最大单桶快照计），
  再只重放 `GlobalUpToLSN` 之后的帧；整段覆盖即可跳过（段级 + 帧级跳过计数）。
- 增量重放的 LSN 期望从恢复点起步，避免误报断洞；恢复后原子刷新清单。

## 6. 崩溃点证据矩阵

| 点 | 位置 | 已持久化 | 重启后动作 |
|----|------|----------|-----------|
| C | 预留后/归宿前 | Reserve | 预留结算 `interrupted`，预算封口，凭据不变 |
| V | 验证归宿后 | Outcome+结论 | 重放同 opID 回放结论，零派生 |
| R | 重置意图后/提交前 | Intent(完整新blob) | 悬挂意图、旧凭据生效；补提交则前滚到新凭据 |
| M | 迁移意图后/提交前 | Intent | 同上；被拒则旧凭据保留 |
| P | 政策记录后 | Policy | 政策代数保持不回退 |
| K | 钥匙换代后 | KeyRotate | 钥匙代数保持，旧钥匙仍验历史帧 |

外部已确认操作（已有 `Committed` 帧）在任何崩溃下都随重放前滚，**不会回滚到旧凭据**；
未到提交点的意图绝不改账户。半条日志（`AppendFault{Torn:true}`）只截断坏尾，
完好帧全恢复且 LSN 连续（`TestTornWriteAndDiskFault`）。

## 7. 规模实验口径（`RunScaleExperiment`）

同一本合成日志的两个独立快照分别跑全量与增量，报告：

- 实际扫描段数 / 帧数（增量另报跳过帧数）/ 扫描字节；
- 工作集内存峰值（全量=全部存活帧；增量=最大单桶快照/窗口）与峰值窗口账户数；
- `runtime.MemStats` 堆增量；
- 实际重复派生数（本协议恒 0）与朴素“每操作重跑 KDF”的对照派生数。

实测（200 账户 / 8 桶 / 60 增量尾巴，见演示场景 F）：增量扫描段、帧与工作集峰值
显著低于全量，且两者重复派生都为 0。

## 8. 验收对照

| 题面要求 | 落点 |
|----------|------|
| 未知编码/工作量超限/无效长度不进入派生 | `kdf.go` 准入闸门 + `TestAdmissionGate` |
| 每次验证限额依账本预留 | `Reserve/Outcome` + `TestQuotaLedger` |
| 成功验证后惰性迁移、三代数相同才提交 | `LazyMigrate` + `TestLazyMigrateThreeGenCAS` |
| 外部已确认不回滚、不重放派生/不重复消费 | 意图+提交协议、幂等 opID + 崩溃矩阵测试 |
| 并行重置/政策回滚/钥匙换代/半条日志 | 对应子测试与演示 B/C/E |
| 可独立重放的线性化顺序与崩溃点证据 | 单一 append 路径、LSN 全序、`ReplayDeterminismCheck` |
| 全量 vs 分桶增量的段/内存/重复派生 | `experiment.go` + `TestScaleExperiment` + 演示 F |
| Windows Go 标准库、合成夹具注入 | `FileDisk`（fsync/Rename）+ `MemDisk`，无第三方依赖 |
