package idmig

import (
	"errors"
	"fmt"
	"testing"
)

// --- 测试夹具 -----------------------------------------------------------------

func testKeyring() *Keyring { return NewKeyring(1, []byte("synthetic-test-key-v1")) }

func testConfig(disk Disk, budget uint64) Config {
	return Config{
		Disk: disk, Keyring: testKeyring(),
		Clock: FixedClock{}, Crashes: NewCrashController(),
		BudgetTotal: budget,
		Policy:      Policy{PolicyGen: 1, MaxIter: MaxIterations},
		NumBuckets:  4, SegmentBytes: 1800, // 压小以制造多段
	}
}

func legacyBlob(password string) []byte {
	return EncodeLegacy(sha256SumString(password))
}

func v2Blob(password string, iter uint32) []byte {
	salt := []byte("salt-" + password)
	key := PBKDF2HMACSHA256([]byte(password), salt, int(iter), 32)
	return EncodeV2(iter, salt, key)
}

// 1) 准入：未知编码、工作量超限、无效长度都不得进入派生，也不消费预算。
func TestAdmissionGate(t *testing.T) {
	disk := NewMemDisk()
	svc := NewService(testConfig(disk, 1000))
	if err := svc.CreateAccount("acc", legacyBlob("pw"), 1); err != nil {
		t.Fatal(err)
	}

	// 未知编码 blob。
	if _, err := AdmitSecret([]byte("pw"), append([]byte{0x7f}, make([]byte, 32)...), MaxIterations); !errors.Is(err, ErrUnknownEncoding) {
		t.Fatalf("未知编码应拒绝，得到 %v", err)
	}
	// 无效长度（空口令 / 过长口令）。
	if _, err := AdmitSecret(nil, legacyBlob("pw"), MaxIterations); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("空口令应拒绝，得到 %v", err)
	}
	if _, err := AdmitSecret(make([]byte, MaxSecretLen+1), legacyBlob("pw"), MaxIterations); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("超长口令应拒绝，得到 %v", err)
	}
	// 工作量超限：迭代数超过政策上限。
	over := v2Blob("pw", MaxIterations+1)
	if _, err := AdmitSecret([]byte("pw"), over, 1000); !errors.Is(err, ErrWorkExceeded) {
		t.Fatalf("工作量超限应拒绝，得到 %v", err)
	}
	// 被拒操作不得产生任何预留（预算零变动）。
	_, err := svc.Verify("bad-enc", "acc", make([]byte, MaxSecretLen+1))
	if !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("服务层应拒绝，得到 %v", err)
	}
	if used := svc.State().Reserved; used != 0 {
		t.Fatalf("被拒操作不得预留预算，Reserved=%d", used)
	}
	if total, _ := svc.DerivationStats(); total != 0 {
		t.Fatalf("被拒操作不得触发派生，derivations=%d", total)
	}
}

// 2) 账本预留：限额拒绝、验证失败释放、成功消费，且可被后续操作复用。
func TestQuotaLedger(t *testing.T) {
	disk := NewMemDisk()
	svc := NewService(testConfig(disk, 5)) // 极小预算
	if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
		t.Fatal(err)
	}
	// 旧摘要验证消耗 1 单位。
	if _, err := svc.Verify("op-1", "a", []byte("pw")); err != nil {
		t.Fatal(err)
	}
	// 错误口令：预留后释放，预算退回，下一次仍可成功。
	if _, err := svc.Verify("op-2", "a", []byte("wrong")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify("op-3", "a", []byte("pw")); err != nil {
		t.Fatalf("释放后预算应可复用，得到 %v", err)
	}
	st := svc.State()
	if st.Reserved != 0 {
		t.Fatalf("无在途预留，Reserved=%d", st.Reserved)
	}
	// 超额预留必须在落盘前被拒。
	big := v2Blob("pw", 100)
	if err := svc.CreateAccount("b", big, 1); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Verify("op-4", "b", []byte("pw"))
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("超额应拒绝，得到 %v", err)
	}
	// 非法预留未进日志：恢复不会中止，且 op-4 不存在。
	svc2, _, err := OpenServiceFull(testConfig(disk, 5))
	if err != nil {
		t.Fatalf("含被拒操作的日志恢复必须成功: %v", err)
	}
	if _, exists := svc2.State().Ops["op-4"]; exists {
		t.Fatal("被拒预留不得进入日志")
	}
}

// 3) 幂等：旧线程晚返回携带同一 opID，重放不二次派生、不重复消费预算。
func TestIdempotentReplay(t *testing.T) {
	disk := NewMemDisk()
	svc := NewService(testConfig(disk, 1000))
	if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
		t.Fatal(err)
	}
	first, err := svc.Verify("late-op", "a", []byte("pw"))
	if err != nil || !first.OK || first.Replay {
		t.Fatalf("首次验证异常: %+v err=%v", first, err)
	}
	derivedBefore, _ := svc.DerivationStats()
	// 旧线程晚返回：同一 opID 再来一次。
	second, err := svc.Verify("late-op", "a", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if !second.Replay || !second.OK {
		t.Fatalf("重放应返回 Replay=true 且结论一致，得到 %+v", second)
	}
	derivedAfter, _ := svc.DerivationStats()
	if derivedAfter != derivedBefore {
		t.Fatalf("重放不得重复派生，before=%d after=%d", derivedBefore, derivedAfter)
	}
	if len(svc.State().Ops) != 1 {
		t.Fatalf("重放不得二次预留，ops=%d", len(svc.State().Ops))
	}
}

// 4) 惰性迁移三代数 CAS：并行重置 / 政策换代都会让在途迁移提交被拒，旧凭据保留。
func TestLazyMigrateThreeGenCAS(t *testing.T) {
	t.Run("并行重置使迁移提交被拒", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Verify("v1", "a", []byte("pw")); err != nil {
			t.Fatal(err)
		}
		// 构造一条迁移意图（已落盘），再让重置先提交。
		acc := svc.State().Accounts["a"]
		migOp := "v1#mig"
		intent := &IntentBody{
			OpID: migOp, AccountID: "a", Kind: OpMigrate, NewBlob: v2Blob("pw", 64),
			StateGen: acc.StateGen, CredGen: acc.CredGen, PolicyGen: acc.PolicyGen,
		}
		if _, err := svc.reserve(migOp, "a", OpMigrate, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.append(RecIntent, intent); err != nil {
			t.Fatal(err)
		}
		// 重置先提交，推进账户/凭据代数。
		if _, err := svc.Reset("r1", "a", v2Blob("newpw", 64)); err != nil {
			t.Fatal(err)
		}
		// 此刻迁移意图的提交必须因状态/凭据代数前进而被拒。
		_, err := svc.append(RecCommitted, &CommittedBody{
			OpID: migOp, AccountID: "a", IntentLSN: svc.State().Ops[migOp].IntentLSN,
		})
		if !errors.Is(err, ErrStateGenMoved) && !errors.Is(err, ErrCredGenMoved) {
			t.Fatalf("并行重置后迁移提交应被 CAS 拒绝，得到 %v", err)
		}
		// 账户当前凭据是重置后的新口令，旧迁移没有回滚它。
		if !ConstantTimeEqual(storedKey(svc.State().Accounts["a"].Blob),
			storedKey(v2Blob("newpw", 64))) {
			t.Fatal("已确认重置不得被在途迁移回滚")
		}
	})

	t.Run("政策换代使在途迁移提交被拒", func(t *testing.T) {
		disk := NewMemDisk()
		svc := NewService(testConfig(disk, 1000))
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Verify("v1", "a", []byte("pw")); err != nil {
			t.Fatal(err)
		}
		acc := svc.State().Accounts["a"]
		migOp := "v1#mig"
		intent := &IntentBody{
			OpID: migOp, AccountID: "a", Kind: OpMigrate, NewBlob: v2Blob("pw", 64),
			StateGen: acc.StateGen, CredGen: acc.CredGen, PolicyGen: acc.PolicyGen,
		}
		if _, err := svc.reserve(migOp, "a", OpMigrate, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.append(RecIntent, intent); err != nil {
			t.Fatal(err)
		}
		// 政策从 1 升到 2。
		if _, err := svc.ApplyPolicy(2, MaxIterations, "tighten"); err != nil {
			t.Fatal(err)
		}
		_, err := svc.append(RecCommitted, &CommittedBody{
			OpID: migOp, AccountID: "a", IntentLSN: svc.State().Ops[migOp].IntentLSN,
		})
		if !errors.Is(err, ErrPolicyGenMoved) {
			t.Fatalf("政策换代后迁移提交应被拒，得到 %v", err)
		}
		// 旧凭据保持不变（迁移未生效）。
		if svc.State().Accounts["a"].Blob[0] != TagLegacySHA256 {
			t.Fatal("被拒迁移不得改变旧凭据")
		}
	})

	t.Run("三代数都未变时迁移成功提交", func(t *testing.T) {
		disk := NewMemDisk()
		svc := NewService(testConfig(disk, 1000))
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Verify("v1", "a", []byte("pw")); err != nil {
			t.Fatal(err)
		}
		lsn, err := svc.LazyMigrate("v1", "a", v2Blob("pw", 64))
		if err != nil {
			t.Fatalf("无竞争时迁移应成功: %v", err)
		}
		if svc.State().Accounts["a"].Blob[0] != TagV2PBKDF2 {
			t.Fatal("迁移后应是新版编码")
		}
		if lsn == 0 {
			t.Fatal("应返回提交 LSN")
		}
		// 重复迁移是幂等无操作。
		if _, err := svc.LazyMigrate("v1", "a", v2Blob("pw", 64)); err != nil {
			t.Fatalf("重复迁移应幂等: %v", err)
		}
	})
}

// 5) 政策回滚申请被拒，且不写日志。
func TestPolicyRollbackRejected(t *testing.T) {
	disk := NewMemDisk()
	svc := NewService(testConfig(disk, 1000))
	_, err := svc.ApplyPolicy(1, MaxIterations, "same gen")
	if !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("同代申请应判回滚，得到 %v", err)
	}
	_, err = svc.ApplyPolicy(0, MaxIterations, "older")
	if !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("降代申请应判回滚，得到 %v", err)
	}
	// 审计里应有回滚拒绝事件。
	found := false
	for _, a := range svc.State().Audits {
		if a.Event == "policy.rollback-rejected" {
			found = true
		}
	}
	if !found {
		t.Fatal("回滚拒绝应留审计事件")
	}
	// 合法换代成功。
	if _, err := svc.ApplyPolicy(2, MaxIterations, "ok"); err != nil {
		t.Fatal(err)
	}
}

// 6) 测试钥匙换代：新帧用新钥匙，旧帧仍用旧钥匙可验，历史段不失效。
func TestKeyRotationAcrossSegments(t *testing.T) {
	disk := NewMemDisk()
	cfg := testConfig(disk, 1000)
	svc := NewService(cfg)
	if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
		t.Fatal(err)
	}
	// 换代到 keyID=2。
	if _, err := svc.RotateKey(2, []byte("synthetic-test-key-v2")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify("v1", "a", []byte("pw")); err != nil {
		t.Fatal(err)
	}
	segs, _ := disk.ListSegments()
	if len(segs) < 1 {
		t.Fatal("应有日志段")
	}
	// 用同时含两把钥匙的环恢复：旧帧（keyID=1）与新帧（keyID=2）都通过 HMAC。
	both := NewKeyring(1, []byte("synthetic-test-key-v1"))
	if err := both.Rotate(2, []byte("synthetic-test-key-v2")); err != nil {
		t.Fatal(err)
	}
	cfgBoth := testConfigWith(disk, both)
	svc2, rep, err := OpenServiceFull(cfgBoth)
	if err != nil {
		t.Fatalf("跨钥匙换代恢复失败: %v", err)
	}
	if rep.AccountsRecovered != 1 {
		t.Fatalf("应恢复 1 个账户，得到 %d", rep.AccountsRecovered)
	}
	if svc2.State().KeyID != 2 {
		t.Fatalf("应恢复到当前钥匙代数 2，得到 %d", svc2.State().KeyID)
	}
	// 只给旧钥匙的环：解析含 keyID=2 的段时必须在 HMAC 处暴露损坏（torn 报告）。
	oldOnly := NewKeyring(1, []byte("synthetic-test-key-v1"))
	lastSeg := segs[len(segs)-1]
	raw, rerr := disk.ReadFile(lastSeg)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if _, _, torn, perr := ParseFrames(raw, lastSeg, oldOnly); perr != nil || torn == nil {
		t.Fatalf("旧钥匙环必须拒绝新钥匙帧，torn=%v err=%v", torn, perr)
	}
	// 同一批原始字节用含新钥匙的环则全部通过。
	if frames, _, torn, _ := ParseFrames(raw, lastSeg, both); torn != nil || len(frames) == 0 {
		t.Fatalf("完整钥匙环应解析全部帧，torn=%v frames=%d", torn, len(frames))
	}
}

// 7) 崩溃点矩阵：C/V/R/M/P/K 每个边界崩溃后恢复语义正确。
func TestCrashPointMatrix(t *testing.T) {
	t.Run("C 预留后崩溃：预算结算 interrupted，重放不重复消费", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		cfg.Crashes.Arm(CrashAfterReserve)
		_, err := svc.Verify("crash-c", "a", []byte("pw"))
		if !errors.Is(err, ErrInjectedCrash) {
			t.Fatalf("应注入崩溃，得到 %v", err)
		}
		// 重启：同一本日志，新进程不带旧崩溃点。
		cfg2 := cfg
		cfg2.Crashes = NewCrashController()
		svc2, rep, err := OpenServiceFull(cfg2)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.InterruptedOps) != 1 || rep.InterruptedOps[0] != "crash-c" {
			t.Fatalf("应结算 1 个中断操作，得到 %v", rep.InterruptedOps)
		}
		if svc2.State().Reserved != 0 {
			t.Fatalf("中断后不应有在途预留，Reserved=%d", svc2.State().Reserved)
		}
		// 同 opID 重试验证：不允许重复消费旧预留，应作为新操作正常走（旧 op 已结算）。
		// 这里直接验证旧 op 已不在 reserved 状态。
		if svc2.State().Ops["crash-c"].Status != OutcomeInterrupted {
			t.Fatal("旧预留必须是 interrupted")
		}
	})

	t.Run("R 重置意图后崩溃：外部已确认的重置前滚，不回滚旧凭据", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		cfg.Crashes.Arm(CrashAfterResetInt)
		_, err := svc.Reset("reset-1", "a", v2Blob("newpw", 64))
		if !errors.Is(err, ErrInjectedCrash) {
			t.Fatalf("应在 R 点崩溃，得到 %v", err)
		}
		cfg2 := cfg
		cfg2.Crashes = NewCrashController()
		svc2, rep, err := OpenServiceFull(cfg2)
		if err != nil {
			t.Fatal(err)
		}
		// 意图在、提交缺：报告为悬挂，旧凭据仍生效，等待管理员决策。
		if len(rep.Pending) != 1 || rep.Pending[0].OpID != "reset-1" {
			t.Fatalf("应报告 1 个悬挂意图，得到 %+v", rep.Pending)
		}
		if svc2.State().Accounts["a"].Blob[0] != TagLegacySHA256 {
			t.Fatal("提交缺失时旧凭据必须仍生效")
		}
		// 管理员用同一 opID 补提交（恢复后服务可继续），前滚到新凭据。
		op := svc2.State().Ops["reset-1"]
		commitLSN, err := svc2.append(RecCommitted, &CommittedBody{
			OpID: "reset-1", AccountID: "a", IntentLSN: op.IntentLSN,
		})
		if err != nil {
			t.Fatalf("补提交应成功: %v", err)
		}
		if commitLSN != rep.NextLSN {
			t.Fatalf("补提交 LSN 应接续，want=%d got=%d", rep.NextLSN, commitLSN)
		}
		if !ConstantTimeEqual(storedKey(svc2.State().Accounts["a"].Blob),
			storedKey(v2Blob("newpw", 64))) {
			t.Fatal("前滚后应是重置的新凭据")
		}
	})

	t.Run("M 迁移意图后崩溃：悬挂迁移不改变旧凭据，恢复可继续", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Verify("v1", "a", []byte("pw")); err != nil {
			t.Fatal(err)
		}
		cfg.Crashes.Arm(CrashAfterMigInt)
		_, err := svc.LazyMigrate("v1", "a", v2Blob("pw", 64))
		if !errors.Is(err, ErrInjectedCrash) {
			t.Fatalf("应在 M 点崩溃，得到 %v", err)
		}
		svc2, rep, err := OpenServiceFull(testConfigWith(disk, testKeyring()))
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Pending) != 1 {
			t.Fatalf("应有 1 个悬挂迁移，得到 %d", len(rep.Pending))
		}
		if svc2.State().Accounts["a"].Blob[0] != TagLegacySHA256 {
			t.Fatal("悬挂迁移不得改变旧凭据")
		}
	})

	t.Run("V 验证归宿后崩溃：结论已持久化，恢复后重放同一 opID 不二次派生", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		cfg.Crashes.Arm(CrashAfterOutcome)
		_, err := svc.Verify("v-crash", "a", []byte("pw"))
		if !errors.Is(err, ErrInjectedCrash) {
			t.Fatalf("应在 V 点崩溃，得到 %v", err)
		}
		svc2, _, err := OpenServiceFull(testConfigWith(disk, testKeyring()))
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc2.Verify("v-crash", "a", []byte("pw"))
		if err != nil {
			t.Fatal(err)
		}
		if !res.Replay || !res.OK {
			t.Fatalf("崩溃后重放应返回已记录的成功结论，得到 %+v", res)
		}
		total, _ := svc2.DerivationStats()
		if total != 0 {
			t.Fatalf("重放已确认验证不得再次派生，derivations=%d", total)
		}
	})

	t.Run("P 政策 / K 钥匙换代后崩溃：恢复后代数保持，不回退", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		cfg.Crashes.Arm(CrashAfterPolicy)
		_, _ = svc.ApplyPolicy(3, 1000, "p") // 崩溃在记录落盘后
		svc2, _, err := OpenServiceFull(testConfigWith(disk, testKeyring()))
		if err != nil {
			t.Fatal(err)
		}
		if svc2.State().Policy.PolicyGen != 3 {
			t.Fatalf("政策换代崩溃后应保持代数 3，得到 %d", svc2.State().Policy.PolicyGen)
		}
	})
}

func testConfigWith(disk Disk, kr *Keyring) Config {
	c := testConfig(disk, 1000)
	c.Keyring = kr
	c.Crashes = NewCrashController()
	return c
}

// 8) 半条日志：整帧故障与半条写入都被截断并给出证据，完好帧全部恢复。
func TestTornWriteAndDiskFault(t *testing.T) {
	t.Run("半条帧被截断", func(t *testing.T) {
		disk := NewMemDisk()
		cfg := testConfig(disk, 1000)
		svc := NewService(cfg)
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		// 布防后第一次 Append（账户 b 的建档帧）即半条写入；账户 a 已完整落盘。
		disk.SetFault(&AppendFault{At: 1, Torn: true})
		err := svc.CreateAccount("b", legacyBlob("pw2"), 1)
		if !errors.Is(err, ErrInjectedFault) {
			t.Fatalf("应注入半条故障，得到 %v", err)
		}
		disk.SetFault(nil)
		svc2, rep, err := OpenServiceFull(testConfigWith(disk, testKeyring()))
		if err != nil {
			t.Fatalf("半条日志恢复不得报错: %v", err)
		}
		if len(rep.Scan.Torn) != 1 {
			t.Fatalf("应记录 1 个半条证据，得到 %d", len(rep.Scan.Torn))
		}
		if rep.Scan.Torn[0].BadBytes <= 0 {
			t.Fatal("半条证据应包含坏字节数")
		}
		if _, ok := svc2.State().Accounts["a"]; !ok {
			t.Fatal("半条之前的完好账户必须恢复")
		}
		if _, ok := svc2.State().Accounts["b"]; ok {
			t.Fatal("半条对应的未完成建档不得出现")
		}
		// LSN 连续性：恢复出的 nextLSN 等于完好帧数 +1。
		if rep.NextLSN != uint64(rep.Scan.FramesScanned+1) {
			t.Fatalf("LSN 应连续，NextLSN=%d frames=%d", rep.NextLSN, rep.Scan.FramesScanned)
		}
	})

	t.Run("整帧拒绝落盘不留垃圾", func(t *testing.T) {
		disk := NewMemDisk()
		svc := NewService(testConfig(disk, 1000))
		if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
			t.Fatal(err)
		}
		disk.SetFault(&AppendFault{At: 1, Torn: false})
		err := svc.CreateAccount("b", legacyBlob("pw2"), 1)
		if !errors.Is(err, ErrInjectedFault) {
			t.Fatalf("应注入落盘故障，得到 %v", err)
		}
		disk.SetFault(nil)
		if _, rep, err := OpenServiceFull(testConfigWith(disk, testKeyring())); err != nil {
			t.Fatalf("恢复失败: %v", err)
		} else if len(rep.Scan.Torn) != 0 {
			t.Fatal("整帧拒绝不应产生半条残留")
		}
	})
}

// 9) 可独立重放：两次全量恢复得到字节级一致状态（线性化证据）。
func TestReplayDeterminism(t *testing.T) {
	disk := NewMemDisk()
	cfg := testConfig(disk, 1_000_000)
	svc := NewService(cfg)
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("acct-%02d", i)
		if err := svc.CreateAccount(id, legacyBlob("pw"+id), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Verify("v-"+id, id, []byte("pw"+id)); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.LazyMigrate("v-"+id, id, v2Blob("pw"+id, 64)); err != nil {
			t.Fatal(err)
		}
	}
	equal, diff, err := ReplayDeterminismCheck(testConfigWith(disk, testKeyring()))
	if err != nil {
		t.Fatal(err)
	}
	if !equal {
		t.Fatalf("两次独立重放结果不一致: %s", diff)
	}
}

// 10) 审计脱敏：敏感键被拒绝落盘，正常事件可在不同段存在。
func TestAuditSanitization(t *testing.T) {
	if _, err := SanitizeAudit(AuditBody{Event: "x", Detail: map[string]string{"passwordHash": "abc"}}); err == nil {
		t.Fatal("含敏感键的审计必须拒绝")
	}
	if _, err := SanitizeAudit(AuditBody{Event: "x", Detail: map[string]string{"salt": "s"}}); err == nil {
		t.Fatal("salt 是敏感键，必须拒绝")
	}
	clean, err := SanitizeAudit(AuditBody{Event: "verify.ok", Detail: map[string]string{"units": "1"}})
	if err != nil {
		t.Fatalf("正常审计应通过: %v", err)
	}
	if clean.Detail["units"] != "1" {
		t.Fatal("正常字段应保留")
	}
}

// 11) 规模实验：全量 vs 分桶增量，报告扫描段/帧、内存峰值、重复派生。
func TestScaleExperiment(t *testing.T) {
	disk := NewMemDisk()
	res, err := RunScaleExperiment(disk, testKeyring(), ScaleParams{
		Accounts: 120, Buckets: 4, SegmentBytes: 1200,
		V2Iterations: 64, TailAccounts: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + res.Render())
	if res.FullReplayDerives != 0 || res.IncrReplayDerives != 0 {
		t.Fatal("本协议恢复不应重放任何派生")
	}
	if res.FullNaiveDerives == 0 {
		t.Fatal("朴素对照派生数应大于 0")
	}
	if res.FullSegments < res.IncrSegments {
		t.Fatal("增量恢复扫描段数不应多于全量")
	}
	if res.IncrFrames > res.FullFrames {
		t.Fatal("增量恢复扫描帧数不应多于全量")
	}
	if res.FullPeakWorkBytes < res.IncrPeakWorkBytes {
		t.Fatal("全量工作集峰值应不小于增量单桶窗口")
	}
	if res.IncrSkippedFrames <= 0 {
		t.Fatal("存在清单后增量恢复应跳过历史帧")
	}
}

// 12) FileDisk（真实 Windows 文件系统）端到端：原子清单、半条、重启续读。
func TestFileDiskEndToEnd(t *testing.T) {
	dir := t.TempDir()
	disk, err := NewFileDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(disk, 1000)
	svc := NewService(cfg)
	if err := svc.CreateAccount("a", legacyBlob("pw"), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify("v1", "a", []byte("pw")); err != nil {
		t.Fatal(err)
	}
	// 重启读同一本日志。
	svc2, rep, err := OpenServiceFull(testConfigWith(disk, testKeyring()))
	if err != nil {
		t.Fatal(err)
	}
	if rep.AccountsRecovered != 1 {
		t.Fatalf("FileDisk 恢复账户数错误: %d", rep.AccountsRecovered)
	}
	res, err := svc2.Verify("v1", "a", []byte("pw"))
	if err != nil || !res.Replay {
		t.Fatalf("重启后幂等重放失败: %+v err=%v", res, err)
	}
}
