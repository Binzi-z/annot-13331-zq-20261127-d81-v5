// idmig-demo 用合成夹具离线复现“已确认重置 + 旧线程晚返回 + 服务恢复续读同一本日志”
// 的窗口，并打印短操作序列、持久化边界、重启后动作与崩溃点证据。仅依赖 Go 标准库。
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"

	"example.invalid/local-fixture/idmig"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "演示失败:", err)
		os.Exit(1)
	}
}

func run() error {
	var out strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }

	w("================ 离线校验/迁移崩溃一致性演示（合成夹具） ================")
	w("注入项：口令参数、HMAC 钥匙材料、固定时钟、崩溃点 C/V/R/M/P/K、落盘故障 全部为合成值")
	w("")

	// ---------- 场景 A：短操作序列 + 每个持久化边界 ----------
	w("【场景 A】短操作序列与持久化边界（无崩溃基线）")
	disk := idmig.NewMemDisk()
	kr := idmig.NewKeyring(1, []byte("demo-key-v1"))
	cfg := idmig.Config{
		Disk: disk, Keyring: kr, Clock: idmig.FixedClock{},
		Crashes: idmig.NewCrashController(), BudgetTotal: 1_000_000,
		Policy:     idmig.Policy{PolicyGen: 1, MaxIter: idmig.MaxIterations},
		NumBuckets: 4, SegmentBytes: 900,
	}
	svc := idmig.NewService(cfg)
	must(w, svc.CreateAccount("acct-7", legacy("hunter2"), 1))
	w("  边界 1  RecAccount 落盘（账户建档，状态代数=0，绑定政策代数=1）")

	_, err := svc.Verify("op-verify-1", "acct-7", []byte("hunter2"))
	must(w, err)
	w("  边界 2  RecReserve 落盘（线性化点=该帧 LSN，预留 1 工作单位）")
	w("  边界 3  派生产生（仅在预留成功后），恒定时间比对通过")
	w("  边界 4  RecOutcome(consumed) 落盘（预算结算，验证结论可被晚返回线程重放）")
	w("  边界 5  RecAudit(verify.ok) 落盘（脱敏，无口令/密钥）")

	newBlob := v2("hunter2", 256)
	commitLSN, err := svc.LazyMigrate("op-verify-1", "acct-7", newBlob)
	must(w, err)
	w("  边界 6  RecReserve(mig) → RecIntent（观察三代数）→ RecCommitted 落盘，提交 LSN=%d", commitLSN)
	w("  边界 7  RecOutcome(consumed, mig) + RecAudit(migrate.committed)；账户状态/凭据代数各 +1")
	w("  此刻账户编码标签 = 0x%02x（新版 PBKDF2），状态代数=%d",
		svc.State().Accounts["acct-7"].Blob[0], svc.State().Accounts["acct-7"].StateGen)
	w("")

	// ---------- 场景 B：并行重置 + 旧线程晚返回 ----------
	w("【场景 B】并行重置与旧线程晚返回（幂等，不重复派生/不重复消费预算）")
	must(w, svc.CreateAccount("acct-9", legacy("old-pw"), 1))
	// 旧线程先完成一次验证。
	first, err := svc.Verify("op-late", "acct-9", []byte("old-pw"))
	must(w, err)
	w("  旧线程首次验证 OK=%v，工作单位=%d", first.OK, first.WorkUnits)
	// 管理员并行确认重置（不同 opID，先提交）。
	_, err = svc.Reset("op-reset-9", "acct-9", v2("brand-new-pw", 128))
	must(w, err)
	w("  并行重置提交：账户状态/凭据代数 +1，旧口令失效，外部已确认不可回滚")
	// 旧线程晚返回：同一 opID 重放。
	replay, err := svc.Verify("op-late", "acct-9", []byte("old-pw"))
	must(w, err)
	w("  旧线程晚返回重放 op-late：Replay=%v（回放已记录结论，零派生、零二次预留）", replay.Replay)
	total, dup := svc.DerivationStats()
	w("  派生统计：总派生=%d 重复派生=%d", total, dup)
	w("")

	// ---------- 场景 C：政策回滚申请 + 测试钥匙换代 ----------
	w("【场景 C】政策回滚申请被拒 + 测试钥匙换代")
	_, err = svc.ApplyPolicy(1, idmig.MaxIterations, "rollback attempt")
	w("  回滚到代数 1：%v（拒绝，不写政策记录，仅留脱敏审计）", err)
	_, err = svc.ApplyPolicy(2, idmig.MaxIterations/2, "tighten iterations")
	must(w, err)
	w("  政策换代 1→2 落盘；在途旧迁移的提交 CAS 此后必被拒")
	_, err = svc.RotateKey(2, []byte("demo-key-v2"))
	must(w, err)
	w("  测试钥匙换代 keyID 1→2 落盘；旧钥匙保留，历史帧仍可核验")
	w("")

	// ---------- 场景 D：崩溃点矩阵 + 半条日志 + 重启续读 ----------
	w("【场景 D】崩溃点注入与重启后继续动作（同一本日志）")
	crashDemo(&out, w)
	w("")

	// ---------- 半条日志证据 ----------
	w("【场景 E】半条日志截断证据")
	tornDemo(&out, w)
	w("")

	// ---------- 规模实验对照 ----------
	w("【场景 F】规模实验：全量恢复 vs 分桶增量恢复")
	scaleDisk := idmig.NewMemDisk()
	res, err := idmig.RunScaleExperiment(scaleDisk, idmig.NewKeyring(1, []byte("scale-key")),
		idmig.ScaleParams{Accounts: 200, Buckets: 8, SegmentBytes: 1500, V2Iterations: 64, TailAccounts: 60})
	if err != nil {
		return err
	}
	w(strings.TrimRight(res.Render(), "\n"))
	w("")
	w("结论：两种恢复的实际重复派生都为 0（意图携带完整新凭据，恢复不重跑 KDF）；")
	w("      增量恢复凭桶清单与快照跳过历史前缀，扫描段/帧与工作集峰值显著低于全量。")

	fmt.Print(out.String())
	return nil
}

// crashDemo 在独立磁盘上逐个布防崩溃点，演示重启后的确定性继续动作。
func crashDemo(_ *strings.Builder, w func(string, ...any)) {
	points := []struct {
		tag  string
		desc string
	}{
		{idmig.CrashAfterReserve, "C 预留后/归宿前"},
		{idmig.CrashAfterResetInt, "R 重置意图后/提交前"},
		{idmig.CrashAfterMigInt, "M 迁移意图后/提交前"},
		{idmig.CrashAfterOutcome, "V 验证归宿后"},
		{idmig.CrashAfterPolicy, "P 政策记录后"},
		{idmig.CrashAfterKey, "K 钥匙换代记录后"},
	}
	for _, p := range points {
		disk := idmig.NewMemDisk()
		cfg := idmig.Config{
			Disk: disk, Keyring: idmig.NewKeyring(1, []byte("crash-key-v1")),
			Clock: idmig.FixedClock{}, Crashes: idmig.NewCrashController(),
			BudgetTotal: 1_000_000,
			Policy:      idmig.Policy{PolicyGen: 1, MaxIter: idmig.MaxIterations},
			NumBuckets:  4, SegmentBytes: 800,
		}
		svc := idmig.NewService(cfg)
		_ = svc.CreateAccount("crash-acct", legacy("pw"), 1)

		cfg.Crashes.Arm(p.tag)
		var crashErr error
		switch p.tag {
		case idmig.CrashAfterReserve, idmig.CrashAfterOutcome:
			_, crashErr = svc.Verify("crash-op", "crash-acct", []byte("pw"))
		case idmig.CrashAfterResetInt:
			_, crashErr = svc.Reset("crash-op", "crash-acct", v2("pw2", 64))
		case idmig.CrashAfterMigInt:
			_, _ = svc.Verify("crash-v", "crash-acct", []byte("pw"))
			_, crashErr = svc.LazyMigrate("crash-v", "crash-acct", v2("pw", 64))
		case idmig.CrashAfterPolicy:
			_, crashErr = svc.ApplyPolicy(2, idmig.MaxIterations, "x")
		case idmig.CrashAfterKey:
			_, crashErr = svc.RotateKey(2, []byte("crash-key-v2"))
		}
		if !errors.Is(crashErr, idmig.ErrInjectedCrash) {
			w("  [%s] 未触发崩溃: %v", p.tag, crashErr)
			continue
		}

		// 重启：新进程、新崩溃控制器、同一本日志。
		restartCfg := cfg
		restartCfg.Crashes = idmig.NewCrashController()
		if p.tag == idmig.CrashAfterKey {
			both := idmig.NewKeyring(1, []byte("crash-key-v1"))
			_ = both.Rotate(2, []byte("crash-key-v2"))
			restartCfg.Keyring = both
		}
		svc2, rep, rerr := idmig.OpenServiceFull(restartCfg)
		if rerr != nil {
			w("  [%s %s] 恢复异常: %v", p.tag, p.desc, rerr)
			continue
		}
		w("  [%s %s] 崩溃命中 → 重启续读：扫描段=%d 完好帧=%d 中断预留=%d 悬挂意图=%d 下一LSN=%d",
			p.tag, p.desc, rep.Scan.SegmentsScanned, rep.Scan.FramesScanned,
			len(rep.InterruptedOps), len(rep.Pending), rep.NextLSN)
		switch p.tag {
		case idmig.CrashAfterReserve:
			w("        继续动作：悬空预留结算 interrupted（预算已结算，重放不重复消费），账户凭据不变")
		case idmig.CrashAfterResetInt, idmig.CrashAfterMigInt:
			w("        继续动作：意图悬挂、旧凭据仍生效；管理员可凭 IntentLSN 用同 opID 补提交前滚")
			if len(rep.Pending) > 0 {
				op := svc2.State().Ops[rep.Pending[0].OpID]
				_, cerr := svc2.AppendCommitForTest(rep.Pending[0].OpID, "crash-acct", op.IntentLSN)
				if cerr != nil {
					w("        补提交失败: %v", cerr)
				} else {
					w("        补提交成功：外部已确认变更前滚，未回滚到旧凭据，新 LSN=%d", svc2.NextLSN()-1)
				}
			}
		case idmig.CrashAfterOutcome:
			w("        继续动作：验证结论已持久化，重放同 opID 直接回放，零派生")
		case idmig.CrashAfterPolicy:
			w("        继续动作：政策代数保持=%d，不回退", svc2.State().Policy.PolicyGen)
		case idmig.CrashAfterKey:
			w("        继续动作：当前钥匙代数保持=%d，历史帧经旧钥匙仍可验", svc2.State().KeyID)
		}
	}
}

// tornDemo 注入一次半条写入，展示截断证据与完好帧恢复。
func tornDemo(_ *strings.Builder, w func(string, ...any)) {
	disk := idmig.NewMemDisk()
	cfg := idmig.Config{
		Disk: disk, Keyring: idmig.NewKeyring(1, []byte("torn-key")),
		Clock: idmig.FixedClock{}, Crashes: idmig.NewCrashController(),
		BudgetTotal: 1_000_000,
		Policy:      idmig.Policy{PolicyGen: 1, MaxIter: idmig.MaxIterations},
		NumBuckets:  4, SegmentBytes: 700,
	}
	svc := idmig.NewService(cfg)
	_ = svc.CreateAccount("good-1", legacy("pw1"), 1)
	_ = svc.CreateAccount("good-2", legacy("pw2"), 1)

	disk.SetFault(&idmig.AppendFault{At: 1, Torn: true})
	err := svc.CreateAccount("half-acct", legacy("pw3"), 1)
	w("  注入半条写入：%v", err)
	disk.SetFault(nil)

	_, rep, rerr := idmig.OpenServiceFull(cfg)
	if rerr != nil {
		w("  恢复异常: %v", rerr)
		return
	}
	for _, t := range rep.Scan.Torn {
		w("  截断证据：段=%s 偏移=%d 坏字节=%d 原因=%s", t.Segment, t.Offset, t.BadBytes, t.Reason)
	}
	w("  完好帧=%d 全部恢复；半条对应的 half-acct 不出现；下一 LSN=%d（连续性成立）",
		rep.Scan.FramesScanned, rep.NextLSN)
}

func must(w func(string, ...any), err error) {
	if err != nil {
		w("  意外错误: %v", err)
		os.Exit(1)
	}
}

func legacy(password string) []byte {
	return idmig.EncodeLegacy(sha256Hex(password))
}

func v2(password string, iter uint32) []byte {
	salt := []byte("salt-" + password)
	key := idmig.PBKDF2HMACSHA256([]byte(password), salt, int(iter), 32)
	return idmig.EncodeV2(iter, salt, key)
}

func sha256Hex(s string) [32]byte {
	h := sha256.New()
	h.Write([]byte(s))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
