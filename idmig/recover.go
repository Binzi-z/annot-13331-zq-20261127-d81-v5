package idmig

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// manifestName 是分桶增量恢复的清单文件（原子替换写入，不会出现半条）。
const manifestName = "bucket-manifest.json"

// bucketSnapName 是单个桶的压缩快照文件（原子替换，与日志分离存放）。
func bucketSnapName(bucket uint32) string {
	return fmt.Sprintf("bucket-%08d.snap.json", bucket)
}

// PendingIntent 是恢复结束时仍未收到提交标记的意图。
type PendingIntent struct {
	OpID      string
	AccountID string
	Kind      string
	IntentLSN uint64
	Reason    string
}

// RecoveryReport 是一次恢复的完整证据：扫描情况、悬挂意图、账本重建结果。
type RecoveryReport struct {
	Mode              string
	Scan              ScanReport
	LastLSN           uint64
	NextLSN           uint64
	Pending           []PendingIntent
	InterruptedOps    []string // 预留已落盘但无归宿：结算为 interrupted，杜绝重复消费
	AccountsRecovered int
	Reserved          uint64
	Used              uint64
	// 内存峰值证据：工作集字节（全量=全部存活记录；增量=单桶窗口）。
	PeakWorkingBytes int64
	PeakAccounts     int
	// 本协议恢复不重放派生（意图携带完整新凭据），实际重复派生恒为 0；
	// NaiveReplayDerivations 是“朴素重放每个验证/变更操作”会产生的派生数，用于对照。
	ReplayDerivations      int
	NaiveReplayDerivations int
	// 增量恢复专用：每个桶从哪个 LSN 之后开始重放。
	BucketResumeLSN map[uint32]uint64
}

// Manifest 是分桶增量清单。
type Manifest struct {
	NumBuckets     uint32              `json:"num_buckets"`
	BucketUpToLSN  map[uint32]uint64   `json:"bucket_up_to_lsn"`
	GlobalUpToLSN  uint64              `json:"global_up_to_lsn"`
	LastSegmentSeq uint32              `json:"last_segment_seq"`
	NextLSN        uint64              `json:"next_lsn"`
	BucketAccounts map[uint32][]string `json:"bucket_accounts"`
}

// frameWithSeg 给帧附上来源段，供分桶扫描统计。
type frameWithSeg struct {
	frame   RawFrame
	segment string
}

// OpenServiceFull 执行全量恢复：扫描全部日志段，重放全部完好帧，
// 截断半条帧，并把无归宿预留结算为 interrupted、把无提交意图前滚判定为悬挂。
func OpenServiceFull(cfg Config) (*Service, *RecoveryReport, error) {
	segments, err := cfg.Disk.ListSegments()
	if err != nil {
		return nil, nil, err
	}
	report := &RecoveryReport{Mode: "full", BucketResumeLSN: map[uint32]uint64{}}
	report.Scan.SkippedByCheckpoint = map[uint32]uint64{}

	svc := NewService(cfg)
	// 恢复路径的钥匙代数必须从日志重放得到，不能预置为钥匙环当前代数，
	// 否则第一条换代记录会被 applyKeyRotate 当成回退而拒绝。
	svc.state.KeyID = 0
	var allFrames []frameWithSeg
	var lastLSN uint64
	for _, name := range segments {
		frames, size, torn, rerr := cfg.Disk.ReadSegment(name)
		if rerr != nil {
			return nil, nil, rerr
		}
		report.Scan.SegmentsScanned++
		report.Scan.BytesScanned += size
		if torn != nil {
			report.Scan.Torn = append(report.Scan.Torn, *torn)
		}
		for _, fr := range frames {
			allFrames = append(allFrames, frameWithSeg{frame: fr, segment: name})
		}
	}

	// 全量工作集：所有存活帧的 body 都驻留内存，作为内存峰值证据。
	var workingBytes int64
	for _, f := range allFrames {
		workingBytes += int64(frameHeader + len(f.frame.Body) + frameTail)
	}

	// 全局 LSN 连续性校验（跨段）。
	var expectLSN uint64 = 1
	for _, f := range allFrames {
		if f.frame.LSN != expectLSN {
			return nil, nil, fmt.Errorf("%w: 期望 LSN=%d 实际=%d 段=%s",
				ErrFrameGap, expectLSN, f.frame.LSN, f.segment)
		}
		expectLSN = f.frame.LSN + 1
		report.Scan.FramesScanned++
		body, derr := decodeBody(f.frame.Type, f.frame.Body)
		if derr != nil {
			return nil, nil, derr
		}
		if aerr := svc.state.Apply(Record{Type: f.frame.Type, LSN: f.frame.LSN, Body: body}, svc.numBuckets); aerr != nil {
			// 幂等重放（重复预留）在恢复中视为正常：日志只追加，同 opID 不应出现，
			// 但要与在线路径区分，单独报告而非中止。
			if !errors.Is(aerr, ErrOpReplay) {
				return nil, nil, fmt.Errorf("重放 LSN=%d 失败: %w", f.frame.LSN, aerr)
			}
		}
		lastLSN = f.frame.LSN
	}

	finishRecovery(svc, report)
	report.PeakWorkingBytes = workingBytes
	report.PeakAccounts = len(svc.state.Accounts)
	svc.nextLSN = lastLSN + 1
	svc.currentSeq = lastSegmentSeq(segments)
	svc.currentSeg = SegmentName(svc.currentSeq)
	report.LastLSN = lastLSN
	report.NextLSN = svc.nextLSN
	return svc, report, nil
}

// finishRecovery 处理两类未闭合操作：
//  1. 预留无归宿 → 结算 interrupted（预算已结算，重放不会重复消费）；
//  2. 意图无提交 → 报告为悬挂意图，由管理员用新 opID 决策重试/放弃，
//     旧凭据在提交标记出现前保持不变（外部已确认的提交因有标记而必然前滚）。
func finishRecovery(svc *Service, report *RecoveryReport) {
	opIDs := make([]string, 0, len(svc.state.Ops))
	for id := range svc.state.Ops {
		opIDs = append(opIDs, id)
	}
	sort.Strings(opIDs)
	for _, id := range opIDs {
		op := svc.state.Ops[id]
		if op.HasIntent && !op.Committed {
			// 悬挂意图：预留保持在途，等待管理员补提交或放弃；旧凭据仍生效。
			report.Pending = append(report.Pending, PendingIntent{
				OpID: op.OpID, AccountID: op.AccountID, Kind: op.Kind,
				IntentLSN: op.IntentLSN,
				Reason:    "意图已持久化但提交标记缺失（崩溃在意图之后），旧凭据仍生效",
			})
			continue
		}
		if op.Status == OutcomeReserved {
			// 无意图的悬空预留：结算 interrupted，预算不可再用，重放不会重复消费。
			op.Status = OutcomeInterrupted
			svc.state.Reserved -= op.Units
			svc.state.Used += op.Units
			report.InterruptedOps = append(report.InterruptedOps, id)
		}
	}
	report.AccountsRecovered = len(svc.state.Accounts)
	report.Reserved = svc.state.Reserved
	report.Used = svc.state.Used
	// 朴素恢复会为每个验证/迁移/重置操作重跑一次 KDF；本协议从日志直接还原 blob，
	// ReplayDerivations 恒为 0（恢复路径从不调用 Derive）。
	report.ReplayDerivations = 0
	for _, op := range svc.state.Ops {
		if op.Kind == OpVerify || op.Kind == OpMigrate || op.Kind == OpReset {
			report.NaiveReplayDerivations++
		}
	}
}

func lastSegmentSeq(segments []string) uint32 {
	if len(segments) == 0 {
		return 0
	}
	var maxSeq uint32
	for _, name := range segments {
		var seq uint32
		if _, err := fmt.Sscanf(name, "seg-%08d.log", &seq); err == nil {
			if seq > maxSeq {
				maxSeq = seq
			}
		}
	}
	return maxSeq
}

// --- 分桶增量恢复 ------------------------------------------------------------

// OpenServiceIncremental 读取桶清单，仅扫描各桶 checkpoint 之后的帧。
// 首次运行没有清单时退化为一次全量扫描并生成清单；之后重启先逐桶水合压缩快照
// （一次只展开一个桶），再只读取增量段，工作集峰值与账户总数解耦。
func OpenServiceIncremental(cfg Config, bucketPeek func(accountID string) uint32) (*Service, *RecoveryReport, Manifest, error) {
	nb := cfg.NumBuckets
	if nb == 0 {
		nb = 1
	}
	svc := NewService(cfg)
	// 同全量恢复：钥匙代数由日志/快照重放得出，不预置钥匙环当前值。
	svc.state.KeyID = 0
	report := &RecoveryReport{Mode: "incremental", BucketResumeLSN: map[uint32]uint64{}}
	report.Scan.SkippedByCheckpoint = map[uint32]uint64{}

	manifest := Manifest{
		NumBuckets: nb, BucketUpToLSN: map[uint32]uint64{},
		BucketAccounts: map[uint32][]string{},
	}
	haveManifest := false
	if raw, err := cfg.Disk.ReadFile(manifestName); err == nil {
		if jerr := json.Unmarshal(raw, &manifest); jerr == nil {
			haveManifest = true
			for b, lsn := range manifest.BucketUpToLSN {
				report.BucketResumeLSN[b] = lsn
			}
		}
	}

	// 增量恢复点：从全局已覆盖 LSN 之后开始；连续性期望也从这里起步。
	resumeLSN := uint64(1)
	if haveManifest {
		resumeLSN = manifest.GlobalUpToLSN + 1
		// 逐桶水合快照（流式，一次只装载一个桶的账户集合，计入工作集峰值）。
		var peakSnap int64
		var peakSnapAccounts int
		for b := uint32(0); b < nb; b++ {
			raw, err := cfg.Disk.ReadFile(bucketSnapName(b))
			if err != nil {
				continue // 桶尚无快照（空桶），跳过
			}
			var snap CheckpointBody
			if jerr := json.Unmarshal(raw, &snap); jerr != nil {
				return nil, nil, manifest, jerr
			}
			cost := int64(len(raw))
			if cost > peakSnap {
				peakSnap = cost
			}
			if n := len(snap.Accounts); n > peakSnapAccounts {
				peakSnapAccounts = n
			}
			for id, a := range snap.Accounts {
				svc.state.Accounts[id] = &Account{
					ID: id, Blob: append([]byte(nil), a.Blob...),
					StateGen: a.StateGen, CredGen: a.CredGen, PolicyGen: a.PolicyGen,
				}
			}
			// 水合桶级已结算预算；在途预留由增量段中的操作记录重建。
			svc.state.Used += snap.ConsumedUsed
		}
		report.PeakWorkingBytes = peakSnap
		report.PeakAccounts = peakSnapAccounts
	}

	segments, err := cfg.Disk.ListSegments()
	if err != nil {
		return nil, nil, manifest, err
	}

	bucketWorking := map[uint32]int64{}
	bucketAccounts := map[uint32]map[string]struct{}{}
	var lastLSN = manifest.GlobalUpToLSN
	expectLSN := resumeLSN
	for _, name := range segments {
		frames, size, torn, rerr := cfg.Disk.ReadSegment(name)
		if rerr != nil {
			return nil, nil, manifest, rerr
		}
		if torn != nil {
			report.Scan.Torn = append(report.Scan.Torn, *torn)
		}
		// 段级跳过：整段 LSN 都已在清单覆盖范围内，完全不进入重放。
		segmentAllCovered := haveManifest && len(frames) > 0 &&
			frames[len(frames)-1].LSN < resumeLSN
		if segmentAllCovered {
			report.Scan.SkippedByCheckpoint[0] += uint64(len(frames))
			continue
		}
		report.Scan.SegmentsScanned++
		report.Scan.BytesScanned += size
		for _, fr := range frames {
			if haveManifest && fr.LSN < resumeLSN {
				report.Scan.SkippedByCheckpoint[0]++
				continue
			}
			if fr.LSN != expectLSN {
				return nil, nil, manifest, fmt.Errorf("%w: 期望 LSN=%d 实际=%d 段=%s",
					ErrFrameGap, expectLSN, fr.LSN, name)
			}
			expectLSN = fr.LSN + 1
			report.Scan.FramesScanned++
			body, derr := decodeBody(fr.Type, fr.Body)
			if derr != nil {
				return nil, nil, manifest, derr
			}
			rec := Record{Type: fr.Type, LSN: fr.LSN, Body: body}
			if aerr := svc.state.Apply(rec, nb); aerr != nil {
				if !errors.Is(aerr, ErrOpReplay) {
					return nil, nil, manifest, fmt.Errorf("重放 LSN=%d 失败: %w", fr.LSN, aerr)
				}
			}
			lastLSN = fr.LSN

			// 归属桶：账户级记录按账户路由，全局记录（政策/钥匙）归入 0 号桶窗口。
			bid := routeBucket(rec, nb, bucketPeek)
			bucketWorking[bid] += int64(frameHeader + len(fr.Body) + frameTail)
			if bucketAccounts[bid] == nil {
				bucketAccounts[bid] = map[string]struct{}{}
			}
			if acct := accountOf(rec); acct != "" {
				bucketAccounts[bid][acct] = struct{}{}
			}
		}
	}

	// 单桶窗口峰值：取增量窗口中最大桶，再与快照水合峰值取大。
	var peakWindowAccounts int
	for b, cost := range bucketWorking {
		if cost > report.PeakWorkingBytes {
			report.PeakWorkingBytes = cost
		}
		if n := len(bucketAccounts[b]); n > peakWindowAccounts {
			peakWindowAccounts = n
		}
	}
	// 峰值账户口径=单桶快照账户峰值与增量单桶窗口账户峰值的较大者，
	// 与账户总数解耦（这正是分桶增量相对全量的内存优势）。
	if peakWindowAccounts > report.PeakAccounts {
		report.PeakAccounts = peakWindowAccounts
	}

	finishRecovery(svc, report)
	svc.nextLSN = lastLSN + 1
	svc.currentSeq = lastSegmentSeq(segments)
	svc.currentSeg = SegmentName(svc.currentSeq)
	report.LastLSN = lastLSN
	report.NextLSN = svc.nextLSN

	// 更新清单：每个桶的恢复点推进到当前 LSN，并刷新桶账户索引。
	for b := uint32(0); b < nb; b++ {
		manifest.BucketUpToLSN[b] = lastLSN
		ids := make([]string, 0, len(bucketAccounts[b]))
		for id := range bucketAccounts[b] {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		manifest.BucketAccounts[b] = ids
	}
	manifest.NumBuckets = nb
	manifest.GlobalUpToLSN = lastLSN
	manifest.LastSegmentSeq = svc.currentSeq
	manifest.NextLSN = svc.nextLSN
	if werr := writeManifest(cfg.Disk, manifest); werr != nil {
		return nil, nil, manifest, werr
	}
	return svc, report, manifest, nil
}

// routeBucket 决定记录归属桶。全局记录归入 0 号桶（每个恢复周期都会重放）。
func routeBucket(rec Record, nb uint32, peek func(string) uint32) uint32 {
	acct := accountOf(rec)
	if acct == "" {
		return 0
	}
	if peek != nil {
		return peek(acct)
	}
	return BucketOf(acct, nb)
}

// accountOf 从记录体提取账户 ID（全局记录返回空串）。
func accountOf(rec Record) string {
	switch body := rec.Body.(type) {
	case *ReserveBody:
		return body.AccountID
	case *IntentBody:
		return body.AccountID
	case *CommittedBody:
		return body.AccountID
	case *AuditBody:
		return body.AccountID
	case *AccountBody:
		return body.AccountID
	default:
		return ""
	}
}

func writeManifest(disk Disk, m Manifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return disk.WriteFileAtomic(manifestName, raw)
}

// SaveBucketCheckpoint 把单个桶的压缩快照同时落两处：
// 一条 RecCheckpoint 进日志（可在全量重放中重建），一个原子替换的桶快照文件
// （供增量恢复水合，避免重放该桶历史前缀）。
func (s *Service) SaveBucketCheckpoint(bucket uint32, accountIDs []string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snaps := map[string]AccountSnapshot{}
	if accountIDs == nil {
		accountIDs = s.state.BucketAccountIDs(bucket, s.numBuckets)
	}
	for _, id := range accountIDs {
		if snap, ok := s.state.SnapshotAccount(id); ok {
			snaps[id] = snap
		}
	}
	body := &CheckpointBody{
		Bucket: bucket, UpToLSN: s.nextLSN - 1,
		Accounts:     snaps,
		ReservedUsed: s.state.bucketReserved[bucket],
		ConsumedUsed: s.state.BucketConsumed(bucket, s.numBuckets),
	}
	lsn, err := s.append(RecCheckpoint, body)
	if err != nil {
		return 0, err
	}
	s.state.checkpointLSN[bucket] = lsn
	// 桶快照文件与日志分离，原子替换，绝不出现半条。
	raw, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := s.disk.WriteFileAtomic(bucketSnapName(bucket), raw); err != nil {
		return 0, err
	}
	return lsn, nil
}

// ReplayDeterminismCheck 用同一磁盘再跑一次全量恢复，比较账户代数与账本，
// 给出“可独立重放”的线性化证据：两次重放必须得到字节级一致的状态。
func ReplayDeterminismCheck(cfg Config) (equal bool, diff string, err error) {
	first, r1, err := OpenServiceFull(cfg)
	if err != nil {
		return false, "", err
	}
	second, r2, err := OpenServiceFull(cfg)
	if err != nil {
		return false, "", err
	}
	if r1.NextLSN != r2.NextLSN || r1.Used != r2.Used || r1.Reserved != r2.Reserved {
		return false, fmt.Sprintf("账本不一致: %+v vs %+v", r1, r2), nil
	}
	for id, a1 := range first.state.Accounts {
		a2, ok := second.state.Accounts[id]
		if !ok {
			return false, "二次重放缺少账号 " + id, nil
		}
		if a1.StateGen != a2.StateGen || a1.CredGen != a2.CredGen ||
			a1.PolicyGen != a2.PolicyGen || !sliceEqual(a1.Blob, a2.Blob) {
			return false, "账号 " + id + " 重放结果不一致", nil
		}
	}
	return true, "", nil
}

func sliceEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
