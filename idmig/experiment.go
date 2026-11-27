package idmig

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"strings"
)

// ScaleResult 是规模实验的对照结果：全量恢复 vs 分桶增量恢复。
type ScaleResult struct {
	Accounts    int
	Buckets     uint32
	Segments    int
	TotalFrames int

	FullSegments      int
	FullFrames        int
	FullBytes         int64
	FullPeakWorkBytes int64
	FullPeakAccounts  int
	FullHeapAlloc     uint64
	FullReplayDerives int
	FullNaiveDerives  int

	IncrSegments      int
	IncrFrames        int
	IncrSkippedFrames int
	IncrBytes         int64
	IncrPeakWorkBytes int64
	IncrPeakAccounts  int
	IncrHeapAlloc     uint64
	IncrReplayDerives int
	IncrNaiveDerives  int
}

// ScaleParams 控制规模实验的合成负载。
type ScaleParams struct {
	Accounts     int
	Buckets      uint32
	SegmentBytes int64
	V2Iterations uint32
	// TailAccounts 是建立清单后再追加的账户数，用于制造“增量尾巴”。
	TailAccounts int
}

// RunScaleExperiment 在注入的磁盘与钥匙环上生成负载并对照两种恢复。
// 整个过程不依赖外部环境：账户、口令、段大小全部合成。
func RunScaleExperiment(disk *MemDisk, kr *Keyring, p ScaleParams) (ScaleResult, error) {
	if p.V2Iterations == 0 {
		p.V2Iterations = 128
	}
	if p.SegmentBytes <= 0 {
		p.SegmentBytes = 2048 // 刻意压小，制造多段日志
	}
	budget := uint64(p.Accounts*100000 + 1_000_000)
	cfg := Config{
		Disk: disk, Keyring: kr, Clock: FixedClock{},
		BudgetTotal: budget, Policy: Policy{PolicyGen: 1, MaxIter: MaxIterations},
		NumBuckets: p.Buckets, SegmentBytes: p.SegmentBytes,
	}

	// ---- 阶段 1：写入主体负载（建档 + 验证 + 惰性迁移，少量重置） ----
	svc := NewService(cfg)
	base := p.Accounts - p.TailAccounts
	if base < 0 {
		base = p.Accounts
	}
	for i := 0; i < base; i++ {
		id := fmt.Sprintf("acct-%06d", i)
		pw := fmt.Sprintf("pw-%06d", i)
		legacy := EncodeLegacy(sha256SumString(pw))
		if err := svc.CreateAccount(id, legacy, 1); err != nil {
			return ScaleResult{}, err
		}
		if _, err := svc.Verify("v-"+id, id, []byte(pw)); err != nil {
			return ScaleResult{}, err
		}
		salt := []byte(fmt.Sprintf("salt-%06d", i))
		newKey := PBKDF2HMACSHA256([]byte(pw), salt, int(p.V2Iterations), 32)
		if _, err := svc.LazyMigrate("v-"+id, id, EncodeV2(p.V2Iterations, salt, newKey)); err != nil {
			return ScaleResult{}, err
		}
		if i%50 == 0 { // 少量并行风格重置（不同 opID 交错）
			resetBlob := EncodeV2(p.V2Iterations, salt, newKey)
			if _, err := svc.Reset("r-"+id, id, resetBlob); err != nil {
				return ScaleResult{}, err
			}
		}
	}

	// ---- 第一次增量恢复（无清单）：在同一本日志上建立分桶清单 ----
	if _, _, _, e1 := OpenServiceIncremental(cfg, nil); e1 != nil {
		return ScaleResult{}, e1
	}
	// 为每个桶落一个 checkpoint，证明桶级压缩点可用。
	for b := uint32(0); b < p.Buckets; b++ {
		if _, err := svc.SaveBucketCheckpoint(b, nil); err != nil {
			return ScaleResult{}, err
		}
	}

	// ---- 阶段 2：追加增量尾巴 ----
	for i := base; i < p.Accounts; i++ {
		id := fmt.Sprintf("acct-%06d", i)
		pw := fmt.Sprintf("pw-%06d", i)
		legacy := EncodeLegacy(sha256SumString(pw))
		if err := svc.CreateAccount(id, legacy, 1); err != nil {
			return ScaleResult{}, err
		}
		if _, err := svc.Verify("v-"+id, id, []byte(pw)); err != nil {
			return ScaleResult{}, err
		}
		salt := []byte(fmt.Sprintf("salt-%06d", i))
		newKey := PBKDF2HMACSHA256([]byte(pw), salt, int(p.V2Iterations), 32)
		if _, err := svc.LazyMigrate("v-"+id, id, EncodeV2(p.V2Iterations, salt, newKey)); err != nil {
			return ScaleResult{}, err
		}
	}

	// ---- 对照恢复：同一本日志的两个独立快照 ----
	finalDisk := disk.Snapshot()
	segs, _ := finalDisk.ListSegments()

	fullCfg := cfg
	fullCfg.Disk = finalDisk.Snapshot()
	runtime.GC()
	var ms0 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	var fullRep *RecoveryReport
	_, fullRep, ferr := OpenServiceFull(fullCfg)
	var ms1 runtime.MemStats
	runtime.ReadMemStats(&ms1)
	if ferr != nil {
		return ScaleResult{}, ferr
	}

	incrCfg := cfg
	incrCfg.Disk = finalDisk.Snapshot()
	runtime.GC()
	var ms2 runtime.MemStats
	runtime.ReadMemStats(&ms2)
	var incrRep *RecoveryReport
	_, incrRep, _, ierr := OpenServiceIncremental(incrCfg, nil)
	var ms3 runtime.MemStats
	runtime.ReadMemStats(&ms3)
	if ierr != nil {
		return ScaleResult{}, ierr
	}

	res := ScaleResult{
		Accounts: p.Accounts, Buckets: p.Buckets, Segments: len(segs),
		TotalFrames: fullRep.Scan.FramesScanned + sumSkipped(fullRep),

		FullSegments:      fullRep.Scan.SegmentsScanned,
		FullFrames:        fullRep.Scan.FramesScanned,
		FullBytes:         fullRep.Scan.BytesScanned,
		FullPeakWorkBytes: fullRep.PeakWorkingBytes,
		FullPeakAccounts:  fullRep.PeakAccounts,
		FullHeapAlloc:     ms1.HeapAlloc - ms0.HeapAlloc,
		FullReplayDerives: fullRep.ReplayDerivations,
		FullNaiveDerives:  fullRep.NaiveReplayDerivations,

		IncrSegments:      incrRep.Scan.SegmentsScanned,
		IncrFrames:        incrRep.Scan.FramesScanned,
		IncrBytes:         incrRep.Scan.BytesScanned,
		IncrPeakWorkBytes: incrRep.PeakWorkingBytes,
		IncrPeakAccounts:  incrRep.PeakAccounts,
		IncrHeapAlloc:     ms3.HeapAlloc - ms2.HeapAlloc,
		IncrReplayDerives: incrRep.ReplayDerivations,
		IncrNaiveDerives:  incrRep.NaiveReplayDerivations,
	}
	// 增量跳过数直接取扫描器统计（整段跳过 + 帧级跳过）。
	res.IncrSkippedFrames = sumMap(incrRep.Scan.SkippedByCheckpoint)
	return res, nil
}

// sha256SumString 是合成负载用的便捷摘要。
func sha256SumString(s string) [32]byte {
	h := sha256.New()
	h.Write([]byte(s))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func sumSkipped(r *RecoveryReport) int { return sumMap(r.Scan.SkippedByCheckpoint) }

func sumMap(m map[uint32]uint64) int {
	n := 0
	for _, v := range m {
		n += int(v)
	}
	return n
}

// Render 输出中文对照表。
func (r ScaleResult) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "规模实验：账户=%d 分桶=%d 日志段=%d 总帧=%d\n",
		r.Accounts, r.Buckets, r.Segments, r.TotalFrames)
	b.WriteString(strings.Repeat("-", 78) + "\n")
	fmt.Fprintf(&b, "%-22s | %-24s | %-24s\n", "指标", "全量恢复", "分桶增量恢复")
	b.WriteString(strings.Repeat("-", 78) + "\n")
	row := func(name string, full, incr string) {
		fmt.Fprintf(&b, "%-22s | %-24s | %-24s\n", name, full, incr)
	}
	row("实际扫描段数", fmt.Sprint(r.FullSegments), fmt.Sprint(r.IncrSegments))
	row("实际扫描帧数", fmt.Sprint(r.FullFrames),
		fmt.Sprintf("%d（跳过 %d）", r.IncrFrames, r.IncrSkippedFrames))
	row("扫描字节", fmt.Sprint(r.FullBytes), fmt.Sprint(r.IncrBytes))
	row("工作集内存峰值(B)", fmt.Sprint(r.FullPeakWorkBytes), fmt.Sprint(r.IncrPeakWorkBytes))
	row("峰值窗口账户数", fmt.Sprint(r.FullPeakAccounts), fmt.Sprint(r.IncrPeakAccounts))
	row("运行时堆增量(B)", fmt.Sprint(r.FullHeapAlloc), fmt.Sprint(r.IncrHeapAlloc))
	row("实际重复派生数", fmt.Sprint(r.FullReplayDerives), fmt.Sprint(r.IncrReplayDerives))
	row("朴素重放派生数(对照)", fmt.Sprint(r.FullNaiveDerives), fmt.Sprint(r.IncrNaiveDerives))
	b.WriteString(strings.Repeat("-", 78) + "\n")
	return b.String()
}
