package idmig

import (
	"fmt"
	"sync"
	"time"
)

// 崩溃点标签：每个标签对应一个持久化边界，合成夹具可在该点注入崩溃。
const (
	CrashAfterReserve  = "C" // 预留已落盘、归宿未写
	CrashAfterOutcome  = "V" // 验证归宿已落盘、意图未写
	CrashAfterResetInt = "R" // 重置意图已落盘、提交标记未写
	CrashAfterMigInt   = "M" // 迁移意图已落盘、提交标记未写
	CrashAfterPolicy   = "P" // 政策记录落盘后
	CrashAfterKey      = "K" // 钥匙换代记录落盘后
)

// Clock 是可注入的合成时钟。
type Clock interface {
	Now() time.Time
}

// FixedClock 返回固定时间，便于离线重放得到确定结果。
type FixedClock struct{ T time.Time }

func (c FixedClock) Now() time.Time { return c.T }

// StepClock 每次 Now 前进一固定步长，用于生成可预测的事件时序。
type StepClock struct {
	mu   sync.Mutex
	T    time.Time
	Step time.Duration
}

func (c *StepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.T
	c.T = c.T.Add(c.Step)
	return t
}

// CrashController 管理崩溃点注入：命中标签即返回 ErrInjectedCrash，
// 模拟进程在该持久化边界之后立即死亡（数据已 fsync，后续记录未写）。
type CrashController struct {
	mu    sync.Mutex
	armed map[string]bool
	hits  []string
}

// NewCrashController 创建空崩溃控制器。
func NewCrashController() *CrashController {
	return &CrashController{armed: map[string]bool{}}
}

// Arm 在指定崩溃点布防。
func (c *CrashController) Arm(point string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armed[point] = true
}

// Disarm 解除布防（重启后调用，模拟新进程不带旧崩溃点）。
func (c *CrashController) DisarmAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armed = map[string]bool{}
	c.hits = nil
}

func (c *CrashController) check(point string) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.armed[point] {
		delete(c.armed, point)
		c.hits = append(c.hits, point)
		return fmt.Errorf("%w@%s", ErrInjectedCrash, point)
	}
	return nil
}

// Hits 返回本次进程生命周期内命中的崩溃点。
func (c *CrashController) Hits() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.hits...)
}

// VerifyResult 是一次验证的对外结果，可被旧线程晚返回时安全重放。
type VerifyResult struct {
	OpID      string
	OK        bool
	Replay    bool
	WorkUnits uint64
	Migrated  bool
	LSN       uint64
}

// Service 是在线身份库服务。所有可变状态都来自日志重放，写操作先持久化再改内存。
type Service struct {
	mu sync.Mutex

	disk    Disk
	keyring *Keyring
	state   *State
	clock   Clock
	crashes *CrashController

	numBuckets   uint32
	segmentBytes int64
	currentSeg   string
	currentSeq   uint32
	segBytes     int64
	nextLSN      uint64

	// 统计：派生次数与“重复派生”（对已预留 opID 再次派生）计数。
	derivations      int
	duplicateDerives int
}

// Config 是服务的合成注入配置。
type Config struct {
	Disk         Disk
	Keyring      *Keyring
	Clock        Clock
	Crashes      *CrashController
	BudgetTotal  uint64
	Policy       Policy
	NumBuckets   uint32
	SegmentBytes int64 // 段滚动阈值（字节）
}

// NewService 构造服务（空日志起步；恢复场景用 OpenService）。
func NewService(cfg Config) *Service {
	nb := cfg.NumBuckets
	if nb == 0 {
		nb = 1
	}
	seg := cfg.SegmentBytes
	if seg <= 0 {
		seg = 1 << 20
	}
	svc := &Service{
		disk: cfg.Disk, keyring: cfg.Keyring, clock: cfg.Clock,
		crashes: cfg.Crashes, numBuckets: nb, segmentBytes: seg,
		state:      NewState(cfg.BudgetTotal, cfg.Policy),
		currentSeq: 0, nextLSN: 1,
	}
	svc.currentSeg = SegmentName(0)
	svc.state.KeyID = cfg.Keyring.CurrentID()
	return svc
}

// State 返回内部状态的只读访问句柄（测试与恢复使用）。
func (s *Service) State() *State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// DerivationStats 返回派生统计。
func (s *Service) DerivationStats() (total, duplicate int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.derivations, s.duplicateDerives
}

// append 是唯一的持久化路径：前置校验 → 分配 LSN → 编码帧 → 按阈值滚动段 →
// 落盘 → 应用内存。前置校验失败时不写任何字节，保证日志里只有合法记录，
// 因而崩溃恢复重放同一条路径不会中止。
func (s *Service) append(typ byte, body any) (uint64, error) {
	if err := s.precheck(typ, body); err != nil {
		return 0, err
	}
	lsn := s.nextLSN
	rec := Record{Type: typ, LSN: lsn, Body: body}
	raw, err := encodeBody(rec)
	if err != nil {
		return 0, err
	}
	frame, err := s.keyring.EncodeFrame(lsn, typ, raw)
	if err != nil {
		return 0, err
	}
	if s.segBytes > 0 && s.segBytes >= s.segmentBytes {
		s.currentSeq++
		s.currentSeg = SegmentName(s.currentSeq)
		s.segBytes = 0
	}
	if err := s.disk.AppendFrame(s.currentSeg, frame); err != nil {
		return 0, err
	}
	s.segBytes += int64(len(frame))
	s.nextLSN++
	// 持久化成功后才推进内存状态，崩溃时内存随进程消失，由恢复重放重建。
	if err := s.state.Apply(rec, s.numBuckets); err != nil {
		return 0, fmt.Errorf("idmig: 持久化记录应用失败（日志与状态分歧）: %w", err)
	}
	return lsn, nil
}

// precheck 在落盘前完成所有可能拒绝该记录的业务校验。
func (s *Service) precheck(typ byte, body any) error {
	switch b := body.(type) {
	case *ReserveBody:
		return s.state.CanReserve(b.OpID, b.Units)
	case *OutcomeBody:
		op, ok := s.state.Ops[b.OpID]
		if !ok {
			return fmt.Errorf("%w: op=%s", ErrUnknownOp, b.OpID)
		}
		if op.Status != OutcomeReserved {
			return fmt.Errorf("%w: op=%s status=%s", ErrOpClosed, b.OpID, op.Status)
		}
		return nil
	case *IntentBody:
		op, ok := s.state.Ops[b.OpID]
		if !ok {
			return fmt.Errorf("%w: op=%s", ErrUnknownOp, b.OpID)
		}
		if op.HasIntent {
			return fmt.Errorf("idmig: 操作 %s 已有意图", b.OpID)
		}
		return s.state.CheckCommitCAS(b.AccountID, b.StateGen, b.CredGen, b.PolicyGen)
	case *CommittedBody:
		op, ok := s.state.Ops[b.OpID]
		if !ok {
			return fmt.Errorf("%w: op=%s", ErrUnknownOp, b.OpID)
		}
		if !op.HasIntent {
			return fmt.Errorf("%w: op=%s", ErrIntentNotFound, b.OpID)
		}
		if op.Committed {
			return fmt.Errorf("%w: op=%s", ErrIntentCommitted, b.OpID)
		}
		return s.state.CheckCommitCAS(b.AccountID, op.Intent.StateGen, op.Intent.CredGen, op.Intent.PolicyGen)
	case *PolicyBody:
		return s.state.CheckPolicyAdvance(b.PolicyGen)
	case *KeyRotateBody:
		if b.KeyID <= s.state.KeyID {
			return fmt.Errorf("idmig: 钥匙代数必须递增: %d <= %d", b.KeyID, s.state.KeyID)
		}
		return nil
	case *AccountBody:
		if _, exists := s.state.Accounts[b.AccountID]; exists {
			return fmt.Errorf("idmig: 账号 %s 重复建档", b.AccountID)
		}
		return nil
	default:
		return nil // 审计、检查点等不做拒绝性校验
	}
}

// reserve 执行“准入 → 预算预留 → 落盘”的统一前置阶段。
// 准入在预留之前：未知编码/工作量超限/无效长度直接拒绝，不消费预算。
func (s *Service) reserve(opID, accountID, kind string, workUnits uint64) (uint64, error) {
	if existing, ok := s.state.Ops[opID]; ok {
		// 幂等重放：不二次预留、不二次派生。
		return existing.CommittedLSN, fmt.Errorf("%w: op=%s", ErrOpReplay, opID)
	}
	body := &ReserveBody{OpID: opID, AccountID: accountID, Kind: kind, Units: workUnits}
	lsn, err := s.append(RecReserve, body)
	if err != nil {
		return 0, err
	}
	return lsn, nil
}

// settle 写归宿记录。崩溃在预留之后、归宿之前时，恢复阶段把预留结算为 interrupted。
func (s *Service) settle(opID, status string, units uint64, crashPoint string) error {
	if _, err := s.append(RecOutcome, &OutcomeBody{OpID: opID, Status: status, Units: units}); err != nil {
		return err
	}
	if crashPoint != "" {
		return s.crashes.check(crashPoint)
	}
	return nil
}

// audit 写一条脱敏审计事件（可与迁移/重置记录落在不同段）。
func (s *Service) audit(event, accountID, opID string, detail map[string]string) error {
	clean, err := SanitizeAudit(AuditBody{
		Event: event, AccountID: accountID, OpID: opID, Detail: detail,
	})
	if err != nil {
		return err
	}
	_, err = s.append(RecAudit, &clean)
	return err
}

// CreateAccount 注入一个合成账号（账户本身也走日志，保证恢复可重建）。
func (s *Service) CreateAccount(id string, blob []byte, policyGen uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Accounts[id]; exists {
		return fmt.Errorf("idmig: 账号 %s 已存在", id)
	}
	if _, err := AdmitBlob(blob, s.state.Policy.MaxIter); err != nil {
		return err
	}
	_, err := s.append(RecAccount, &AccountBody{AccountID: id, Blob: blob, PolicyGen: policyGen})
	return err
}

// Verify 执行一次口令验证。线性化点是预留记录的 LSN；重放同一 opID 不重复派生。
func (s *Service) Verify(opID, accountID string, secret []byte) (VerifyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 幂等快路径：旧线程晚返回携带同一 opID 时，直接回放已记录结论。
	if prev, ok := s.state.Ops[opID]; ok {
		return VerifyResult{
			OpID: opID, Replay: true, WorkUnits: prev.Units,
			OK: prev.Status == OutcomeConsumed, LSN: prev.CommittedLSN,
		}, nil
	}
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return VerifyResult{}, fmt.Errorf("%w: account=%s", ErrAccountNotFound, accountID)
	}
	// 1) 准入闸门（在预算预留之前）。
	units, err := AdmitSecret(secret, acc.Blob, s.state.Policy.MaxIter)
	if err != nil {
		_ = s.audit("verify.rejected", accountID, opID, map[string]string{"reason": "admission"})
		return VerifyResult{}, err
	}
	// 2) 账本预留（持久化边界，崩溃点 C）。
	if _, err := s.reserve(opID, accountID, OpVerify, units); err != nil {
		return VerifyResult{}, err
	}
	if err := s.crashes.check(CrashAfterReserve); err != nil {
		return VerifyResult{}, err
	}
	// 3) 派生（仅在预留成功后发生）。
	derived, err := Derive(secret, acc.Blob)
	if err != nil {
		_ = s.settle(opID, OutcomeReleased, units, "")
		return VerifyResult{}, err
	}
	s.derivations++
	ok = ConstantTimeEqual(derived, storedKey(acc.Blob))
	if !ok {
		// 验证失败：释放预算，外部没有任何凭据变更。
		if serr := s.settle(opID, OutcomeReleased, units, CrashAfterOutcome); serr != nil {
			return VerifyResult{}, serr
		}
		_ = s.audit("verify.failed", accountID, opID, nil)
		return VerifyResult{OpID: opID, OK: false, WorkUnits: units}, nil
	}
	// 4) 成功：消费预算。
	if err := s.settle(opID, OutcomeConsumed, units, CrashAfterOutcome); err != nil {
		return VerifyResult{}, err
	}
	res := VerifyResult{OpID: opID, OK: true, WorkUnits: units}
	_ = s.audit("verify.ok", accountID, opID, map[string]string{"units": fmt.Sprint(units)})
	return res, nil
}

// storedKey 取出 blob 中用于比对的密钥部分（旧版即摘要，新版即派生密钥）。
func storedKey(blob []byte) []byte {
	switch blob[0] {
	case TagLegacySHA256:
		return blob[1:]
	case TagV2PBKDF2:
		parsed, err := DecodeV2(blob, MaxIterations)
		if err != nil {
			return nil
		}
		return parsed.Key
	default:
		return nil
	}
}

// LazyMigrate 在一次成功验证之后惰性迁移旧摘要。三代数 CAS 同时在意图与提交点校验。
// 返回提交 LSN；若期间发生重置/政策换代，返回对应 CAS 错误且旧凭据保持不变。
func (s *Service) LazyMigrate(opID, accountID string, newBlob []byte) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return 0, fmt.Errorf("%w: account=%s", ErrAccountNotFound, accountID)
	}
	if acc.Blob[0] != TagLegacySHA256 {
		return 0, nil // 已是新版，无需迁移（幂等无操作）
	}
	// 新 blob 必须通过准入，未知编码/工作量超限/无效长度禁止写入账户。
	if _, err := AdmitBlob(newBlob, s.state.Policy.MaxIter); err != nil {
		return 0, err
	}

	// 迁移复用验证 opID 的预留语义，但以独立迁移 op 落盘意图。
	migOpID := opID + "#mig"
	intent := &IntentBody{
		OpID: migOpID, AccountID: accountID, Kind: OpMigrate, NewBlob: newBlob,
		StateGen: acc.StateGen, CredGen: acc.CredGen, PolicyGen: acc.PolicyGen,
	}
	// 迁移意图需要自己的账本预留（派生新密钥的工作量在调用方已完成，这里计 1 个提交单位）。
	if _, err := s.reserve(migOpID, accountID, OpMigrate, 1); err != nil {
		return 0, err
	}
	intentLSN, err := s.append(RecIntent, intent)
	if err != nil {
		return 0, err
	}
	if err := s.crashes.check(CrashAfterMigInt); err != nil {
		return intentLSN, err
	}
	commitLSN, err := s.append(RecCommitted, &CommittedBody{
		OpID: migOpID, AccountID: accountID, IntentLSN: intentLSN,
	})
	if err != nil {
		return intentLSN, err
	}
	if err := s.settle(migOpID, OutcomeConsumed, 1, ""); err != nil {
		return commitLSN, err
	}
	_ = s.audit("migrate.committed", accountID, migOpID, map[string]string{
		"state_gen": fmt.Sprint(acc.StateGen + 1),
	})
	return commitLSN, nil
}

// Reset 执行管理员确认的口令重置。重置同样走意图+提交两段，崩溃在 R 点时
// 恢复可凭已落盘意图前滚，外部已确认的重置不会回滚到旧凭据。
func (s *Service) Reset(opID, accountID string, newBlob []byte) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return 0, fmt.Errorf("%w: account=%s", ErrAccountNotFound, accountID)
	}
	// 新凭据必须是受支持编码且通过准入。
	if _, err := AdmitBlob(newBlob, s.state.Policy.MaxIter); err != nil {
		return 0, err
	}
	intent := &IntentBody{
		OpID: opID, AccountID: accountID, Kind: OpReset, NewBlob: newBlob,
		StateGen: acc.StateGen, CredGen: acc.CredGen, PolicyGen: acc.PolicyGen,
	}
	if _, err := s.reserve(opID, accountID, OpReset, 1); err != nil {
		return 0, err
	}
	intentLSN, err := s.append(RecIntent, intent)
	if err != nil {
		return 0, err
	}
	if err := s.crashes.check(CrashAfterResetInt); err != nil {
		return intentLSN, err
	}
	commitLSN, err := s.append(RecCommitted, &CommittedBody{
		OpID: opID, AccountID: accountID, IntentLSN: intentLSN,
	})
	if err != nil {
		return intentLSN, err
	}
	if err := s.settle(opID, OutcomeConsumed, 1, ""); err != nil {
		return commitLSN, err
	}
	_ = s.audit("reset.committed", accountID, opID, map[string]string{
		"state_gen": fmt.Sprint(acc.StateGen + 1),
	})
	return commitLSN, nil
}

// ApplyPolicy 申请政策换代。回滚（代数不增）被拒绝并审计。
func (s *Service) ApplyPolicy(gen uint32, maxIter uint32, note string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen <= s.state.Policy.PolicyGen {
		_ = s.audit("policy.rollback-rejected", "", "", map[string]string{
			"requested_gen": fmt.Sprint(gen), "current_gen": fmt.Sprint(s.state.Policy.PolicyGen),
		})
		return 0, fmt.Errorf("%w: 申请=%d 当前=%d", ErrPolicyRollback, gen, s.state.Policy.PolicyGen)
	}
	lsn, err := s.append(RecPolicy, &PolicyBody{PolicyGen: gen, MaxIter: maxIter, ChangeNote: note})
	if err != nil {
		return 0, err
	}
	if err := s.crashes.check(CrashAfterPolicy); err != nil {
		return lsn, err
	}
	_ = s.audit("policy.applied", "", "", map[string]string{"policy_gen": fmt.Sprint(gen)})
	return lsn, nil
}

// RotateKey 执行测试钥匙换代：先注入钥匙材料，再把换代记录落盘。
func (s *Service) RotateKey(newID uint32, material []byte) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.keyring.Rotate(newID, material); err != nil {
		return 0, err
	}
	fpNew, err := s.keyring.Fingerprint(newID)
	if err != nil {
		return 0, err
	}
	lsn, err := s.append(RecKeyRotate, &KeyRotateBody{KeyID: newID, KeyFingerprint: fpNew})
	if err != nil {
		return 0, err
	}
	if err := s.crashes.check(CrashAfterKey); err != nil {
		return lsn, err
	}
	return lsn, nil
}

// NextLSN 暴露下一个 LSN（测试与恢复断言使用）。
func (s *Service) NextLSN() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextLSN
}

// AppendCommitForTest 是恢复后对悬挂意图的补提交入口：管理员确认该外部操作仍应
// 生效时，用同一 opID 与原 IntentLSN 写提交标记。提交点 CAS 仍完整执行，
// 若期间代数已前进则拒绝，保证不会把旧凭据覆盖掉新状态。
func (s *Service) AppendCommitForTest(opID, accountID string, intentLSN uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(RecCommitted, &CommittedBody{
		OpID: opID, AccountID: accountID, IntentLSN: intentLSN,
	})
}
