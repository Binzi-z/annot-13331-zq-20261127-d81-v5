package idmig

import (
	"errors"
	"fmt"
	"sort"
)

// 三代数 CAS 与状态机错误。
var (
	ErrOpReplay        = errors.New("idmig: opID 已存在，按幂等重放处理")
	ErrUnknownOp       = errors.New("idmig: 归宿/意图引用了不存在的预留")
	ErrOpClosed        = errors.New("idmig: 预留已有归宿，不能重复结算")
	ErrQuotaExhausted  = errors.New("idmig: 账本预算不足，预留被拒")
	ErrStateGenMoved   = errors.New("idmig: 账户状态代数已前进，提交被拒")
	ErrCredGenMoved    = errors.New("idmig: 凭据代数已前进，提交被拒")
	ErrPolicyGenMoved  = errors.New("idmig: 迁移政策代数已前进，提交被拒")
	ErrIntentNotFound  = errors.New("idmig: 提交标记找不到对应意图")
	ErrIntentCommitted = errors.New("idmig: 意图已提交，禁止重复提交")
	ErrPolicyRollback  = errors.New("idmig: 政策代数只能单调递增，回滚申请被拒")
	ErrAccountNotFound = errors.New("idmig: 账户不存在")
)

// 操作归宿状态。
const (
	OutcomeReserved    = "reserved"    // 已预留，尚未结算
	OutcomeConsumed    = "consumed"    // 已消费（验证成功/迁移/重置完成）
	OutcomeReleased    = "released"    // 已释放（验证失败等，预算退回）
	OutcomeInterrupted = "interrupted" // 崩溃中断，预算结算为不可再用
)

// 操作类别。
const (
	OpVerify  = "verify"
	OpMigrate = "migrate"
	OpReset   = "reset"
)

// Account 是单个演练账号的内存状态。账户只保存 blob 与代数，绝不保存明文口令。
type Account struct {
	ID        string
	Blob      []byte
	StateGen  uint64 // 账户状态代数：每次重置/迁移提交都 +1
	CredGen   uint64 // 凭据代数：每次重置/迁移提交都 +1（与 StateGen 同源递增，语义独立）
	PolicyGen uint32 // 账户当前绑定的迁移政策代数
}

// OpState 是一个预留操作的账本状态。
type OpState struct {
	OpID      string
	AccountID string
	Kind      string
	Units     uint64
	Status    string
	// 意图相关：未提交的迁移/重置意图在此登记，提交标记到达时做 CAS。
	IntentLSN    uint64
	Intent       *IntentBody
	CommittedLSN uint64
	HasIntent    bool
	Committed    bool
}

// Policy 是当前迁移政策。
type Policy struct {
	PolicyGen uint32
	MaxIter   uint32
}

// State 是由日志确定性重放得到的内存状态。Apply 是纯函数式的状态转移，
// 在线服务与崩溃恢复走完全相同的代码路径，保证可独立重放。
type State struct {
	Accounts map[string]*Account
	Ops      map[string]*OpState
	Policy   Policy
	KeyID    uint32
	// 账本：全局限额。reserved 是当前在途预留，used 是累计已消费。
	BudgetTotal uint64
	Reserved    uint64
	Used        uint64
	// 分桶账本：用于增量恢复的桶级汇总。
	bucketReserved map[uint32]uint64
	// 审计事件（不含敏感值），与迁移/重置记录可位于不同日志段。
	Audits []AuditBody
	// 最近一次每个桶的快照上界 LSN。
	checkpointLSN map[uint32]uint64
}

// NewState 创建空状态，注入合成账本限额与初始政策。
func NewState(budgetTotal uint64, initialPolicy Policy) *State {
	return &State{
		Accounts:       map[string]*Account{},
		Ops:            map[string]*OpState{},
		Policy:         initialPolicy,
		BudgetTotal:    budgetTotal,
		bucketReserved: map[uint32]uint64{},
		checkpointLSN:  map[uint32]uint64{},
	}
}

// BucketOf 是确定性分桶函数（FNV 风格，仅用标准库思路手写，避免额外依赖）。
func BucketOf(accountID string, numBuckets uint32) uint32 {
	if numBuckets == 0 {
		return 0
	}
	const off = uint32(2166136261)
	h := off
	for i := 0; i < len(accountID); i++ {
		h ^= uint32(accountID[i])
		h *= 16777619
	}
	return h % numBuckets
}

// CanReserve 是预留的持久化前校验：opID 不得重复、预算必须充足。
// 在线路径必须先通过本校验再写日志，保证非法预留永不进入日志、恢复永不中止。
func (s *State) CanReserve(opID string, units uint64) error {
	if _, exists := s.Ops[opID]; exists {
		return fmt.Errorf("%w: op=%s", ErrOpReplay, opID)
	}
	if s.Reserved+units > s.BudgetTotal {
		return fmt.Errorf("%w: op=%s need=%d", ErrQuotaExhausted, opID, units)
	}
	return nil
}

// CheckCommitCAS 是意图/提交的持久化前代数校验。迁移政策代数与“当前生效政策”
// 比较，而不是账户绑定代数：政策一旦换代，在途意图观察到的旧代数立即失效。
func (s *State) CheckCommitCAS(accountID string, stateGen, credGen uint64, policyGen uint32) error {
	acc, ok := s.Accounts[accountID]
	if !ok {
		return fmt.Errorf("%w: account=%s", ErrAccountNotFound, accountID)
	}
	if acc.StateGen != stateGen {
		return fmt.Errorf("%w: account=%s want=%d got=%d",
			ErrStateGenMoved, accountID, stateGen, acc.StateGen)
	}
	if acc.CredGen != credGen {
		return fmt.Errorf("%w: account=%s want=%d got=%d",
			ErrCredGenMoved, accountID, credGen, acc.CredGen)
	}
	if s.Policy.PolicyGen != policyGen {
		return fmt.Errorf("%w: account=%s 意图=%d 当前生效=%d",
			ErrPolicyGenMoved, accountID, policyGen, s.Policy.PolicyGen)
	}
	return nil
}

// CheckPolicyAdvance 是政策换代的持久化前校验（拒绝回滚）。
func (s *State) CheckPolicyAdvance(gen uint32) error {
	if gen <= s.Policy.PolicyGen {
		return fmt.Errorf("%w: 申请=%d 当前=%d", ErrPolicyRollback, gen, s.Policy.PolicyGen)
	}
	return nil
}

// Apply 把一条解码后的记录作用于状态。返回错误表示日志非法（恢复应中止并报告）。
func (s *State) Apply(rec Record, numBuckets uint32) error {
	switch body := rec.Body.(type) {
	case *ReserveBody:
		return s.applyReserve(body, numBuckets)
	case *OutcomeBody:
		return s.applyOutcome(body)
	case *IntentBody:
		return s.applyIntent(body, rec.LSN)
	case *CommittedBody:
		return s.applyCommitted(body, rec.LSN)
	case *PolicyBody:
		return s.applyPolicy(body)
	case *KeyRotateBody:
		return s.applyKeyRotate(body)
	case *AuditBody:
		s.Audits = append(s.Audits, *body)
		return nil
	case *CheckpointBody:
		return s.applyCheckpoint(body)
	case *AccountBody:
		return s.applyAccount(body)
	default:
		return fmt.Errorf("%w: %T", ErrUnknownRecord, rec.Body)
	}
}

func (s *State) applyReserve(r *ReserveBody, numBuckets uint32) error {
	if _, exists := s.Ops[r.OpID]; exists {
		// 幂等：同一 opID 的重复预留不二次扣减预算。
		return fmt.Errorf("%w: op=%s", ErrOpReplay, r.OpID)
	}
	if s.Reserved+r.Units > s.BudgetTotal {
		return fmt.Errorf("%w: op=%s need=%d", ErrQuotaExhausted, r.OpID, r.Units)
	}
	s.Ops[r.OpID] = &OpState{
		OpID: r.OpID, AccountID: r.AccountID, Kind: r.Kind,
		Units: r.Units, Status: OutcomeReserved,
	}
	s.Reserved += r.Units
	if r.AccountID != "" {
		b := BucketOf(r.AccountID, numBuckets)
		s.bucketReserved[b] += r.Units
	}
	return nil
}

func (s *State) applyOutcome(o *OutcomeBody) error {
	op, ok := s.Ops[o.OpID]
	if !ok {
		return fmt.Errorf("%w: op=%s", ErrUnknownOp, o.OpID)
	}
	if op.Status != OutcomeReserved {
		return fmt.Errorf("%w: op=%s status=%s", ErrOpClosed, o.OpID, op.Status)
	}
	switch o.Status {
	case OutcomeConsumed:
		op.Status = OutcomeConsumed
		s.Reserved -= op.Units
		s.Used += op.Units
	case OutcomeReleased:
		op.Status = OutcomeReleased
		s.Reserved -= op.Units // 预算退回，可被后续操作复用
	case OutcomeInterrupted:
		op.Status = OutcomeInterrupted
		s.Reserved -= op.Units
		s.Used += op.Units // 中断的预留被结算，重放不得重复消费
	default:
		return fmt.Errorf("idmig: 未知归宿状态 %q", o.Status)
	}
	return nil
}

func (s *State) applyIntent(i *IntentBody, lsn uint64) error {
	op, ok := s.Ops[i.OpID]
	if !ok {
		return fmt.Errorf("%w: op=%s", ErrUnknownOp, i.OpID)
	}
	if op.HasIntent {
		return fmt.Errorf("idmig: 操作 %s 已有意图", i.OpID)
	}
	if err := s.checkIntentCAS(i); err != nil {
		return err
	}
	cp := *i
	op.HasIntent = true
	op.IntentLSN = lsn
	op.Intent = &cp
	return nil
}

// checkIntentCAS 在“意图观察点”校验三代数仍然一致；提交时再校验一次。
func (s *State) checkIntentCAS(i *IntentBody) error {
	acc, ok := s.Accounts[i.AccountID]
	if !ok {
		return fmt.Errorf("%w: account=%s", ErrAccountNotFound, i.AccountID)
	}
	if acc.StateGen != i.StateGen {
		return fmt.Errorf("%w: account=%s want=%d got=%d",
			ErrStateGenMoved, i.AccountID, i.StateGen, acc.StateGen)
	}
	if acc.CredGen != i.CredGen {
		return fmt.Errorf("%w: account=%s want=%d got=%d",
			ErrCredGenMoved, i.AccountID, i.CredGen, acc.CredGen)
	}
	if s.Policy.PolicyGen != i.PolicyGen {
		return fmt.Errorf("%w: account=%s 意图=%d 当前生效=%d",
			ErrPolicyGenMoved, i.AccountID, i.PolicyGen, s.Policy.PolicyGen)
	}
	return nil
}

func (s *State) applyCommitted(c *CommittedBody, lsn uint64) error {
	op, ok := s.Ops[c.OpID]
	if !ok {
		return fmt.Errorf("%w: op=%s", ErrUnknownOp, c.OpID)
	}
	if !op.HasIntent {
		return fmt.Errorf("%w: op=%s", ErrIntentNotFound, c.OpID)
	}
	if op.Committed {
		return fmt.Errorf("%w: op=%s", ErrIntentCommitted, c.OpID)
	}
	// 提交点 CAS：账户状态代数、凭据代数、迁移政策代数三者仍相同才可提交。
	if err := s.checkIntentCAS(op.Intent); err != nil {
		return err
	}
	acc := s.Accounts[c.AccountID]
	acc.Blob = append([]byte(nil), op.Intent.NewBlob...)
	acc.StateGen++
	acc.CredGen++
	acc.PolicyGen = s.Policy.PolicyGen // 绑定提交时刻的政策代数
	op.Committed = true
	op.CommittedLSN = lsn
	return nil
}

func (s *State) applyPolicy(p *PolicyBody) error {
	if p.PolicyGen <= s.Policy.PolicyGen {
		// 政策回滚申请被拒：代数只能单调递增。
		return fmt.Errorf("%w: 申请=%d 当前=%d",
			ErrPolicyRollback, p.PolicyGen, s.Policy.PolicyGen)
	}
	s.Policy = Policy{PolicyGen: p.PolicyGen, MaxIter: p.MaxIter}
	// 政策换代后，既有账户仍保留旧 PolicyGen，其在途迁移会在提交 CAS 处被拒。
	return nil
}

func (s *State) applyKeyRotate(k *KeyRotateBody) error {
	if k.KeyID <= s.KeyID {
		return fmt.Errorf("idmig: 钥匙代数必须递增: %d <= %d", k.KeyID, s.KeyID)
	}
	s.KeyID = k.KeyID
	return nil
}

func (s *State) applyAccount(a *AccountBody) error {
	if _, exists := s.Accounts[a.AccountID]; exists {
		return fmt.Errorf("idmig: 账号 %s 重复建档", a.AccountID)
	}
	s.Accounts[a.AccountID] = &Account{
		ID: a.AccountID, Blob: append([]byte(nil), a.Blob...), PolicyGen: a.PolicyGen,
	}
	return nil
}

func (s *State) applyCheckpoint(c *CheckpointBody) error {
	for id, snap := range c.Accounts {
		s.Accounts[id] = &Account{
			ID: id, Blob: append([]byte(nil), snap.Blob...),
			StateGen: snap.StateGen, CredGen: snap.CredGen, PolicyGen: snap.PolicyGen,
		}
	}
	if prev, ok := s.checkpointLSN[c.Bucket]; !ok || c.UpToLSN > prev {
		s.checkpointLSN[c.Bucket] = c.UpToLSN
	}
	return nil
}

// Available 返回当前仍可预留的预算。
func (s *State) Available() uint64 {
	if s.Reserved > s.BudgetTotal {
		return 0
	}
	return s.BudgetTotal - s.Reserved
}

// SnapshotAccount 导出账户快照（供分桶 checkpoint 使用）。
func (s *State) SnapshotAccount(id string) (AccountSnapshot, bool) {
	acc, ok := s.Accounts[id]
	if !ok {
		return AccountSnapshot{}, false
	}
	return AccountSnapshot{
		Blob:     append([]byte(nil), acc.Blob...),
		StateGen: acc.StateGen, CredGen: acc.CredGen, PolicyGen: acc.PolicyGen,
	}, true
}

// BucketAccountIDs 返回路由到指定桶的全部账户 ID（有序）。
func (s *State) BucketAccountIDs(bucket, numBuckets uint32) []string {
	var ids []string
	for id := range s.Accounts {
		if BucketOf(id, numBuckets) == bucket {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// BucketConsumed 汇总指定桶账户下已结算（消费/中断）的预算单位。
func (s *State) BucketConsumed(bucket, numBuckets uint32) uint64 {
	var total uint64
	for _, op := range s.Ops {
		if op.AccountID == "" || BucketOf(op.AccountID, numBuckets) != bucket {
			continue
		}
		if op.Status == OutcomeConsumed || op.Status == OutcomeInterrupted {
			total += op.Units
		}
	}
	return total
}
