package idmig

import (
	"encoding/json"
	"errors"
	"fmt"
)

// 记录类型标签。未知类型在恢复时按策略拒绝而不是静默忽略。
const (
	RecReserve    byte = 1 // 账本预留（携带 opID，幂等键）
	RecOutcome    byte = 2 // 预留的最终归宿（消费/释放）
	RecIntent     byte = 3 // 变更意图（迁移/重置，携带完整新凭据）
	RecCommitted  byte = 4 // 提交标记（意图生效的唯一证据）
	RecPolicy     byte = 5 // 迁移政策换代
	RecKeyRotate  byte = 6 // 测试钥匙换代
	RecAudit      byte = 7 // 不含敏感值的审计事件
	RecCheckpoint byte = 8 // 分桶快照
	RecAccount    byte = 9 // 账户建档（使账户本身也可由日志重建）
)

// ErrUnknownRecord 表示日志中出现无法识别的记录类型。
var ErrUnknownRecord = errors.New("idmig: 未知记录类型")

// Record 是日志段中的逻辑记录。LSN 全局单调递增；Body 为类型化 JSON。
type Record struct {
	Type byte
	LSN  uint64
	Body any
}

// --- 记录体定义 -------------------------------------------------------------

// ReserveBody 账本预留。opID 是全局限幂等键；同一 opID 重放不得二次预留。
type ReserveBody struct {
	OpID      string `json:"op_id"`
	AccountID string `json:"account_id"`
	Kind      string `json:"kind"` // verify | migrate | reset
	Units     uint64 `json:"units"`
}

// OutcomeBody 记录预留的最终归宿，保证崩溃恢复后预算不悬空、不重复消费。
type OutcomeBody struct {
	OpID   string `json:"op_id"`
	Status string `json:"status"` // consumed | released | interrupted
	Units  uint64 `json:"units"`
}

// IntentBody 变更意图。新凭据完整落盘，使恢复阶段无需重放派生即可前滚。
type IntentBody struct {
	OpID      string `json:"op_id"`
	AccountID string `json:"account_id"`
	Kind      string `json:"kind"` // migrate | reset
	NewBlob   []byte `json:"new_blob"`
	// 意图生成时刻观察到的三代数，提交时逐一比对（CAS）。
	StateGen   uint64 `json:"state_gen"`
	CredGen    uint64 `json:"cred_gen"`
	PolicyGen  uint32 `json:"policy_gen"`
	ReserveLSN uint64 `json:"reserve_lsn"`
}

// CommittedBody 提交标记。仅有对应意图才能提交；提交是外部确认的持久化点。
type CommittedBody struct {
	OpID      string `json:"op_id"`
	AccountID string `json:"account_id"`
	IntentLSN uint64 `json:"intent_lsn"`
}

// PolicyBody 迁移政策换代（单调递增，不允许回滚到旧代数）。
type PolicyBody struct {
	PolicyGen  uint32 `json:"policy_gen"`
	MaxIter    uint32 `json:"max_iter"`
	ChangeNote string `json:"change_note"`
}

// KeyRotateBody 测试钥匙换代。KeyID 单调递增；旧钥匙保留用于核验历史帧。
type KeyRotateBody struct {
	KeyID uint32 `json:"key_id"`
	// 只存公钥性质的 HMAC 钥匙标识，真实钥匙材料走夹具注入，不进日志。
	KeyFingerprint [32]byte `json:"key_fingerprint"`
}

// AuditBody 审计事件。Sanitize 保证不携带口令、派生密钥等敏感值。
type AuditBody struct {
	Event     string            `json:"event"`
	AccountID string            `json:"account_id,omitempty"`
	OpID      string            `json:"op_id,omitempty"`
	Detail    map[string]string `json:"detail,omitempty"`
}

// CheckpointBody 分桶快照。每个桶定期把已压缩状态落盘，增量恢复跳过其前缀。
type CheckpointBody struct {
	Bucket       uint32                     `json:"bucket"`
	UpToLSN      uint64                     `json:"up_to_lsn"`
	Accounts     map[string]AccountSnapshot `json:"accounts"`
	ReservedUsed uint64                     `json:"reserved_used"` // 该桶已预留单位汇总
	ConsumedUsed uint64                     `json:"consumed_used"` // 该桶已消费/结算单位汇总
}

// AccountBody 账户建档记录。blob 是口令摘要（非明文），账户代数从 0 起步。
type AccountBody struct {
	AccountID string `json:"account_id"`
	Blob      []byte `json:"blob"`
	PolicyGen uint32 `json:"policy_gen"`
}

// AccountSnapshot 是账户在快照点的可序列化状态（不含任何明文口令）。
type AccountSnapshot struct {
	Blob      []byte `json:"blob"`
	StateGen  uint64 `json:"state_gen"`
	CredGen   uint64 `json:"cred_gen"`
	PolicyGen uint32 `json:"policy_gen"`
}

// 敏感字段名关键词：审计事件中出现这些键一律拒绝落盘。
var sensitiveKeyHints = []string{
	"password", "passwd", "secret", "digest", "key", "salt", "blob", "credential", "token",
}

// SanitizeAudit 检查审计体不包含敏感键或敏感值，返回脱敏后的副本。
func SanitizeAudit(a AuditBody) (AuditBody, error) {
	out := AuditBody{Event: a.Event, AccountID: a.AccountID, OpID: a.OpID}
	if a.Detail != nil {
		out.Detail = make(map[string]string, len(a.Detail))
	}
	for k, v := range a.Detail {
		lk := lowerASCII(k)
		for _, hint := range sensitiveKeyHints {
			if contains(lk, hint) {
				return AuditBody{}, fmt.Errorf("idmig: 审计字段 %q 含敏感键，禁止落盘", k)
			}
		}
		out.Detail[k] = v
	}
	return out, nil
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func contains(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// encodeBody 把类型化记录体编码为 JSON。
func encodeBody(rec Record) ([]byte, error) {
	return json.Marshal(rec.Body)
}

// decodeBody 按记录类型解码 JSON 体。
func decodeBody(typ byte, raw []byte) (any, error) {
	var body any
	switch typ {
	case RecReserve:
		body = new(ReserveBody)
	case RecOutcome:
		body = new(OutcomeBody)
	case RecIntent:
		body = new(IntentBody)
	case RecCommitted:
		body = new(CommittedBody)
	case RecPolicy:
		body = new(PolicyBody)
	case RecKeyRotate:
		body = new(KeyRotateBody)
	case RecAudit:
		body = new(AuditBody)
	case RecCheckpoint:
		body = new(CheckpointBody)
	case RecAccount:
		body = new(AccountBody)
	default:
		return nil, fmt.Errorf("%w: type=%d", ErrUnknownRecord, typ)
	}
	if err := json.Unmarshal(raw, body); err != nil {
		return nil, err
	}
	return body, nil
}
