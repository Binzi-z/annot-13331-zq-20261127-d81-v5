// Package idmig 实现演练账号从旧口令摘要到新版派生凭据的离线校验与惰性迁移，
// 全部外部依赖（口令参数、密钥材料、时钟、崩溃点、落盘故障）均由合成夹具注入，
// 仅依赖 Go 标准库。
package idmig

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
)

// 凭据 blob 的版本标签。未知标签必须在派生之前被拒绝。
const (
	TagLegacySHA256 byte = 0x01 // 旧版本：单次 SHA-256
	TagV2PBKDF2     byte = 0x02 // 新版本：HMAC 迭代 KDF
)

// 长度上限（字节）。超过上限属于无效长度，禁止进入派生。
const (
	MaxSecretLen = 4096
	MaxSaltLen   = 256
	MaxKeyLen    = 64
	// MaxIterations 是政策允许的最大工作量，防止工作量超限攻击。
	MaxIterations = 200_000
)

// 准入阶段错误。调用方可用 errors.Is 判定，这些错误都不消耗账本预算。
var (
	ErrUnknownEncoding = errors.New("idmig: 未知凭据编码")
	ErrInvalidLength   = errors.New("idmig: 无效长度")
	ErrWorkExceeded    = errors.New("idmig: 派生工作量超出政策上限")
	ErrBadBlob         = errors.New("idmig: 凭据 blob 结构损坏")
)

// LegacyBlob 是旧版本口令摘要：tag(1)=0x01 || digest(32)。
type LegacyBlob struct {
	Digest [32]byte
}

// V2Blob 是新版本派生凭据：
// tag(1)=0x02 || iter(4,BE) || saltLen(2,BE) || salt || keyLen(2,BE) || key。
type V2Blob struct {
	Iterations uint32
	Salt       []byte
	Key        []byte
}

// EncodeLegacy 把旧摘要编码为 blob（供合成夹具与测试使用）。
func EncodeLegacy(digest [32]byte) []byte {
	buf := make([]byte, 1+32)
	buf[0] = TagLegacySHA256
	copy(buf[1:], digest[:])
	return buf
}

// EncodeV2 把新版派生参数与密钥编码为 blob。
func EncodeV2(iter uint32, salt, key []byte) []byte {
	buf := make([]byte, 0, 1+4+2+len(salt)+2+len(key))
	buf = append(buf, TagV2PBKDF2)
	buf = binary.BigEndian.AppendUint32(buf, iter)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(salt)))
	buf = append(buf, salt...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(key)))
	buf = append(buf, key...)
	return buf
}

// DecodeLegacy 解析旧版 blob。
func DecodeLegacy(blob []byte) (LegacyBlob, error) {
	if len(blob) != 33 || blob[0] != TagLegacySHA256 {
		return LegacyBlob{}, ErrBadBlob
	}
	var out LegacyBlob
	copy(out.Digest[:], blob[1:])
	return out, nil
}

// DecodeV2 解析新版 blob，并执行结构/长度/工作量准入校验。
// 注意：这里只做解析与准入，不执行任何派生。
func DecodeV2(blob []byte, maxIter uint32) (V2Blob, error) {
	if maxIter == 0 {
		maxIter = MaxIterations
	}
	if len(blob) < 1 {
		return V2Blob{}, ErrInvalidLength
	}
	switch blob[0] {
	case TagLegacySHA256:
		return V2Blob{}, ErrBadBlob
	case TagV2PBKDF2:
		// 继续解析
	default:
		return V2Blob{}, ErrUnknownEncoding
	}
	// 固定头：tag(1)+iter(4)+saltLen(2)，尾部 keyLen(2)
	if len(blob) < 9 {
		return V2Blob{}, ErrInvalidLength
	}
	iter := binary.BigEndian.Uint32(blob[1:5])
	if iter == 0 || iter > maxIter {
		return V2Blob{}, ErrWorkExceeded
	}
	saltLen := int(binary.BigEndian.Uint16(blob[5:7]))
	if saltLen == 0 || saltLen > MaxSaltLen {
		return V2Blob{}, ErrInvalidLength
	}
	off := 7
	if len(blob) < off+saltLen+2 {
		return V2Blob{}, ErrInvalidLength
	}
	salt := make([]byte, saltLen)
	copy(salt, blob[off:off+saltLen])
	off += saltLen
	keyLen := int(binary.BigEndian.Uint16(blob[off : off+2]))
	off += 2
	if keyLen == 0 || keyLen > MaxKeyLen || len(blob) != off+keyLen {
		return V2Blob{}, ErrInvalidLength
	}
	key := make([]byte, keyLen)
	copy(key, blob[off:])
	return V2Blob{Iterations: iter, Salt: salt, Key: key}, nil
}

// AdmitSecret 是统一的派生前准入闸门：未知编码、无效长度、工作量超限
// 都在此处拦截，调用方必须在预留账本预算之前调用，保证被拒操作不消费预算。
// 返回该次派生将消耗的工作量单位（迭代数；旧摘要为单次哈希，计 1 个单位）。
func AdmitSecret(secret []byte, storedBlob []byte, maxIter uint32) (workUnits uint64, err error) {
	if len(secret) == 0 || len(secret) > MaxSecretLen {
		return 0, ErrInvalidLength
	}
	if len(storedBlob) == 0 {
		return 0, ErrInvalidLength
	}
	switch storedBlob[0] {
	case TagLegacySHA256:
		if _, perr := DecodeLegacy(storedBlob); perr != nil {
			return 0, perr
		}
		return 1, nil
	case TagV2PBKDF2:
		parsed, perr := DecodeV2(storedBlob, maxIter)
		if perr != nil {
			return 0, perr
		}
		return uint64(parsed.Iterations), nil
	default:
		return 0, ErrUnknownEncoding
	}
}

// AdmitBlob 校验“将要写入账户”的存储 blob 自身：未知编码、无效长度、
// 工作量超限一律拒绝。迁移/重置提交新凭据前使用，不涉及任何明文口令。
func AdmitBlob(storedBlob []byte, maxIter uint32) (workUnits uint64, err error) {
	if maxIter == 0 {
		maxIter = MaxIterations
	}
	if len(storedBlob) == 0 {
		return 0, ErrInvalidLength
	}
	switch storedBlob[0] {
	case TagLegacySHA256:
		if _, perr := DecodeLegacy(storedBlob); perr != nil {
			return 0, perr
		}
		return 1, nil
	case TagV2PBKDF2:
		parsed, perr := DecodeV2(storedBlob, maxIter)
		if perr != nil {
			return 0, perr
		}
		return uint64(parsed.Iterations), nil
	default:
		return 0, ErrUnknownEncoding
	}
}

// Derive 根据存储 blob 的版本标签派生校验密钥。
// 调用方必须已通过 AdmitSecret 并完成账本预留，否则不应调用本函数。
func Derive(secret []byte, storedBlob []byte) ([]byte, error) {
	switch storedBlob[0] {
	case TagLegacySHA256:
		sum := sha256.Sum256(secret)
		return sum[:], nil
	case TagV2PBKDF2:
		parsed, err := DecodeV2(storedBlob, MaxIterations)
		if err != nil {
			return nil, err
		}
		return PBKDF2HMACSHA256(secret, parsed.Salt, int(parsed.Iterations), len(parsed.Key)), nil
	default:
		return nil, ErrUnknownEncoding
	}
}

// ConstantTimeEqual 以恒定时间比较两个密钥，避免时序侧信道。
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// PBKDF2HMACSHA256 用标准库 HMAC/SHA-256 实现 RFC 8018 PBKDF2。
// 独立实现以便对迭代数（工作量）做精确计量与上限控制。
func PBKDF2HMACSHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	U := make([]byte, hashLen)
	T := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		U = prf.Sum(U[:0])
		copy(T, U)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(U)
			U = prf.Sum(U[:0])
			for x := range T {
				T[x] ^= U[x]
			}
		}
		dk = append(dk, T...)
	}
	return dk[:keyLen]
}

// 确保 hash.Hash 接口被引用（便于夹具替换 PRF 时复用）。
var _ hash.Hash = hmac.New(sha256.New, nil)
