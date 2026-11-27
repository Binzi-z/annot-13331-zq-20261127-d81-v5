package idmig

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// 帧头魔数与版本。帧布局（全部大端）：
//
//	magic(2)="ID" | ver(1) | keyID(4) | lsn(8) | type(1) | bodyLen(4)
//	| body(bodyLen) | crc32(4) | hmacSHA256(32)
//
// CRC 覆盖 ver..body；HMAC 覆盖 magic..CRC。半条写入在 CRC/HMAC 处必然暴露。
const (
	frameMagic0 = byte('I')
	frameMagic1 = byte('D')
	frameVer    = byte(1)
	frameHeader = 2 + 1 + 4 + 8 + 1 + 4
	frameTail   = 4 + 32
)

// 存储层错误。
var (
	ErrInjectedCrash = errors.New("idmig: 合成崩溃注入")
	ErrInjectedFault = errors.New("idmig: 合成落盘故障注入")
	ErrUnknownKey    = errors.New("idmig: 未知的 HMAC 钥匙 ID")
	ErrFrameTorn     = errors.New("idmig: 检测到半条/损坏日志帧")
	ErrFrameGap      = errors.New("idmig: 日志段 LSN 不连续")
)

// RawFrame 是通过完整性校验的一帧（body 尚未按类型解码）。
type RawFrame struct {
	KeyID uint32
	LSN   uint64
	Type  byte
	Body  []byte
}

// TornReport 记录半条日志的截断证据。
type TornReport struct {
	Segment  string
	Offset   int64 // 最后一个完好帧之后的字节偏移
	BadBytes int   // 残留的损坏/半条字节数
	Reason   string
}

// ScanReport 汇总一次恢复对日志段的实际扫描情况。
type ScanReport struct {
	SegmentsScanned     int
	FramesScanned       int
	BytesScanned        int64
	Torn                []TornReport
	SkippedByCheckpoint map[uint32]uint64 // bucket -> 跳过的 LSN 上界
}

// AppendFault 描述一次落盘故障注入：第 At 次 Append 触发，
// Torn=true 时先写入一半字节再失败（模拟半条日志），否则整帧拒绝落盘。
type AppendFault struct {
	At   int
	Torn bool
}

// Disk 是日志存储的最小接口，内存夹具与 Windows 文件系统各实现一份。
type Disk interface {
	ListSegments() ([]string, error)
	ReadSegment(name string) (frames []RawFrame, size int64, torn *TornReport, err error)
	AppendFrame(segment string, frame []byte) error
	ReadFile(name string) ([]byte, error)
	WriteFileAtomic(name string, data []byte) error
}

// faultableDisk 统一落盘故障计数与触发逻辑。
type faultableDisk struct {
	mu      sync.Mutex
	appends int
	fault   *AppendFault
}

func (d *faultableDisk) SetFault(f *AppendFault) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fault = f
	d.appends = 0
}

// shouldFail 在互斥锁内调用，返回该次写入是否应故障以及是否半条。
func (d *faultableDisk) shouldFail() (fail, torn bool) {
	d.appends++
	if d.fault != nil && d.appends == d.fault.At {
		return true, d.fault.Torn
	}
	return false, false
}

// --- 内存磁盘（合成夹具） ----------------------------------------------------

// MemDisk 把段与清单保存在内存 map 中，可精确注入整帧失败与半条写入。
type MemDisk struct {
	faultableDisk
	mu    sync.Mutex
	files map[string][]byte
}

// NewMemDisk 创建空的内存磁盘。
func NewMemDisk() *MemDisk {
	return &MemDisk{files: map[string][]byte{}}
}

func (d *MemDisk) ListSegments() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var names []string
	for name := range d.files {
		if strings.HasSuffix(name, ".log") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (d *MemDisk) ReadSegment(name string) ([]RawFrame, int64, *TornReport, error) {
	d.mu.Lock()
	data := append([]byte(nil), d.files[name]...)
	d.mu.Unlock()
	return ParseFrames(data, name, nil)
}

func (d *MemDisk) AppendFrame(segment string, frame []byte) error {
	d.faultableDisk.mu.Lock()
	fail, torn := d.faultableDisk.shouldFail()
	d.faultableDisk.mu.Unlock()

	d.mu.Lock()
	defer d.mu.Unlock()
	if fail {
		if torn {
			half := len(frame) / 2
			d.files[segment] = append(d.files[segment], frame[:half]...)
			return fmt.Errorf("%w: 半条写入 %s", ErrInjectedFault, segment)
		}
		return fmt.Errorf("%w: 拒绝写入 %s", ErrInjectedFault, segment)
	}
	d.files[segment] = append(d.files[segment], frame...)
	return nil
}

func (d *MemDisk) ReadFile(name string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	data, ok := d.files[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (d *MemDisk) WriteFileAtomic(name string, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files[name] = append([]byte(nil), data...)
	return nil
}

// Snapshot 返回内存磁盘的深拷贝，供崩溃后在“同一本日志”上重启对比。
func (d *MemDisk) Snapshot() *MemDisk {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := NewMemDisk()
	for k, v := range d.files {
		cp.files[k] = append([]byte(nil), v...)
	}
	return cp
}

// --- Windows 文件磁盘 --------------------------------------------------------

// FileDisk 把段写入目录，清单经临时文件 + Rename 原子替换。
type FileDisk struct {
	faultableDisk
	dir string
	mu  sync.Mutex
}

// NewFileDisk 打开（或创建）一个日志目录。
func NewFileDisk(dir string) (*FileDisk, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &FileDisk{dir: dir}, nil
}

func (d *FileDisk) path(name string) string { return filepath.Join(d.dir, filepath.Base(name)) }

func (d *FileDisk) ListSegments() ([]string, error) {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".log") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func (d *FileDisk) ReadSegment(name string) ([]RawFrame, int64, *TornReport, error) {
	data, err := os.ReadFile(d.path(name))
	if err != nil {
		return nil, 0, nil, err
	}
	return ParseFrames(data, name, nil)
}

func (d *FileDisk) AppendFrame(segment string, frame []byte) error {
	d.faultableDisk.mu.Lock()
	fail, torn := d.faultableDisk.shouldFail()
	d.faultableDisk.mu.Unlock()

	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.path(segment)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if fail {
		if torn {
			half := len(frame) / 2
			if _, werr := f.Write(frame[:half]); werr != nil {
				return werr
			}
			_ = f.Sync()
			return fmt.Errorf("%w: 半条写入 %s", ErrInjectedFault, segment)
		}
		return fmt.Errorf("%w: 拒绝写入 %s", ErrInjectedFault, segment)
	}
	if _, err := f.Write(frame); err != nil {
		return err
	}
	return f.Sync()
}

func (d *FileDisk) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(d.path(name))
}

// WriteFileAtomic 先写临时文件再 Rename，保证清单永不出现半条状态。
func (d *FileDisk) WriteFileAtomic(name string, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	final := d.path(name)
	tmp := final + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

// --- 帧编码与校验 ------------------------------------------------------------

// Keyring 持有历代 HMAC 钥匙。换代只新增、不删除，旧帧仍可用旧钥匙核验。
type Keyring struct {
	keys      map[uint32][]byte
	currentID uint32
}

// NewKeyring 用合成夹具注入的初始钥匙材料创建钥匙环。
func NewKeyring(initialID uint32, initialKey []byte) *Keyring {
	kr := &Keyring{keys: map[uint32][]byte{}}
	kr.keys[initialID] = append([]byte(nil), initialKey...)
	kr.currentID = initialID
	return kr
}

// CurrentID 返回当前签名钥匙 ID。
func (k *Keyring) CurrentID() uint32 { return k.currentID }

// Rotate 注入新一代钥匙材料，KeyID 必须单调递增。
func (k *Keyring) Rotate(id uint32, material []byte) error {
	if id <= k.currentID {
		return fmt.Errorf("idmig: 钥匙代数必须递增: %d <= %d", id, k.currentID)
	}
	k.keys[id] = append([]byte(nil), material...)
	k.currentID = id
	return nil
}

// Fingerprint 返回钥匙的非敏感标识（SHA-256 摘要），可写入日志。
func (k *Keyring) Fingerprint(id uint32) ([32]byte, error) {
	key, ok := k.keys[id]
	if !ok {
		return [32]byte{}, fmt.Errorf("%w: id=%d", ErrUnknownKey, id)
	}
	return sha256.Sum256(key), nil
}

func (k *Keyring) sign(id uint32, data []byte) ([]byte, error) {
	key, ok := k.keys[id]
	if !ok {
		return nil, fmt.Errorf("%w: id=%d", ErrUnknownKey, id)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil), nil
}

func (k *Keyring) verify(id uint32, data, mac []byte) error {
	key, ok := k.keys[id]
	if !ok {
		return fmt.Errorf("%w: id=%d", ErrUnknownKey, id)
	}
	want := hmac.New(sha256.New, key)
	want.Write(data)
	if !hmac.Equal(mac, want.Sum(nil)) {
		return errors.New("idmig: HMAC 校验失败")
	}
	return nil
}

// EncodeFrame 用当前钥匙对记录体签名并编码为完整帧。
func (k *Keyring) EncodeFrame(lsn uint64, typ byte, body []byte) ([]byte, error) {
	keyID := k.currentID
	buf := make([]byte, 0, frameHeader+len(body)+frameTail)
	buf = append(buf, frameMagic0, frameMagic1, frameVer)
	buf = binary.BigEndian.AppendUint32(buf, keyID)
	buf = binary.BigEndian.AppendUint64(buf, lsn)
	buf = append(buf, typ)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(body)))
	buf = append(buf, body...)

	crc := crc32.ChecksumIEEE(buf[2:]) // 覆盖 ver..body
	buf = binary.BigEndian.AppendUint32(buf, crc)
	mac, err := k.sign(keyID, buf) // 覆盖 magic..CRC
	if err != nil {
		return nil, err
	}
	buf = append(buf, mac...)
	return buf, nil
}

// ParseFrames 顺序解析一个段的全部帧。遇到半条/损坏帧时返回此前的完好帧
// 与 TornReport（截断证据），不把坏帧交给上层。keyring 为 nil 时跳过 HMAC
// （仅用于离线结构检查），正常恢复必须传入。
func ParseFrames(data []byte, segment string, kr *Keyring) ([]RawFrame, int64, *TornReport, error) {
	var frames []RawFrame
	off := 0
	for off < len(data) {
		start := off
		if len(data)-off < frameHeader {
			return frames, int64(len(data)), tornAt(segment, start, data, "帧头不完整（半条写入）"), nil
		}
		if data[off] != frameMagic0 || data[off+1] != frameMagic1 {
			return frames, int64(len(data)), tornAt(segment, start, data, "魔数不匹配"), nil
		}
		if data[off+2] != frameVer {
			return frames, int64(len(data)), tornAt(segment, start, data, "帧版本未知"), nil
		}
		keyID := binary.BigEndian.Uint32(data[off+3 : off+7])
		lsn := binary.BigEndian.Uint64(data[off+7 : off+15])
		typ := data[off+15]
		bodyLen := int(binary.BigEndian.Uint32(data[off+16 : off+20]))
		end := off + frameHeader + bodyLen + frameTail
		if end > len(data) {
			return frames, int64(len(data)), tornAt(segment, start, data, "帧体/尾部不完整（半条写入）"), nil
		}
		body := data[off+frameHeader : off+frameHeader+bodyLen]
		gotCRC := binary.BigEndian.Uint32(data[off+frameHeader+bodyLen : off+frameHeader+bodyLen+4])
		wantCRC := crc32.ChecksumIEEE(data[off+2 : off+frameHeader+bodyLen])
		if gotCRC != wantCRC {
			return frames, int64(len(data)), tornAt(segment, start, data, "CRC32 校验失败"), nil
		}
		macOff := end - 32
		if kr != nil {
			if verr := kr.verify(keyID, data[off:macOff], data[macOff:end]); verr != nil {
				return frames, int64(len(data)), tornAt(segment, start, data, verr.Error()), nil
			}
		}
		frames = append(frames, RawFrame{
			KeyID: keyID, LSN: lsn, Type: typ,
			Body: append([]byte(nil), body...),
		})
		off = end
	}
	return frames, int64(len(data)), nil, nil
}

func tornAt(segment string, offset int, data []byte, reason string) *TornReport {
	return &TornReport{
		Segment:  segment,
		Offset:   int64(offset),
		BadBytes: len(data) - offset,
		Reason:   reason,
	}
}

// SegmentName 按段序号生成固定宽度文件名，保证字典序即时间序。
func SegmentName(seq uint32) string {
	return fmt.Sprintf("seg-%08d.log", seq)
}

// IsTorn 判断错误链上是否有半条日志报告（便利函数）。
func IsTorn(err error) bool { return errors.Is(err, ErrFrameTorn) }

// 保证 bytes 包被引用（夹具构造期望帧时复用）。
var _ = bytes.Equal
