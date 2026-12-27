// Adapted from Voemp/nelan at a5268e8d07d4d192ea4e4b5b549fa407498089f3 (AGPL-3.0).
// Changes: scoped destinations, per-endpoint throttling and UnEasyConnect transport.
package atrustspa

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"
)

const (
	spaUUID              = "bd8e6db1-8a7f-4d0a-877e-ff824030a281"
	spaTOTPTimeStep      = 28800
	spaTOTPDigits        = 6
	spaTLSExtensionType  = 0xff03
	spaSeedTypeDirect    = 2
	spaVersionSharedCode = 3
	spaVersionStandard   = 4
	spaKnockThrottle     = time.Second
	spaSecondKnockDelay  = 40 * time.Millisecond
	spaSuffix            = "TSPA"
)

var errInvalidSPACode = errors.New("安全码格式错误，请校验后重新输入")

type spaSeedData struct {
	Seed     string
	SeedType uint8
	SeedID   string
}

func parseSPASeed(raw string) spaSeedData {
	parts := strings.SplitN(raw, " ", 3)
	if len(parts) == 3 {
		if seedType, err := strconv.Atoi(parts[1]); err == nil {
			return spaSeedData{Seed: parts[0], SeedType: uint8(seedType), SeedID: parts[2]}
		}
	}
	if id := ActivationID(raw); id != "" {
		return spaSeedData{Seed: raw, SeedType: spaSeedTypeActivation, SeedID: id}
	}
	return spaSeedData{Seed: raw, SeedType: spaSeedTypeDirect}
}

func spaPreproc(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch c {
		case '0':
			b[i] = 'O'
		case '1':
			b[i] = 'L'
		case '8':
			b[i] = 'B'
		case '9':
			b[i] = 'X'
		}
	}
	return strings.ToUpper(string(b))
}

func spaGenerateTOTPAt(seed string, now time.Time) (string, error) {
	if len(seed) < 10 || len(seed) > 128 {
		return "", fmt.Errorf("key length:%d is invalid", len(seed))
	}
	step := now.Unix() / spaTOTPTimeStep
	var key []byte
	var err error
	if len(seed) == 16 {
		cleaned := spaPreproc(strings.TrimSpace(seed))
		key, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	} else {
		encoded := base32.StdEncoding.EncodeToString([]byte(seed))
		encoded = strings.TrimSpace(encoded)
		if rem := len(encoded) % 8; rem != 0 {
			encoded += strings.Repeat("=", 8-rem)
		}
		encoded = strings.ToUpper(encoded)
		key, err = base32.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", err
	}
	if len(key) == 0 {
		return "", errors.New("empty totp key")
	}
	counter := make([]byte, 8)
	binary.BigEndian.PutUint64(counter, uint64(step))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (int(sum[offset]&0x7f)<<24 |
		int(sum[offset+1])<<16 |
		int(sum[offset+2])<<8 |
		int(sum[offset+3])) % 1000000
	return fmt.Sprintf("%0*d", spaTOTPDigits, code), nil
}

func spaTLSClientHelloExtensionData(raw string) ([]byte, error) {
	return spaTLSClientHelloExtensionDataAt(raw, time.Now())
}

func spaTLSClientHelloExtensionDataAt(raw string, now time.Time) ([]byte, error) {
	seed := parseSPASeed(raw)
	totp, err := spaGenerateTOTPAt(seed.Seed, now)
	if err != nil {
		return nil, errInvalidSPACode
	}
	if len(seed.Seed) == 0 || len(seed.Seed) == 16 {
		out := make([]byte, 0, len(totp)+2+len(spaSuffix))
		out = append(out, totp...)
		out = append(out, 0x00, 0x00)
		out = append(out, spaSuffix...)
		return out, nil
	}
	var data []byte
	var dataType byte
	if seed.SeedType == spaSeedTypeDirect {
		sum := sha256.Sum256(append([]byte(seed.Seed), []byte(spaUUID)...))
		data = sum[:]
		dataType = 1
	} else {
		data = []byte(fmt.Sprintf("%s:%d", seed.SeedID, seed.SeedType))
		dataType = 2
	}
	extLen := len(data) + 4
	out := make([]byte, 0, len(totp)+6+len(data)+len(spaSuffix))
	out = append(out, totp...)
	out = append(out, byte(extLen>>8), byte(extLen), 0x00, dataType, byte(len(data)>>8), byte(len(data)))
	out = append(out, data...)
	out = append(out, spaSuffix...)
	return out, nil
}

type spaTag struct {
	Tag  byte
	Data []byte
}

func spaAppendTLV(dst []byte, tag byte, data []byte) []byte {
	dst = append(dst, tag, byte(len(data)>>8), byte(len(data)))
	return append(dst, data...)
}

func spaPKCS7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+padding)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

func spaSM4CBCEncrypt(key, iv, plain []byte) ([]byte, error) {
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := spaPKCS7Pad(plain, block.BlockSize())
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func spaSM3Hash(data []byte) []byte {
	h := sm3.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func spaRandomNonce(deviceHash []byte, now time.Time, random io.Reader) ([]byte, error) {
	if len(deviceHash) != 8 {
		return nil, fmt.Errorf("copy device hash failed, len(%d) != %d", len(deviceHash), 8)
	}
	nonce := make([]byte, 16)
	millis := now.UnixMilli()
	nonce[0] = byte(millis)
	nonce[1] = byte(millis >> 8)
	nonce[2] = byte(millis >> 16)
	if _, err := io.ReadFull(random, nonce[3:8]); err != nil {
		return nil, fmt.Errorf("random failed, err:%v", err)
	}
	copy(nonce[8:16], deviceHash[:8])
	return nonce, nil
}

var spaDTLSClientHelloPrefix = [188]byte{
	0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x09, 0x01, 0x00, 0x00,
	0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfd, 0xfe, 0xfd, 0x6a, 0xb0, 0x5a, 0x30, 0x4e,
	0xe4, 0xd0, 0x10, 0x9a, 0x8f, 0x2c, 0xbc, 0xd8, 0x43, 0xa5, 0x47, 0xd2, 0x53, 0x8b, 0x1c, 0x5d,
	0x7f, 0x3b, 0xa6, 0xdc, 0x6d, 0x4e, 0x51, 0xd5, 0x63, 0xbd, 0x64, 0x00, 0x00, 0x00, 0x04, 0xc0,
	0x30, 0x00, 0xff, 0x01, 0x00, 0x00, 0xcf, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x00,
	0x0a, 0x00, 0x34, 0x00, 0x32, 0x00, 0x0e, 0x00, 0x0d, 0x00, 0x19, 0x00, 0x0b, 0x00, 0x0c, 0x00,
	0x18, 0x00, 0x09, 0x00, 0x0a, 0x00, 0x16, 0x00, 0x17, 0x00, 0x08, 0x00, 0x06, 0x00, 0x07, 0x00,
	0x14, 0x00, 0x15, 0x00, 0x04, 0x00, 0x05, 0x00, 0x12, 0x00, 0x13, 0x00, 0x01, 0x00, 0x02, 0x00,
	0x03, 0x00, 0x0f, 0x00, 0x10, 0x00, 0x11, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x20, 0x00,
	0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04,
	0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00,
	0x0f, 0x00, 0x01, 0x01, 0x00, 0x43, 0x00, 0x5e, 0x01, 0x61, 0x70, 0x70,
}

func buildSPAUDPMessage(seedRaw, deviceID, deviceName string) ([]byte, error) {
	return buildSPAUDPMessageAt(seedRaw, deviceID, deviceName, time.Now(), rand.Reader)
}

func buildSPASpaMsgAt(seedRaw, deviceID, deviceName string, now time.Time, random io.Reader) ([]byte, error) {
	seed := parseSPASeed(seedRaw)
	seedBytes := []byte(seed.Seed)
	version := byte(spaVersionStandard)
	if len(seed.Seed) == 16 {
		version = spaVersionSharedCode
	}

	var seedHashTag []byte
	var seedIDTag []byte
	if seed.SeedType == spaSeedTypeDirect {
		sum := sha256.Sum256(append(append([]byte(nil), seedBytes...), []byte(spaUUID)...))
		seedHashTag = sum[:]
	} else {
		seedIDTag = []byte(fmt.Sprintf("%s:%d", seed.SeedID, seed.SeedType))
	}

	var keyMaterial []byte
	if version == spaVersionSharedCode && len(seedBytes) == 16 {
		keyMaterial = append([]byte(nil), seedBytes...)
	} else {
		sum := md5.Sum(seedBytes)
		keyMaterial = sum[:]
	}

	deviceHash := fnv.New64a()
	_, _ = deviceHash.Write([]byte(deviceID))
	deviceHashBytes := deviceHash.Sum(nil)

	nonce, err := spaRandomNonce(deviceHashBytes, now, random)
	if err != nil {
		return nil, err
	}

	extData := spaAppendTLV(nil, 0x0e, []byte(deviceName))
	if seed.SeedType == spaSeedTypeDirect {
		extData = spaAppendTLV(extData, 0x0d, []byte(deviceID))
	}
	encryptedExtData, err := spaSM4CBCEncrypt(keyMaterial, nonce, extData)
	if err != nil {
		return nil, err
	}

	tsBytes := []byte(strconv.FormatInt(now.Unix(), 10))
	if len(tsBytes) > 10 {
		tsBytes = tsBytes[:10]
	}
	timestamp := make([]byte, 10)
	copy(timestamp, tsBytes)

	tags := make([]spaTag, 0, 8)
	tags = append(tags,
		spaTag{Tag: 1, Data: timestamp},
		spaTag{Tag: 2, Data: nonce},
	)
	if len(seedHashTag) > 0 {
		tags = append(tags, spaTag{Tag: 3, Data: seedHashTag})
	}
	if len(seedIDTag) > 0 {
		tags = append(tags, spaTag{Tag: 7, Data: seedIDTag})
	}
	tags = append(tags,
		spaTag{Tag: 4, Data: encryptedExtData},
		spaTag{Tag: 6, Data: deviceHashBytes},
		spaTag{Tag: 0xf0, Data: []byte{0x00, 0x01}},
	)

	msg := make([]byte, 0, 128)
	msg = append(msg, version)
	for _, tag := range tags {
		if tag.Data == nil {
			continue
		}
		msg = spaAppendTLV(msg, tag.Tag, tag.Data)
	}
	macInput := append(append([]byte(nil), msg...), keyMaterial...)
	msg = append(msg, spaSM3Hash(macInput)...)
	return msg, nil
}

func buildSPAUDPMessageAt(seedRaw, deviceID, deviceName string, now time.Time, random io.Reader) ([]byte, error) {
	spaMsg, err := buildSPASpaMsgAt(seedRaw, deviceID, deviceName, now, random)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(spaDTLSClientHelloPrefix)+len(spaMsg))
	copy(out, spaDTLSClientHelloPrefix[:])

	recordLen := len(spaMsg) + 0xaf
	binary.BigEndian.PutUint16(out[0x0b:0x0d], uint16(recordLen))
	fragLen := len(spaMsg) + 0xa3
	out[0x0e], out[0x0f], out[0x10] = byte(fragLen>>16), byte(fragLen>>8), byte(fragLen)
	out[0x16], out[0x17], out[0x18] = byte(fragLen>>16), byte(fragLen>>8), byte(fragLen)
	if _, err := io.ReadFull(random, out[0x1b:0x1b+32]); err != nil {
		return nil, fmt.Errorf("random failed, err:%v", err)
	}
	extLen := len(spaMsg) + 0x75
	binary.BigEndian.PutUint16(out[0x45:0x47], uint16(extLen))
	binary.BigEndian.PutUint16(out[0xb6:0xb8], uint16(len(spaMsg)+4))
	copy(out[0xb8:0xbc], []byte{0x12, 0x34, 0x56, 0x78})
	copy(out[len(spaDTLSClientHelloPrefix):], spaMsg)
	return out, nil
}

func spaRandomDeviceID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return strings.ToLower(strings.TrimSpace(strconv.FormatInt(time.Now().UnixNano(), 16)))
	}
	return hex.EncodeToString(buf)
}

type spaDialer struct {
	retired    atomic.Bool
	seedRaw    string
	deviceID   string
	deviceName string
	base       func(context.Context, string, string) (net.Conn, error)

	mu      sync.Mutex
	knocks  map[string]*knockRecord
	pruneAt time.Time
}

type knockRecord struct {
	done  chan struct{}
	until time.Time
}

func New(target, seedRaw, deviceID string, base func(context.Context, string, string) (net.Conn, error)) (*Dialer, error) {
	seedRaw, err := CodeForGateway(target, seedRaw)
	if err != nil {
		return nil, err
	}
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		deviceID = spaRandomDeviceID()
	}
	hostname, _ := os.Hostname()
	dialer := new(Dialer)
	dialer.current.Store(&spaDialer{
		seedRaw:    seedRaw,
		deviceID:   deviceID,
		deviceName: hostname,
		base:       base,
		knocks:     make(map[string]*knockRecord),
	})
	return dialer, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d == nil {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	if !strings.HasPrefix(network, "tcp") {
		return d.current.Load().base(ctx, network, address)
	}
	return d.current.Load().dial(ctx, network, address, address)
}

// DialResourceContext changes only the UDP port. Both sockets must address
// the same IP, pinned by the caller before entering this layer.
func (d *Dialer) DialResourceContext(ctx context.Context, target netip.AddrPort, knockPort uint16) (net.Conn, error) {
	if !target.IsValid() || target.Port() == 0 || knockPort == 0 {
		return nil, errors.New("SPA 资源端口无效")
	}
	return d.current.Load().dial(ctx, "tcp", target.String(), netip.AddrPortFrom(target.Addr(), knockPort).String())
}

func (d *spaDialer) dial(ctx context.Context, network, address, udp string) (net.Conn, error) {
	if err := d.knock(ctx, udp, true); err != nil {
		return nil, fmt.Errorf("SPA 接入失败: %w", err)
	}
	conn, err := d.base(ctx, network, address)
	if err != nil && ctx.Err() == nil {
		if e := d.sendKnock(ctx, udp, true); e != nil {
			return nil, fmt.Errorf("SPA 接入重试失败: %w", e)
		}
		conn, err = d.base(ctx, network, address)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return &spaConn{Conn: conn, seed: d.seedRaw}, nil
}

// KnockContext sends a periodic UDP knock without opening a TCP connection.
// Wait for the repeat so the caller can cancel and join one whole round.
func (d *Dialer) KnockContext(ctx context.Context, address string) error {
	return d.current.Load().knock(ctx, address, false)
}

// Serialize the first UDP write for one destination without blocking other
// lines. A failed write must not suppress the next caller's attempt.
func (d *spaDialer) knock(ctx context.Context, address string, asyncRepeat bool) error {
	// The caller must pin a DNS result before UDP and TCP are dialed.
	// Allowing a hostname here would cause independent lookups.
	if target, err := netip.ParseAddrPort(address); err != nil || target.Port() == 0 {
		return errors.New("SPA 敲门需要已解析的 IP 地址和端口")
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		d.mu.Lock()
		now := time.Now()
		if !now.Before(d.pruneAt) {
			for addr, rec := range d.knocks {
				if !rec.until.IsZero() && !now.Before(rec.until) {
					delete(d.knocks, addr)
				}
			}
			d.pruneAt = now.Add(spaKnockThrottle)
		}
		if rec := d.knocks[address]; rec != nil {
			if rec.until.IsZero() {
				d.mu.Unlock()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-rec.done:
					continue
				}
			}
			// A pre-sleep throttle must not suppress the first knock on
			// wake. Keep the monotonic bound too in case the clock moves back.
			if now.Before(rec.until) && now.Round(0).Before(rec.until) {
				d.mu.Unlock()
				return nil
			}
		}
		rec := &knockRecord{done: make(chan struct{})}
		d.knocks[address] = rec
		d.mu.Unlock()

		err := d.sendKnock(ctx, address, asyncRepeat)
		d.mu.Lock()
		if err != nil {
			delete(d.knocks, address)
		} else {
			rec.until = time.Now().Add(spaKnockThrottle)
		}
		close(rec.done)
		d.mu.Unlock()
		return err
	}
}

func (d *spaDialer) sendKnock(ctx context.Context, address string, asyncRepeat bool) error {
	packet, err := buildSPAUDPMessage(d.seedRaw, d.deviceID, d.deviceName)
	if err != nil {
		return err
	}
	if err := d.sendKnockPacket(ctx, address, packet); err != nil {
		return err
	}
	repeat := func() error {
		timer := time.NewTimer(spaSecondKnockDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		if d.retired.Load() {
			return nil
		}
		secondCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		secondPacket, err := buildSPAUDPMessage(d.seedRaw, d.deviceID, d.deviceName)
		if err != nil {
			return err
		}
		return d.sendKnockPacket(secondCtx, address, secondPacket)
	}
	if !asyncRepeat {
		return repeat()
	}
	go func() { _ = repeat() }()
	return nil
}

func (d *spaDialer) sendKnockPacket(ctx context.Context, address string, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := d.base(ctx, "udp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	until := time.Now().Add(2 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	_ = conn.SetWriteDeadline(until)
	_, err = conn.Write(packet)
	return err
}

// spaConn marks a knocked connection. Never rewrite ClientHello in Write:
// the TLS stack must include the extension in its own handshake transcript.
type spaConn struct {
	net.Conn
	seed string
}
