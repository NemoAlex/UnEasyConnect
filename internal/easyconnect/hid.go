package easyconnect

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"uneasyconnect/internal/protocol"
)

const (
	defaultHIDMAC      = "00-00-00-00-00-00"
	defaultHIDHostName = "NOHOSTNAME"
	hidHexTable        = "0123456789ABCDEF"
)

type DeviceIdentity = protocol.DeviceIdentity

// CollectDeviceIdentity gathers EasyConnect HID fields for the current host
// using native OS APIs without invoking official EasyConnect binaries.
func CollectDeviceIdentity() (DeviceIdentity, error) {
	return collectDeviceIdentity()
}

// ParseManualHID validates optional user-supplied HID override settings.
// Returning (nil, nil) means automatic collection should be used.
func ParseManualHID(id, mac, hostname string) (*DeviceIdentity, error) {
	id = strings.TrimSpace(id)
	mac = strings.TrimSpace(mac)
	hostname = strings.TrimSpace(hostname)
	if id == "" {
		if mac != "" || hostname != "" {
			return nil, errors.New("vpn.easyconnect.hid.id is required when setting mac or hostname")
		}
		return nil, nil
	}
	normID, err := normalizeHIDHex(id, true)
	if err != nil {
		return nil, errors.New("vpn.easyconnect.hid.id must be 1 to 5 concatenated 32-character hexadecimal IDs")
	}
	normMAC, hostB64, err := ParseHIDMetadata(mac, hostname)
	if err != nil {
		return nil, err
	}
	return &DeviceIdentity{
		HID:      normID[:32],
		AllHID:   normID,
		MAC:      normMAC,
		HostName: hostB64,
	}, nil
}

// ParseHIDMetadata validates the optional fields even when the ID itself
// will only be available at login.
func ParseHIDMetadata(mac, hostname string) (normMAC, hostB64 string, err error) {
	mac, hostname = strings.TrimSpace(mac), strings.TrimSpace(hostname)
	if mac != "" {
		normMAC, err = normalizeHIDMAC(mac)
		if err != nil {
			return "", "", errors.New("vpn.easyconnect.hid.mac must be a 6-byte MAC address")
		}
	}
	if hostname != "" {
		if len(hostname) > 255 || strings.ContainsRune(hostname, 0) {
			return "", "", errors.New("vpn.easyconnect.hid.hostname must be a valid hostname")
		}
		hostB64 = base64.StdEncoding.EncodeToString([]byte(hostname))
	}
	return normMAC, hostB64, nil
}

func normalizeDeviceIdentity(id DeviceIdentity) (DeviceIdentity, error) {
	if id.AllHID == "" && id.HID != "" {
		id.AllHID = id.HID
	}
	if id.HID == "" && len(id.AllHID) >= 32 {
		id.HID = id.AllHID[:32]
	}
	var err error
	id.HID, err = normalizeHIDHex(id.HID, false)
	if err != nil {
		return DeviceIdentity{}, errors.New("invalid EasyConnect hardware ID")
	}
	id.AllHID, err = normalizeHIDHex(id.AllHID, true)
	if err != nil {
		return DeviceIdentity{}, errors.New("invalid EasyConnect hardware ID")
	}
	if id.MAC == "" {
		id.MAC = defaultHIDMAC
	} else {
		id.MAC, err = normalizeHIDMAC(id.MAC)
		if err != nil {
			return DeviceIdentity{}, errors.New("invalid EasyConnect hardware MAC")
		}
	}
	if id.HostName == "" {
		id.HostName = base64.StdEncoding.EncodeToString([]byte(defaultHIDHostName))
	}
	return id, nil
}

func normalizeHIDHex(s string, allowMulti bool) (string, error) {
	if len(s) == 0 || len(s)%32 != 0 {
		return "", errors.New("invalid HID length")
	}
	if !allowMulti && len(s) != 32 {
		return "", errors.New("single 32-char HID required")
	}
	if len(s) > 160 {
		return "", errors.New("HID exceeds maximum length")
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'F':
			out.WriteByte(c)
		case c >= 'a' && c <= 'f':
			out.WriteByte(c - 'a' + 'A')
		default:
			return "", errors.New("non-hex HID character")
		}
	}
	return out.String(), nil
}

func normalizeHIDMAC(s string) (string, error) {
	clean := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), ":", "-")
	parts := strings.Split(clean, "-")
	if len(parts) != 6 {
		return "", errors.New("invalid MAC")
	}
	for _, p := range parts {
		if len(p) != 2 {
			return "", errors.New("invalid MAC")
		}
		for i := 0; i < 2; i++ {
			c := p[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return "", errors.New("invalid MAC")
			}
		}
	}
	return clean, nil
}

func formatMACBytesLower(b []byte) string {
	if len(b) == 0 {
		return defaultHIDMAC
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	for i, v := range b {
		if i > 0 {
			sb.WriteByte('-')
		}
		fmt.Fprintf(&sb, "%02x", v)
	}
	return sb.String()
}

func md5UpperHex(data []byte) string {
	sum := md5.Sum(data)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// AddHardID combines two 32-character hardware digest strings using the
// position-wise ASCII-code modulo-16 rule observed in macOS ECAgent and Linux svpnservice.
func AddHardID(a, b string) (string, error) {
	if len(a) != 32 || len(b) != 32 {
		return "", errors.New("AddHardID requires two 32-byte strings")
	}
	var out [32]byte
	for i := 0; i < 32; i++ {
		// In C/C++ on ASCII inputs, signed char % 16 matches byte(c) % 16.
		av := int(int8(a[i])) % 16
		bv := int(int8(b[i])) % 16
		idx := (av + bv) % 16
		if idx < 0 {
			idx += 16
		}
		out[i] = hidHexTable[idx]
	}
	return string(out[:]), nil
}

// buildUnixDeviceIdentity implements the shared macOS/Linux inner combination
// and outer MD5 hashing pipeline.
func buildUnixDeviceIdentity(diskSerial, mac, hostB64 string) (DeviceIdentity, error) {
	combined := ""
	if diskSerial != "" {
		combined = md5UpperHex([]byte(diskSerial))
	}
	if mac != "" {
		macDigest := md5UpperHex([]byte(mac))
		if combined == "" {
			combined = macDigest
		} else {
			var err error
			combined, err = AddHardID(combined, macDigest)
			if err != nil {
				return DeviceIdentity{}, err
			}
		}
	}
	if combined == "" {
		return DeviceIdentity{}, errors.New("unable to collect EasyConnect hardware identity from host")
	}
	macField := mac
	if macField == "" {
		macField = defaultHIDMAC
	}
	if hostB64 == "" {
		hostB64 = base64.StdEncoding.EncodeToString([]byte(defaultHIDHostName))
	}
	hid := md5UpperHex([]byte(combined))
	allHID := hid + md5UpperHex([]byte(macField)) + md5UpperHex([]byte(hostB64))
	return DeviceIdentity{
		HID:      hid,
		AllHID:   allHID,
		MAC:      macField,
		HostName: hostB64,
	}, nil
}

// formatDarwinPlatformSerial formats the raw CFData bytes of
// IOPlatformExpertDevice's serial-number property matching ECAgent's get_disk_serial.
func formatDarwinPlatformSerial(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var buf [256]byte
	copy(buf[:], raw)
	cstr := func(b []byte) []byte {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return b[:i]
		}
		return b
	}
	p1 := cstr(buf[13:])
	p2 := cstr(buf[:])
	if len(p1) == 0 && len(p2) == 0 {
		return ""
	}
	out := make([]byte, 0, len(p1)+len(p2))
	out = append(out, p1...)
	out = append(out, p2...)
	return string(out)
}

// parseDarwinPlatformSerialPlist extracts the raw bytes of the first
// <key>serial-number</key><data>...</data> entry from `ioreg -rd1 -c IOPlatformExpertDevice -a`.
func parseDarwinPlatformSerialPlist(plistXML []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(plistXML))
	expectData := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ""
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "key":
			var key string
			if err := dec.DecodeElement(&key, &se); err != nil {
				return ""
			}
			expectData = key == "serial-number"
		case "data":
			if !expectData {
				continue
			}
			var encoded string
			if err := dec.DecodeElement(&encoded, &se); err != nil {
				return ""
			}
			clean := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
					return -1
				}
				return r
			}, encoded)
			raw, err := base64.StdEncoding.DecodeString(clean)
			if err != nil {
				return ""
			}
			return formatDarwinPlatformSerial(raw)
		default:
			if expectData {
				expectData = false
			}
		}
	}
	return ""
}

// parseNetworksetupMAC parses `networksetup -getmacaddress <iface>` output
// matching ECAgent's GetMacAddress extraction logic.
func parseNetworksetupMAC(output string) string {
	const prefix = "Ethernet Address: "
	line := lastLinePreserveNewline(output)
	if !strings.HasPrefix(line, prefix) {
		return ""
	}
	rest := line[len(prefix):]
	if len(rest) < 17 {
		return ""
	}
	cand := rest[:17]
	if _, err := normalizeHIDMAC(cand); err != nil {
		return ""
	}
	return strings.ReplaceAll(cand, ":", "-")
}

// lastLinePreserveNewline mimics a C fgets loop that keeps the final read line
// (including any trailing LF).
func lastLinePreserveNewline(s string) string {
	if s == "" {
		return ""
	}
	trimmed := s
	if strings.HasSuffix(trimmed, "\n") {
		if idx := strings.LastIndexByte(trimmed[:len(trimmed)-1], '\n'); idx >= 0 {
			return trimmed[idx+1:]
		}
		return trimmed
	}
	if idx := strings.LastIndexByte(trimmed, '\n'); idx >= 0 {
		return trimmed[idx+1:]
	}
	return trimmed
}

// parseLinuxSGIODiskSerial decodes the 10-word (20-byte) ATA IDENTIFY serial
// field at byte offset 20 matching svpnservice's SG_IO path:
// skips leading spaces, swaps each 16-bit LE word (high byte then low byte),
// skips zero bytes, preserves trailing spaces, and appends a single LF.
func parseLinuxSGIODiskSerial(identify []byte) string {
	if len(identify) < 40 {
		return ""
	}
	return parseLinuxSGIOWords(identify[20:40])
}

func parseLinuxSGIOWords(raw []byte) string {
	var out []byte
	seenNonSpace := false
	for i := 0; i+1 < len(raw); i += 2 {
		// Each 16-bit LE word in raw is [lowByte, highByte]; emit highByte then lowByte.
		pair := [2]byte{raw[i+1], raw[i]}
		for _, ch := range pair {
			if ch == 0 {
				continue
			}
			if !seenNonSpace && ch == ' ' {
				continue
			}
			seenNonSpace = true
			out = append(out, ch)
		}
	}
	out = append(out, '\n')
	return string(out)
}

// parseLinuxHDIOSerial decodes the 20-byte serial field at offset 20 from
// HDIO_GET_IDENTITY for legacy /dev/hd* paths (C-string, no swap, no LF).
func parseLinuxHDIOSerial(identify []byte) string {
	if len(identify) < 40 {
		return ""
	}
	field := identify[20:40]
	if i := bytes.IndexByte(field, 0); i >= 0 {
		field = field[:i]
	}
	return string(field)
}

// parseProcNetDev extracts interface names from /proc/net/dev matching
// `awk -F '[:|]+' '{print $1}'` with leading/trailing ASCII whitespace trimmed.
func parseProcNetDev(content string) []string {
	var names []string
	for _, line := range strings.Split(content, "\n") {
		if idx := strings.IndexAny(line, ":|"); idx >= 0 {
			line = line[:idx]
		}
		name := strings.TrimSpace(line)
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// winConvertToString implements SangforCore.dll's ConvertToString on ATA
// IDENTIFY 16-bit words (typically words 10..19): writes high byte then low
// byte, trims trailing spaces stopping before index 0, and returns the C-string
// prefix up to the first NUL byte.
func winConvertToString(words []uint16) string {
	if len(words) == 0 {
		return ""
	}
	buf := make([]byte, len(words)*2)
	pos := 0
	for _, w := range words {
		buf[pos] = byte((w >> 8) & 0xff)
		buf[pos+1] = byte(w & 0xff)
		pos += 2
	}
	for i := len(buf) - 1; i > 0 && buf[i] == ' '; i-- {
		buf[i] = 0
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		return string(buf[:i])
	}
	return string(buf)
}

// winFlipAndCodeBytes implements SangforCore.dll's flipAndCodeBytes used on
// IOCTL_STORAGE_QUERY_PROPERTY SerialNumber strings.
func winFlipAndCodeBytes(s string) string {
	n := len(s)
	if n == 0 {
		return ""
	}
	hexVal := func(b byte) byte {
		switch {
		case b >= '0' && b <= '9':
			return b - '0'
		case b >= 'A' && b <= 'F':
			return b - 'A' + 10
		case b >= 'a' && b <= 'f':
			return b - 'a' + 10
		default:
			return 0
		}
	}
	byteAt := func(idx int) byte {
		if idx < 0 || idx >= n {
			return 0
		}
		return s[idx]
	}
	var out []byte
	for i := 0; i < n; i += 4 {
		for _, off := range [2]int{2, 0} {
			val := (hexVal(byteAt(i+off)) << 4) + hexVal(byteAt(i+off+1))
			if val > 0 {
				out = append(out, val)
			}
		}
	}
	return string(out)
}

// winIsValidDiskSerial matches SangforCore.dll's `isalnum(s[0]) || isalnum(s[19])` check.
func winIsValidDiskSerial(s string) bool {
	isASCIIAlnum := func(b byte) bool {
		return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
	}
	if len(s) > 0 && isASCIIAlnum(s[0]) {
		return true
	}
	if len(s) > 19 && isASCIIAlnum(s[19]) {
		return true
	}
	return false
}

// winFormatVolumeSerial formats a Windows DWORD volume serial number using
// SangforCore.dll's exact byte order and mixed-case hex format:
// fmt.Sprintf("%02x%02X%02x%02x", b2, b0, b1, b3).
func winFormatVolumeSerial(serial uint32) string {
	b0 := byte(serial)
	b1 := byte(serial >> 8)
	b2 := byte(serial >> 16)
	b3 := byte(serial >> 24)
	return fmt.Sprintf("%02x%02X%02x%02x", b2, b0, b1, b3)
}

// winBuildDeviceIdentity assembles Windows GetHardIDAndMac (HID, MAC, HostName)
// and GetAllHardID (AllHID, 1..5 independent 32-char MD5 segments).
func winBuildDeviceIdentity(diskV2, diskV1 string, physMAC, bestMAC []byte, fallbackVolSerial, cVolSerial, hostname string) (DeviceIdentity, error) {
	var hid string
	switch {
	case diskV2 != "":
		hid = md5UpperHex([]byte(diskV2))
	case len(physMAC) > 0:
		hid = md5UpperHex(physMAC)
	case len(bestMAC) > 0:
		hid = md5UpperHex(bestMAC)
	case fallbackVolSerial != "":
		hid = md5UpperHex([]byte(fallbackVolSerial))
	case hostname != "":
		hid = md5UpperHex([]byte(hostname))
	}

	var all strings.Builder
	if diskV2 != "" {
		all.WriteString(md5UpperHex([]byte(diskV2)))
	}
	if diskV1 != "" {
		all.WriteString(md5UpperHex([]byte(diskV1)))
	}
	if len(physMAC) > 0 {
		all.WriteString(md5UpperHex(physMAC))
	}
	if len(bestMAC) > 0 {
		all.WriteString(md5UpperHex(bestMAC))
	}
	if cVolSerial != "" {
		all.WriteString(md5UpperHex([]byte(cVolSerial)))
	} else if hostname != "" {
		all.WriteString(md5UpperHex([]byte(hostname)))
	}

	allHID := all.String()
	if hid == "" && len(allHID) >= 32 {
		hid = allHID[:32]
	}
	if hid == "" || allHID == "" {
		return DeviceIdentity{}, errors.New("unable to collect EasyConnect hardware identity from host")
	}

	macField := defaultHIDMAC
	if len(physMAC) > 0 {
		macField = formatMACBytesLower(physMAC)
	} else if len(bestMAC) > 0 {
		macField = formatMACBytesLower(bestMAC)
	}

	hostName := hostname
	if hostName == "" {
		hostName = defaultHIDHostName
	}
	return DeviceIdentity{
		HID:      hid,
		AllHID:   allHID,
		MAC:      macField,
		HostName: base64.StdEncoding.EncodeToString([]byte(hostName)),
	}, nil
}

func (c *Client) resolveHID() (DeviceIdentity, error) {
	if c.cachedHID != nil {
		return *c.cachedHID, nil
	}
	collect := c.collectHID
	if collect == nil {
		collect = CollectDeviceIdentity
	}
	if c.hid != nil {
		id := *c.hid
		if id.MAC == "" || id.HostName == "" {
			if auto, err := collect(); err == nil {
				if id.MAC == "" {
					id.MAC = auto.MAC
				}
				if id.HostName == "" {
					id.HostName = auto.HostName
				}
			}
		}
		norm, err := normalizeDeviceIdentity(id)
		if err != nil {
			return DeviceIdentity{}, err
		}
		c.cachedHID = &norm
		return norm, nil
	}
	id, err := collect()
	if err != nil {
		return DeviceIdentity{}, errors.New("EasyConnect 硬件特征码采集失败，可在配置中手动指定 vpn.easyconnect.hid")
	}
	norm, err := normalizeDeviceIdentity(id)
	if err != nil {
		return DeviceIdentity{}, errors.New("EasyConnect 硬件特征码格式无效")
	}
	c.cachedHID = &norm
	return norm, nil
}

type hidStage string

const (
	hidVerification hidStage = "设备验证"
	hidEnrollment   hidStage = "设备登记"
)

func hidStepSucceeded(stage hidStage, fields map[string]string) bool {
	if fields["ErrorCode"] == "" {
		return fields["Result"] == "1"
	}
	if fields["ErrorCode"] != "1" {
		return false
	}
	switch fields["Result"] {
	case "1":
		return true
	case "9":
		// Only submithid can complete enrollment this way. The caller has
		// validated TwfID. Require the reply's own L3 session, never a cookie
		// inherited from a previous step. A second HID POST can return 20021.
		return stage == hidEnrollment && len(fields["TwfID"]) == l3SessionSize &&
			!hasNextAuth(fields) && fields["NextService"] == "" &&
			(fields["pwpErrorCode"] == "" || fields["pwpErrorCode"] == "0")
	case "2":
		return hasNextAuth(fields)
	case "", "0":
		if hasNextAuth(fields) {
			return true
		}
		// Password changes and expiry reminders are handled by Login.
		code, err := strconv.Atoi(fields["pwpErrorCode"])
		return err == nil && code > 0
	default:
		return false
	}
}

func hidDiagnostic(stage hidStage, fields map[string]string, parseErr error) error {
	if parseErr != nil {
		return fmt.Errorf("EasyConnect 硬件特征码认证未通过（%s：无法解析 VPN 服务器响应）", stage)
	}
	code := func(key string) string {
		v := fields[key]
		if v == "" {
			return "缺失"
		}
		if v == "-1" {
			return v
		}
		if len(v) > 5 || strings.Trim(v, "0123456789") != "" {
			return "异常"
		}
		return v
	}
	return fmt.Errorf("EasyConnect 硬件特征码认证未通过（%s：ErrorCode=%s, Result=%s, NextAuth=%s）", stage, code("ErrorCode"), code("Result"), code("NextAuth"))
}

func (c *Client) authenticateHID(ctx context.Context, allowEnrollment bool) ([]byte, hidStage, error) {
	id, err := c.resolveHID()
	if err != nil {
		return nil, "", err
	}
	cfg, err := c.request(ctx, "GET", "/por/hardid.csp?manual_submit=1&apiversion=1", nil)
	if err != nil {
		return nil, "", err
	}
	if err := deviceAuthError(cfg); err != nil {
		return nil, "", err
	}
	if ec := cfg["ErrorCode"]; ec != "" && ec != "1" {
		return nil, "", errors.New("EasyConnect 硬件特征码配置查询失败")
	}
	if err := c.updateAuthSession(cfg); err != nil {
		return nil, "", err
	}

	// Result=1 indicates gateway auto-collect / enrollment mode (submithid.csp).
	if cfg["Result"] == "1" {
		if !allowEnrollment {
			return nil, "", errors.New("VPN 服务器要求登记此设备，请手动重新连接")
		}
		return c.submitHID(ctx, id)
	}

	body, err := c.requestRaw(ctx, "POST", "/por/login_hid.csp?manual_submit=1&apiversion=1", url.Values{
		"hid":        {id.AllHID},
		"hostname":   {id.HostName},
		"macaddress": {id.MAC},
		"ignore":     {"0"},
	})
	if err != nil {
		return nil, "", err
	}
	parsed, parseErr := parseXML(body)
	// Initial logins enroll without prompting, even without a terminal.
	// Automatic reconnects may verify an existing device but never enroll it.
	code, service := parsed["ErrorCode"], parsed["NextService"]
	unbound := code == "20046" && (service == "" || service == "auth/hid" || service == "hid/hard_signature")
	request := service == "hid/hard_signature" && (code == "" || code == "1")
	if parseErr == nil && allowEnrollment && (unbound || request) {
		if err := c.updateAuthSession(parsed); err != nil {
			return nil, "", err
		}
		return c.submitHID(ctx, id)
	}
	return body, hidVerification, nil
}

func (c *Client) submitHID(ctx context.Context, id DeviceIdentity) ([]byte, hidStage, error) {
	body, err := c.requestRaw(ctx, "POST", "/por/submithid.csp?apiversion=1", url.Values{
		"hid":        {id.HID},
		"hostname":   {id.HostName},
		"macaddress": {id.MAC},
	})
	return body, hidEnrollment, err
}
