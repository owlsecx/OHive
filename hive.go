package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

type HiveHeader struct {
	Signature    string
	Seq1, Seq2   uint32
	Timestamp    time.Time
	Major, Minor uint32
	FileName     string
	RootOffset   uint32
	HbinsSize    uint32
}

type HiveKey struct {
	Name      string
	Timestamp time.Time
	Values    []HiveValue
}

type HiveValue struct {
	Name        string
	Type        uint32
	TypeName    string
	Data        []byte
	DataPreview string
}

var regValueTypes = map[uint32]string{
	0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
	5: "REG_DWORD_BE", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
	9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}

func parseHiveHeader(data []byte) (*HiveHeader, []Finding) {
	findings := []Finding{}
	h := &HiveHeader{}
	if len(data) < 0x200 {
		findings = append(findings, Finding{Severity: "critical", Title: "Hive too small", Category: "format", Mitre: []string{"T1112"}, Location: "hive"})
		return h, findings
	}
	h.Signature = string(data[0:4])
	if h.Signature != "regf" {
		findings = append(findings, Finding{Severity: "high", Title: "Bad hive signature", Evidence: h.Signature, Category: "format", Mitre: []string{"T1112"}, Location: "hive"})
	}
	h.Seq1 = u32le(data, 0x4)
	h.Seq2 = u32le(data, 0x8)
	h.Timestamp = filetimeToTime(u64le(data, 0x0C))
	h.Major = u32le(data, 0x14)
	h.Minor = u32le(data, 0x18)
	h.RootOffset = u32le(data, 0x24)
	h.HbinsSize = u32le(data, 0x28)
	h.FileName = utf16leToString(data[0x30 : 0x30+64])
	if h.Seq1 != h.Seq2 {
		findings = append(findings, Finding{Severity: "medium", Title: "Hive sequence numbers mismatch (dirty hive?)", Evidence: fmt.Sprintf("%d!=%d", h.Seq1, h.Seq2), Category: "integrity", Mitre: []string{"T1112"}, Location: "hive"})
	}
	return h, findings
}

func wideText(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func scanHiveCells(data []byte) []Finding {
	findings := []Finding{}
	// scan for ASCII key/value interesting strings
	needles := []struct{ N, Sev, Mitre, Title string }{
		{"\\Run", "medium", "T1547.001", "Autorun Run key string"},
		{"RunOnce", "medium", "T1547.001", "RunOnce string"},
		{"AppInit_DLLs", "high", "T1546.010", "AppInit_DLLs"},
		{"Image File Execution Options", "high", "T1546.012", "IFEO"},
		{"Userinit", "medium", "T1547.001", "Userinit"},
		{"powershell", "medium", "T1059.001", "PowerShell reference"},
		{"cmd.exe", "low", "T1059.003", "cmd.exe reference"},
		{"Services\\", "info", "T1543.003", "Services path"},
	}
	s := string(data)
	for _, n := range needles {
		wide := string(wideText(n.N))
		if strings.Contains(s, n.N) || strings.Contains(s, wide) {
			findings = append(findings, Finding{Severity: n.Sev, Title: n.Title, Evidence: n.N, Category: "hive-scan", Mitre: []string{n.Mitre}, Location: "hive", Tags: []string{n.N}})
		}
	}
	// hbin count
	count := strings.Count(s, "hbin")
	findings = append(findings, Finding{Severity: "info", Title: "hbin markers", Evidence: fmt.Sprintf("%d", count), Category: "structure", Mitre: []string{"T1112"}, Location: "hive"})
	return findings
}

// ============================================================
//  Real regf cell parser — hbin / nk / vk / lf / lh / li / ri
//  Cell offsets are relative to the hive-bins base (0x1000).
// ============================================================

const binsBase = 0x1000

type RegValue struct {
	Name     string
	Type     uint32
	TypeName string
	Data     []byte
}

type RegKey struct {
	Path     string
	Name     string
	Modified time.Time
	Values   []RegValue
	NumSub   uint32
	NumVal   uint32
}

type Hive struct {
	data       []byte
	header     *HiveHeader
	Keys       []*RegKey
	valueCount int
	truncated  bool
}

// cell returns the payload of the cell at bins-relative offset `rel`
// (the bytes after the 4-byte size field), or nil if out of range.
func (hv *Hive) cell(rel uint32) []byte {
	if rel == 0xffffffff {
		return nil
	}
	abs := binsBase + int(rel)
	if abs < binsBase || abs+4 > len(hv.data) {
		return nil
	}
	sz := int32(binary.LittleEndian.Uint32(hv.data[abs:]))
	if sz < 0 {
		sz = -sz
	}
	if sz < 4 {
		return nil
	}
	end := abs + int(sz)
	if end > len(hv.data) {
		end = len(hv.data)
	}
	return hv.data[abs+4 : end]
}

// latin1: compressed names hold one byte per letter.
func latin1(raw []byte) string {
	out := make([]rune, len(raw))
	for i, b := range raw {
		out[i] = rune(b)
	}
	return string(out)
}

func decodeKeyName(p []byte, flags uint16, nlen int) string {
	if 0x4C+nlen > len(p) || nlen < 0 {
		return ""
	}
	raw := p[0x4C : 0x4C+nlen]
	if flags&0x20 != 0 { // KEY_COMP_NAME → Latin-1/ASCII
		return latin1(raw)
	}
	return utf16leToString(raw)
}

func parseHive(data []byte) (*Hive, error) {
	h, _ := parseHiveHeader(data)
	if h.Signature != "regf" {
		return nil, fmt.Errorf("not a regf hive (signature %q)", h.Signature)
	}
	if len(data) < binsBase+32 {
		return nil, fmt.Errorf("hive too small (%d bytes)", len(data))
	}
	hv := &Hive{data: data, header: h}
	visited := map[uint32]bool{}
	const maxKeys = 500000
	var walk func(rel uint32, path string, depth int)
	walk = func(rel uint32, path string, depth int) {
		if rel == 0xffffffff || visited[rel] || depth > 512 || len(hv.Keys) >= maxKeys {
			if len(hv.Keys) >= maxKeys {
				hv.truncated = true
			}
			return
		}
		visited[rel] = true
		p := hv.cell(rel)
		if len(p) < 0x4C || string(p[0:2]) != "nk" {
			return
		}
		flags := binary.LittleEndian.Uint16(p[2:])
		ft := binary.LittleEndian.Uint64(p[4:])
		numSub := binary.LittleEndian.Uint32(p[0x14:])
		subListOff := binary.LittleEndian.Uint32(p[0x1C:])
		numVal := binary.LittleEndian.Uint32(p[0x24:])
		valListOff := binary.LittleEndian.Uint32(p[0x28:])
		nlen := int(binary.LittleEndian.Uint16(p[0x48:]))
		name := decodeKeyName(p, flags, nlen)
		full := path
		if path == "" {
			full = name
		} else {
			full = path + "\\" + name
		}
		k := &RegKey{Path: full, Name: name, Modified: filetimeToTime(ft), NumSub: numSub, NumVal: numVal}
		k.Values = hv.readValues(valListOff, numVal)
		hv.valueCount += len(k.Values)
		hv.Keys = append(hv.Keys, k)

		for _, childOff := range hv.subkeyOffsets(subListOff, 0) {
			walk(childOff, full, depth+1)
		}
	}
	walk(h.RootOffset, "", 0)
	if len(hv.Keys) == 0 {
		return nil, errors.New("no keys parsed (unsupported or corrupt hive)")
	}
	return hv, nil
}

// subkeyOffsets resolves lf/lh/li/ri subkey lists into child nk offsets.
func (hv *Hive) subkeyOffsets(rel uint32, depth int) []uint32 {
	if rel == 0xffffffff || depth > 32 {
		return nil
	}
	p := hv.cell(rel)
	if len(p) < 4 {
		return nil
	}
	sig := string(p[0:2])
	count := int(binary.LittleEndian.Uint16(p[2:]))
	var out []uint32
	switch sig {
	case "lf", "lh": // hash leaf: {u32 offset, u32 hash} per entry
		for i := 0; i < count; i++ {
			off := 4 + i*8
			if off+4 > len(p) {
				break
			}
			out = append(out, binary.LittleEndian.Uint32(p[off:]))
		}
	case "li": // index leaf: u32 offsets
		for i := 0; i < count; i++ {
			off := 4 + i*4
			if off+4 > len(p) {
				break
			}
			out = append(out, binary.LittleEndian.Uint32(p[off:]))
		}
	case "ri": // index root: u32 offsets to sublists
		for i := 0; i < count; i++ {
			off := 4 + i*4
			if off+4 > len(p) {
				break
			}
			out = append(out, hv.subkeyOffsets(binary.LittleEndian.Uint32(p[off:]), depth+1)...)
		}
	}
	return out
}

func (hv *Hive) readValues(listRel, numVal uint32) []RegValue {
	if listRel == 0xffffffff || numVal == 0 || numVal > 100000 {
		return nil
	}
	list := hv.cell(listRel)
	if len(list) < int(numVal)*4 {
		if len(list) < 4 {
			return nil
		}
		numVal = uint32(len(list) / 4)
	}
	var vals []RegValue
	for i := uint32(0); i < numVal; i++ {
		voff := binary.LittleEndian.Uint32(list[i*4:])
		if v, ok := hv.readValue(voff); ok {
			vals = append(vals, v)
		}
	}
	return vals
}

func (hv *Hive) readValue(rel uint32) (RegValue, bool) {
	p := hv.cell(rel)
	if len(p) < 0x14 || string(p[0:2]) != "vk" {
		return RegValue{}, false
	}
	nlen := int(binary.LittleEndian.Uint16(p[2:]))
	dataLen := binary.LittleEndian.Uint32(p[4:])
	dataOff := binary.LittleEndian.Uint32(p[8:])
	typ := binary.LittleEndian.Uint32(p[0x0C:])
	flags := binary.LittleEndian.Uint16(p[0x10:])
	name := "(Default)"
	if nlen > 0 && 0x14+nlen <= len(p) {
		raw := p[0x14 : 0x14+nlen]
		if flags&0x0001 != 0 {
			name = latin1(raw)
		} else {
			name = utf16leToString(raw)
		}
	}
	var data []byte
	inline := dataLen&0x80000000 != 0
	realLen := int(dataLen & 0x7fffffff)
	if inline {
		n := realLen
		if n > 4 {
			n = 4
		}
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, dataOff)
		data = buf[:n]
	} else if realLen > 0 {
		dc := hv.cell(dataOff)
		if realLen > 16344 && len(dc) >= 8 && string(dc[0:2]) == "db" {
			data = hv.readBigData(dc, realLen)
		} else if dc != nil {
			if realLen > len(dc) {
				realLen = len(dc)
			}
			data = append([]byte(nil), dc[:realLen]...)
		}
	}
	return RegValue{Name: name, Type: typ, TypeName: regValueTypes[typ], Data: data}, true
}

// readBigData reassembles REG big-data (db) fragment lists.
func (hv *Hive) readBigData(db []byte, total int) []byte {
	if len(db) < 8 {
		return nil
	}
	nseg := int(binary.LittleEndian.Uint16(db[2:]))
	listOff := binary.LittleEndian.Uint32(db[4:])
	list := hv.cell(listOff)
	if list == nil {
		return nil
	}
	var out []byte
	for i := 0; i < nseg && (i*4+4) <= len(list); i++ {
		seg := hv.cell(binary.LittleEndian.Uint32(list[i*4:]))
		chunk := seg
		if len(chunk) > 16344 {
			chunk = chunk[:16344]
		}
		out = append(out, chunk...)
	}
	if len(out) > total {
		out = out[:total]
	}
	return out
}

// renderValueData formats value data per type for display.
func renderValueData(v RegValue) string {
	switch v.Type {
	case 1, 2, 6: // REG_SZ / EXPAND_SZ / LINK
		return utf16leToString(v.Data)
	case 4: // REG_DWORD (LE)
		if len(v.Data) >= 4 {
			return fmt.Sprintf("0x%08x (%d)", binary.LittleEndian.Uint32(v.Data), binary.LittleEndian.Uint32(v.Data))
		}
	case 5: // REG_DWORD_BE
		if len(v.Data) >= 4 {
			return fmt.Sprintf("0x%08x", binary.BigEndian.Uint32(v.Data))
		}
	case 11: // REG_QWORD
		if len(v.Data) >= 8 {
			return fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(v.Data))
		}
	case 7: // REG_MULTI_SZ
		return strings.Join(splitMultiSZ(v.Data), " | ")
	}
	// REG_BINARY and fallbacks: hex preview
	if len(v.Data) == 0 {
		return "(empty)"
	}
	max := 32
	if len(v.Data) < max {
		max = len(v.Data)
	}
	return hex.EncodeToString(v.Data[:max]) + cond(len(v.Data) > max, "…", "")
}

func splitMultiSZ(b []byte) []string {
	s := utf16leToStringKeepAll(b)
	parts := strings.Split(s, "\x00")
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func utf16leToStringKeepAll(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}
