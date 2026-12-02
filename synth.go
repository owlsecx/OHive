package main

import (
	"encoding/binary"
	"time"
)

// buildSyntheticHive produces a *structurally valid* regf hive with a small
// key tree (root → "Run" with a REG_SZ autorun value and a REG_DWORD), so the
// real cell parser and the detections can be exercised offline end-to-end.
func buildSyntheticHive() []byte {
	const binsBase = 0x1000
	bins := make([]byte, 0, 0x1000)
	// hbin header (32 bytes): "hbin", file offset (0), size.
	hb := make([]byte, 32)
	copy(hb[0:], []byte("hbin"))
	binary.LittleEndian.PutUint32(hb[0x8:], 0x1000)
	bins = append(bins, hb...)

	alloc := func(payload []byte) uint32 {
		sz := 4 + len(payload)
		if sz%8 != 0 {
			sz += 8 - sz%8
		}
		rel := uint32(len(bins)) // offset relative to bins base (0x1000)
		cell := make([]byte, sz)
		binary.LittleEndian.PutUint32(cell[0:], uint32(int32(-sz))) // allocated
		copy(cell[4:], payload)
		bins = append(bins, cell...)
		return rel
	}
	ft := timeToFiletime(time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC))

	// Leaf data first so parents can reference their offsets.
	sz := []byte("powershell.exe")
	u16 := make([]byte, 0, len(sz)*2+2)
	for _, c := range sz {
		u16 = append(u16, byte(c), 0)
	}
	u16 = append(u16, 0, 0)
	dataOff := alloc(u16)

	vk1 := vkPayload("Backdoor", 1 /*REG_SZ*/, uint32(len(u16)), dataOff, false)
	vk1Off := alloc(vk1)
	// REG_DWORD stored inline (value 5).
	var inlineDword [4]byte
	binary.LittleEndian.PutUint32(inlineDword[:], 5)
	vk2 := vkPayloadInline("Count", 4 /*REG_DWORD*/, inlineDword[:])
	vk2Off := alloc(vk2)

	vlist := make([]byte, 8)
	binary.LittleEndian.PutUint32(vlist[0:], vk1Off)
	binary.LittleEndian.PutUint32(vlist[4:], vk2Off)
	vlistOff := alloc(vlist)

	child := nkPayload("Run", 0x20, ft, 0, 0xffffffff, 2, vlistOff)
	childOff := alloc(child)

	lf := make([]byte, 4+8)
	copy(lf[0:], []byte("lf"))
	binary.LittleEndian.PutUint16(lf[2:], 1) // one entry
	binary.LittleEndian.PutUint32(lf[4:], childOff)
	copy(lf[8:], []byte("Run_")) // hash field (ignored by parser)
	lfOff := alloc(lf)

	root := nkPayload("ROOT", 0x2c, ft, 1, lfOff, 0, 0xffffffff)
	rootOff := alloc(root)

	// Base block.
	buf := make([]byte, binsBase+len(bins))
	copy(buf[0:], []byte("regf"))
	binary.LittleEndian.PutUint32(buf[0x4:], 1)
	binary.LittleEndian.PutUint32(buf[0x8:], 1)
	binary.LittleEndian.PutUint64(buf[0x0C:], ft)
	binary.LittleEndian.PutUint32(buf[0x14:], 1) // major
	binary.LittleEndian.PutUint32(buf[0x18:], 3) // minor
	binary.LittleEndian.PutUint32(buf[0x1C:], 1) // file type (primary)
	binary.LittleEndian.PutUint32(buf[0x20:], 1) // file format (direct memory load)
	binary.LittleEndian.PutUint32(buf[0x24:], rootOff)
	binary.LittleEndian.PutUint32(buf[0x28:], uint32(len(bins)))
	binary.LittleEndian.PutUint32(buf[0x2C:], 1) // clustering
	copy(buf[0x30:], utf16leBytes("SYNTH"))
	// base-block checksum: XOR of the first 0x1FC bytes as little-endian u32s.
	var xs uint32
	for i := 0; i < 0x1FC; i += 4 {
		xs ^= binary.LittleEndian.Uint32(buf[i:])
	}
	if xs == 0xffffffff {
		xs = 0xfffffffe
	}
	if xs == 0 {
		xs = 1
	}
	binary.LittleEndian.PutUint32(buf[0x1FC:], xs)
	copy(buf[binsBase:], bins)
	return buf
}

func utf16leBytes(s string) []byte {
	out := make([]byte, 0, len(s)*2+2)
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8))
	}
	out = append(out, 0, 0)
	return out
}

func timeToFiletime(t time.Time) uint64 {
	// 100-ns intervals since 1601-01-01.
	const epochDiff = 11644473600 // seconds 1601→1970
	return uint64((t.Unix() + epochDiff)) * 10000000
}

func nkPayload(name string, flags uint16, ft uint64, numSub, subListOff, numVal, valListOff uint32) []byte {
	p := make([]byte, 0x4C+len(name))
	copy(p[0:], []byte("nk"))
	binary.LittleEndian.PutUint16(p[2:], flags)
	binary.LittleEndian.PutUint64(p[4:], ft)
	binary.LittleEndian.PutUint32(p[0x10:], 0xffffffff) // parent
	binary.LittleEndian.PutUint32(p[0x14:], numSub)
	binary.LittleEndian.PutUint32(p[0x1C:], subListOff)
	binary.LittleEndian.PutUint32(p[0x24:], numVal)
	binary.LittleEndian.PutUint32(p[0x28:], valListOff)
	binary.LittleEndian.PutUint32(p[0x2C:], 0xffffffff) // security
	binary.LittleEndian.PutUint32(p[0x30:], 0xffffffff) // class
	binary.LittleEndian.PutUint16(p[0x48:], uint16(len(name)))
	copy(p[0x4C:], []byte(name)) // ASCII (flags&0x20)
	return p
}

func vkPayload(name string, typ, dataLen, dataOff uint32, _ bool) []byte {
	p := make([]byte, 0x14+len(name))
	copy(p[0:], []byte("vk"))
	binary.LittleEndian.PutUint16(p[2:], uint16(len(name)))
	binary.LittleEndian.PutUint32(p[4:], dataLen)
	binary.LittleEndian.PutUint32(p[8:], dataOff)
	binary.LittleEndian.PutUint32(p[0x0C:], typ)
	binary.LittleEndian.PutUint16(p[0x10:], 0x0001) // ASCII name
	copy(p[0x14:], []byte(name))
	return p
}

func vkPayloadInline(name string, typ uint32, data []byte) []byte {
	p := make([]byte, 0x14+len(name))
	copy(p[0:], []byte("vk"))
	binary.LittleEndian.PutUint16(p[2:], uint16(len(name)))
	binary.LittleEndian.PutUint32(p[4:], 0x80000000|uint32(len(data))) // inline flag
	copy(p[8:], data)                                                  // data lives in the offset field
	binary.LittleEndian.PutUint32(p[0x0C:], typ)
	binary.LittleEndian.PutUint16(p[0x10:], 0x0001)
	copy(p[0x14:], []byte(name))
	return p
}
