// Package dpi implements the OOB-injection and TLS ClientHello mutation
// techniques used to evade SNI-based DPI, inspired by the Alan-RIP-Dpi-Windows
// engine (re-implemented for UPN-Core).
package dpi

import (
	"math/rand"
	"strings"
)

// Emitter receives mutated stream fragments. OOB sends a single TCP urgent
// byte; Sleep introduces tiny pacing delays between fragments.
type Emitter interface {
	Write(p []byte) error
	OOB(b byte) error
	Sleep(ms int)
}

// Vector describes how the first TLS ClientHello flight is mutated.
type Vector struct {
	Name              string
	SplitMode         string // "", mid_host, sni_tag, sni_len, cipher_pivot, dual, triple
	OOBFirst          bool
	OOBSecond         bool
	ReframeMode       string // "", triple, fibonacci
	AlternateVersions bool
	OuterVersion      uint16
	Preamble          int
	MicroFragMin      int
	MicroFragMax      int
	FragDelayMs       int
	UplinkOOB         bool
	UplinkPacingBytes int
	UplinkChunkMin    int
	UplinkChunkMax    int
}

// IsOff reports whether the vector disables DPI mutation.
func (v Vector) IsOff() bool { return v.Name == "off" || v.Name == "direct" }

var autoVector = Vector{
	Name:              "auto",
	ReframeMode:       "triple",
	AlternateVersions: true,
	OuterVersion:      0x0303,
	OOBFirst:          true,
	UplinkOOB:         true,
	UplinkPacingBytes: 49152,
	UplinkChunkMin:    880,
	UplinkChunkMax:    1120,
}

var registry = map[string]Vector{
	"off": {
		Name: "off",
	},
	"sni-oob": {
		Name: "sni-oob", SplitMode: "mid_host", OOBFirst: true, OuterVersion: 0x0303,
		UplinkOOB: true, UplinkPacingBytes: 49152, UplinkChunkMin: 900, UplinkChunkMax: 1200,
	},
	"sni-tag-oob": {
		Name: "sni-tag-oob", SplitMode: "sni_tag", OOBFirst: true, OuterVersion: 0x0303,
		UplinkOOB: true, UplinkPacingBytes: 49152, UplinkChunkMin: 880, UplinkChunkMax: 1120,
	},
	"cipher-oob": {
		Name: "cipher-oob", SplitMode: "cipher_pivot", OOBFirst: true, OuterVersion: 0x0303,
		UplinkOOB: true, UplinkPacingBytes: 32768, UplinkChunkMin: 900, UplinkChunkMax: 1180,
	},
	"double-oob": {
		Name: "double-oob", SplitMode: "dual", OOBFirst: true, OOBSecond: true, OuterVersion: 0x0303,
		UplinkOOB: true, UplinkPacingBytes: 49152, UplinkChunkMin: 820, UplinkChunkMax: 1080,
	},
	"triple-records": {
		Name: "triple-records", ReframeMode: "triple", AlternateVersions: true, OuterVersion: 0x0303,
		OOBFirst: true, UplinkOOB: true, UplinkPacingBytes: 49152, UplinkChunkMin: 880, UplinkChunkMax: 1120,
	},
	"fibonacci-records": {
		Name: "fibonacci-records", ReframeMode: "fibonacci", OuterVersion: 0x0303, Preamble: 1,
		OOBFirst: true, UplinkOOB: true, UplinkPacingBytes: 49152, UplinkChunkMin: 900, UplinkChunkMax: 1200,
	},
	"micro-fragments": {
		Name: "micro-fragments", MicroFragMin: 6, MicroFragMax: 16, FragDelayMs: 1,
		UplinkOOB: true, UplinkPacingBytes: 16384, UplinkChunkMin: 420, UplinkChunkMax: 900,
	},
	"preamble-burst": {
		Name: "preamble-burst", Preamble: 4, SplitMode: "mid_host", OOBFirst: true, OuterVersion: 0x0304,
		UplinkOOB: true, UplinkPacingBytes: 49152, UplinkChunkMin: 880, UplinkChunkMax: 1120,
	},
}

// Names returns the selectable vectors in UI order.
func Names() []string {
	return []string{
		"auto", "off", "sni-oob", "sni-tag-oob", "cipher-oob", "double-oob",
		"triple-records", "fibonacci-records", "micro-fragments", "preamble-burst",
	}
}

// Normalize maps a user-supplied vector name to its canonical name.
func Normalize(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "auto" {
		return "auto"
	}
	if _, ok := registry[n]; ok {
		return n
	}
	return "auto"
}

// Lookup resolves a vector name (with "auto" expanded to its concrete vector).
func Lookup(name string) Vector {
	n := Normalize(name)
	if n == "auto" {
		return autoVector
	}
	return registry[n]
}

type sniInfo struct {
	extPos    int
	lenPos    int
	hostStart int
	hostEnd   int
	valid     bool
}

// parseSNI locates the server_name extension and host name inside a TLS
// ClientHello record. Offsets are relative to the start of the record.
func parseSNI(pkt []byte) sniInfo {
	var info sniInfo
	if len(pkt) < 5+4+34 || pkt[0] != 0x16 || pkt[5] != 0x01 {
		return info
	}
	recordLen := int(pkt[3])<<8 | int(pkt[4])
	recEnd := 5 + recordLen
	if recEnd > len(pkt) {
		recEnd = len(pkt)
	}
	p := 5 + 4 + 34
	if p+1 > recEnd {
		return info
	}
	sidLen := int(pkt[p])
	p += 1 + sidLen
	if p+2 > recEnd {
		return info
	}
	csLen := int(pkt[p])<<8 | int(pkt[p+1])
	p += 2 + csLen
	if p+1 > recEnd {
		return info
	}
	compLen := int(pkt[p])
	p += 1 + compLen
	if p+2 > recEnd {
		return info
	}
	extTotal := int(pkt[p])<<8 | int(pkt[p+1])
	p += 2
	extEnd := p + extTotal
	if extEnd > recEnd {
		extEnd = recEnd
	}
	for p+4 <= extEnd {
		extType := int(pkt[p])<<8 | int(pkt[p+1])
		extLen := int(pkt[p+2])<<8 | int(pkt[p+3])
		eStart := p + 4
		eEnd := eStart + extLen
		if eEnd > extEnd {
			break
		}
		if extType == 0 && eStart+5 <= eEnd {
			nameLen := int(pkt[eStart+3])<<8 | int(pkt[eStart+4])
			hStart := eStart + 5
			hEnd := hStart + nameLen
			if hEnd > eEnd {
				hEnd = eEnd
			}
			if hEnd > hStart {
				info = sniInfo{extPos: p, lenPos: p + 2, hostStart: hStart, hostEnd: hEnd, valid: true}
				return info
			}
		}
		p = eEnd
	}
	return info
}

func tlsRecordEnd(payload []byte) (int, bool) {
	if len(payload) < 10 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
		return 0, false
	}
	recLen := int(payload[3])<<8 | int(payload[4])
	end := 5 + recLen
	if end > len(payload) {
		end = len(payload)
	}
	if end < 10 {
		return 0, false
	}
	return end, true
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func sanitizeCuts(cuts []int, n int) []int {
	out := cuts[:0]
	last := 0
	for _, c := range cuts {
		if c <= last || c <= 0 || c >= n {
			continue
		}
		out = append(out, c)
		last = c
	}
	return out
}

func emitPreamble(em Emitter, count int, outer uint16) {
	if count <= 0 {
		return
	}
	versions := []uint16{0x0301, 0x0303, outer, 0x0303}
	for i := 0; i < count; i++ {
		v := versions[i%len(versions)]
		if outer == 0 && i == 2 {
			v = 0x0303
		}
		_ = em.Write([]byte{0x16, byte(v >> 8), byte(v), 0x00, 0x00})
	}
}

func (v Vector) writePart(em Emitter, data []byte) {
	if len(data) == 0 {
		return
	}
	if v.MicroFragMin > 0 {
		pos := 0
		for pos < len(data) {
			min := v.MicroFragMin
			max := v.MicroFragMax
			if max < min {
				max = min
			}
			step := min
			if max > min {
				step += rand.Intn(max - min + 1)
			}
			end := pos + step
			if end > len(data) {
				end = len(data)
			}
			_ = em.Write(data[pos:end])
			pos = end
			if v.FragDelayMs > 0 {
				em.Sleep(v.FragDelayMs)
			}
		}
		return
	}
	_ = em.Write(data)
}

// MutateClientHello writes payload (starting with a TLS ClientHello) to em
// using the vector's mutation plan. It returns false when payload is not a
// TLS ClientHello or the vector is off.
func MutateClientHello(em Emitter, payload []byte, v Vector) bool {
	if v.IsOff() {
		return false
	}
	recEnd, ok := tlsRecordEnd(payload)
	if !ok {
		return false
	}
	info := parseSNI(payload)
	outer := v.OuterVersion
	if outer == 0 {
		outer = 0x0303
	}
	if v.ReframeMode != "" {
		if emitReframed(em, payload, recEnd, info, v, outer) {
			return true
		}
	}
	return emitSplit(em, payload, info, v, outer)
}

func emitReframed(em Emitter, payload []byte, recEnd int, info sniInfo, v Vector, outer uint16) bool {
	hs := payload[5:recEnd]
	if len(hs) < 8 {
		return false
	}
	var sizes []int
	if v.ReframeMode == "fibonacci" {
		base := len(hs) / 3
		if info.valid {
			base = clampInt(info.hostStart-5, 4, len(hs)-1)
		}
		sizes = append(sizes, base)
		sizes = append(sizes, 1, 2, 3, 5, 8, 13)
	} else {
		pre := len(hs) / 3
		mid := len(hs) / 3
		if info.valid {
			hsS := clampInt(info.hostStart-5-4, 4, len(hs)-2)
			hsE := clampInt(info.hostEnd-5, hsS+2, len(hs))
			m := (hsE - hsS) / 2
			if m < 1 {
				m = 1
			}
			pre, mid = hsS, m
		}
		sizes = append(sizes, pre, mid)
	}
	ver := func(idx int) uint16 {
		if v.AlternateVersions {
			if idx%2 == 0 {
				return 0x0301
			}
			return 0x0303
		}
		return outer
	}
	var frames [][]byte
	pos := 0
	for idx, sz := range sizes {
		if pos >= len(hs) {
			break
		}
		step := sz
		if step < 1 {
			step = 1
		}
		if pos+step > len(hs) {
			step = len(hs) - pos
		}
		hdr := []byte{0x16, byte(ver(idx) >> 8), byte(ver(idx)), byte(step >> 8), byte(step)}
		frames = append(frames, append(hdr, hs[pos:pos+step]...))
		pos += step
	}
	if pos < len(hs) {
		rem := len(hs) - pos
		idx := len(frames)
		hdr := []byte{0x16, byte(ver(idx) >> 8), byte(ver(idx)), byte(rem >> 8), byte(rem)}
		frames = append(frames, append(hdr, hs[pos:]...))
	}
	if len(frames) == 0 {
		return false
	}
	emitPreamble(em, v.Preamble, outer)
	for i, fr := range frames {
		v.writePart(em, fr)
		if i == 0 && v.OOBFirst && len(frames) > 1 {
			_ = em.OOB(byte('A' + rand.Intn(26)))
		} else if i == 1 && v.OOBSecond && len(frames) > 2 {
			_ = em.OOB(byte('a' + rand.Intn(26)))
		}
		if v.FragDelayMs > 0 && i < len(frames)-1 {
			em.Sleep(v.FragDelayMs)
		}
	}
	if recEnd < len(payload) {
		_ = em.Write(payload[recEnd:])
	}
	return true
}

func emitSplit(em Emitter, payload []byte, info sniInfo, v Vector, outer uint16) bool {
	recEnd, _ := tlsRecordEnd(payload)
	if recEnd <= 0 || recEnd > len(payload) {
		recEnd = len(payload)
	}
	rec := payload[:recEnd]
	n := len(rec)
	if n < 8 {
		return false
	}
	mutated := append([]byte(nil), rec...)
	mutated[1] = byte(outer >> 8)
	mutated[2] = byte(outer)
	stride := 120 + rand.Intn(241)
	var cuts []int
	switch v.SplitMode {
	case "mid_host":
		if info.valid {
			cuts = []int{(info.hostStart + info.hostEnd) / 2}
		} else {
			cuts = []int{n / 2}
		}
	case "sni_tag":
		if info.valid {
			cuts = []int{info.extPos + 2}
		} else {
			cuts = []int{clampInt(n/2, 1, 52)}
		}
	case "sni_len":
		if info.valid {
			cuts = []int{info.lenPos + 2}
		} else {
			cuts = []int{clampInt(n/2, 1, 52)}
		}
	case "cipher_pivot":
		cuts = []int{clampInt(47, 1, n-1)}
	case "dual":
		var c1 int
		if info.valid {
			c1 = info.hostStart + 1
		} else {
			c1 = n / 2
		}
		cuts = []int{c1, c1 + stride}
	case "triple":
		if info.valid {
			pre := clampInt(info.hostStart-4, 4, n-2)
			mid := clampInt((info.hostStart+info.hostEnd)/2, pre+1, n-1)
			cuts = []int{pre, mid}
		} else {
			cuts = []int{n / 3, 2 * n / 3}
		}
	default:
		cuts = []int{n / 2}
	}
	cuts = sanitizeCuts(cuts, n)
	if len(cuts) == 0 {
		cuts = []int{n / 2}
	}
	emitPreamble(em, v.Preamble, outer)
	pos := 0
	idx := 0
	points := append(append([]int(nil), cuts...), n)
	for _, cut := range points {
		if cut <= pos {
			continue
		}
		v.writePart(em, mutated[pos:cut])
		pos = cut
		if pos < n {
			if (idx == 0 && v.OOBFirst) || (idx == 1 && v.OOBSecond) {
				_ = em.OOB(byte('A' + rand.Intn(26)))
			}
			if v.FragDelayMs > 0 {
				em.Sleep(v.FragDelayMs)
			}
		}
		idx++
	}
	if recEnd < len(payload) {
		_ = em.Write(payload[recEnd:])
	}
	return true
}
