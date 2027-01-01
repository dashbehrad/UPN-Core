package desync

import (
	"cmp"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
)

// Segment is one piece of a ClientHello to write, and whether it is lazy. A
// lazy segment is written with TTL 1 and the default TTL is restored right
// after, so the kernel retransmits it after the segments that follow it have
// arrived.
type Segment struct {
	Packet []byte
	Lazy   bool
}

// Cut marks where a segment starts in the data a plan cuts, and whether that
// segment is lazy. The data before the first cut is a segment that is not
// lazy. Cuts are applied in increasing order of At; a cut flags the segment it
// starts, so the last segment of the data can be lazy too.
type Cut struct {
	At   int
	Lazy bool
}

// Plan returns the segments hello is written as under cfg. It is a pure
// function: the segments are views into a copy of the record.
//
// ModeOff makes the whole hello one segment. ModeSplit applies the cuts of
// Config.SplitMode without any lazy segment. ModeDisorder, and the real
// segments of ModeFake and ModeAuto, apply the same cuts with lazy and normal
// segments alternating; with split mode none that is one non-lazy segment, so
// disorder does nothing.
//
// An error is returned for an unknown mode, an unknown split mode, the sni
// split mode on a hello without an SNI, and a hello too short for the split
// mode; callers then write the hello as one segment.
func Plan(hello *ClientHello, cfg Config) ([]Segment, error) {
	if hello == nil || hello.Len() == 0 {
		return nil, errors.New("desync: plan: empty ClientHello")
	}
	cfg = cfg.Normalize()
	raw := hello.Raw()
	switch cfg.Mode {
	case ModeOff:
		return []Segment{{Packet: raw}}, nil
	case ModeSplit:
		cuts, err := planCuts(hello, cfg.SplitMode, false)
		if err != nil {
			return nil, err
		}
		return ApplyCuts(raw, cuts), nil
	case ModeDisorder, ModeFake, ModeAuto:
		cuts, err := planCuts(hello, cfg.SplitMode, true)
		if err != nil {
			return nil, err
		}
		return ApplyCuts(raw, cuts), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownMode, string(cfg.Mode))
	}
}

// planCuts returns where hello is cut under splitMode. With disorder, the
// segments alternate lazy and normal as the split mode describes.
func planCuts(hello *ClientHello, splitMode string, disorder bool) ([]Cut, error) {
	spec, err := parseSplitMode(splitMode)
	if err != nil {
		return nil, err
	}
	n := hello.Len()
	switch spec.kind {
	case splitKindSNI:
		start, end, ok := hello.SNIOffset()
		if !ok {
			return nil, fmt.Errorf("%w: split mode sni needs a ClientHello with an SNI", ErrSNINotFound)
		}
		return sniCuts(n, start, end, disorder)
	case splitKindRandom:
		return randomCuts(n, disorder)
	case splitKindChunk:
		return chunkCuts(n, spec.size, disorder)
	case splitKindFirstByte:
		return firstByteCuts(n, disorder)
	case splitKindNone:
		return nil, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupportedSplitMode, splitMode)
}

// sniCuts cuts at every byte of the SNI host name [start, end), so each SNI
// byte lands in its own segment, and once more at end for the rest of the
// hello. With disorder, the segments alternate lazy, starting with the first
// SNI byte.
func sniCuts(n, start, end int, disorder bool) ([]Cut, error) {
	if n == 0 {
		return nil, errors.New("desync: split: empty data")
	}
	if start < 0 || end > n || start >= end {
		return nil, fmt.Errorf("desync: split: invalid SNI offsets [%d,%d) in %d bytes", start, end, n)
	}
	cuts := make([]Cut, 0, end-start+1)
	lazy := true
	for at := start; at < end; at++ {
		cuts = append(cuts, Cut{At: at, Lazy: lazy && disorder})
		lazy = !lazy
	}
	cuts = append(cuts, Cut{At: end, Lazy: lazy && disorder})
	return cuts, nil
}

// chunkCuts cuts the data in chunks of size bytes. With disorder, the chunks
// alternate lazy, starting with the first.
func chunkCuts(n, size int, disorder bool) ([]Cut, error) {
	if n == 0 {
		return nil, errors.New("desync: split: empty data")
	}
	if size < 1 || size > MaxChunkSize {
		return nil, fmt.Errorf("%w: chunk size %d is not in 1..%d", ErrUnsupportedSplitMode, size, MaxChunkSize)
	}
	cuts := make([]Cut, 0, (n+size-1)/size)
	lazy := true
	for at := 0; at < n; at += size {
		cuts = append(cuts, Cut{At: at, Lazy: lazy && disorder})
		lazy = !lazy
	}
	return cuts, nil
}

// firstByteCuts cuts after byte 0 and byte 1: the first byte is its own
// segment, lazy with disorder, and the rest of the hello is the second.
func firstByteCuts(n int, disorder bool) ([]Cut, error) {
	if n < 2 {
		return nil, errors.New("desync: split: first-byte needs at least 2 bytes")
	}
	return []Cut{{At: 0, Lazy: disorder}, {At: 1}}, nil
}

// randomCuts picks one to four random cut points inside the data, so the data
// is always cut at least once and the cuts spread over its length. With
// disorder, the segments after the first cut alternate lazy, starting lazy.
func randomCuts(n int, disorder bool) ([]Cut, error) {
	if n < 2 {
		return nil, errors.New("desync: split: random needs at least 2 bytes")
	}
	k := 1 + rand.IntN(min(4, n-1))
	points := make([]int, 0, k)
	for len(points) < k {
		at := 1 + rand.IntN(n-1)
		if !slices.Contains(points, at) {
			points = append(points, at)
		}
	}
	slices.Sort(points)
	cuts := make([]Cut, 0, len(points))
	lazy := true
	for _, at := range points {
		cuts = append(cuts, Cut{At: at, Lazy: lazy && disorder})
		lazy = !lazy
	}
	return cuts, nil
}

// ApplyCuts cuts data into segments at cuts. Cuts are taken in increasing
// order of At; cuts at or beyond the end of data and negative ones are
// dropped, empty segments are skipped, and a cut at the current position only
// sets that segment's lazy flag. Data without cuts is one non-lazy segment;
// empty data has no segments. The segment packets are views into data, which
// the caller must not modify.
func ApplyCuts(data []byte, cuts []Cut) []Segment {
	if len(data) == 0 {
		return nil
	}
	sorted := make([]Cut, len(cuts))
	copy(sorted, cuts)
	slices.SortStableFunc(sorted, func(a, b Cut) int { return cmp.Compare(a.At, b.At) })

	segments := make([]Segment, 0, len(sorted)+1)
	start, lazy := 0, false
	for _, c := range sorted {
		if c.At >= len(data) {
			break
		}
		if c.At < 0 {
			continue
		}
		if c.At > start {
			segments = append(segments, Segment{Packet: data[start:c.At], Lazy: lazy})
			start, lazy = c.At, c.Lazy
			continue
		}
		if c.At == start {
			lazy = c.Lazy
		}
	}
	if start < len(data) {
		segments = append(segments, Segment{Packet: data[start:], Lazy: lazy})
	}
	return segments
}
