package desync

import (
	"bytes"
	"errors"
	"testing"
)

// planConfig returns a normalized config for mode and splitMode.
func planConfig(mode Mode, splitMode string) Config {
	return Config{Mode: mode, SplitMode: splitMode, FakeSNI: DefaultFakeSNI, TTL: DefaultTTL}
}

// checkSegmentsConcat verifies that segments are non-empty and concatenate to
// want, and returns their offsets.
func checkSegmentsConcat(t *testing.T, segments []Segment, want []byte) []int {
	t.Helper()
	offsets := make([]int, 0, len(segments))
	var got []byte
	for i, s := range segments {
		if len(s.Packet) == 0 {
			t.Errorf("segment %d is empty", i)
		}
		offsets = append(offsets, len(got))
		got = append(got, s.Packet...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("segments concatenate to %d bytes that differ from the %d-byte hello", len(got), len(want))
	}
	return offsets
}

func TestPlanSNISplit(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()
	start, end, ok := hello.SNIOffset()
	if !ok {
		t.Fatal("hello has no SNI")
	}
	sniLen := end - start

	t.Run("split has no lazy segments and one segment per SNI byte", func(t *testing.T) {
		segments, err := Plan(hello, planConfig(ModeSplit, "sni"))
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if len(segments) != sniLen+2 {
			t.Fatalf("got %d segments, want %d (before the SNI, one per SNI byte, after it)", len(segments), sniLen+2)
		}
		offsets := checkSegmentsConcat(t, segments, raw)
		for i, s := range segments {
			if s.Lazy {
				t.Errorf("segment %d at %d is lazy in split mode", i, offsets[i])
			}
		}
		sniSegments := 0
		for i, s := range segments {
			if offsets[i] >= start && offsets[i] < end {
				if len(s.Packet) != 1 {
					t.Errorf("segment at SNI offset %d has %d bytes, want 1", offsets[i]-start, len(s.Packet))
				}
				if !bytes.Equal(s.Packet, raw[offsets[i]:offsets[i]+1]) {
					t.Errorf("segment at SNI offset %d has the wrong byte", offsets[i]-start)
				}
				sniSegments++
			}
		}
		if sniSegments != sniLen {
			t.Errorf("got %d segments inside the SNI, want %d", sniSegments, sniLen)
		}
		if offsets[0] != 0 || offsets[1] != start {
			t.Errorf("first segments start at %d and %d, want 0 and %d", offsets[0], offsets[1], start)
		}
	})

	t.Run("disorder alternates lazy from the first SNI byte", func(t *testing.T) {
		segments, err := Plan(hello, planConfig(ModeDisorder, "sni"))
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if len(segments) != sniLen+2 {
			t.Fatalf("got %d segments, want %d", len(segments), sniLen+2)
		}
		offsets := checkSegmentsConcat(t, segments, raw)
		if segments[0].Lazy {
			t.Error("the segment before the SNI is lazy")
		}
		var flags []bool
		for i, s := range segments {
			if offsets[i] >= start {
				flags = append(flags, s.Lazy)
			}
		}
		if len(flags) != sniLen+1 {
			t.Fatalf("got %d segments from the SNI on, want %d", len(flags), sniLen+1)
		}
		if !flags[0] {
			t.Error("the first SNI segment is not lazy")
		}
		for i := 1; i < len(flags); i++ {
			if flags[i] == flags[i-1] {
				t.Errorf("lazy flags of segments %d and %d are both %v, want alternation", i-1, i, flags[i])
			}
		}
	})
}

func TestPlanChunk(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()
	n := len(raw)

	tests := []struct {
		splitMode string
		size      int
	}{
		{"chunk", DefaultChunkSize},
		{"chunk:1", 1},
		{"chunk:2", 2},
		{"chunk:10", 10},
		{"chunk:35", 35},
		{"chunk:255", 255},
	}
	for _, tc := range tests {
		t.Run(tc.splitMode, func(t *testing.T) {
			wantSegments := (n + tc.size - 1) / tc.size
			for _, mode := range []Mode{ModeSplit, ModeDisorder} {
				segments, err := Plan(hello, planConfig(mode, tc.splitMode))
				if err != nil {
					t.Fatalf("Plan(%s): %v", mode, err)
				}
				if len(segments) != wantSegments {
					t.Fatalf("Plan(%s): got %d segments, want %d", mode, len(segments), wantSegments)
				}
				checkSegmentsConcat(t, segments, raw)
				for i, s := range segments {
					wantLen := min(tc.size, n-i*tc.size)
					if len(s.Packet) != wantLen {
						t.Errorf("Plan(%s): segment %d has %d bytes, want %d", mode, i, len(s.Packet), wantLen)
					}
					wantLazy := mode == ModeDisorder && i%2 == 0
					if s.Lazy != wantLazy {
						t.Errorf("Plan(%s): segment %d lazy = %v, want %v", mode, i, s.Lazy, wantLazy)
					}
				}
			}
		})
	}
}

func TestPlanFirstByte(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()

	for _, tc := range []struct {
		mode     Mode
		wantLazy bool
	}{
		{ModeSplit, false},
		{ModeDisorder, true},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			segments, err := Plan(hello, planConfig(tc.mode, "first-byte"))
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			if len(segments) != 2 {
				t.Fatalf("got %d segments, want 2", len(segments))
			}
			checkSegmentsConcat(t, segments, raw)
			if len(segments[0].Packet) != 1 {
				t.Errorf("first segment has %d bytes, want 1", len(segments[0].Packet))
			}
			if segments[0].Lazy != tc.wantLazy {
				t.Errorf("first segment lazy = %v, want %v", segments[0].Lazy, tc.wantLazy)
			}
			if segments[1].Lazy {
				t.Error("second segment is lazy, want it normal")
			}
			if len(segments[1].Packet) != len(raw)-1 {
				t.Errorf("second segment has %d bytes, want %d", len(segments[1].Packet), len(raw)-1)
			}
		})
	}
}

func TestPlanNone(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()
	for _, mode := range []Mode{ModeSplit, ModeDisorder} {
		segments, err := Plan(hello, planConfig(mode, "none"))
		if err != nil {
			t.Fatalf("Plan(%s): %v", mode, err)
		}
		if len(segments) != 1 {
			t.Fatalf("Plan(%s): got %d segments, want 1", mode, len(segments))
		}
		if segments[0].Lazy {
			t.Errorf("Plan(%s): the single segment is lazy", mode)
		}
		if !bytes.Equal(segments[0].Packet, raw) {
			t.Errorf("Plan(%s): the single segment is not the whole hello", mode)
		}
	}
}

func TestPlanEmptyConfigUsesDefaults(t *testing.T) {
	hello := mustHello(t, "example.com")
	want, err := Plan(hello, planConfig(ModeDisorder, "sni"))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	// An empty split mode is the default, sni.
	got, err := Plan(hello, Config{Mode: ModeDisorder})
	if err != nil {
		t.Fatalf("Plan with empty split mode: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("Plan with empty split mode returned %d segments, want %d", len(got), len(want))
	}
	for i := range want {
		if len(got[i].Packet) != len(want[i].Packet) || got[i].Lazy != want[i].Lazy {
			t.Errorf("segment %d = (%d bytes, lazy %v), want (%d bytes, lazy %v)", i, len(got[i].Packet), got[i].Lazy, len(want[i].Packet), want[i].Lazy)
		}
	}
}

func TestPlanRandom(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()
	for i := 0; i < 50; i++ {
		for _, mode := range []Mode{ModeSplit, ModeDisorder} {
			segments, err := Plan(hello, planConfig(mode, "random"))
			if err != nil {
				t.Fatalf("Plan(%s): %v", mode, err)
			}
			if len(segments) < 2 {
				t.Fatalf("Plan(%s): %d segment(s), want at least one cut", mode, len(segments))
			}
			if len(segments) > 5 {
				t.Fatalf("Plan(%s): %d segments, want at most 4 cuts", mode, len(segments))
			}
			offsets := checkSegmentsConcat(t, segments, raw)
			prev := -1
			lazySeen := false
			for j, s := range segments {
				if offsets[j] <= prev || offsets[j] >= len(raw) {
					t.Errorf("Plan(%s): segment %d at offset %d is not strictly inside the hello", mode, j, offsets[j])
				}
				prev = offsets[j]
				if mode == ModeSplit && s.Lazy {
					t.Errorf("Plan(%s): segment %d is lazy in split mode", mode, j)
				}
				if s.Lazy {
					lazySeen = true
				}
				if j > 0 && mode == ModeDisorder && s.Lazy == segments[j-1].Lazy {
					t.Errorf("Plan(%s): lazy flags of segments %d and %d are both %v", mode, j-1, j, s.Lazy)
				}
			}
			if mode == ModeDisorder && !lazySeen {
				t.Errorf("Plan(%s): no lazy segment", mode)
			}
		}
	}
}

func TestPlanErrors(t *testing.T) {
	hello := mustHello(t, "example.com")
	noSNI := mustHello(t, "1.1.1.1")

	tests := []struct {
		name  string
		hello *ClientHello
		cfg   Config
		want  error
	}{
		{
			name:  "unknown mode",
			hello: hello,
			cfg:   Config{Mode: Mode("bogus"), SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: DefaultTTL},
			want:  ErrUnknownMode,
		},
		{
			name:  "unknown split mode",
			hello: hello,
			cfg:   planConfig(ModeSplit, "bogus"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "chunk size zero",
			hello: hello,
			cfg:   planConfig(ModeDisorder, "chunk:0"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "chunk size too large",
			hello: hello,
			cfg:   planConfig(ModeDisorder, "chunk:256"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "chunk size far too large",
			hello: hello,
			cfg:   planConfig(ModeSplit, "chunk:10000"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "chunk size negative",
			hello: hello,
			cfg:   planConfig(ModeDisorder, "chunk:-1"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "chunk size not a number",
			hello: hello,
			cfg:   planConfig(ModeDisorder, "chunk:abc"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "chunk size empty",
			hello: hello,
			cfg:   planConfig(ModeDisorder, "chunk:"),
			want:  ErrUnsupportedSplitMode,
		},
		{
			name:  "sni split mode without an SNI",
			hello: noSNI,
			cfg:   planConfig(ModeDisorder, "sni"),
			want:  ErrSNINotFound,
		},
		{
			name:  "sni split mode without an SNI in split mode",
			hello: noSNI,
			cfg:   planConfig(ModeSplit, "sni"),
			want:  ErrSNINotFound,
		},
		{
			name:  "nil hello",
			hello: nil,
			cfg:   planConfig(ModeSplit, "sni"),
			want:  nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			segments, err := Plan(tc.hello, tc.cfg)
			if err == nil {
				t.Fatalf("Plan succeeded with %d segments, want error %v", len(segments), tc.want)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if segments != nil {
				t.Errorf("Plan returned segments alongside error %v", err)
			}
		})
	}
}

func TestPlanOff(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()
	// Off ignores the split mode, even an invalid one.
	for _, splitMode := range []string{"sni", "none", "bogus"} {
		segments, err := Plan(hello, planConfig(ModeOff, splitMode))
		if err != nil {
			t.Fatalf("Plan(off, %q): %v", splitMode, err)
		}
		if len(segments) != 1 || segments[0].Lazy || !bytes.Equal(segments[0].Packet, raw) {
			t.Errorf("Plan(off, %q) = %d segment(s), want one non-lazy whole hello", splitMode, len(segments))
		}
	}
}

func TestPlanReturnsCopies(t *testing.T) {
	hello := mustHello(t, "example.com")
	raw := hello.Raw()
	segments, err := Plan(hello, planConfig(ModeDisorder, "sni"))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, s := range segments {
		for i := range s.Packet {
			s.Packet[i] = 'Z'
		}
	}
	if !bytes.Equal(hello.Raw(), raw) {
		t.Error("changing planned segments changed the parsed hello")
	}
}

func TestApplyCuts(t *testing.T) {
	type wantSeg struct {
		packet string
		lazy   bool
	}
	tests := []struct {
		name string
		data string
		cuts []Cut
		want []wantSeg
	}{
		{
			name: "no cuts",
			data: "abcdef",
			want: []wantSeg{{"abcdef", false}},
		},
		{
			name: "empty data",
			data: "",
			cuts: []Cut{{At: 0}},
		},
		{
			name: "single cut",
			data: "abcdef",
			cuts: []Cut{{At: 2}},
			want: []wantSeg{{"ab", false}, {"cdef", false}},
		},
		{
			name: "cut at zero flags the whole data",
			data: "abcdef",
			cuts: []Cut{{At: 0, Lazy: true}},
			want: []wantSeg{{"abcdef", true}},
		},
		{
			name: "cuts beyond the end are dropped",
			data: "abcdef",
			cuts: []Cut{{At: 6}, {At: 10}},
			want: []wantSeg{{"abcdef", false}},
		},
		{
			name: "cut at the end after an earlier cut is dropped",
			data: "abcdef",
			cuts: []Cut{{At: 3}, {At: 6, Lazy: true}},
			want: []wantSeg{{"abc", false}, {"def", false}},
		},
		{
			name: "lazy flags alternate as planned",
			data: "abcdef",
			cuts: []Cut{{At: 1, Lazy: true}, {At: 2}, {At: 3, Lazy: true}},
			want: []wantSeg{{"a", false}, {"b", true}, {"c", false}, {"def", true}},
		},
		{
			name: "unsorted cuts are sorted",
			data: "abcdef",
			cuts: []Cut{{At: 4, Lazy: true}, {At: 2}},
			want: []wantSeg{{"ab", false}, {"cd", false}, {"ef", true}},
		},
		{
			name: "duplicate cuts keep the last flag",
			data: "abcdef",
			cuts: []Cut{{At: 2, Lazy: true}, {At: 2, Lazy: false}},
			want: []wantSeg{{"ab", false}, {"cdef", false}},
		},
		{
			name: "negative cuts are ignored",
			data: "abcdef",
			cuts: []Cut{{At: -3, Lazy: true}, {At: 2}},
			want: []wantSeg{{"ab", false}, {"cdef", false}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			segments := ApplyCuts([]byte(tc.data), tc.cuts)
			if len(segments) != len(tc.want) {
				t.Fatalf("got %d segments, want %d", len(segments), len(tc.want))
			}
			var joined []byte
			for i, s := range segments {
				if string(s.Packet) != tc.want[i].packet {
					t.Errorf("segment %d = %q, want %q", i, s.Packet, tc.want[i].packet)
				}
				if s.Lazy != tc.want[i].lazy {
					t.Errorf("segment %d lazy = %v, want %v", i, s.Lazy, tc.want[i].lazy)
				}
				joined = append(joined, s.Packet...)
			}
			if string(joined) != tc.data {
				t.Errorf("segments concatenate to %q, want %q", joined, tc.data)
			}
		})
	}
}
