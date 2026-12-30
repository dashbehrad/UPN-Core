//go:build linux

package netmemory

import "testing"

func TestParseProcHexIPv4(t *testing.T) {
	cases := map[string]string{
		"0101A8C0": "192.168.1.1",
		"0100000A": "10.0.0.1",
		"00000000": "",
		"":         "",
		"zzzz":     "",
	}
	for in, want := range cases {
		if got := parseProcHexIPv4(in); got != want {
			t.Errorf("parseProcHexIPv4(%q) = %q, want %q", in, got, want)
		}
	}
}
