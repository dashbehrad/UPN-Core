package utils

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
)

// PRNG is a small deterministic-seedable generator used only to pick and
// shape ClientHello fingerprint elements (never for cryptographic keys).
// It replaces the psiphon-tunnel-core prng dependency (GPLv3) with a local
// implementation so the vendored mimicry code stays under the MIT license of
// covert-dtls.
type PRNG struct {
	s1, s2 uint64
}

// Seed is an optional fixed seed for deterministic replay.
type Seed [32]byte

// NewSeed returns a fresh random seed.
func NewSeed() (*Seed, error) {
	var s Seed
	if _, err := rand.Read(s[:]); err != nil {
		return nil, err
	}
	return &s, nil
}

// NewPRNGWithSeed returns a generator seeded with s (all-zero if nil).
func NewPRNGWithSeed(seed *Seed) *PRNG {
	var s Seed
	if seed != nil {
		s = *seed
	}
	a := binary.BigEndian.Uint64(s[0:8])
	b := binary.BigEndian.Uint64(s[8:16])
	if a == 0 && b == 0 {
		a, b = 0x9e3779b97f4a7c15, 0xbf58476d1ce4e5b9
	}
	p := &PRNG{s1: a, s2: b}
	p.next()
	p.next()
	return p
}

// xorshift128+ step.
func (p *PRNG) next() uint64 {
	x, y := p.s1, p.s2
	p.s1 = y
	x ^= x << 23
	p.s2 = x ^ y ^ (x >> 17) ^ (y >> 26)
	return p.s2 + y
}

// Intn returns a uniform value in [0, n).
func (p *PRNG) Intn(n int) int {
	if n <= 1 {
		return 0
	}
	v := new(big.Int).SetUint64(p.next())
	v.Mod(v, big.NewInt(int64(n)))
	return int(v.Int64())
}

// FlipCoin returns true or false with equal probability.
func (p *PRNG) FlipCoin() bool {
	return p.next()&1 == 1
}

// Shuffle performs an in-place Fisher-Yates shuffle.
func (p *PRNG) Shuffle(n int, swap func(i, j int)) {
	for i := n - 1; i > 0; i-- {
		j := p.Intn(i + 1)
		swap(i, j)
	}
}
