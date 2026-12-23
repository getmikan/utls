// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"fmt"
	"math/rand"
	"testing"
)

// shuffleTestExtensions is a Chrome-like extension list: GREASE first, n
// movable extensions, GREASE, padding and pre_shared_key last.
func shuffleTestExtensions(n int) []TLSExtension {
	exts := []TLSExtension{&UtlsGREASEExtension{}}
	for i := 0; i < n; i++ {
		exts = append(exts, &GenericExtension{Id: uint16(0x1000 + i)})
	}
	return append(exts, &UtlsGREASEExtension{}, &UtlsPaddingExtension{}, &UtlsPreSharedKeyExtension{})
}

// movableOrder lists the ids of the generic extensions in exts, in order.
func movableOrder(t *testing.T, exts []TLSExtension, n int) []uint16 {
	t.Helper()
	if len(exts) != n+4 {
		t.Fatalf("shuffle changed the number of extensions: %d, want %d", len(exts), n+4)
	}
	if _, ok := exts[0].(*UtlsGREASEExtension); !ok {
		t.Fatalf("first extension moved: %T", exts[0])
	}
	if _, ok := exts[n+1].(*UtlsGREASEExtension); !ok {
		t.Fatalf("last GREASE extension moved: %T", exts[n+1])
	}
	if _, ok := exts[n+2].(*UtlsPaddingExtension); !ok {
		t.Fatalf("padding moved: %T", exts[n+2])
	}
	if _, ok := exts[n+3].(*UtlsPreSharedKeyExtension); !ok {
		t.Fatalf("pre_shared_key moved: %T", exts[n+3])
	}
	order := make([]uint16, n)
	seen := make(map[uint16]bool)
	for i := range order {
		generic, ok := exts[i+1].(*GenericExtension)
		if !ok || seen[generic.Id] {
			t.Fatalf("slot %d holds %T, want each movable extension once", i+1, exts[i+1])
		}
		seen[generic.Id] = true
		order[i] = generic.Id
	}
	return order
}

// Every order of the movable extensions comes up equally often, and the
// fixed ones never move. The old shuffle skipped the swaps that touched a
// fixed extension, so the extensions next to GREASE kept their places about
// twice as often as the others.
func TestShuffleChromeTLSExtensionsUniform(t *testing.T) {
	random := rand.New(rand.NewSource(1)) // a fixed stream: the counts below are exact
	const n, rounds = 4, 24000
	counts := make(map[string]int)
	for i := 0; i < rounds; i++ {
		order := movableOrder(t, shuffleChromeTLSExtensions(shuffleTestExtensions(n), random), n)
		counts[fmt.Sprint(order)]++
	}
	if len(counts) != 24 {
		t.Fatalf("%d of the 24 orders came up", len(counts))
	}
	for order, c := range counts {
		if c < 850 || c > 1150 {
			t.Errorf("order %s came up %d times in %d, want about 1000", order, c, rounds)
		}
	}

	// Chrome 155 has 17 movable extensions: each must come first in about
	// 1/17 of the hellos (the old shuffle put the first one there in 11%).
	const chrome = 17
	first := make(map[uint16]int)
	for i := 0; i < 17000; i++ {
		first[movableOrder(t, shuffleChromeTLSExtensions(shuffleTestExtensions(chrome), random), chrome)[0]]++
	}
	for id := uint16(0x1000); id < 0x1000+chrome; id++ {
		if c := first[id]; c < 850 || c > 1150 {
			t.Errorf("extension %#x came first %d times in 17000, want about 1000", id, c)
		}
	}
}

// Each step draws from the reader: the same stream gives the same order, and
// streams that differ after their first bytes give other orders, which a
// single seed taken from the reader would not.
func TestShuffleChromeTLSExtensionsReader(t *testing.T) {
	const n = 17
	stream := func(prefix []byte, seed int64) *prefixReader {
		return &prefixReader{prefix: prefix, rest: rand.New(rand.NewSource(seed))}
	}
	prefix := make([]byte, 8)
	a := movableOrder(t, shuffleChromeTLSExtensions(shuffleTestExtensions(n), stream(prefix, 1)), n)
	b := movableOrder(t, shuffleChromeTLSExtensions(shuffleTestExtensions(n), stream(prefix, 1)), n)
	c := movableOrder(t, shuffleChromeTLSExtensions(shuffleTestExtensions(n), stream(prefix, 2)), n)
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("one stream gave two orders: %x and %x", a, b)
	}
	if fmt.Sprint(a) == fmt.Sprint(c) {
		t.Errorf("streams that differ after 8 bytes gave the same order %x", a)
	}
}

// A failing reader still yields a permutation that keeps the fixed places.
func TestShuffleChromeTLSExtensionsFailingReader(t *testing.T) {
	const n = 17
	movableOrder(t, shuffleChromeTLSExtensions(shuffleTestExtensions(n), failingReader{}), n)
}

type prefixReader struct {
	prefix []byte
	rest   *rand.Rand
}

func (r *prefixReader) Read(b []byte) (int, error) {
	n := copy(b, r.prefix)
	r.prefix = r.prefix[n:]
	if n < len(b) {
		m, err := r.rest.Read(b[n:])
		return n + m, err
	}
	return n, nil
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no randomness") }
