// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The presets below are compared with fresh browser hellos in testdata; see
// testdata/browser_captures.md for how each one was recorded.

func browserFixture(t *testing.T, name string) []byte {
	t.Helper()
	text, err := os.ReadFile("testdata/" + name + "_clienthello.hex")
	if err != nil {
		t.Fatal(err)
	}
	data, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// writtenClientHello returns the first TLS record a client with this preset
// writes to the wire, record header included.
func writtenClientHello(t *testing.T, id ClientHelloID, serverName string) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	client := UClient(clientConn, &Config{ServerName: serverName}, id)
	done := make(chan error, 1)
	go func() {
		// Nobody answers: the handshake fails once the pipe closes.
		done <- client.Handshake()
		clientConn.Close()
	}()
	if err := serverConn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, recordHeaderLen)
	if _, err := io.ReadFull(serverConn, header); err != nil {
		t.Fatalf("no ClientHello record: %v", err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(serverConn, body); err != nil {
		t.Fatalf("short ClientHello record: %v", err)
	}
	serverConn.Close()
	<-done
	return append(header, body...)
}

// nssNormalizeExtension is chrome155NormalizeExtension for NSS: Firefox
// picks the GREASE ECH AEAD for each hello from AES-128-GCM and
// ChaCha20-Poly1305 and sends a payload of one length for any server name.
func nssNormalizeExtension(t *testing.T, id uint16, body []byte) string {
	t.Helper()
	if id != 0xfe0d {
		return chrome155NormalizeExtension(t, id, body)
	}
	r := chrome155Reader{t, body, "encrypted_client_hello"}
	outer, kdf, aead := r.number(1), r.number(2), r.number(2)
	r.take(1) // random config_id
	enc, payload := r.vector(2), r.vector(2)
	r.end()
	if aead != 1 && aead != 3 {
		t.Fatalf("GREASE ECH AEAD %#04x, want AES-128-GCM or ChaCha20-Poly1305", aead)
	}
	return fmt.Sprintf("%d/%d/aead=1|3/enc=%d/payload=%d", outer, kdf, len(enc), len(payload))
}

// nssHello is a ClientHello record with its extensions in wire order.
type nssHello struct {
	Record          []byte // header: type, version, length
	Version         uint16
	SessionIDLength int
	CipherSuites    []uint16
	Compression     []byte
	Extensions      []string // "id:normalized body", in wire order
}

func parseNSSHello(t *testing.T, data []byte) (nssHello, map[uint16][]byte) {
	t.Helper()
	r := chrome155Reader{t, data, "record"}
	out := nssHello{Record: bytes.Clone(r.take(recordHeaderLen))}
	r = chrome155Reader{t, data[recordHeaderLen:], "handshake"}
	if r.number(1) != 1 {
		t.Fatal("not a ClientHello")
	}
	r = chrome155Reader{t, r.vector(3), "ClientHello"}
	out.Version = uint16(r.number(2))
	r.take(32)
	out.SessionIDLength = len(r.vector(1))
	out.CipherSuites = chrome155Uint16s(t, r.vector(2))
	out.Compression = bytes.Clone(r.vector(1))
	exts := chrome155Reader{t, r.vector(2), "extensions"}
	r.end()
	raw := make(map[uint16][]byte)
	for len(exts.b) > 0 {
		id := uint16(exts.number(2))
		body := exts.vector(2)
		raw[id] = bytes.Clone(body)
		out.Extensions = append(out.Extensions, fmt.Sprintf("%#04x:%s", id, nssNormalizeExtension(t, id, body)))
	}
	return out, raw
}

// capturedKeyShares returns a key_share extension's keys by group.
func capturedKeyShares(t *testing.T, body []byte) map[CurveID][]byte {
	t.Helper()
	r := chrome155Reader{t, body, "key_share"}
	shares := chrome155Reader{t, r.vector(2), "key_share entries"}
	r.end()
	out := make(map[CurveID][]byte)
	for len(shares.b) > 0 {
		group := CurveID(shares.number(2))
		out[group] = shares.vector(2)
	}
	return out
}

// HelloFirefox_156 against fresh Firefox 156.0.1 and 162.0 hellos: the same
// record length, cipher suites, extension order and every extension body
// apart from key share bytes and the random parts of the GREASE ECH.
func TestFirefox156CapturedClientHellos(t *testing.T) {
	if HelloFirefox_Auto != HelloFirefox_156 {
		t.Fatalf("HelloFirefox_Auto = %s, want %s", HelloFirefox_Auto.Str(), HelloFirefox_156.Str())
	}
	for _, name := range []string{"firefox156", "firefox162"} {
		t.Run(name, func(t *testing.T) {
			fixture := browserFixture(t, name)
			want, captured := parseNSSHello(t, fixture)
			got, generated := parseNSSHello(t, writtenClientHello(t, HelloFirefox_156, chrome155FixtureServerName(t, captured)))
			if !reflect.DeepEqual(got, want) {
				t.Errorf("generated ClientHello differs from the %s capture:\n got: %+v\nwant: %+v", name, got, want)
			}
			for what, raw := range map[string]map[uint16][]byte{"capture": captured, "generated hello": generated} {
				shares := capturedKeyShares(t, raw[51])
				hybrid, x25519 := shares[X25519MLKEM768], shares[X25519]
				if len(hybrid) < 32 || !bytes.Equal(hybrid[len(hybrid)-32:], x25519) {
					t.Errorf("%s: the X25519 share is not the X25519 part of the X25519MLKEM768 share", what)
				}
			}
			if _, ok := generated[41]; ok {
				t.Error("fresh profile unexpectedly offers pre_shared_key")
			}
		})
	}
}

// Firefox's GREASE ECH enc is random bytes; an X25519 public key never has
// the top bit of its last byte set. Chrome sends a public key.
func TestFirefox156GREASEECHEnc(t *testing.T) {
	topBit := func(id ClientHelloID) (set int) {
		for i := 0; i < 64; i++ {
			client := chrome155Build(t, id, "example.com", nil)
			_, _, raw := chrome155ParseWire(t, client.HandshakeState.Hello.Raw)
			r := chrome155Reader{t, raw[0xfe0d], "encrypted_client_hello"}
			r.take(1 + 2 + 2 + 1)
			enc := r.vector(2)
			if len(enc) != 32 {
				t.Fatalf("%s: GREASE ECH enc is %d bytes, want 32", id.Str(), len(enc))
			}
			set += int(enc[31] >> 7)
		}
		return set
	}
	if n := topBit(HelloFirefox_156); n == 0 || n == 64 {
		t.Errorf("Firefox GREASE ECH enc had its top bit set in %d of 64 hellos, want random bytes", n)
	}
	if n := topBit(HelloChrome_155); n != 0 {
		t.Errorf("Chrome GREASE ECH enc had its top bit set in %d of 64 hellos, want X25519 public keys", n)
	}
}

// HelloEdge_157 against a fresh Edge 157 hello: Chrome 155 without
// trust_anchors, with the extensions shuffled the same way.
func TestEdge157CapturedClientHello(t *testing.T) {
	if HelloEdge_Auto != HelloEdge_157 {
		t.Fatalf("HelloEdge_Auto = %s, want %s", HelloEdge_Auto.Str(), HelloEdge_157.Str())
	}
	fixture := browserFixture(t, "edge157")
	want, wantOrder, captured := chrome155ParseWire(t, fixture)
	client := chrome155Build(t, HelloEdge_157, chrome155FixtureServerName(t, captured), nil)
	got, gotOrder, generated := chrome155ParseWire(t, client.HandshakeState.Hello.Raw)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("generated ClientHello differs from the Edge 157 capture:\n got: %+v\nwant: %+v", got, want)
	}
	for what, order := range map[string][]uint16{"capture": wantOrder, "generated hello": gotOrder} {
		if order[0] != GREASE_PLACEHOLDER || order[len(order)-1] != GREASE_PLACEHOLDER {
			t.Errorf("%s does not start and end with GREASE: %x", what, order)
		}
	}
	if _, ok := generated[0xca34]; ok {
		t.Error("Edge 157 sends no trust_anchors")
	}
}

// HelloIOS_26 sends the hello of HelloSafari_26_3, which matches a fresh
// Safari 27.3 hello extension by extension, in the same order.
func TestIOS26CapturedClientHello(t *testing.T) {
	if HelloIOS_Auto != HelloIOS_26 {
		t.Fatalf("HelloIOS_Auto = %s, want %s", HelloIOS_Auto.Str(), HelloIOS_26.Str())
	}
	fixture := browserFixture(t, "safari27")
	want, wantOrder, captured := chrome155ParseWire(t, fixture)
	for _, id := range []ClientHelloID{HelloIOS_26, HelloSafari_26_3} {
		client := chrome155Build(t, id, chrome155FixtureServerName(t, captured), nil)
		got, gotOrder, _ := chrome155ParseWire(t, client.HandshakeState.Hello.Raw)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s differs from the Safari 27.3 capture:\n got: %+v\nwant: %+v", id.Str(), got, want)
		}
		if !reflect.DeepEqual(gotOrder, wantOrder) {
			t.Errorf("%s extension order: got %x, want %x", id.Str(), gotOrder, wantOrder)
		}
		if raw := client.HandshakeState.Hello.Raw; len(raw) != len(fixture)-recordHeaderLen {
			t.Errorf("%s ClientHello is %d bytes, the capture's %d", id.Str(), len(raw), len(fixture)-recordHeaderLen)
		}
	}
}

// The new presets complete a handshake whichever group the server picks.
func TestBrowserPresetsHandshake(t *testing.T) {
	for _, tc := range []struct {
		id     ClientHelloID
		groups []CurveID
	}{
		{HelloFirefox_156, []CurveID{X25519MLKEM768, X25519, CurveP256}},
		{HelloEdge_157, []CurveID{X25519MLKEM768, X25519}},
		{HelloIOS_26, []CurveID{X25519MLKEM768, X25519}},
	} {
		spec, err := UTLSIdToSpec(tc.id)
		if err != nil {
			t.Fatal(err)
		}
		for _, group := range tc.groups {
			t.Run(fmt.Sprintf("%s/%v", tc.id.Str(), group), func(t *testing.T) {
				curve, _, err := keyShareHandshake(t, &spec, []CurveID{group})
				if err != nil {
					t.Fatal(err)
				}
				if curve != group {
					t.Fatalf("negotiated %v, want %v", curve, group)
				}
			})
		}
	}
}
