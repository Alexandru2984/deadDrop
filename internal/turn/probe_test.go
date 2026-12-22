package turn

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const probeSecret = "probe-secret-with-at-least-32-characters"

// fakeRelay answers like coturn with use-auth-secret: it challenges, checks
// the REST credential and MESSAGE-INTEGRITY, allocates, and counts releases.
type fakeRelay struct {
	secret   string
	open     bool // allocate without asking for a credential
	released atomic.Int32
}

func (f *fakeRelay) answer(raw []byte) []byte {
	req, txid, err := decodeStun(raw)
	if err != nil {
		return nil
	}
	method := req.typ &^ 0x0110
	username := req.attrs[attrUsername]
	if username == nil && !f.open {
		return encodeStun(method|classError, txid, []stunAttr{
			{attrErrorCode, append([]byte{0, 0, 4, 1}, "Unauthorized"...)},
			{attrRealm, []byte("relay.test")},
			{attrNonce, []byte("0123456789abcdef")},
		}, nil)
	}
	if username != nil {
		mac := hmac.New(sha1.New, []byte(f.secret))
		mac.Write(username)
		password := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		key := md5.Sum([]byte(string(username) + ":relay.test:" + password))
		if !integrityValid(raw, key[:]) {
			return encodeStun(method|classError, txid, []stunAttr{
				{attrErrorCode, append([]byte{0, 0, 4, 1}, "Unauthorized"...)},
				{attrRealm, []byte("relay.test")},
				{attrNonce, []byte("0123456789abcdef")},
			}, nil)
		}
	}
	if method == methodRefresh {
		if bytes.Equal(req.attrs[attrLifetime], []byte{0, 0, 0, 0}) {
			f.released.Add(1)
		}
		return encodeStun(method|classSuccess, txid, nil, nil)
	}
	return encodeStun(method|classSuccess, txid, []stunAttr{
		{attrXORRelayedAddress, []byte{0, 1, 0x21, 0x12, 1, 2, 3, 4}},
	}, nil)
}

// integrityValid checks MESSAGE-INTEGRITY the way a relay does.
func integrityValid(raw, key []byte) bool {
	for off := 20; off+4 <= len(raw); {
		typ, size := binary.BigEndian.Uint16(raw[off:]), int(binary.BigEndian.Uint16(raw[off+2:]))
		if typ == attrMessageIntegrity && size == 20 && off+24 <= len(raw) {
			head := append([]byte(nil), raw[:off]...)
			binary.BigEndian.PutUint16(head[2:], uint16(off-20+24))
			mac := hmac.New(sha1.New, key)
			mac.Write(head)
			return hmac.Equal(mac.Sum(nil), raw[off+4:off+24])
		}
		off += 4 + (size+3)&^3
	}
	return false
}

func serveUDP(t *testing.T, f *fakeRelay) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, maxStunSize)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := f.answer(buf[:n]); out != nil {
				_, _ = conn.WriteTo(out, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func serveTCP(t *testing.T, f *fakeRelay) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					raw, err := readStun(conn, true)
					if err != nil {
						return
					}
					if out := f.answer(raw); out != nil {
						_, _ = conn.Write(out)
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestProbeAllocatesAndReleasesOverUDPAndTCP(t *testing.T) {
	cfg := Config{Secret: probeSecret}
	for _, tc := range []struct {
		name  string
		serve func(*testing.T, *fakeRelay) string
		query string
	}{
		{"udp", serveUDP, "?transport=udp"},
		{"udp by default", serveUDP, ""},
		{"tcp", serveTCP, "?transport=tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := &fakeRelay{secret: probeSecret}
			addr := tc.serve(t, relay)
			if err := cfg.Probe("turn:"+addr+tc.query, 3*time.Second); err != nil {
				t.Fatalf("Probe = %v, want success", err)
			}
			if relay.released.Load() != 1 {
				t.Errorf("allocation released %d times, want 1", relay.released.Load())
			}
		})
	}
}

func TestProbeReportsASecretMismatch(t *testing.T) {
	addr := serveUDP(t, &fakeRelay{secret: "a-different-secret-of-at-least-32-chars"})
	err := Config{Secret: probeSecret}.Probe("turn:"+addr+"?transport=udp", 3*time.Second)
	if err == nil || !strings.Contains(err.Error(), "TURN_SECRET") {
		t.Fatalf("Probe = %v, want a credential refusal naming TURN_SECRET", err)
	}
}

func TestProbeRejectsAnOpenRelay(t *testing.T) {
	addr := serveTCP(t, &fakeRelay{secret: probeSecret, open: true})
	err := Config{Secret: probeSecret}.Probe("turn:"+addr+"?transport=tcp", 3*time.Second)
	if err == nil || !strings.Contains(err.Error(), "without a credential") {
		t.Fatalf("Probe = %v, want an open-relay failure", err)
	}
}

func TestProbeGivesUpOnASilentRelay(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	start := time.Now()
	err = Config{Secret: probeSecret}.Probe("turn:"+silent.LocalAddr().String()+"?transport=udp", 1500*time.Millisecond)
	if err == nil {
		t.Fatal("Probe succeeded against a relay that never answers")
	}
	if elapsed := time.Since(start); elapsed > 2500*time.Millisecond {
		t.Errorf("Probe took %v, past its 1.5s budget", elapsed)
	}
}

func TestProbeRefusesMalformedURLs(t *testing.T) {
	for _, raw := range []string{"stun:127.0.0.1:3478", "turn:127.0.0.1:3478?transport=sctp", "turns:127.0.0.1:5349?transport=udp"} {
		if err := (Config{Secret: probeSecret}).Probe(raw, time.Second); err == nil {
			t.Errorf("Probe(%q) succeeded", raw)
		}
	}
}

func TestDecodeStunRejectsTruncatedAttributes(t *testing.T) {
	msg := encodeStun(methodAllocate|classSuccess, [12]byte{}, []stunAttr{{attrRealm, []byte("abcd")}}, nil)
	binary.BigEndian.PutUint16(msg[22:], 200) // the attribute claims more than the message holds
	if _, _, err := decodeStun(msg); err == nil {
		t.Fatal("decodeStun accepted an attribute running past the message")
	}
}
