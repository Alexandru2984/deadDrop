package turn

import (
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- RFC 5389 §15.4 defines the long-term credential key as MD5(username:realm:password)
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- STUN MESSAGE-INTEGRITY is HMAC-SHA1 by definition
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

// The few STUN/TURN codes a probe needs (RFC 8489, RFC 8656).
const (
	stunMagicCookie = 0x2112A442

	methodAllocate = 0x0003
	methodRefresh  = 0x0004
	classSuccess   = 0x0100
	classError     = 0x0110

	attrUsername           = 0x0006
	attrMessageIntegrity   = 0x0008
	attrErrorCode          = 0x0009
	attrLifetime           = 0x000D
	attrRealm              = 0x0014
	attrNonce              = 0x0015
	attrXORRelayedAddress  = 0x0016
	attrRequestedTransport = 0x0019

	protocolUDP = 17
	maxStunSize = 1500
)

type stunAttr struct {
	typ   uint16
	value []byte
}

type stunReply struct {
	typ   uint16
	attrs map[uint16][]byte
}

// Probe asks the relay behind rawURL for an allocation exactly as a browser
// would, with a credential minted from the shared secret, and releases it
// again. It fails if the relay cannot be reached, refuses the credential, or
// hands out an allocation without asking for one — an open relay.
func (c Config) Probe(rawURL string, timeout time.Duration) error {
	if err := validateICEURL(rawURL, true); err != nil {
		return err
	}
	network, address, useTLS, err := probeTarget(rawURL)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	dialer := &net.Dialer{Deadline: deadline}
	var conn net.Conn
	if useTLS {
		host, _, _ := net.SplitHostPort(address)
		conn, err = tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.Dial(network, address)
	}
	if err != nil {
		return fmt.Errorf("cannot reach the relay: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stream := network == "tcp"
	transport := stunAttr{attrRequestedTransport, []byte{protocolUDP, 0, 0, 0}}

	// A relay must challenge an unauthenticated request with 401, realm and nonce.
	reply, err := stunExchange(conn, stream, deadline, methodAllocate, []stunAttr{transport}, nil)
	if err != nil {
		return err
	}
	if reply.typ == methodAllocate|classSuccess {
		return errors.New("the relay allocated without a credential: anyone can use it")
	}
	if code, reason := stunErrorCode(reply); code != 401 {
		return fmt.Errorf("unexpected challenge: %d %s", code, reason)
	}
	realm, nonce := reply.attrs[attrRealm], reply.attrs[attrNonce]
	if len(realm) == 0 || len(nonce) == 0 {
		return errors.New("the challenge carried no realm or nonce")
	}

	username, password, err := c.credential(time.Now().Add(time.Minute))
	if err != nil {
		return err
	}
	sum := md5.Sum([]byte(username + ":" + string(realm) + ":" + password)) // #nosec G401 -- see the import
	auth := []stunAttr{{attrUsername, []byte(username)}, {attrRealm, realm}, {attrNonce, nonce}}

	reply, err = stunExchange(conn, stream, deadline, methodAllocate, append([]stunAttr{transport}, auth...), sum[:])
	if err != nil {
		return err
	}
	if reply.typ != methodAllocate|classSuccess {
		code, reason := stunErrorCode(reply)
		if code == 401 {
			return errors.New("the relay refused this server's credential: TURN_SECRET differs from coturn's static-auth-secret")
		}
		return fmt.Errorf("the relay refused the allocation: %d %s", code, reason)
	}
	if len(reply.attrs[attrXORRelayedAddress]) == 0 {
		return errors.New("the relay answered without a relayed address")
	}

	// Give the allocation back rather than leave it to expire. A failure here
	// is not the relay's health, so it is not reported.
	_, _ = stunExchange(conn, stream, deadline, methodRefresh,
		append([]stunAttr{{attrLifetime, []byte{0, 0, 0, 0}}}, auth...), sum[:])
	return nil
}

// probeTarget turns a validated turn:/turns: URL into what to dial.
func probeTarget(raw string) (network, address string, useTLS bool, err error) {
	scheme, rest, _ := strings.Cut(raw, ":")
	u, err := url.Parse(scheme + "://" + rest)
	if err != nil {
		return "", "", false, err
	}
	useTLS = scheme == "turns"
	network, port := "udp", "3478"
	if useTLS {
		network, port = "tcp", "5349"
	}
	if t := u.Query().Get("transport"); t != "" {
		network = t
	}
	if useTLS && network != "tcp" {
		return "", "", false, errors.New("turns: needs tcp transport")
	}
	if p := u.Port(); p != "" {
		port = p
	}
	return network, net.JoinHostPort(u.Hostname(), port), useTLS, nil
}

// stunExchange sends one request and returns the response to it. Over UDP the
// request is repeated a few times, since a datagram may be lost.
func stunExchange(conn net.Conn, stream bool, deadline time.Time, method uint16, attrs []stunAttr, key []byte) (stunReply, error) {
	var txid [12]byte
	if _, err := rand.Read(txid[:]); err != nil {
		return stunReply{}, err
	}
	request := encodeStun(method, txid, attrs, key)
	attempts := 1
	if !stream {
		attempts = 3
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if _, err := conn.Write(request); err != nil {
			return stunReply{}, fmt.Errorf("cannot send to the relay: %w", err)
		}
		if !stream {
			// Wait a while for this attempt, never past the probe's deadline.
			wait := time.Now().Add(time.Second)
			if wait.After(deadline) {
				wait = deadline
			}
			_ = conn.SetReadDeadline(wait)
		}
		for {
			raw, err := readStun(conn, stream)
			if err != nil {
				var timeout net.Error
				if !stream && errors.As(err, &timeout) && timeout.Timeout() && attempt < attempts-1 {
					break
				}
				return stunReply{}, fmt.Errorf("no answer from the relay: %w", err)
			}
			reply, gotID, err := decodeStun(raw)
			if err != nil {
				return stunReply{}, err
			}
			if gotID == txid && reply.typ&^0x0110 == method {
				return reply, nil
			}
		}
	}
	return stunReply{}, errors.New("no answer from the relay")
}

func readStun(conn net.Conn, stream bool) ([]byte, error) {
	if !stream {
		buf := make([]byte, maxStunSize)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	header := make([]byte, 20)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[2:]))
	if n > maxStunSize {
		return nil, errors.New("oversized STUN message")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

func encodeStun(method uint16, txid [12]byte, attrs []stunAttr, key []byte) []byte {
	b := make([]byte, 20, 256)
	binary.BigEndian.PutUint16(b[0:], method)
	binary.BigEndian.PutUint32(b[4:], stunMagicCookie)
	copy(b[8:], txid[:])
	for _, a := range attrs {
		b = appendStunAttr(b, a.typ, a.value)
	}
	if key != nil {
		// The integrity covers the header with a length that already counts
		// the integrity attribute itself (RFC 8489 §14.5).
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+24)) // #nosec G115 -- a probe message is a few hundred bytes
		mac := hmac.New(sha1.New, key)
		mac.Write(b)
		b = appendStunAttr(b, attrMessageIntegrity, mac.Sum(nil))
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20)) // #nosec G115 -- as above
	return b
}

func appendStunAttr(b []byte, typ uint16, value []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value))) // #nosec G115 -- attribute values here are short
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func decodeStun(b []byte) (stunReply, [12]byte, error) {
	var txid [12]byte
	if len(b) < 20 || b[0]&0xC0 != 0 || binary.BigEndian.Uint32(b[4:]) != stunMagicCookie {
		return stunReply{}, txid, errors.New("the relay's answer is not a STUN message")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n%4 != 0 || 20+n > len(b) {
		return stunReply{}, txid, errors.New("truncated STUN message")
	}
	copy(txid[:], b[8:20])
	reply := stunReply{typ: binary.BigEndian.Uint16(b[0:]), attrs: map[uint16][]byte{}}
	for p := b[20 : 20+n]; len(p) > 0; {
		if len(p) < 4 {
			return stunReply{}, txid, errors.New("malformed STUN attribute")
		}
		typ, size := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		padded := (size + 3) &^ 3
		if 4+padded > len(p) {
			return stunReply{}, txid, errors.New("malformed STUN attribute")
		}
		if _, seen := reply.attrs[typ]; !seen {
			reply.attrs[typ] = p[4 : 4+size]
		}
		p = p[4+padded:]
	}
	return reply, txid, nil
}

func stunErrorCode(reply stunReply) (int, string) {
	v := reply.attrs[attrErrorCode]
	if reply.typ&0x0110 != classError || len(v) < 4 {
		return 0, "no error code"
	}
	return int(v[2]&0x07)*100 + int(v[3]), string(v[4:])
}
