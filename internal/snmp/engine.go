package snmp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// An SNMPv3 device has an engine ID, and signs with keys that are made from it. It says which one it has to
// anybody who asks, before it's shown a user or a signature (RFC 3414, section 4). Nobody signs that answer, so
// the ID proves nothing about who's there. It's good for something else: a session is with one engine ID, and
// what's signed for another one never leaves. The library would take over whichever ID an unsigned report
// names, in the middle of a session too, and sign its question again for that one.

// Engine is what a device says about its SNMPv3 engine before anybody has shown it a login.
type Engine struct {
	ID []byte
	// Boots is how often it has started, and Up for how long it has been running since.
	Boots uint32
	Up    time.Duration
}

// The standard's limits for an engine ID (RFC 3411, section 5).
const minEngineID, maxEngineID = 5, 32

// v3Message is the outside of an SNMPv3 message, which is never encrypted.
type v3Message struct {
	Version  asn1.RawValue
	Header   v3Header
	Security []byte
	Data     asn1.RawValue
}

type v3Header struct {
	ID, MaxSize asn1.RawValue
	Flags       []byte
	Model       asn1.RawValue
}

type usmFields struct {
	EngineID         []byte
	Boots, Time      asn1.RawValue
	User, Auth, Priv []byte
}

const (
	flagAuth = 1 << iota
	flagPriv
)

// openV3 reads the outside of an SNMPv3 message.
func openV3(msg []byte) (flags byte, sec usmFields, err error) {
	var m v3Message
	if _, err := asn1.Unmarshal(msg, &m); err != nil {
		return 0, sec, fmt.Errorf("reading an SNMPv3 message: %w", err)
	}
	if len(m.Header.Flags) != 1 {
		return 0, sec, errors.New("reading an SNMPv3 message: it has no flags")
	}
	if _, err := asn1.Unmarshal(m.Security, &sec); err != nil {
		return 0, sec, fmt.Errorf("reading the security parameters of an SNMPv3 message: %w", err)
	}
	return m.Header.Flags[0], sec, nil
}

// number is an integer that's at most 32 bits long and not negative, or 0.
func number(v asn1.RawValue) uint32 {
	raw := bytes.TrimLeft(v.Bytes, "\x00")
	if len(raw) > 4 || len(v.Bytes) > 0 && v.Bytes[0]&0x80 != 0 {
		return 0
	}
	return binary.BigEndian.Uint32(append(make([]byte, 4-len(raw)), raw...))
}

// A tie is the engine that a session is with.
type tie struct {
	v3 bool
	// private means that nothing may be signed without being encrypted.
	private bool
	// engine is empty until the first message that's signed, unless it was known before.
	engine []byte
	// other is the engine ID that something was about to be signed for. The session is over then.
	other []byte
	// allow is asked before anything is signed for an engine that nobody expects, or whose ID says nothing about which device it is. It
	// returns why that may not be, for people. nil: an unexpected one is refused, and if there's none to expect, any will do.
	allow func(engine []byte) error
	// always asks it for the expected one too.
	always  bool
	allowed bool  // the session is with the one that it has allowed
	why     error // what it has said
}

var (
	errOtherEngine = errors.New("the message is for another engine")
	errNotPrivate  = errors.New("the message is signed and not encrypted")
)

// check returns an error if a message must not leave. Nothing that's signed goes out if it can't be read.
func (t *tie) check(msg []byte) error {
	if !t.v3 {
		return nil
	}
	if t.other != nil {
		return errOtherEngine
	}
	flags, sec, err := openV3(msg)
	switch {
	case err != nil:
		return err
	case flags&(flagAuth|flagPriv) == 0:
		if len(sec.User) > 0 || len(sec.Auth) > 0 {
			return errNotPrivate // the library only sends this to find out the engine ID, and names nobody
		}
		return nil
	case t.private && flags&flagPriv == 0:
		return errNotPrivate
	}
	is := bytes.Equal(t.engine, sec.EngineID)
	switch {
	case t.allow != nil && !t.allowed && (!is || t.always || ofAnAddress(sec.EngineID)):
		if t.why = t.allow(sec.EngineID); t.why != nil {
			t.other = bytes.Clone(sec.EngineID)
			return errOtherEngine
		}
		t.engine, t.allowed = bytes.Clone(sec.EngineID), true
	case t.engine == nil:
		t.engine = bytes.Clone(sec.EngineID)
	case !is:
		t.other = bytes.Clone(sec.EngineID)
		return errOtherEngine
	}
	return nil
}

// ofAnAddress says that an engine ID is made from an IP address (RFC 3411, section 5, formats 1 and 2). Whoever gets the address next has
// the same one, if it's of the same maker, so it doesn't tell two devices apart.
func ofAnAddress(engine []byte) bool {
	return len(engine) >= 5 && engine[0]&0x80 != 0 && (engine[4] == 1 && len(engine) == 9 || engine[4] == 2 && len(engine) == 21)
}

// ErrNoEngine means that nobody answered in SNMPv3. It can be off, or the device only knows SNMPv2c.
var ErrNoEngine = errors.New("nobody answers in SNMPv3")

// Discover asks a device for its engine, with one message that has no user, no signature and no secret in it. It
// waits for an answer until ctx ends.
func Discover(ctx context.Context, at netip.AddrPort) (Engine, error) { return discover(ctx, at, nil) }

func discover(ctx context.Context, at netip.AddrPort, dial dialer) (Engine, error) {
	var random [4]byte
	_, _ = rand.Read(random[:])
	id := int(binary.BigEndian.Uint32(random[:]) >> 1)
	msg, err := discovery(id)
	if err != nil {
		return Engine{}, err
	}
	if dial == nil {
		dial = func(Device) (net.Conn, error) { return new(net.Dialer).DialContext(ctx, "udp", at.String()) }
	}
	conn, err := dial(Device{Address: at})
	if err != nil {
		return Engine{}, socketFailure(err)
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if _, err := conn.Write(msg); err != nil {
		return Engine{}, socketFailure(err)
	}
	answer := make([]byte, 65535)
	for {
		n, err := conn.Read(answer)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, syscall.ECONNREFUSED) {
				return Engine{}, ErrNoEngine
			}
			return Engine{}, socketFailure(err)
		}
		if e, got, err := readEngine(answer[:n]); err == nil && got == uint32(id) { //nolint:gosec // it has 31 bits
			return e, nil
		} // otherwise it isn't the answer to this
	}
}

// discovery is an SNMPv3 message that asks for nothing, to which a device answers with its engine ID.
func discovery(id int) ([]byte, error) {
	type pdu struct {
		ID, Status, Index int
		Vars              []asn1.RawValue
	}
	body, err := asn1.MarshalWithParams(pdu{ID: id, Vars: []asn1.RawValue{}}, "tag:0") // a GetRequest
	if err != nil {
		return nil, fmt.Errorf("encoding a question for an engine ID: %w", err)
	}
	security, err := asn1.Marshal(struct {
		EngineID         []byte
		Boots, Time      int
		User, Auth, Priv []byte
	}{})
	if err != nil {
		return nil, fmt.Errorf("encoding a question for an engine ID: %w", err)
	}
	msg, err := asn1.Marshal(struct {
		Version int
		Header  struct {
			ID, MaxSize int
			Flags       []byte
			Model       int
		}
		Security []byte
		Data     struct {
			EngineID, Name []byte
			PDU            asn1.RawValue
		}
	}{
		Version: 3,
		Header: struct {
			ID, MaxSize int
			Flags       []byte
			Model       int
		}{id, 65507, []byte{4}, 3}, // it may be answered with a report; the user-based model
		Security: security,
		Data: struct {
			EngineID, Name []byte
			PDU            asn1.RawValue
		}{PDU: asn1.RawValue{FullBytes: body}},
	})
	if err != nil {
		return nil, fmt.Errorf("encoding a question for an engine ID: %w", err)
	}
	return msg, nil
}
