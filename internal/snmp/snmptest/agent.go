// Package snmptest has a simulated SNMP agent for tests. It serves recorded or made-up
// walks over SNMPv2c and SNMPv3, on a real UDP port or on a connection in memory that works
// with a synctest bubble's clock, and it can misbehave in the ways that real devices do.
//
// Everything it needs of the protocol is written from the standards, without the library
// that the eye uses, so tests against it also check that library.
//
// It answers GET, GETNEXT and GETBULK. A SET fails the test: nothing in Panoptes ever sends
// one.
package snmptest

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

// PDU is a kind of message.
type PDU byte

// The kinds of messages.
const (
	Get      PDU = 0xa0
	GetNext  PDU = 0xa1
	Response PDU = 0xa2
	Set      PDU = 0xa3
	GetBulk  PDU = 0xa5
	Report   PDU = 0xa8
)

// Error statuses that an agent answers with.
const (
	TooBig             = 1
	GenErr             = 5
	NoAccess           = 6
	AuthorizationError = 16
	notWritable        = 17
)

// What an SNMPv3 agent counts, and reports when it can't answer.
const (
	reportSecurityLevel  = "1.3.6.1.6.3.15.1.1.1.0"
	reportTimeWindow     = "1.3.6.1.6.3.15.1.1.2.0"
	reportUserName       = "1.3.6.1.6.3.15.1.1.3.0"
	reportEngineID       = "1.3.6.1.6.3.15.1.1.4.0"
	reportDigest         = "1.3.6.1.6.3.15.1.1.5.0"
	reportDecryption     = "1.3.6.1.6.3.15.1.1.6.0"
	reportUnavailable    = "1.3.6.1.6.3.12.1.4.0"
	reportUnknownContext = "1.3.6.1.6.3.12.1.5.0"
)

const (
	flagAuth = 1
	flagPriv = 2
)

// maxMessage is how large an agent's answers get, unless Options says otherwise. It's what
// fits into an Ethernet frame.
const maxMessage = 1472

// Request is one message that an agent got.
type Request struct {
	At time.Time
	// Version is 2 or 3.
	Version int
	PDU     PDU
	// Context is the one that the request was for, such as vlan-30. It's empty for the default.
	Context string
	OIDs    []oid.OID
	// NonRepeaters and MaxRepetitions are GETBULK's.
	NonRepeaters, MaxRepetitions int
	// User and Encrypted are for SNMPv3.
	User      string
	Encrypted bool

	community string
	id        int64
}

// Reply is an agent's answer, before it's encoded.
type Reply struct {
	// Silent means that there's no answer.
	Silent bool
	// Delay is how long the answer takes.
	Delay                   time.Duration
	ErrorStatus, ErrorIndex int
	Vars                    []Var
	// Raw is sent instead of all this, if it's set.
	Raw []byte
	// The rest is for SNMPv3, and for lies. Unsigned leaves out the signature and the encryption. WrongKey signs
	// with somebody else's key. AsEngine answers for another engine, and OtherEngine only says, without a
	// signature, that the question was for the wrong one, and that it's this one here.
	Unsigned, WrongKey    bool
	AsEngine, OtherEngine []byte
}

// A Fault changes an answer on its way out. It's called with one request at a time.
type Fault func(Request, *Reply)

// Options are what an agent is.
type Options struct {
	// Community is the community string for SNMPv2c, which is off without one. Like Cisco's
	// switches, the agent takes <community>@<VLAN> for the context vlan-<VLAN>, and
	// <community>@<name> for other contexts. It doesn't answer if there's no such context.
	Community string
	// Users are the SNMPv3 users. It's off without any.
	Users []User
	// Contexts are what it serves, by context name. The default context's is empty.
	Contexts map[string]*View
	// Unavailable are contexts that it knows, and can't serve. Over SNMPv3, it says so.
	Unavailable []string
	// MaxMessage is how large answers get, in bytes. Zero means what fits into a frame.
	MaxMessage int
	// EngineID is its SNMPv3 engine's. Without one, all agents have the same.
	EngineID []byte
}

// Agent is a simulated device.
type Agent struct {
	opts     Options
	engineID []byte
	boots    uint32
	started  time.Time
	users    map[string]*userKeys

	mu       sync.Mutex
	faults   []Fault
	requests []Request
	refused  []Request
	wrong    []time.Time
	quiet    bool
	kinds    map[PDU]int
}

// New returns an agent. When the test ends, it fails if anyone sent something that doesn't only read: a SET, or
// anything else besides GET, GETNEXT and GETBULK.
func New(t testing.TB, opts Options) *Agent {
	t.Helper()
	a := NewAgent(opts)
	t.Cleanup(func() {
		for kind, n := range a.Kinds() {
			if kind != Get && kind != GetNext && kind != GetBulk {
				t.Errorf("something sent %d messages of the kind %#x, which isn't one that only reads", n, byte(kind))
			}
		}
	})
	return a
}

// NewAgent returns an agent for a program that isn't a test, such as one that plays a network.
func NewAgent(opts Options) *Agent {
	if opts.MaxMessage == 0 {
		opts.MaxMessage = maxMessage
	}
	a := &Agent{
		opts: opts,
		// An enterprise number that's reserved for examples, and any text.
		engineID: append([]byte{0x80, 0x00, 0x7e, 0xd9, 0x04}, "snmptest"...),
		boots:    3, started: time.Now().Add(-time.Hour), users: map[string]*userKeys{}, kinds: map[PDU]int{},
	}
	if opts.EngineID != nil {
		a.engineID = opts.EngineID
	}
	for _, u := range opts.Users {
		a.users[u.Name] = newUserKeys(u, a.engineID)
	}
	return a
}

// SetFaults replaces the agent's faults. Without any, it behaves.
func (a *Agent) SetFaults(faults ...Fault) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.faults = faults
}

// SetLogin replaces everybody who may read, as when somebody changes a passphrase on a switch. With quiet, a wrong one gets
// no answer from then on, instead of a report that says what's wrong.
func (a *Agent) SetLogin(community string, quiet bool, users ...User) {
	keys := map[string]*userKeys{}
	for _, u := range users {
		keys[u.Name] = newUserKeys(u, a.engineID)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opts.Community, a.users, a.quiet = community, keys, quiet
}

func (a *Agent) user(name string) (keys *userKeys, quiet bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.users[name], a.quiet
}

func (a *Agent) speaksV3() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.users) > 0
}

func (a *Agent) community() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.opts.Community
}

func (a *Agent) countWrong() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wrong = append(a.wrong, time.Now())
}

// Wrong returns when somebody came with a wrong login: the user, the passphrase or the community string.
func (a *Agent) Wrong() []time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.wrong)
}

// SetViews replaces what the agent serves, as when a switch learns where another host is. An
// answer has things from before or from after that, and never from both. The views can't be
// changed any more.
func (a *Agent) SetViews(contexts map[string]*View) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opts.Contexts = contexts
}

func (a *Agent) view(context string) *View {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.opts.Contexts[context]
}

// Reboot makes the agent start over: its clock is back at zero, and SNMPv3 messages that
// were meant for before don't count any more.
func (a *Agent) Reboot() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.boots++
	a.started = time.Now()
}

// Requests returns what the agent was asked, without the messages that it couldn't read or
// that failed SNMPv3's checks.
func (a *Agent) Requests() []Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.requests)
}

// Refused returns what it was asked about contexts that it doesn't have. Over SNMPv2c, those are community strings that it
// doesn't know, and some devices log each of them.
func (a *Agent) Refused() []Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.refused)
}

// Kinds returns how many messages of each kind came, whatever became of them. It leaves out those over SNMPv3 that
// failed its checks, since nobody can look into them.
func (a *Agent) Kinds() map[PDU]int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return maps.Clone(a.kinds)
}

// An outgoing is an encoded answer.
type outgoing struct {
	after time.Duration
	msg   []byte
}

// handle answers a message. It returns nil if there's no answer.
func (a *Agent) handle(msg []byte) *outgoing {
	r := newReader(msg).want(tagSequence)
	switch version := r.int(); {
	case r.failed() != nil:
		return nil
	case version == 1:
		return a.handleV2(r)
	case version == 3:
		return a.handleV3(bytes.Clone(msg))
	}
	return nil
}

func (a *Agent) handleV2(r *reader) *outgoing {
	community := string(r.want(byte(OctetString)).bytes())
	req, err := a.parsePDU(r)
	ours := a.community()
	if err != nil || ours == "" {
		return nil
	}
	req.Version, req.community = 2, community
	base, context, indexed := strings.Cut(community, "@")
	if base != ours {
		a.countWrong()
		return nil
	}
	if indexed && strings.Trim(context, "0123456789") == "" {
		context = "vlan-" + context
	}
	req.Context = context
	view := a.view(context)
	if view == nil {
		a.mu.Lock()
		a.refused = append(a.refused, req)
		a.mu.Unlock()
		return nil
	}
	wrap := func(pdu []byte) []byte {
		return tlv(tagSequence, tlvInt(1), tlv(byte(OctetString), []byte(community)), pdu)
	}
	return a.answer(req, view, wrap, nil)
}

// parsePDU reads the part of a message that says what's asked.
func (a *Agent) parsePDU(r *reader) (Request, error) {
	tag, body := r.next()
	req := Request{At: time.Now(), PDU: PDU(tag)}
	req.id = body.int()
	req.NonRepeaters, req.MaxRepetitions = int(body.int()), int(body.int())
	for list := body.want(tagSequence); list.more(); {
		v := list.want(tagSequence)
		req.OIDs = append(req.OIDs, v.oid())
	}
	if err := r.failed(); err != nil {
		return Request{}, err
	}
	a.mu.Lock()
	a.kinds[req.PDU]++
	a.mu.Unlock()
	switch req.PDU {
	case Get, GetNext, GetBulk, Set:
		return req, nil
	}
	return Request{}, errors.New("not a request")
}

// answer looks up what was asked, and lets the faults at it.
// lie encodes an answer that isn't honest, for SNMPv3.
func (a *Agent) answer(req Request, view *View, wrap func(pdu []byte) []byte, lie func(*Reply, []byte) []byte) *outgoing {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, req)

	reply := &Reply{}
	size := func(vars []Var) int { return len(wrap(encodePDU(Response, req.id, 0, 0, vars))) }
	switch req.PDU {
	case Get:
		for _, o := range req.OIDs {
			reply.Vars = append(reply.Vars, view.get(o))
		}
	case GetNext:
		for _, o := range req.OIDs {
			reply.Vars = append(reply.Vars, view.next(o))
		}
	case GetBulk:
		reply.Vars = bulk(req, view, a.opts.MaxMessage, size)
	case Set:
		reply.ErrorStatus, reply.ErrorIndex = notWritable, 1
	}
	if size(reply.Vars) > a.opts.MaxMessage {
		reply.ErrorStatus, reply.Vars = TooBig, nil
	}
	for _, f := range a.faults {
		f(req, reply)
	}
	if reply.Silent {
		return nil
	}
	msg := reply.Raw
	if msg == nil {
		pdu := encodePDU(Response, req.id, reply.ErrorStatus, reply.ErrorIndex, reply.Vars)
		if lie != nil && (reply.Unsigned || reply.WrongKey || reply.AsEngine != nil || reply.OtherEngine != nil) {
			msg = lie(reply, pdu)
		} else {
			msg = wrap(pdu)
		}
	}
	return &outgoing{reply.Delay, msg}
}

// bulk collects the values for a GETBULK, as many as fit into a message.
func bulk(req Request, view *View, room int, size func([]Var) int) []Var {
	var vars []Var
	// Encoding everything each time would be slow, so count with some room to spare.
	used := size(nil) + 8
	add := func(v Var) bool {
		used += len(encodeVar(v))
		if used > room && len(vars) > 0 {
			return false
		}
		vars = append(vars, v)
		return true
	}
	once := min(max(req.NonRepeaters, 0), len(req.OIDs))
	for _, o := range req.OIDs[:once] {
		if !add(view.next(o)) {
			return vars
		}
	}
	at := slices.Clone(req.OIDs[once:])
	for range req.MaxRepetitions {
		ended := true
		for i, o := range at {
			v := view.next(o)
			if !add(v) {
				return vars
			}
			at[i] = v.OID
			ended = ended && v.Value.Type == EndOfMIBView
		}
		if ended {
			break
		}
	}
	return vars
}

func encodeVar(v Var) []byte {
	return tlv(tagSequence, tlv(byte(ObjectID), encodeOID(v.OID)), tlv(byte(v.Value.Type), v.Value.Raw))
}

func encodePDU(kind PDU, id int64, status, index int, vars []Var) []byte {
	var list []byte
	for _, v := range vars {
		list = append(list, encodeVar(v)...)
	}
	return tlv(byte(kind), tlvInt(id), tlvInt(int64(status)), tlvInt(int64(index)), tlv(tagSequence, list))
}

// v3Message is what an SNMPv3 message has around its PDU.
type v3Message struct {
	id             int64
	flags          byte
	engineID       []byte
	boots, seconds int64
	user           string
	auth           *reader
	salt           []byte
}

func (a *Agent) handleV3(msg []byte) *outgoing {
	r := newReader(msg).want(tagSequence)
	r.int() // the version
	var m v3Message
	header := r.want(tagSequence)
	m.id = header.int()
	header.int() // the largest message that the other side takes
	if flags := header.want(byte(OctetString)).bytes(); len(flags) == 1 {
		m.flags = flags[0]
	}
	security := r.want(byte(OctetString)).want(tagSequence)
	m.engineID = security.want(byte(OctetString)).bytes()
	m.boots, m.seconds = security.int(), security.int()
	m.user = string(security.want(byte(OctetString)).bytes())
	m.auth = security.want(byte(OctetString))
	m.salt = security.want(byte(OctetString)).bytes()
	kind, scoped := r.next()
	if r.failed() != nil || !a.speaksV3() {
		return nil
	}

	boots, seconds := a.clock()
	wrap := func(keys *userKeys, flags byte, context string, pdu []byte) []byte {
		return a.wrapV3(m, boots, seconds, keys, flags, context, pdu)
	}
	report := func(name string, keys *userKeys, flags byte) *outgoing {
		pdu := encodePDU(Report, 0, 0, 0, []Var{{oid.MustParse(name), Counter(1)}})
		return &outgoing{msg: wrap(keys, flags, "", pdu)}
	}
	if !bytes.Equal(m.engineID, a.engineID) {
		return report(reportEngineID, nil, 0)
	}
	keys, quiet := a.user(m.user)
	report = func(name string, keys *userKeys, flags byte) *outgoing {
		switch name {
		case reportUserName, reportSecurityLevel, reportDigest, reportDecryption:
			a.countWrong()
			if quiet {
				return nil
			}
		}
		pdu := encodePDU(Report, 0, 0, 0, []Var{{oid.MustParse(name), Counter(1)}})
		return &outgoing{msg: wrap(keys, flags, "", pdu)}
	}
	if keys == nil {
		return report(reportUserName, nil, 0)
	}
	level := byte(flagAuth)
	if keys.user.Priv != "" {
		level |= flagPriv
	}
	if m.flags&(flagAuth|flagPriv) != level {
		return report(reportSecurityLevel, nil, 0)
	}
	got := bytes.Clone(m.auth.bytes())
	clear(m.auth.bytes()) // which is a part of msg
	if !hmac.Equal(got, keys.code(msg)) {
		return report(reportDigest, nil, 0)
	}
	if late := int64(seconds) - m.seconds; m.boots != int64(boots) || late > 150 || late < -150 {
		return report(reportTimeWindow, keys, flagAuth)
	}
	if level&flagPriv != 0 {
		plain, err := keys.decrypt(scoped.bytes(), m.salt, uint32(m.boots), uint32(m.seconds)) //nolint:gosec // checked above
		if err != nil || kind != byte(OctetString) {
			return report(reportDecryption, nil, 0)
		}
		// Padding can follow it.
		if kind, scoped = newReader(plain).next(); scoped.failed() != nil {
			return report(reportDecryption, nil, 0)
		}
	}
	if kind != tagSequence {
		return report(reportDecryption, nil, 0)
	}
	scoped.want(byte(OctetString)) // the context's engine is this one
	context := string(scoped.want(byte(OctetString)).bytes())
	req, err := a.parsePDU(scoped)
	if err != nil && level&flagPriv != 0 {
		return report(reportDecryption, nil, 0) // the wrong key can make something that looks right at first
	}
	if err != nil {
		return nil
	}
	req.Version, req.Context, req.User, req.Encrypted = 3, context, m.user, level&flagPriv != 0
	view := a.view(context)
	if view == nil {
		a.mu.Lock()
		a.refused = append(a.refused, req)
		a.mu.Unlock()
		if slices.Contains(a.opts.Unavailable, context) {
			return report(reportUnavailable, keys, level)
		}
		return report(reportUnknownContext, keys, level)
	}
	lie := func(r *Reply, pdu []byte) []byte {
		switch {
		case r.OtherEngine != nil:
			return wrapFor(r.OtherEngine, m, boots, seconds, nil, 0, "", encodePDU(Report, 0, 0, 0, []Var{{oid.MustParse(reportEngineID), Counter(1)}}))
		case r.Unsigned:
			return wrapFor(a.engineID, m, boots, seconds, nil, 0, context, pdu)
		case r.AsEngine != nil:
			return wrapFor(r.AsEngine, m, boots, seconds, newUserKeys(keys.user, r.AsEngine), level, context, pdu)
		}
		liar := &userKeys{user: keys.user, auth: bytes.Repeat([]byte{7}, len(keys.auth)), priv: keys.priv}
		return wrapFor(a.engineID, m, boots, seconds, liar, level, context, pdu)
	}
	return a.answer(req, view, func(pdu []byte) []byte { return wrap(keys, level, context, pdu) }, lie)
}

func (a *Agent) clock() (boots, seconds uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.boots, uint32(time.Since(a.started) / time.Second) //nolint:gosec // it's small
}

// wrapV3 secures an answer. Without keys, it's in the clear.
func (a *Agent) wrapV3(m v3Message, boots, seconds uint32, keys *userKeys, flags byte, context string, pdu []byte) []byte {
	return wrapFor(a.engineID, m, boots, seconds, keys, flags, context, pdu)
}

func wrapFor(engineID []byte, m v3Message, boots, seconds uint32, keys *userKeys, flags byte, context string, pdu []byte) []byte {
	data := tlv(tagSequence, tlv(byte(OctetString), engineID), tlv(byte(OctetString), []byte(context)), pdu)
	var code, salt []byte
	if flags&flagPriv != 0 {
		var sealed []byte
		sealed, salt = keys.encrypt(data, boots, seconds)
		data = tlv(byte(OctetString), sealed)
	}
	if flags&flagAuth != 0 {
		code = make([]byte, authKinds[keys.user.Auth].size)
	}
	encode := func() []byte {
		return tlv(tagSequence, tlvInt(3),
			tlv(tagSequence, tlvInt(m.id), tlvInt(65507), tlv(byte(OctetString), []byte{flags}), tlvInt(3)),
			tlv(byte(OctetString), tlv(tagSequence,
				tlv(byte(OctetString), engineID), tlvInt(int64(boots)), tlvInt(int64(seconds)),
				tlv(byte(OctetString), []byte(m.user)), tlv(byte(OctetString), code), tlv(byte(OctetString), salt))),
			data)
	}
	msg := encode()
	if flags&flagAuth != 0 {
		code = keys.code(msg)
		msg = encode()
	}
	return msg
}

// Serve answers on a UDP port of the loopback interface until the test ends.
func (a *Agent) Serve(t testing.TB) netip.AddrPort {
	t.Helper()
	return a.ServeAt(t, netip.MustParseAddrPort("127.0.0.1:0"))
}

// ServeAt answers at this address until the test ends, on any port if it's 0. It's for tests
// with network namespaces of their own.
func (a *Agent) ServeAt(t testing.TB, at netip.AddrPort) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	running.Go(func() { a.Answer(conn) })
	t.Cleanup(func() {
		_ = conn.Close()
		running.Wait()
	})
	bound := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port())
}

// Answer answers what comes in on a socket, until that's closed.
func (a *Agent) Answer(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue // an answer went to a port that has closed since
		}
		out := a.handle(buf[:n])
		if out == nil {
			continue
		}
		// It fails once the socket is closed, and nobody is there to read it anyway.
		time.AfterFunc(out.after, func() { _, _ = conn.WriteToUDPAddrPort(out.msg, from) })
	}
}

// Dial returns a connection to the agent that never leaves the process. Everything about it
// runs on time's clock, so it works in a synctest bubble. Like UDP, it keeps messages apart
// and loses those that nobody reads.
func (a *Agent) Dial() net.Conn {
	return &memoryConn{agent: a, arrived: make(chan []byte, 64), closed: make(chan struct{})}
}

type memoryConn struct {
	agent   *Agent
	arrived chan []byte
	once    sync.Once
	closed  chan struct{}

	mu       sync.Mutex
	deadline time.Time
}

func (c *memoryConn) Write(b []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	if out := c.agent.handle(bytes.Clone(b)); out != nil {
		time.AfterFunc(out.after, func() {
			select {
			case c.arrived <- out.msg:
			default:
			}
		})
	}
	return len(b), nil
}

func (c *memoryConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	var over <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		over = timer.C
	}
	select {
	case msg := <-c.arrived:
		return copy(b, msg), nil
	case <-over:
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *memoryConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *memoryConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *memoryConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memoryConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 40000}
}
func (c *memoryConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 161}
}
