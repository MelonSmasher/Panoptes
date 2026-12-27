package snmp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gosnmp/gosnmp"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// tries is how often a request is sent before the device counts as silent.
const tries = 5

// A failure is why something couldn't be read, in the contract's terms. Its message is for a
// person, and is always written here: what the library says isn't passed on, so that nothing
// secret can be in it.
type failure struct {
	code envelopev1.SnapshotErrorCode
	msg  string
	// wholeDevice means that nothing else is worth trying either.
	wholeDevice bool
	// subject is what it's about, if that's narrower than the device.
	subject string
	// Only for the health display, when the same addresses are in msg.
	answeringMACs []net.HardwareAddr
}

func (f *failure) Error() string { return f.msg }

// silent is whether an error means that the device didn't answer.
func silent(err error) bool {
	var f *failure
	return errors.As(err, &f) && f.code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT && !f.wholeDevice
}

// A varbind is one name and value of an answer.
type varbind struct {
	oid   oid.OID
	value value
}

// limits are how much a device can answer with at once. They're learned, and outlive a
// session.
type limits struct {
	repetitions uint32 // to ask for now
	most        uint32 // to ask for ever
	streak      int    // answers in a row
	// wide are columns whose values are so long that the device can't send as many of them at once, with how many rows it
	// can send. A list of ports has 256 bytes on a stack, and a port number has one.
	wide map[string]uint32

	// refused are the places that the device has turned down, with what it said.
	refused map[string]refusal
	// vlans are the ones that a Cisco switch has a forwarding table for, and vlansAt is when it said
	// which ones those are.
	vlans   []uint32
	vlansAt time.Time
	// contexts is what's known about the ones for its VLANs.
	contexts contexts
	// uptime is how long it had been up when it was last asked, in hundredths of a second. uptimeAt is
	// when it first said so, and repeated how often it has said the same since.
	uptime   uint64
	uptimeAt time.Time
	repeated int
	// numbered is when the reading of its interfaces began that its forwarding tables go by. It's zero
	// if there hasn't been a complete one.
	numbered time.Time
	// madeOf is what it was made of. It outlives these limits.
	madeOf madeOf
	// extras are how it went with what it was asked for if it had time to spare.
	extras map[string]*extra
	// tried is whether its interfaces have been read with these limits, and strained whether that was
	// hard for it. fdbSlow is whether its MAC table took longer than fdbSlowLimit the last time.
	tried, strained, fdbSlow bool
	// firstLook says that it's only asked which device it is. That leaves out its modules, for example: a switch can have
	// hundreds of those, and only its chassis say which one it is.
	firstLook bool
	// enterprise is the IANA Private Enterprise Number from sysObjectID, or 0 if none / not yet read.
	enterprise    uint32
	enterpriseSet bool
	// exos is the version of an Extreme switch, or nil if it isn't one. See exosBugs.
	exos exosVersion
	// ios is which IOS a device of Cisco's has, or nil before it has said so. See lldpRestarts.
	ios *iosVersion
	// nxos is which NX-OS a Nexus has, or nil before the device has said so. See trouble.
	nxos *nxosVersion
	// told is what its uptime was when it said its version, and later whenever that was checked. toldAt is when that was.
	told   uint64
	toldAt time.Time
	// noIEEEVLANsAt, noIEEEFDBVLANsAt, noMSTPAt and noSTPAt record when optional tables were confirmed
	// absent, so devices without them aren't probed on every poll. stpAt is when STP was last read.
	noIEEEVLANsAt    time.Time
	noIEEEFDBVLANsAt time.Time
	noMSTPAt         time.Time
	noSTPAt          time.Time
	stpAt            time.Time
	// noMEDAt is when there was nothing in the tables of LLDP-MED, though it had neighbors.
	noMEDAt time.Time
	// caches are the tables of neighbors that it has been asked for, by place. For one that has never had any rows,
	// it's when that was seen last, and for others it's zero.
	caches map[string]time.Time
	// numbers are those of its interfaces, the radios first, and radios is how many of them those are. They're from the last complete
	// reading, and there are none after a restart, because they can be others then.
	numbers []uint32
	radios  int
	// uniFi is whether it describes itself as one of UniFi's access points, and names what's known about asking for names of Wi-Fi. It
	// outlives these limits, and a wish to have the device read anew.
	uniFi bool
	names *namesOfWiFi
}

func cacheKey(at place, t table) string { return at.String() + " " + t.name }

// neverHad is whether a table of neighbors isn't worth asking for, because the device has never had anything in it,
// and was asked lately.
func (l *limits) neverHad(at place, t table) bool {
	seen := l.caches[cacheKey(at, t)]
	return !seen.IsZero() && time.Since(seen) < rarely
}

// sawCache remembers whether a table of neighbors that was read to its end had any rows.
func (l *limits) sawCache(at place, t table, any bool) {
	if l.caches == nil {
		l.caches = map[string]time.Time{}
	}
	k := cacheKey(at, t)
	if before, known := l.caches[k]; any {
		l.caches[k] = time.Time{}
	} else if !known || !before.IsZero() {
		l.caches[k] = time.Now()
	}
}

func (l *limits) setEnterprise(pen uint32) {
	if l == nil {
		return
	}
	if l.enterpriseSet && l.enterprise != pen {
		l.another()
	}
	l.enterprise, l.enterpriseSet = pen, true
}

// busy is whether the device has enough to do with what matters most: its interfaces or its MAC table.
func (l *limits) busy() bool { return l != nil && (l.strained || l.fdbSlow) }

func (l *limits) noIEEEVLANs() bool {
	return l != nil && !l.noIEEEVLANsAt.IsZero() && time.Since(l.noIEEEVLANsAt) < rarely
}

func (l *limits) noIEEEFDBVLANs() bool {
	return l != nil && !l.noIEEEFDBVLANsAt.IsZero() && time.Since(l.noIEEEFDBVLANsAt) < rarely
}

func (l *limits) noMSTP() bool {
	return l != nil && !l.noMSTPAt.IsZero() && time.Since(l.noMSTPAt) < rarely
}

func (l *limits) noSTP() bool {
	return l != nil && !l.noSTPAt.IsZero() && time.Since(l.noSTPAt) < rarely
}

// stpThrottled reports whether spanning tree isn't asked for this time because the device has enough to do, and it was
// read within the last hour. What was read then still stands, with its age.
func (l *limits) stpThrottled() bool {
	return l.busy() && !l.stpAt.IsZero() && time.Since(l.stpAt) < rarely
}

// stpDue reports whether spanning tree is asked for this time. Once a device has said that it has none, that's once an
// hour. With a slow MAC table it's once an hour too. If reading the interfaces is hard for it, extra leaves it alone
// after the first time, until the limits are learned again: about once a day.
func (l *limits) stpDue() bool {
	return l == nil || !l.noSTP() && !l.stpThrottled()
}

type refusal struct {
	at  time.Time
	why error
}

// refuse remembers that the device turns a place down.
func (l *limits) refuse(at place, why error) {
	if l.refused == nil {
		l.refused = map[string]refusal{}
	}
	l.refused[at.String()] = refusal{time.Now(), why}
}

// turnedDown returns why a place isn't worth asking about, if the device has said so lately. Who may
// see what is set by a person, and doesn't change by itself.
func (l *limits) turnedDown(at place) error {
	if r, ok := l.refused[at.String()]; ok && time.Since(r.at) < rarely {
		return r.why
	}
	return nil
}

// forget has everything asked again that the device has said about its contexts, and what it's only asked
// for now and then.
func (l *limits) forget() {
	l.refused, l.vlans, l.extras, l.caches, l.wide = nil, nil, nil, nil, nil
	l.noIEEEVLANsAt, l.noIEEEFDBVLANsAt, l.noMSTPAt, l.noSTPAt, l.stpAt, l.noMEDAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}, time.Time{}, time.Time{}
	l.fdbSlow = false
	sure := l.contexts.sure
	l.contexts.anew()
	l.contexts.sure = sure // it's still the same device
}

// another is for when it turns out to be another device.
func (l *limits) another() {
	l.forget()
	l.contexts = contexts{}
}

func newLimits(most int) *limits {
	n := uint32(cmp.Or(most, DefaultMaxRepetitions)) //nolint:gosec // it's never negative
	return &limits{repetitions: n, most: n}
}

// worked remembers an answer. After a while of nothing but answers, it's time to ask for more
// again: what went wrong may just have been a busy moment.
func (l *limits) worked(repetitions uint32) {
	if repetitions < l.repetitions {
		// It didn't answer when asked for more. Half of that is the most from now on.
		l.most, l.repetitions, l.streak = max(l.repetitions/2, repetitions), repetitions, 0
		return
	}
	if l.streak++; l.streak >= 16 && l.repetitions < l.most {
		l.repetitions, l.streak = min(l.repetitions*2, l.most), 0
	}
}

// maxWide is how many columns can be too long for the device, before it's the device that can't send as much.
const maxWide = 4

// tooBig remembers that a device has said that an answer would be too big. It's said about the column, if there's one.
func (l *limits) tooBig(column string, repetitions uint32) {
	if _, known := l.wide[column]; column != "" && (known || len(l.wide) < maxWide) {
		if l.wide == nil {
			l.wide = map[string]uint32{}
		}
		l.wide[column] = max(1, repetitions/2)
		return
	}
	l.repetitions = max(1, l.repetitions/2)
	l.most, l.streak = l.repetitions, 0
}

// A session is a conversation with one device. It's the only place that sends anything, one
// request at a time, and it only ever reads: there's nothing in it that could send a SET.
type session struct {
	device   *Device
	client   *gosnmp.GoSNMP
	wire     *wire
	limits   *limits
	timeout  time.Duration
	tries    int
	guard    func() error // returns an error when nothing may be sent
	answered bool
	engine   *envelopev1.SnmpEngine // the one that answered the run in progress
	again    int                    // the same, since the session began
	repeated int                    // how many requests got no good answer in this run, and were sent again
	waited   time.Duration          // how long this run has waited for others, or left the device alone
	took     time.Duration          // how long the last answer took
	speed    pace                   // the same, for all of them, without those about names of Wi-Fi
	forNames bool                   // everything else in this round is done, so it can be asked for names of Wi-Fi
	health   *portHealth
	release  func() bool
	// onAnswer, if it's set, is called whenever the device has answered to the login, and trusted is whether it has.
	onAnswer func()
	trusted  bool
	// sparing is for a login of which nobody knows whether the device takes it. Each message could count as a wrong one there, so until
	// it has answered, each question is only asked once, and waited for as long as the second time otherwise.
	sparing bool
	// unsure means that somebody can change the login on the device at any moment: see still. at is what the next request is
	// about.
	unsure bool
	at     place
	// column is the one that's read now, if it's one.
	column string
	// most, if it's set, is how many rows may be asked for now, whatever the device can send.
	most uint32
	// ahead, if it's set, is how many rows of the column are still to come.
	ahead uint32
	// quiet is in how many rounds in a row the device has gone quiet when it was asked for what the run in progress reads,
	// and wentQuiet whether it has in this one. Only EDP counts them. left is whether the run didn't ask for anything.
	quiet           int
	wentQuiet, left bool
	// pace is how long to wait after an answer before the next question about a VLAN, last is when that was, and paused how
	// long this run has waited for it. Only Nexus switches get that.
	pace, paused time.Duration
	last         time.Time
	inVLAN       bool
	// once is whether a place that doesn't answer isn't asked again whether it's there.
	once bool
	// soon is whether the run in progress has to be done again in a minute.
	soon bool
	// exos is whether the device is read as one with EXOS.
	exos bool
	// turn, if it's set, has a token for the one request that may be on its way to the device. It
	// lets two sessions share a device.
	turn chan struct{}
	// budget is what the run in progress may still take.
	budget *budget
	// strain, if it's set, watches what the run in progress does to the device. began is when that run did.
	strain *strain
	began  time.Time
	// unheard is how many looks at the CPU got no answer, and neither had anything before them. A wrong login can be met with silence.
	unheard int
	// rested is told how long the device was left alone, which is none of the time that the run may take.
	rested func(time.Duration)
}

// dialer opens a connection to a device's agent. Tests replace it.
type dialer func(Device) (net.Conn, error)

// openSession gets ready to talk to a device. It sends nothing yet. The session ends with ctx. through is the number of the
// interface that it sends through, or 0 for whichever the host takes.
//
// This is the only way to a session, so nobody can forget may: it returns an error if no login may leave now, because the eye may not be in its
// own network. It's asked before each message, and once more right before one that shows a login. nil: nobody looks.
func openSession(ctx context.Context, d *Device, l *limits, guard, may func() error, through int, dial dialer) (*session, error) {
	if may != nil {
		before := guard
		guard = func() error {
			if err := before(); err != nil {
				return err
			}
			return may()
		}
	}
	at := d.address()
	client := &gosnmp.GoSNMP{
		Target: at.Addr().String(), Port: at.Port(), Transport: "udp", Context: ctx,
		Version: gosnmp.Version2c, MaxOids: gosnmp.MaxOids,
	}
	if dial != nil {
		client.Target = "127.0.0.1" // its own connection is replaced below, and never used
	}
	if through > 0 && dial == nil {
		client.Control = sendOnlyThrough(through)
	}
	if u := d.Credentials.User; u != nil {
		client.Version, client.SecurityModel = gosnmp.Version3, gosnmp.UserSecurityModel
		client.MsgFlags = gosnmp.AuthNoPriv
		if u.Priv != PrivNone {
			client.MsgFlags = gosnmp.AuthPriv
		}
		client.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:               u.Name,
			AuthenticationProtocol: authProtocols[u.Auth], AuthenticationPassphrase: u.AuthPassphrase.reveal(),
			PrivacyProtocol: privProtocols[u.Priv], PrivacyPassphrase: u.PrivPassphrase.reveal(),
		}
	}
	err := client.Connect()
	if err == nil && dial != nil {
		_ = client.Conn.Close()
		client.Conn, err = dial(*d)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, socketFailure(err)
	}
	with := tie{v3: d.Credentials.User != nil, engine: d.EngineID}
	with.private = with.v3 && d.Credentials.User.Priv != PrivNone
	s := &session{
		device: d, client: client, wire: &wire{Conn: client.Conn, tie: with, may: may}, limits: l,
		timeout: cmp.Or(d.Timeout, DefaultTimeout), tries: tries, guard: guard, health: &portHealth{},
	}
	s.health.on.Store(d.PortHealth)
	client.Conn = s.wire
	// The library doesn't stop waiting for an answer when its context ends. It does when the
	// connection is gone.
	s.release = context.AfterFunc(ctx, func() { _ = s.wire.Close() })
	s.budget = newBudget()
	s.enter(place{})
	return s, nil
}

// sendOnlyThrough has a socket send through one interface, whatever other routes there are.
func sendOnlyThrough(index int) func(network, address string, c syscall.RawConn) error {
	number := int(binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, uint32(index)))) //nolint:gosec // the kernel's own number, which it wants in the network's order
	return func(network, _ string, c syscall.RawConn) (err error) {
		if ctlErr := c.Control(func(fd uintptr) {
			if network == "udp6" {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF, number)
			} else {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_UNICAST_IF, number)
			}
		}); ctlErr != nil {
			return ctlErr
		}
		return err
	}
}

func (s *session) close() {
	s.release()
	_ = s.wire.Close()
}

// A place is a context on a device: the default one, a VLAN or a VRF.
type place struct {
	vlan uint32
	vrf  *VRF
}

func (p place) String() string {
	switch {
	case p.vlan != 0:
		return fmt.Sprintf("VLAN %d", p.vlan)
	case p.vrf != nil:
		return fmt.Sprintf("VRF %q", p.vrf.Name)
	}
	return "the default context"
}

func (p place) proto() *envelopev1.SnmpContext {
	switch {
	case p.vlan != 0:
		return &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: p.vlan}}
	case p.vrf != nil:
		return &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: p.vrf.Name}}
	}
	return nil
}

// noteEngine remembers which engine has just answered, if it's the first time in this run. What came was signed.
func (s *session) noteEngine() {
	if p, ok := s.client.SecurityParameters.(*gosnmp.UsmSecurityParameters); ok && s.engine == nil && s.client.Version == gosnmp.Version3 {
		s.engine = &envelopev1.SnmpEngine{Id: []byte(p.AuthoritativeEngineID), Boots: p.AuthoritativeEngineBoots, Seconds: p.AuthoritativeEngineTime}
	}
}

// enter makes the next requests about a place. In SNMPv3 that's the context name, and in
// SNMPv2c it's hidden in the community string.
func (s *session) enter(p place) {
	s.at = p
	name, community := "", s.device.Credentials.Community.reveal()
	s.inVLAN = p.vlan != 0
	switch {
	case p.vlan != 0:
		name = fmt.Sprintf("vlan-%d", p.vlan)
		community = fmt.Sprintf("%s@%d", community, p.vlan)
	case p.vrf != nil:
		name = cmp.Or(p.vrf.Context, p.vrf.Name)
		if s.exos {
			// "When using SNMPv2c for user created VR, "read community" in the SNMP tool should be set as
			// "vr_name@community_name"", says the user guide of EXOS, under User Virtual Routers:
			// https://documentation.extremenetworks.com/exos_32.7.1/GUID-B2E078F8-036B-4F94-A889-D66C00DE8825.shtml
			community = name + "@" + community
		} else {
			community += "@" + name
		}
		community = cmp.Or(p.vrf.Community.reveal(), community)
	}
	if s.client.Version == gosnmp.Version3 {
		s.client.ContextName = name
	} else {
		s.client.Community = community
	}
}

// probe asks for something that every device has, to see whether it's still there.
func (s *session) probe(ctx context.Context, p place) error {
	s.enter(p)
	before := s.tries
	s.tries = 2
	defer func() { s.tries = before }()
	if _, err := s.get(ctx, sysUpTime); !errors.Is(err, errOther) {
		return err
	}
	return nil // it's there, whatever it says
}

// get reads single values. A value that the device doesn't have comes back as missing.
//
// A device can answer with something else than it was asked, such as its next object, and that can be a key. So each value has to have
// the name that was asked for, or else nothing of the answer is used, stored or told to anybody. What comes back from a GETBULK or a
// GETNEXT is something else by right. Whoever asks that way only uses what's below the column that it was about.
func (s *session) get(ctx context.Context, names ...oid.OID) ([]varbind, error) {
	asked := make([]string, len(names))
	for i, o := range names {
		asked[i] = o.String()
	}
	vars, err := s.ask(ctx, nil, func(uint32) (*gosnmp.SnmpPacket, error) { return s.client.Get(asked) })
	if err != nil {
		return nil, err
	}
	if len(vars) != len(names) {
		return nil, garbage()
	}
	// That there's nothing says nothing, whatever the device calls it.
	if !slices.EqualFunc(vars, names, func(v varbind, name oid.OID) bool { return v.value.missing() || slices.Equal(v.oid, name) }) {
		return nil, errOther
	}
	return vars, nil
}

// after reads what comes after a name, as many values as the device can send at once.
func (s *session) after(ctx context.Context, name oid.OID) ([]varbind, error) {
	from := []string{name.String()}
	return s.ask(ctx, s.limits, func(repetitions uint32) (*gosnmp.SnmpPacket, error) {
		return s.client.GetBulk(from, 0, repetitions)
	})
}

// tryMore finds out whether a device that couldn't send this many rows at once can do so now. That takes a single
// request, for the names of its interfaces. If it can't, that says nothing else about it, and what's known stays.
func (s *session) tryMore(ctx context.Context, repetitions uint32) {
	before := s.tries
	s.tries = 1
	defer func() { s.tries = before }()
	from := []string{ifTable.entry.Append(2).String()}
	if _, err := s.ask(ctx, nil, func(uint32) (*gosnmp.SnmpPacket, error) { return s.client.GetBulk(from, 0, repetitions) }); err == nil {
		s.limits.repetitions, s.limits.most, s.limits.streak = repetitions, repetitions, 0
	}
}

// ask sends a request until there's an answer. A device that doesn't answer may be unable to
// send that much, so with limits, later tries ask for less.
func (s *session) ask(ctx context.Context, l *limits, send func(repetitions uint32) (*gosnmp.SnmpPacket, error)) ([]varbind, error) {
	var last error
	alone := false // ask for a single row
	var first time.Time
	most := s.tries
	if !s.answered { // so a login isn't sent any more often because somebody looks at the CPU
		most = max(1, most-s.unheard)
	}
	for try := 0; try < most; {
		if err := ended(ctx); err != nil {
			return nil, err
		}
		if err := s.guard(); err != nil {
			return nil, err
		}
		var repetitions uint32
		if l != nil {
			if s.tries == 3 {
				repetitions = [3]uint32{l.repetitions, max(1, l.repetitions/4), 1}[try]
			} else {
				repetitions = [tries]uint32{l.repetitions, l.repetitions, max(1, l.repetitions/4), 1, 1}[try]
			}
		}
		if alone {
			repetitions = 1
		}
		fewer := s.most > 0 && repetitions > s.most
		if fewer {
			repetitions = s.most
		}
		if l != nil && l.wide[s.column] > 0 && repetitions > l.wide[s.column] {
			repetitions, fewer = l.wide[s.column], true
		}
		if l != nil && try > 0 && s.ahead > 0 && s.ahead < l.repetitions {
			// The answer would have gone on with what comes after the column, and a device can be silent about that. So it's asked for the rest
			// alone, and that says nothing about how much it can send. Or it would be asked for half as many with each reading, down to one.
			repetitions, fewer = min(repetitions, s.ahead), true
		}
		s.client.Timeout = s.timeout
		if try > 0 || s.sparing && !s.trusted {
			s.client.Timeout *= 2
		}
		if err := s.breathe(ctx); err != nil {
			return nil, err
		}
		if s.turn != nil {
			select {
			case s.turn <- struct{}{}:
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		}
		s.wire.refusal = ""
		asked := time.Now()
		if first.IsZero() {
			first = asked
		}
		answer, err := send(repetitions)
		s.took = time.Since(asked)
		s.last = time.Now()
		if s.turn != nil {
			<-s.turn
		}
		if err := ended(ctx); err != nil {
			return nil, err
		}
		if err == nil && answer.PDUType == gosnmp.GetResponse {
			s.proven()
		}
		switch {
		case err != nil:
			last = s.explain(answer, err)
			if !retry(last) || s.sparing && !s.trusted {
				return nil, last
			}
			// It's silent, or what it says can't be understood, and that can be about this table alone. What's only asked once isn't
			// asked again now in any case, and a switch that goes quiet over that has to be left alone: see readEDP.
			if s.unsure && s.trusted && s.tries > 1 {
				if err := s.still(ctx); err != nil {
					return nil, err
				}
			}
			try++
			if s.strain != nil {
				s.strain.silence = max(s.strain.silence, try)
			}
			s.repeated++
			s.again++
			continue
		case answer.PDUType != gosnmp.GetResponse:
			last = garbage() // such as a report that its clock is off, even after setting ours
			try++
			continue
		case answer.Error == gosnmp.TooBig && repetitions > 1:
			l.tooBig(s.column, repetitions)
			continue
		case answer.Error != gosnmp.NoError && repetitions > 1:
			// One value that the device can't read spoils the whole answer, and it can be one
			// that comes after what's wanted.
			alone = true
			continue
		}
		s.answered = true
		s.speed = pace{s.speed.answers + 1, s.speed.took + s.took}
		s.noteEngine()
		if t := s.strain; t != nil {
			t.last = time.Since(asked)
			t.answers++
			t.took += time.Since(first) // a switch that has too much to do loses questions
		}
		if l != nil && !alone && !fewer {
			l.worked(repetitions)
		}
		if answer.Error != gosnmp.NoError {
			return nil, refused(answer.Error)
		}
		return varbinds(answer.Variables)
	}
	return nil, last
}

// breathe waits until it's time for the next question about a VLAN.
func (s *session) breathe(ctx context.Context) error {
	wait := s.pace - time.Since(s.last)
	if !s.inVLAN || s.pace == 0 || s.last.IsZero() || wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		s.paused += wait
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// pauses are how long the run has paused altogether, if that was between questions about VLANs: to keep its pace, and because the device is read
// gently. The first is part of what the run may take, and of nothing that's held against the device.
func (s *session) pauses() time.Duration {
	switch {
	case s.pace == 0:
		return 0
	case s.strain == nil:
		return s.paused
	}
	return s.paused + s.strain.paused
}

// still makes sure that the device takes the login that it has answered to before. Many are silent about some table, and that's
// no reason to stop. But if it doesn't tell how long it's been up either, somebody has changed the login just now, or it's gone.
func (s *session) still(ctx context.Context) error {
	at, tries := s.at, s.tries
	s.unsure, s.tries = false, 2
	defer func() {
		s.unsure, s.tries = true, tries
		s.enter(at)
	}()
	s.enter(place{})
	if _, err := s.get(ctx, sysUpTime); err != nil && !errors.Is(err, errOther) {
		var f *failure
		if errors.As(err, &f) && f.wholeDevice || ended(ctx) != nil {
			return err
		}
		return errEnough
	}
	return nil
}

// proven notes that the device has answered to the login.
func (s *session) proven() {
	s.trusted = true
	if s.onAnswer != nil {
		s.onAnswer()
	}
}

// ended returns why a context has ended, or nil if it hasn't. When its time is up, it can take
// a moment until the context knows.
func ended(ctx context.Context) error {
	if at, ok := ctx.Deadline(); ok && !time.Now().Before(at) {
		<-ctx.Done()
	}
	return context.Cause(ctx)
}

func retry(err error) bool {
	var f *failure
	return !errors.As(err, &f) || !f.wholeDevice && f.code != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH
}

const (
	reportUnavailableContexts = ".1.3.6.1.6.3.12.1.4.0"
	reportUnknownContexts     = ".1.3.6.1.6.3.12.1.5.0"
)

// explain turns an error of the library into a failure.
func (s *session) explain(answer *gosnmp.SnmpPacket, err error) error {
	var network net.Error
	if errors.Is(err, gosnmp.ErrUnknownReportPDU) && answer != nil && len(answer.Variables) == 1 &&
		(answer.Variables[0].Name == reportUnknownContexts || answer.Variables[0].Name == reportUnavailableContexts) {
		s.proven() // it looks at the context last
	}
	switch {
	case s.wire.held != nil:
		return s.wire.held
	case s.wire.other != nil:
		// It says nothing about what's there now, but that it isn't what this was meant for.
		msg := otherEngine
		if s.wire.why != nil {
			msg += ", and " + s.wire.why.Error()
		}
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, msg: msg, wholeDevice: true, subject: hex.EncodeToString(s.wire.other)}
	case s.wire.refusal != "":
		msg := s.wire.refusal
		if u := s.device.Credentials.User; msg == refusals[wrongDigest] && u != nil && u.Auth != AuthSHA1 {
			msg += tryNext
		}
		// Whatever is asked next in this session would be one more wrong login, and some devices lock a user out after a few. What a run is fine
		// without fails on its own, and the next question comes right after it: see reading.extra.
		s.wire.held = &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, msg: msg, wholeDevice: true}
		return s.wire.held
	case errors.Is(err, gosnmp.ErrUnknownReportPDU) && answer != nil && len(answer.Variables) == 1 &&
		answer.Variables[0].Name == reportUnknownContexts:
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, msg: "the device doesn't have this context, or doesn't show it to the user"}
	case errors.Is(err, gosnmp.ErrUnknownReportPDU) && answer != nil && len(answer.Variables) == 1 &&
		answer.Variables[0].Name == reportUnavailableContexts:
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, msg: "the device says that this context isn't available"}
	case errors.Is(err, gosnmp.ErrMaxRetriesExceeded), errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &network) && network.Timeout():
		f := &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, msg: "the device stopped answering"}
		if !s.answered {
			f.msg = "the device doesn't answer: it's off, something blocks the way, or the credentials are wrong"
		}
		return f
	case errors.As(err, new(*net.OpError)), errors.As(err, new(syscall.Errno)):
		return socketFailure(err)
	}
	return garbage()
}

func garbage() error {
	return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, msg: "the device's answer can't be read"}
}

// errOther means that the device has answered something else than it was asked. It doesn't say what.
var errOther = &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, msg: "the device answers something else than it was asked"}

// errTooBig means that the device can't send even the least that it was asked for at once.
var errTooBig = &failure{
	code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, msg: fmt.Sprintf("the device answered with the error %v", gosnmp.TooBig),
}

func refused(status gosnmp.SNMPError) error {
	switch status {
	case gosnmp.TooBig:
		return errTooBig
	case gosnmp.AuthorizationError, gosnmp.NoAccess:
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, msg: "the device doesn't let these credentials read it"}
	}
	return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, msg: fmt.Sprintf("the device answered with the error %v", status)}
}

func socketFailure(err error) error {
	switch {
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, msg: "the host has no route to the device", wholeDevice: true}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, msg: "nothing listens for SNMP on the device", wholeDevice: true}
	}
	msg := "the eye couldn't send or receive"
	if errno := syscall.Errno(0); errors.As(err, &errno) {
		msg += ": " + errno.Error()
	}
	return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, msg: msg, wholeDevice: true}
}

func varbinds(pdus []gosnmp.SnmpPDU) ([]varbind, error) {
	out := make([]varbind, len(pdus))
	for i, p := range pdus {
		name, err := oid.Parse(p.Name)
		if err != nil {
			return nil, garbage()
		}
		out[i] = varbind{name, value{p.Type, p.Value}}
	}
	return out, nil
}

// A wire watches what arrives for the reports with which a device turns SNMPv3 credentials
// down. It can't sign them, because it doesn't know who it's talking to, so the library takes
// them for noise. Believing them does no harm: all they change is what the error says.
//
// It also sees to it that nothing that's signed leaves for another engine than the session's.
type wire struct {
	net.Conn
	refusal string // what the last report means, since the last request
	// gate, if it's set, is asked before anything leaves that shows a login. held is what it said when it refused, or what the device said when
	// it refused the login. Nothing leaves after that.
	gate func() error
	held error
	// may, if it's set, is asked before anything leaves that shows a login, because time can have passed since the question was begun.
	may func() error
	// late is whether the device has turned a message down because of its time. It only looks at that if the signature is
	// right, so the same message with another time isn't one more try. That's believed once: nobody signs for it here.
	late, excused bool
	tie
}

// otherEngine is what people are told if the session's engine isn't there.
const otherEngine = "something else answers at this address now: its SNMP engine ID isn't the one that was expected, so it wasn't sent the login"

func (w *wire) Write(b []byte) (int, error) {
	if err := w.check(b); err != nil {
		return 0, err
	}
	if w.held != nil {
		return 0, w.held
	}
	if w.may != nil && w.shows(b) {
		if err := w.may(); err != nil {
			w.held = err
			return 0, err
		}
	}
	if w.gate != nil && w.shows(b) {
		if w.late && !w.excused {
			w.excused = true
		} else if err := w.gate(); err != nil {
			w.held = err
			return 0, err
		}
	}
	return w.Conn.Write(b) //nolint:wrapcheck // the library looks at it
}

// shows is whether a message has the login in it, or is signed with it.
func (w *wire) shows(b []byte) bool {
	if !w.v3 {
		return true
	}
	flags, _, err := openV3(b)
	return err != nil || flags&flagAuth != 0
}

// notInTime is the counter for messages that are signed right, and have the wrong time.
const notInTime = 2

const (
	// wrongDigest is the counter for messages that are signed in another way, or with another passphrase. The
	// device doesn't say which.
	wrongDigest = 5
	tryNext     = ". If the passphrase is right, try SHA-1 next: many devices know nothing else, and call it SHA"
)

// The end of the object identifiers of what a device counts, 1.3.6.1.6.3.15.1.1.<n>.0.
var refusals = map[byte]string{
	1:           "the device wants another security level from the user",
	3:           "the device doesn't know the user",
	wrongDigest: "the device doesn't accept the user's authentication protocol or passphrase",
	6:           "the device can't decrypt: the user's privacy protocol or passphrase is wrong",
}

var countersPrefix = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x06, 0x03, 0x0f, 0x01, 0x01}

func (w *wire) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if w.v3 {
		if at := bytes.Index(b[:n], countersPrefix); at >= 0 && at+len(countersPrefix) < n {
			w.late = w.late || b[at+len(countersPrefix)] == notInTime
			if msg := refusals[b[at+len(countersPrefix)]]; msg != "" {
				w.refusal = msg
			}
		}
	}
	return n, err
}

// A value is what a device says for one name.
type value struct {
	kind gosnmp.Asn1BER
	is   any
}

var noValue = value{kind: gosnmp.NoSuchObject}

func (v value) missing() bool {
	return v.kind == gosnmp.NoSuchObject || v.kind == gosnmp.NoSuchInstance || v.kind == gosnmp.EndOfMibView || v.kind == gosnmp.Null
}

func (v value) uint64() (uint64, bool) {
	switch n := v.is.(type) {
	case int:
		return uint64(max(n, 0)), n >= 0 //nolint:gosec // it's not negative
	case uint:
		return uint64(n), true
	case uint32:
		return uint64(n), true
	case uint64:
		return n, true
	}
	return 0, false
}

func (v value) uint32() (uint32, bool) {
	n, ok := v.uint64()
	return uint32(n), ok && n <= 1<<32-1 //nolint:gosec // it's checked right here
}

func (v value) bytes() ([]byte, bool) {
	b, ok := v.is.([]byte)
	return b, ok
}

// mac reads a 6-byte MAC address, either raw or as six space-separated two-digit hex octets.
// Empty or non-MAC byte strings return (nil, true) so callers keep ignoring tunnel/loopback values.
func (v value) mac() ([]byte, bool) {
	b, ok := v.bytes()
	if !ok {
		return nil, false
	}
	if len(b) == 6 {
		return b, true
	}
	if mac, ok := parseSpacedMAC(b); ok {
		return mac, true
	}
	return nil, true
}

// parseSpacedMAC parses a strict six-octet space-separated hex MAC address ("aa bb cc dd ee ff"),
// allowing trailing NULs or whitespace.
func parseSpacedMAC(b []byte) ([]byte, bool) {
	s := bytes.TrimSpace(bytes.TrimRight(b, "\x00"))
	if len(s) != 17 {
		return nil, false
	}
	out := make([]byte, 6)
	for i := range 6 {
		if i > 0 && s[i*3-1] != ' ' {
			return nil, false
		}
		hi, ok1 := hexNibble(s[i*3])
		lo, ok2 := hexNibble(s[i*3+1])
		if !ok1 || !ok2 {
			return nil, false
		}
		out[i] = hi<<4 | lo
	}
	return out, true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// text makes bytes from the network safe for a string field. Some devices end their text with
// zero bytes, which aren't part of it. Any other zero byte is replaced like invalid UTF-8 is,
// because PostgreSQL can't store one.
func (v value) text() (string, bool) {
	b, ok := v.bytes()
	s := strings.ReplaceAll(string(bytes.TrimRight(b, "\x00")), "\x00", "\uFFFD")
	return strings.ToValidUTF8(s, "\uFFFD"), ok
}

func (v value) oid() (oid.OID, bool) {
	s, ok := v.is.(string)
	if !ok || v.kind != gosnmp.ObjectIdentifier {
		return nil, false
	}
	o, err := oid.Parse(s)
	return o, err == nil
}

// address reads an IP address, however a device puts it: as one, as its bytes, or spelled out. It's
// invalid if the value could be one, and there's none in it.
func (v value) address() (netip.Addr, bool) {
	s, ok := v.is.(string)
	if v.kind != gosnmp.IPAddress {
		var b []byte
		if b, ok = v.bytes(); !ok {
			return netip.Addr{}, false
		}
		if a, isRaw := netip.AddrFromSlice(b); isRaw {
			return a.Unmap(), true
		}
		s = strings.TrimRight(string(b), "\x00")
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, ok
	}
	return a.Unmap(), ok
}

// mask reads an IPv4 network mask as the length of the prefix.
func (v value) mask() (uint32, bool) {
	s, ok := v.is.(string)
	if !ok || v.kind != gosnmp.IPAddress {
		return 0, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	ones, bits := net.IPMask(b[:]).Size()
	return uint32(ones), bits == 32 //nolint:gosec // 0 to 32
}
