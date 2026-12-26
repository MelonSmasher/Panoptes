//go:build integration

package ingest

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// answering is what a worker finds at an address: an SNMP engine, if there is one, and an SSH server if there's a key.
type answering struct {
	engine, key string
	// boots is how often the engine has started, started when it last did, and at when the worker has looked, by the minutes of the story.
	// Without a start, it doesn't say.
	boots       uint32
	started, at float64
	// banner is what else the SSH server writes, and says the engine that a text has in place of the one that answers.
	banner, says string
	// before is a worker from before there were fields for that.
	before bool
}

// finds has a worker find that at an address, for whoever has it.
func (w *world) finds(t *testing.T, ip string, a answering) {
	t.Helper()
	put := func(transport string, port uint32, text string, s *enrichv1.Service) {
		s.ObservedAt, s.Port = timestamppb.New(w.at(a.at)), port
		b, err := proto.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		w.exec(t, `INSERT INTO public.active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, data, service, worker_id, first_seen, since, last_seen)
			SELECT org_id, address_space_id, ip, $2, $3, generation, device_id, $4, $5, $6, 'w1', $7, $7, $7 FROM bindings WHERE org_id = 'acme' AND host(ip) = $1 AND closed_at IS NULL
			ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET generation = EXCLUDED.generation, device_id = EXCLUDED.device_id, data = EXCLUDED.data, service = EXCLUDED.service, last_seen = EXCLUDED.last_seen`,
			ip, transport, port, s.GetProtocol(), text, b, w.at(a.at))
	}
	engine := a.says
	if engine == "" {
		engine = a.engine
	}
	s := &enrichv1.Service{Protocol: "snmp"}
	if !a.before {
		id, err := hex.DecodeString(a.engine)
		if err != nil {
			t.Fatal(err)
		}
		s.SnmpEngine = &enrichv1.SnmpEngine{Id: id, Boots: a.boots}
		if a.started != 0 {
			s.SnmpEngine.StartedAt = timestamppb.New(w.at(a.started))
		}
	}
	if engine != "" {
		put("udp", 161, "SNMPv3\nengine ID: "+engine+"\nenterprise: 32473", s)
	}
	if a.key != "" {
		put("tcp", 22, "SSH-2.0-OpenSSH_9.9"+a.banner+"\nKey type: ssh-ed25519\nFingerprint: SHA256:"+a.key+"\n\nKex Algorithms:", &enrichv1.Service{Protocol: "ssh", Ssh: &enrichv1.Ssh{Fingerprint: "SHA256:" + a.key}})
	}
}

// looked says that a worker has looked at all of an address, for whoever has it.
func (w *world) looked(t *testing.T, ip string, minute float64) {
	t.Helper()
	w.exec(t, `INSERT INTO public.enriched_addresses (org_id, address_space_id, ip, generation, job_issued_at, first_looked_at, looked_at)
		SELECT org_id, address_space_id, ip, generation, $2, $2, $2 FROM bindings WHERE org_id = 'acme' AND host(ip) = $1 AND closed_at IS NULL`, ip, w.at(minute))
}

// lldpSays is what access-1 hears over LLDP: a MAC under a name, the port that it says it is, and the addresses to manage it at. linked is
// the polled device that it was taken for. portMAC is the MAC of its port, if it says that.
type lldpSays struct{ mac, name, serial, port, portMAC, address, linked string }

func (w *world) hearsLLDP(t *testing.T, n lldpSays) {
	t.Helper()
	if n.port == "" {
		n.port = n.mac
	}
	w.exec(t, `INSERT INTO public.infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, first_seen, last_seen, current, med, addresses, remote_device_id, port_mac)
		VALUES ('acme', 'access-1', '0/9', 'lldp', $1, $5, $1::text::macaddr, $2, $4, $4, true, CASE WHEN $3 <> '' THEN jsonb_build_object('serial', $3::text) END, CASE WHEN $6 <> '' THEN ARRAY[$6::text::inet] ELSE '{}'::inet[] END, nullif($7, ''), nullif($8, '')::macaddr)`,
		n.mac, n.name, n.serial, w.at(6), n.port, n.address, n.linked, n.portMAC)
}

// engineWith is the ID of an SNMP engine that's made of a MAC, as RFC 3411 has it.
func engineWith(mac string) string { return "80007ed903" + strings.ReplaceAll(mac, ":", "") }

const (
	clonedEngine = "80001f8880aabbccdd0011223300000000" // Net-SNMP makes one up when it's installed
	itsKey       = "AAAAthegearsownhostkeyAAAA"
	behindAt     = "198.51.100.9" // where nobody sees a MAC
	newMAC       = "00:00:5e:00:53:77"
)

// theGear is how the gear answers, wherever it is.
func theGear() answering {
	return answering{engine: engineWith(pc), key: itsKey, boots: 3, started: -1000, at: 6}
}

// but changes it.
func (a answering) but(change func(*answering)) answering { change(&a); return a }

// twice is a network where gear is in the inventory twice: as core-1, which is polled, and as a host. An eye has seen its MAC at pcAt, and core-1
// doesn't list that address.
type twice struct {
	*world
	db    *dbtest.DB
	n     *lan
	i     *Ingest
	clock time.Time
}

func newTwice(t *testing.T, start time.Duration) *twice {
	t.Helper()
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	w, n := newWorldOn(t, d), office()
	if start != 0 {
		w.start = time.Now().UTC().Add(-start).Truncate(time.Minute)
	}
	delete(n.hosts, pc)
	x := &twice{world: w, db: d, n: n, clock: w.at(0)}
	x.i = w.ingest(t, Config{Now: func() time.Time { return x.clock }})
	n.registerAt(t, w, w.at(-5000), "core-1", "access-1")
	n.boxes["core-1"].claims = [][2]string{{pc, ""}} // an interface that has no address, as far as it says
	return x
}

// comes delivers something that has just happened.
func (x *twice) comes(t *testing.T, minute float64, envs ...*envelopev1.Envelope) {
	t.Helper()
	x.clock = x.at(minute + 2)
	x.deliver(t, x.i, envs...)
}

// reads has core-1 read again: its interfaces and its addresses.
func (x *twice) reads(t *testing.T, minute float64) {
	t.Helper()
	x.comes(t, minute, only(x.n.read(t, x.world, x.at(minute), "core-1"), interfaces, envelopev1.Method_METHOD_SNMP_ADDRESSES)...)
}

// decidedBy changes who has made some decisions. The application can't do that.
func (x *twice) decidedBy(t *testing.T, user, which string) {
	t.Helper()
	if _, err := x.db.Owner(t).Exec(t.Context(), `UPDATE device_decisions SET decided_by = nullif($1, '') WHERE org_id = 'acme' AND `+which, user); err != nil {
		t.Fatal(err)
	}
}

const decisions = `SELECT count(*) AS a FROM device_decisions WHERE kind = 'merge' AND undone_at IS NULL`

// A router is polled, and an eye has it for its gateway, at an address that it doesn't list. So it's there twice. It's one
// if both sides say so, and nothing less will do.
func TestIntegrationGearIsThereOnce(t *testing.T) {
	t.Parallel()
	const (
		hardware = `UPDATE public.infrastructure_hardware SET %s WHERE org_id = 'acme' AND infrastructure_device_id = 'core-1'`
		itsOwn   = "itself" // the address where core-1 is polled
	)
	heard := []lldpSays{{mac: pc, name: "core-1"}}
	other := theGear().but(func(a *answering) { a.engine = engineWith(printer) })
	for name, tt := range map[string]struct {
		answers answering
		heard   []lldpSays
		before  string     // what else there is
		polled  *answering // what a worker finds where core-1 is polled
		one     bool
		by      string // who has heard it
	}{
		"the gear at its other address": {answers: theGear(), heard: heard, one: true, by: "access-1"},
		"the gear, by the engine that it signs with": {answers: theGear(), before: fmt.Sprintf(hardware, `engine_id = '\x`+engineWith(pc)+`'`),
			one: true, by: "nobody"},
		"the gear, with another MAC that it doesn't list": {answers: theGear(), heard: append([]lldpSays{{mac: newMAC, name: "core-1", port: "0/1", address: itsOwn, linked: "core-1"}}, heard...),
			one: true, by: "access-1"},
		"the gear, with another MAC on a port that it lists": {answers: theGear(), heard: append([]lldpSays{{mac: newMAC, name: "core-1", port: "0/1", portMAC: pc}}, heard...),
			one: true, by: "access-1"},
		// First what looks alike and isn't.
		"a cloned machine":                                            {answers: theGear().but(func(a *answering) { a.engine = clonedEngine }), heard: heard},
		"an access point that its controller lists":                   {answers: theGear(), heard: []lldpSays{{mac: pc, name: "ap-7"}}},
		"a virtual machine that its host lists":                       {answers: theGear()},
		"an engine with somebody else's MAC":                          {answers: other, heard: heard},
		"an answer that only says so":                                 {answers: theGear().but(func(a *answering) { a.engine, a.says = clonedEngine, engineWith(pc) }), heard: heard},
		"a result from before":                                        {answers: theGear().but(func(a *answering) { a.before = true }), heard: heard},
		"another engine where it's polled":                            {answers: theGear(), heard: heard, polled: &other},
		"another MAC under the gear's name":                           {answers: theGear(), heard: append([]lldpSays{{mac: newMAC, name: "core-1"}}, heard...)},
		"another MAC under a name that both have since they were new": {answers: theGear(), heard: append([]lldpSays{{mac: newMAC, name: "core-1", port: "0/1", linked: "core-1"}}, heard...)},
		"another serial number":                                       {answers: theGear(), heard: []lldpSays{{mac: pc, name: "core-1", serial: "B2"}}, before: fmt.Sprintf(hardware, `serial_numbers = '{A1}'`)},
		"at another site": {answers: theGear(), heard: heard,
			before: `WITH s AS (INSERT INTO public.sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'barn', 'Barn', 'lan') RETURNING site_id)
				UPDATE public.devices d SET site_id = s.site_id FROM s, device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND m.mac = '` + pc + `'`},
		"gear whose hardware contradicts itself": {answers: theGear(), heard: heard, before: fmt.Sprintf(hardware, `serial_numbers = '{A1}', port_macs = '{`+newMAC+`}'`)},
		"a part of a stack":                      {answers: theGear(), heard: heard, before: fmt.Sprintf(hardware, `part_since = now()`)},
		"a name of its own": {answers: theGear(), heard: heard,
			before: `INSERT INTO public.device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
				SELECT org_id, device_id, 'dhcp', mac, '', 'attic', 'eye', now(), now() FROM device_macs WHERE mac = '` + pc + `'`},
		"what somebody has said": {answers: theGear(), heard: heard,
			before: `UPDATE public.device_macs SET by_hand = true WHERE org_id = 'acme' AND mac = '` + pc + `'`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newTwice(t, 0)
			polledAt := x.n.boxes["core-1"].ip
			x.comes(t, 0, x.sweep(x.at(0), pc+" "+pcAt, printer+" "+printerAt))
			x.comes(t, 5, x.n.read(t, x.world, x.at(5), "access-1", "core-1")...)
			x.want(t, "at first", whoHas, "mac active open")
			x.finds(t, pcAt, tt.answers)
			if tt.polled != nil {
				x.want(t, "who's at the address where it's polled", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '`+polledAt+`' AND b.closed_at IS NULL`, "infrastructure")
				x.finds(t, polledAt, *tt.polled)
			}
			for _, h := range tt.heard {
				if h.address == itsOwn {
					h.address = polledAt
				}
				x.hearsLLDP(t, h)
			}
			if tt.before != "" {
				x.exec(t, tt.before)
			}
			x.reads(t, 10)
			if !tt.one {
				x.want(t, "the host", whoHas, "mac active open")
				x.want(t, "decisions", decisions, "0")
				return
			}
			x.want(t, "the gear", whoHas, "infrastructure active open")
			x.want(t, "what's kept of it", `SELECT kind AS a, coalesce(decided_by, 'nobody') AS b, coalesce(because ->> 'heard_by', 'nobody') AS c, record IS NOT NULL AS d FROM device_decisions`, "merge nobody "+tt.by+" true")
			// It stays one, though the evidence is gone and an eye goes on seeing it where the gear doesn't list anything.
			x.exec(t, `DELETE FROM public.active_services WHERE org_id = 'acme'`)
			for _, minute := range []float64{400, 415, 430} {
				x.comes(t, minute-5, x.sweep(x.at(minute-5), pc+" "+pcAt, printer+" "+printerAt))
				x.reads(t, minute)
			}
			const whose = `SELECT d.kind AS a FROM addresses a JOIN devices d ON d.org_id = a.org_id AND d.device_id = a.router_device_id WHERE host(a.ip) = '` + pcAt + `'`
			x.want(t, "the gear later", whoHas, "infrastructure active open")
			x.want(t, "whose address that is", whose, "infrastructure")
			x.want(t, "decisions later", decisions, "1")
			// Somebody else gets the address once the gear isn't seen there any more, as with one that it lists.
			for _, minute := range []float64{600, 630, 660} {
				x.comes(t, minute, x.sweep(x.at(minute), macB+" "+pcAt, printer+" "+printerAt))
				x.reads(t, minute+5)
			}
			x.want(t, "who has the address then", `SELECT d.kind AS a, b.mac::text AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '`+pcAt+`' AND b.closed_at IS NULL`, "mac "+macB)
			x.want(t, "whose MAC it still is", `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+pc+`'`, "infrastructure")
		})
	}
}

// joined is that network after core-1 has got the host, and the addresses without a MAC that some answers were found at.
func joined(t *testing.T, start time.Duration, behind map[string]answering) *twice {
	t.Helper()
	x := newTwice(t, start)
	var ips []string
	for ip := range behind {
		ips = append(ips, ip)
	}
	x.comes(t, 1, x.sweep(x.at(0), pc+" "+pcAt), x.answers(x.at(1), ips...))
	x.comes(t, 5, x.n.read(t, x.world, x.at(5), "access-1", "core-1")...)
	x.comes(t, 39, x.answers(x.at(39), ips...))
	x.want(t, "addresses at first", `SELECT count(*) AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE d.kind = 'provisional' AND b.closed_at IS NULL`, fmt.Sprint(len(ips)))
	x.finds(t, pcAt, theGear())
	for ip, a := range behind {
		x.finds(t, ip, a)
	}
	x.hearsLLDP(t, lldpSays{mac: pc, name: "core-1"})
	x.reads(t, 45)
	x.want(t, "the host", whoHas, "infrastructure active open")
	return x
}

const whoIsBehind = `SELECT d.kind AS a, d.status AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '` + behindAt + `' AND b.closed_at IS NULL`

// In a network where no eye is, the addresses of such a router are devices without a MAC.
func TestIntegrationAddressesWithoutAMACAreTheGears(t *testing.T) {
	t.Parallel()
	const another = "BBBBsomebodyelsesBBBB"
	for name, tt := range map[string]struct {
		answers answering
		one     bool
	}{
		"the gear":                                     {theGear(), true},
		"the gear, by another machine's clock":         {theGear().but(func(a *answering) { a.started += 0.05 }), true},
		"the gear, with another SSH server besides":    {theGear().but(func(a *answering) { a.banner = " Fingerprint: SHA256:" + another }), true},
		"a switch with a copy of its configuration":    {theGear().but(func(a *answering) { a.started = -400 }), false},
		"one that has started more often":              {theGear().but(func(a *answering) { a.boots = 4 }), false},
		"one that doesn't say when it has started":     {theGear().but(func(a *answering) { a.boots, a.started = 0, 0 }), false},
		"one that only says how often":                 {theGear().but(func(a *answering) { a.started = 0 }), false},
		"machines from one image, with the same key":   {theGear().but(func(a *answering) { a.engine = clonedEngine }), false},
		"a copied engine with another key":             {theGear().but(func(a *answering) { a.key = another }), false},
		"a copied engine, and no key":                  {theGear().but(func(a *answering) { a.key = "" }), false},
		"a server that writes the key into its banner": {theGear().but(func(a *answering) { a.key, a.banner = another, " Fingerprint: SHA256:"+itsKey }), false},
		"an answer that only says so":                  {theGear().but(func(a *answering) { a.engine, a.says = clonedEngine, engineWith(pc) }), false},
		"a result from before":                         {theGear().but(func(a *answering) { a.before = true }), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := joined(t, 0, map[string]answering{behindAt: tt.answers})
			if !tt.one {
				x.want(t, "the address", whoIsBehind, "provisional active")
				x.want(t, "decisions", decisions, "1")
				return
			}
			x.want(t, "the address", whoIsBehind, "infrastructure active")
			x.want(t, "decisions", `SELECT count(*) AS a FROM device_decisions WHERE decided_by IS NULL AND record IS NOT NULL`, "2")
			// It answers again without a MAC, and still isn't a device of its own.
			x.comes(t, 100, x.answers(x.at(100), behindAt))
			x.reads(t, 105)
			x.want(t, "the address later", whoIsBehind, "infrastructure active")
			x.want(t, "devices without a MAC", `SELECT count(*) AS a FROM devices WHERE kind = 'provisional' AND status = 'active'`, "0")
			x.want(t, "decisions later", decisions, "2")
		})
	}
}

// An engine that has no MAC of the gear in its ID doesn't say whose it is, though everything else is the same.
func TestIntegrationTheEngineHasToBeTheGears(t *testing.T) {
	t.Parallel()
	for name, engine := range map[string]string{"one without a MAC": clonedEngine, "one with somebody else's": engineWith(printer)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newTwice(t, 0)
			x.comes(t, 1, x.answers(x.at(1), behindAt))
			x.comes(t, 5, x.n.read(t, x.world, x.at(5), "access-1", "core-1")...)
			x.comes(t, 39, x.answers(x.at(39), behindAt))
			for _, ip := range []string{x.n.boxes["core-1"].ip, behindAt} {
				x.finds(t, ip, theGear().but(func(a *answering) { a.engine = engine }))
			}
			x.reads(t, 45)
			x.want(t, "the address", whoIsBehind, "provisional active")
			x.want(t, "decisions", decisions, "0")
		})
	}
}

// Routers can share an address that moves from one to the other, and a network can give it to somebody else. Only a look that proves it counts.
func TestIntegrationAnAddressLeavesTheGear(t *testing.T) {
	t.Parallel()
	const another = "BBBBsomebodyelsesBBBB"
	later := func(change func(*answering)) *answering {
		a := theGear()
		a.at = 110
		change(&a)
		return &a
	}
	for name, tt := range map[string]struct {
		is     *answering // what's found there later. nil: it doesn't answer
		polled *answering // what's found where core-1 is polled, if somebody has looked there too
		user   bool       // somebody has merged them, and not Panoptes
		leaves bool
	}{
		"the gear":                                {is: later(func(*answering) {})},
		"it doesn't answer":                       {},
		"it doesn't say when it has started":      {is: later(func(a *answering) { a.boots, a.started = 0, 0 })},
		"another engine that doesn't say when":    {is: later(func(a *answering) { a.engine, a.boots, a.started = engineWith(printer), 0, 0 })},
		"the gear has started again":              {is: later(func(a *answering) { a.boots, a.started = 4, 100 })},
		"by a clock that's off by a minute":       {is: later(func(a *answering) { a.started++ })},
		"the other router of the two":             {is: later(func(a *answering) { a.started = -300 }), leaves: true},
		"another device":                          {is: later(func(a *answering) { a.engine, a.key = engineWith(printer), "" }), leaves: true},
		"a computer without SNMP":                 {is: &answering{key: another, at: 110}, polled: later(func(a *answering) { a.at = 111 }), leaves: true},
		"a new host key, for all that's known":    {is: &answering{key: another, at: 110}, polled: later(func(a *answering) { a.at = 109 })},
		"a new host key everywhere":               {is: &answering{key: another, at: 110}, polled: later(func(a *answering) { a.key, a.at = another, 111 })},
		"another host key, and the gear's engine": {is: later(func(a *answering) { a.key = another }), polled: later(func(a *answering) { a.at = 111 })},
		"another device that somebody has said":   {is: later(func(a *answering) { a.engine, a.key = engineWith(printer), "" }), user: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := joined(t, 0, map[string]answering{behindAt: theGear()})
			x.want(t, "the address", whoIsBehind, "infrastructure active")
			x.comes(t, 100, x.answers(x.at(100), behindAt))
			if tt.user {
				x.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
				x.decidedBy(t, "u1", `true`)
			}
			if tt.is == nil {
				x.exec(t, `DELETE FROM public.active_services WHERE host(ip) = '`+behindAt+`'`)
			} else {
				x.finds(t, behindAt, *tt.is)
			}
			if tt.polled != nil {
				x.finds(t, x.n.boxes["core-1"].ip, *tt.polled)
			}
			x.reads(t, 115)
			if !tt.leaves {
				x.want(t, "the address", whoIsBehind, "infrastructure active")
				return
			}
			x.want(t, "whoever has it right then", whoIsBehind)
			x.want(t, "the host with a MAC", whoHas, "infrastructure active open")
			x.comes(t, 140, x.answers(x.at(140), behindAt))
			x.comes(t, 200, x.answers(x.at(200), behindAt))
			x.reads(t, 205)
			x.want(t, "who's there then", whoIsBehind, "provisional active")
			x.want(t, "whether people hear of it", `SELECT e.baseline AS a FROM events e JOIN devices d USING (org_id, device_id) WHERE e.type = 'device.new' AND d.kind = 'provisional' AND d.status = 'active'`, "false")
			// The address comes back to the gear.
			x.finds(t, behindAt, theGear().but(func(a *answering) { a.at = 210 }))
			x.reads(t, 215)
			x.want(t, "after it has come back", whoIsBehind, "infrastructure active")
			x.want(t, "what stands of it", standing, "1")
		})
	}
}

// standing counts the decisions about the address behindAt that still say whose it is.
const standing = `SELECT count(*) AS a FROM device_decisions d, jsonb_array_elements(d.because -> 'at') x WHERE d.undone_at IS NULL AND x ->> 'ip' = '` + behindAt + `' AND NOT x ? 'left'`

// An address that a router lists isn't its own for that: it can share it with another one that answers there. Two switches with one configuration
// have the same engine and the same host key.
func TestIntegrationAListedAddressProvesNothing(t *testing.T) {
	t.Parallel()
	const shared = "198.51.100.50"
	x := newTwice(t, 0)
	x.n.boxes["core-1"].claims = [][2]string{{pc, shared}}
	x.comes(t, 1, x.answers(x.at(1), behindAt))
	x.comes(t, 5, x.n.read(t, x.world, x.at(5), "access-1", "core-1")...)
	x.comes(t, 39, x.answers(x.at(39), behindAt))
	x.want(t, "who has the address that it lists", `SELECT d.kind AS a, b.mac::text AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '`+shared+`' AND b.closed_at IS NULL`, "infrastructure "+pc)
	for _, ip := range []string{shared, behindAt} {
		x.finds(t, ip, theGear())
	}
	x.reads(t, 45)
	x.want(t, "the other address", whoIsBehind, "provisional active")
	x.want(t, "decisions", decisions, "0")
}

// Two hosts say at the same time that they're the gear, and an engine can only be in one of them. So neither is, for all that's known.
func TestIntegrationTwoThatSayThatTheyAreTheGear(t *testing.T) {
	t.Parallel()
	const at = "192.0.2.90"
	x := newTwice(t, 0)
	x.n.boxes["core-1"].claims = [][2]string{{pc, ""}, {newMAC, ""}}
	x.comes(t, 0, x.sweep(x.at(0), pc+" "+pcAt, newMAC+" "+at))
	x.comes(t, 5, x.n.read(t, x.world, x.at(5), "access-1", "core-1")...)
	x.finds(t, pcAt, theGear())
	x.finds(t, at, theGear().but(func(a *answering) { a.engine, a.started = engineWith(newMAC), -500 }))
	x.hearsLLDP(t, lldpSays{mac: pc, name: "core-1"})
	x.hearsLLDP(t, lldpSays{mac: newMAC, name: "core-1"})
	x.reads(t, 10)
	x.want(t, "the hosts", `SELECT d.kind AS a, m.mac::text AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac IN ('`+pc+`', '`+newMAC+`') ORDER BY 2`, "mac "+pc, "mac "+newMAC)
	x.want(t, "decisions", decisions, "0")
}

// A worker looks at the gear's own address only after a host has become a part of it, and something else answers there. Then they're two again.
func TestIntegrationALaterLookProvesThatTheyAreTwo(t *testing.T) {
	t.Parallel()
	x := joined(t, 0, nil)
	x.finds(t, x.n.boxes["core-1"].ip, theGear().but(func(a *answering) { a.engine, a.started, a.at = engineWith(printer), -700, 60 }))
	const whose = `SELECT d.kind AS a, d.status AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '` + pc + `'`
	x.reads(t, 70)
	x.want(t, "after one reading", whose, "infrastructure active")
	for _, minute := range []float64{90, 110, 130} {
		x.comes(t, minute-5, x.sweep(x.at(minute-5), pc+" "+pcAt))
		x.reads(t, minute)
	}
	x.want(t, "whose MAC it is", whose, "mac active")
	x.finds(t, pcAt, theGear().but(func(a *answering) { a.at = 131 })) // somebody looks at it again, because it's a device of its own now
	x.reads(t, 145)
	x.want(t, "whose MAC it is after another look", whose, "mac active")
	x.want(t, "who has the address", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '`+pcAt+`' AND b.closed_at IS NULL`, "mac")
	x.want(t, "whether it's still the gear's", `SELECT count(*) AS a FROM addresses WHERE host(ip) = '`+pcAt+`' AND router_device_id IS NOT NULL`, "0")
	x.want(t, "decisions", decisions, "1")
}

// How access-1 answers, wherever it is.
func theOther() answering {
	return answering{engine: engineWith("02:00:5e:02:00:00"), key: "CCCCtheotherrouterCCCC", boots: 2, started: -300, at: 109}
}

// Two routers that are both polled share an address, and it goes from one to the other. That's no news to anybody.
func TestIntegrationAFailoverIsNoNews(t *testing.T) {
	t.Parallel()
	x := joined(t, 0, map[string]answering{behindAt: theGear()})
	x.comes(t, 100, x.answers(x.at(100), behindAt))
	x.finds(t, x.n.boxes["access-1"].ip, theOther())
	x.finds(t, behindAt, theOther())
	x.reads(t, 115)
	x.want(t, "whoever has it right then", whoIsBehind)
	x.comes(t, 140, x.answers(x.at(140), behindAt))
	x.comes(t, 200, x.answers(x.at(200), behindAt))
	x.want(t, "who's there then", whoIsBehind, "provisional active")
	x.want(t, "whether people hear of it", loudAt, "0")
	x.finds(t, behindAt, theOther().but(func(a *answering) { a.at = 201 }))
	x.comes(t, 205, only(x.n.read(t, x.world, x.at(205), "access-1"), interfaces, envelopev1.Method_METHOD_SNMP_ADDRESSES)...)
	x.want(t, "whose it is in the end", `SELECT g.infrastructure_device_id AS a FROM bindings b JOIN infrastructure_devices g USING (org_id, device_id) WHERE host(b.ip) = '`+behindAt+`' AND b.closed_at IS NULL`, "access-1")
}

// loudAt counts the times that people have heard of whoever has the address behindAt now.
const loudAt = `SELECT count(*) AS a FROM events e JOIN bindings b USING (org_id, device_id) WHERE host(b.ip) = '` + behindAt + `' AND b.closed_at IS NULL AND e.type = 'device.new' AND NOT e.baseline`

// The gear is silent at an address for so long that somebody else gets it. People hear of that as soon as a worker has looked.
func TestIntegrationAStrangerWhereTheGearWas(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		is     *answering // nil: nothing that says who it is
		looked bool       // a worker has looked at all of it
		news   bool
		stands bool // for all that's known, it's still the gear's
	}{
		"nobody has looked yet":            {stands: true},
		"a computer with nothing open":     {looked: true, news: true},
		"another device":                   {is: &answering{engine: engineWith(printer), key: "BBBBsomebodyelsesBBBB", boots: 1, started: 290, at: 361}, looked: true, news: true},
		"the gear, as far as it's visible": {is: &answering{key: itsKey, at: 361}, looked: true, stands: true},
		"another router that's polled":     {is: new(theOther().but(func(a *answering) { a.at = 361 })), looked: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := joined(t, 0, map[string]answering{behindAt: theGear()})
			x.finds(t, x.n.boxes["access-1"].ip, theOther())
			x.exec(t, `UPDATE public.bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1::timestamptz + interval '8 days' WHERE host(ip) = '`+behindAt+`' AND closed_at IS NULL`, x.at(100))
			x.comes(t, 300, x.answers(x.at(300), behindAt))
			x.comes(t, 360, x.answers(x.at(360), behindAt))
			x.want(t, "who's there then", whoIsBehind, "provisional active")
			x.want(t, "whether people have heard of it", loudAt, "0")
			if tt.is != nil {
				x.finds(t, behindAt, *tt.is)
			}
			if tt.looked {
				x.looked(t, behindAt, 361)
			}
			count := map[bool]string{false: "0", true: "1"}
			for _, minute := range []float64{365, 380} {
				x.reads(t, minute)
				x.want(t, "who's there", whoIsBehind, "provisional active")
				x.want(t, "how often people have heard of it", loudAt, count[tt.news])
				x.want(t, "what stands of the gear's", standing, count[tt.stands])
			}
		})
	}
}

// If the gear is silent at such an address for long, it's a device of its own with the next answer, until a worker has looked. Nobody is told of
// that. At other addresses, they are.
func TestIntegrationAnAddressThatWasSilentIsNoNews(t *testing.T) {
	t.Parallel()
	const elsewhereAt = "198.51.100.77"
	x := joined(t, 0, map[string]answering{behindAt: theGear()})
	x.want(t, "the address", whoIsBehind, "infrastructure active")
	x.exec(t, `UPDATE public.bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1::timestamptz + interval '8 days' WHERE host(ip) = '`+behindAt+`' AND closed_at IS NULL`, x.at(100))
	x.comes(t, 300, x.answers(x.at(300), behindAt, elsewhereAt))
	x.comes(t, 360, x.answers(x.at(360), behindAt, elsewhereAt))
	x.want(t, "who's there then", whoIsBehind, "provisional active")
	x.want(t, "who's new", `SELECT host(b.ip) AS a, e.baseline AS b FROM events e JOIN bindings b USING (org_id, device_id) JOIN devices d USING (org_id, device_id)
		WHERE e.type = 'device.new' AND d.kind = 'provisional' AND d.status = 'active' AND b.closed_at IS NULL ORDER BY 1 DESC`, behindAt+" true", elsewhereAt+" false")
	x.finds(t, behindAt, theGear().but(func(a *answering) { a.at = 361 }))
	x.reads(t, 365)
	x.want(t, "after somebody has looked", whoIsBehind, "infrastructure active")
	x.want(t, "what stands of it", standing, "1")
}

// An eye can see the gear at several addresses that it doesn't list. Those where it gives the same signs are its own from then on, for as long as an
// eye sees it there.
func TestIntegrationTheGearsOtherAddresses(t *testing.T) {
	t.Parallel()
	const byKey, silentAt, otherKeyAt = "192.0.2.80", "192.0.2.81", "192.0.2.82"
	x := newTwice(t, 0)
	all := []string{pc + " " + pcAt, pc + " " + byKey, pc + " " + silentAt, pc + " " + otherKeyAt}
	x.comes(t, 0, x.sweep(x.at(0), all...))
	x.comes(t, 5, x.n.read(t, x.world, x.at(5), "access-1", "core-1")...)
	x.finds(t, pcAt, theGear())
	x.finds(t, byKey, answering{key: itsKey, at: 6})
	x.finds(t, otherKeyAt, answering{key: "BBBBsomebodyelsesBBBB", at: 6})
	x.hearsLLDP(t, lldpSays{mac: pc, name: "core-1"})
	x.reads(t, 10)
	const its = `SELECT host(a.ip) AS a FROM addresses a JOIN devices d ON d.org_id = a.org_id AND d.device_id = a.router_device_id WHERE a.ip <<= '192.0.2.64/26' ORDER BY a.ip`
	x.want(t, "what's kept of it", `SELECT string_agg(x ->> 'ip', ' ') AS a FROM device_decisions d, jsonb_array_elements(d.because -> 'at') x`, pcAt+" "+byKey)
	x.want(t, "its addresses", its, pcAt, byKey)
	x.exec(t, `DELETE FROM public.interface_sightings WHERE host(ip) = '`+byKey+`'`)
	x.reads(t, 20)
	x.want(t, "after no eye has seen it at one for long", its, pcAt)
}

// The switch behind a record is replaced, or its stack is split, and the old one goes on somewhere else. Then it's two devices again.
func TestIntegrationWhatWasTheGearGoesOnElsewhere(t *testing.T) {
	t.Parallel()
	x := joined(t, 0, nil)
	x.n.boxes["core-1"].claims = nil
	x.reads(t, 60)
	const oldAt = "192.0.2.79"
	for _, minute := range []float64{90, 120, 150} {
		x.comes(t, minute, x.sweep(x.at(minute), pc+" "+oldAt))
		x.reads(t, minute+5)
	}
	x.comes(t, 180, x.sweep(x.at(180), pc+" "+oldAt))
	x.want(t, "whose MAC it is", `SELECT d.kind AS a, d.status AS b, count(*) OVER () AS c FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+pc+`'`, "mac active 1")
	x.want(t, "who has the new address", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '`+oldAt+`' AND b.closed_at IS NULL`, "mac")
	x.want(t, "the address where it was", `SELECT count(*) AS a FROM addresses WHERE host(ip) = '`+pcAt+`' AND router_device_id IS NOT NULL`, "0")
}

// The addresses that joined by the engine of a MAC go with it, once the gear has lost that. People know what's there, so they only hear of it if it's
// somebody else by then.
func TestIntegrationAddressesLeaveWithTheirMAC(t *testing.T) {
	t.Parallel()
	const oldAt = "192.0.2.79"
	for name, tt := range map[string]struct{ key, news string }{
		"the old switch": {itsKey, "0"},
		"somebody else":  {"BBBBsomebodyelsesBBBB", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := joined(t, 0, map[string]answering{behindAt: theGear()})
			x.want(t, "the address", whoIsBehind, "infrastructure active")
			x.n.boxes["core-1"].claims = nil
			x.reads(t, 60)
			x.want(t, "while nobody has seen the MAC again", whoIsBehind, "infrastructure active")
			for _, minute := range []float64{90, 120} {
				x.comes(t, minute, x.sweep(x.at(minute), pc+" "+oldAt), x.answers(x.at(minute), behindAt))
				x.finds(t, behindAt, answering{key: tt.key, at: minute})
				x.reads(t, minute+5)
			}
			x.want(t, "whose MAC it is", `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+pc+`'`, "mac")
			x.want(t, "whoever has the address right then", whoIsBehind)
			x.want(t, "what stands of it", standing, "0")
			for _, minute := range []float64{150, 210} {
				x.comes(t, minute, x.sweep(x.at(minute), pc+" "+oldAt), x.answers(x.at(minute), behindAt))
				x.reads(t, minute+5)
			}
			x.want(t, "who has it then", whoIsBehind, "provisional active")
			x.want(t, "whether people hear of it", loudAt, tt.news)
		})
	}
}

// One reading doesn't hold up all the others: the rest goes on with the next one.
func TestIntegrationSoManyAtATime(t *testing.T) {
	t.Parallel()
	behind := map[string]answering{}
	for n := range maxItself + 2 { // and the host
		behind[fmt.Sprintf("198.51.100.%d", 10+n)] = theGear()
	}
	x := joined(t, 0, behind)
	x.want(t, "decisions after one reading", decisions, fmt.Sprint(maxItself))
	x.reads(t, 50)
	x.want(t, "decisions after two", decisions, fmt.Sprint(maxItself+3))
}

// Somebody undoes what Panoptes has found out itself, on a page, and then the gear is read again. What was meant stays undone, and what only had to be
// taken back for that comes again.
func TestIntegrationUndoingWhatPanoptesFoundOut(t *testing.T) {
	t.Parallel()
	const second, third = "198.51.100.10", "198.51.100.11"
	// The page goes by the real clock, so the story has to end right now.
	x := joined(t, 100*time.Minute, map[string]answering{behindAt: theGear(), second: theGear(), third: theGear()})
	client, url := x.signsIn(t)
	same := apiv1connect.NewSameDeviceServiceClient(client, url)
	kinds := func() string {
		t.Helper()
		return strings.Join(x.query(t, `SELECT host(b.ip) AS a, d.kind AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) IN ($1, $2, $3, $4) AND b.closed_at IS NULL ORDER BY b.ip`, pcAt, behindAt, second, third), ", ")
	}
	is := func(what string, at ...string) {
		t.Helper()
		var want []string
		for n, ip := range []string{pcAt, behindAt, second, third} {
			want = append(want, ip+" "+at[n])
		}
		if got := kinds(); got != strings.Join(want, ", ") {
			t.Errorf("%s: %s, want %v", what, got, want)
		}
	}
	undo := func(ip string) error {
		t.Helper()
		id := x.query(t, `SELECT decision_id AS a FROM device_decisions d WHERE undone_at IS NULL AND decided_by IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(d.because -> 'at') a WHERE a ->> 'ip' = $1)`, ip)
		if len(id) != 1 {
			t.Fatalf("%d decisions about %s", len(id), ip)
		}
		_, err := same.UndoDecision(t.Context(), connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: id[0]}))
		return err
	}
	const gear, host, address = "infrastructure", "mac", "provisional"
	is("at first", gear, gear, gear, gear)

	// The oldest of the addresses, with others after it.
	first := x.query(t, `SELECT because #>> '{at,0,ip}' AS a FROM device_decisions WHERE because ->> 'mac' IS NULL ORDER BY decided_at, decision_id LIMIT 1`)[0]
	if err := undo(first); err != nil {
		t.Fatal(err)
	}
	is("after undoing one", gear, address, address, address)
	x.want(t, "what's remembered", `SELECT because ? 'along' AS a, count(*) AS b FROM device_decisions WHERE undone_at IS NOT NULL GROUP BY 1 ORDER BY 1`, "false 1", "true 2")
	x.reads(t, 98.1)
	again := []string{gear, gear, gear, gear}
	for n, ip := range []string{pcAt, behindAt, second, third} {
		if ip == first {
			again[n] = address
		}
	}
	is("after the next reading", again...)

	// A person's own merge isn't taken back by that, and it's in the way.
	x.decidedBy(t, x.query(t, `SELECT user_id AS a FROM users`)[0], `decision_id = '`+x.query(t, `SELECT max(decision_id) AS a FROM device_decisions WHERE undone_at IS NULL`)[0]+`'`)
	if err := undo(pcAt); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("undoing what was before a person's merge: %v", err)
	}
	is("after that was refused", again...)
	x.decidedBy(t, "", `true`)

	// The host itself: without its MAC, nothing says that the addresses are the gear's.
	if err := undo(pcAt); err != nil {
		t.Fatal(err)
	}
	is("after undoing the first of all", host, address, address, address)
	x.reads(t, 98.5)
	x.reads(t, 98.9)
	is("after two more readings", host, address, address, address)
	x.want(t, "what stands", decisions, "0")
}

// Somebody takes an address out of the gear by splitting it off, because a merge of their own is in the way of undoing. That holds, like a merge that
// was undone.
func TestIntegrationWhatSomebodyHasSplitOffStaysOut(t *testing.T) {
	t.Parallel()
	const second, theirs = "198.51.100.10", "192.0.2.90"
	x := joined(t, 100*time.Minute, map[string]answering{behindAt: theGear(), second: theGear()})
	x.comes(t, 50, x.sweep(x.at(50), pc+" "+pcAt, macB+" "+theirs))
	client, url := x.signsIn(t)
	same := apiv1connect.NewSameDeviceServiceClient(client, url)
	gear, other := x.query(t, `SELECT device_id AS a FROM infrastructure_devices WHERE infrastructure_device_id = 'core-1'`)[0], x.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = '`+macB+`'`)[0]
	if _, err := same.MergeDevices(t.Context(), connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: gear, OtherDeviceId: other})); err != nil {
		t.Fatal(err)
	}
	if _, err := same.SplitDevice(t.Context(), connect.NewRequest(&apiv1.SplitDeviceRequest{DeviceId: gear, Off: &apiv1.SplitOff{Addresses: []*apiv1.SplitOff_Address{{Ip: behindAt, AddressSpaceId: "lan"}}}})); err != nil {
		t.Fatal(err)
	}
	x.want(t, "what somebody has said", `SELECT kind AS a, count(*) AS b FROM device_decisions WHERE decided_by IS NOT NULL AND undone_at IS NULL GROUP BY 1 ORDER BY 1`, "merge 1", "split 1")
	x.finds(t, behindAt, theGear().but(func(a *answering) { a.at = 98 }))
	x.reads(t, 98.1)
	x.reads(t, 98.5)
	x.want(t, "what they've split off", whoIsBehind, "provisional active")
	x.want(t, "the other address", `SELECT d.kind AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE host(b.ip) = '`+second+`' AND b.closed_at IS NULL`, "infrastructure")
}

func TestEngineMAC(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]string{
		engineWith(pc): pc, clonedEngine: "", "80007ed901c0000201": "", "": "", "xyz": "", "00007ed903" + strings.ReplaceAll(pc, ":", ""): "",
	} {
		got := engineMAC(id)
		if s := fmt.Sprint(got); got.IsZero() != (want == "") || want != "" && s != want {
			t.Errorf("%s: %s, want %s", id, s, want)
		}
	}
}
