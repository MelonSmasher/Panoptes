//go:build integration

package ingest

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
	"github.com/melonsmasher/panoptes/internal/ingest/wifi"
)

// dweller is a person with a device. They're on a Wi-Fi in a VLAN since a minute, or on none.
type dweller struct {
	mac  string
	vlan uint32
	port uint32
	// aged are the entries that a switch still has of them, until that minute.
	aged map[[2]uint32]int
}

// A dormitory has a Wi-Fi with a password on the wall, next to one where people sign in. Hundreds of phones are there with addresses
// that they made up. Twenty people go back and forth between both all day. The dormitory never gets the other's name, nobody there is
// shown on the other one, and the other one keeps its name.
//
// The switch tables go through ingest, as an eye reports them, and the sign-ins through package nps, as the script sends them.
func TestIntegrationADormitoryWithoutSignIns(t *testing.T) {
	t.Parallel()
	t.Run("with sign-ins from the start", func(t *testing.T) { t.Parallel(); dormitory(t, 0, 30) })
	// Everybody has been where they are for an hour then, so only who moves around says anything about a VLAN.
	t.Run("sign-ins come later", func(t *testing.T) { t.Parallel(); dormitory(t, 60, 50) })
}

// dormitory is one in which nobody has heard of a sign-in before minute begin. The other Wi-Fi has its name within so many minutes after that.
func dormitory(t *testing.T, begin, within int) {
	const (
		signsIn, password = 30, 40 // the VLANs
		phones, staff     = 300, 40
		aging             = 5
	)
	w, n := newWorld(t), newLAN()
	n.add("core-1", 1)
	n.boxes["ap-hall"] = &box{name: "ap-hall", number: 11, first: 1, says: isAP}
	n.boxes["ap-dorm"] = &box{name: "ap-dorm", number: 12, first: 1, says: isAP}
	n.connect("core-1", 1, "ap-hall", 1)
	n.connect("core-1", 2, "ap-dorm", 1)
	n.register(t, w, "core-1")
	i := w.ingest(t, Config{})
	w.one(t, i, n.read(t, w, w.at(0), "core-1")...)
	w.exec(t, `INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'nps', 'NPS', 'nps')`)

	r := rand.New(rand.NewPCG(7, 11)) //nolint:gosec // the same story each time
	var all []*dweller
	add := func(many int, prefix string, vlan, port uint32) (list []*dweller) {
		for range many {
			p := &dweller{mac: fmt.Sprintf("%s:%02x:%02x", prefix, len(all)>>8, len(all)&255), vlan: vlan, port: port, aged: map[[2]uint32]int{}}
			all, list = append(all, p), append(list, p)
		}
		return list
	}
	add(phones, "02:00:5e:10", password, 2)
	regulars := add(staff, "00:00:5e:53", signsIn, 1)
	movers := slices.Concat(add(10, "00:00:5e:53", password, 2), add(10, "02:00:5e:20", password, 2))

	server, number := nps.NewImporter(w.pool), int64(0)
	var waiting []json.RawMessage
	// signs has the access point ask the server for somebody, whose script reports it within a minute.
	signs := func(p *dweller, minute int) {
		number++
		raw, err := json.Marshal(nps.Record{Event: 6272, Number: number, At: w.at(float64(minute)), MAC: p.mac, Port: "Wi-Fi", Account: `EXAMPLE\sam`, SID: "S-1-5-21-1-2-3-4", NAS: "ap-hall", CalledStationID: "02-00-5E-00-53-10:Staff"})
		if err != nil {
			t.Fatal(err)
		}
		waiting = append(waiting, raw)
	}
	move := func(p *dweller, minute int, vlan, port uint32) {
		p.aged[[2]uint32{p.vlan, p.port}] = minute + aging
		p.vlan, p.port = vlan, port
		if vlan == signsIn {
			signs(p, minute)
		}
	}
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "core-1"}}}
	reading := func(minute int) *envelopev1.Envelope {
		rows := &envelopev1.SnmpFdbRows{Table: envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE, AgingTimeSeconds: proto.Uint32(aging * 60)}
		entry := func(p *dweller, vlan, port uint32) {
			rows.Entries = append(rows.Entries, &envelopev1.FdbRow{Mac: hw(p.mac), VlanId: proto.Uint32(vlan), BridgePort: proto.Uint32(port), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum()})
		}
		for _, p := range all {
			for at, until := range p.aged {
				if until <= minute || at == [2]uint32{p.vlan, p.port} {
					delete(p.aged, at)
				} else if at[0] != p.vlan { // a switch has an address on one port of a VLAN
					entry(p, at[0], at[1])
				}
			}
			// A phone that sleeps is forgotten now and then.
			if r.IntN(15) > 0 {
				entry(p, p.vlan, p.port)
			}
		}
		return w.run("east", w.at(float64(minute)-1), fdb, target, func(c *envelopev1.SnapshotChunk) { c.Rows = &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: rows} })
	}
	names := func() string {
		return strings.Join(w.query(t, `SELECT vlan AS a, name AS b FROM wifi_learned ORDER BY 1, 2`), ", ")
	}
	source := indexer.NewPostgres(w.pool)
	// wrong are those in the dormitory for ten minutes who are shown on Staff, and missing those on Staff for that long who aren't.
	wrong, missing, looks, onStaff := 0, 0, 0, 0
	since := map[*dweller]int{}
	// index is what the search has of each. A device that nobody has had indexed again since is at the same version.
	index := map[string]indexer.Device{}
	look := func(minute int) {
		t.Helper()
		var keys []indexer.Key
		who := map[string]*dweller{}
		for _, line := range w.query(t, `SELECT mac::text AS a, device_id AS b FROM device_macs`) {
			mac, id, _ := strings.Cut(line, " ")
			for _, p := range all {
				if p.mac == mac {
					who[id] = p
					keys = append(keys, indexer.Key{OrgID: "acme", DeviceID: id})
				}
			}
		}
		devices, err := source.Devices(t.Context(), keys)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devices {
			p := who[d.DeviceID]
			if minute-since[p] < 2*aging+1 {
				continue // no switch can know yet
			}
			names := indexer.Project(d).WiFi
			if had, ok := index[d.DeviceID]; ok && had.Version == d.Version && !slices.Equal(indexer.Project(had).WiFi, names) {
				t.Errorf("minute %d: the search has %s on %q, and it's on %q by now", minute, p.mac, indexer.Project(had).WiFi, names)
			}
			index[d.DeviceID] = d
			on := slices.Contains(names, "Staff")
			looks++
			switch {
			case p.vlan == password && on:
				wrong++
				if wrong <= 5 {
					t.Errorf("minute %d: %s is in the dormitory since minute %d, and shown on Staff", minute, p.mac, since[p])
				}
			case p.vlan == signsIn:
				if onStaff++; !on {
					missing++
				}
			}
		}
	}

	for minute := 1; minute <= 300; minute++ {
		if minute == begin+1 {
			for _, p := range regulars {
				signs(p, minute)
			}
		}
		for _, p := range movers {
			// Some look in for a minute, and others stay for an hour.
			if minute > begin+20 && r.IntN(25) == 0 {
				if p.vlan == password {
					move(p, minute, signsIn, 1)
				} else {
					move(p, minute, password, 2)
				}
				since[p] = minute
			}
		}
		for _, p := range regulars {
			if minute > begin && r.IntN(120) == 0 {
				signs(p, minute)
			}
		}
		if len(waiting) > 0 && minute > begin+1 {
			if a, err := server.Import(t.Context(), "nps", nps.Post{Oldest: w.at(-60), Records: waiting}, w.at(float64(minute))); err != nil || a.Accepted != len(waiting) {
				t.Fatalf("%+v %v", a, err)
			}
			waiting = nil
		}
		if minute%5 == 0 {
			w.one(t, i, reading(minute))
		}
		if minute%10 == 7 {
			at := w.at(float64(minute))
			if err := nps.Maintain(t.Context(), w.pool, at); err != nil {
				t.Fatal(err)
			}
			if _, err := wifi.Run(t.Context(), w.pool, "acme", at); err != nil {
				t.Fatal(err)
			}
			if got := names(); got != "30 Staff" && (minute > begin+within || got != "") {
				t.Fatalf("minute %d: the names are %q. Places by VLAN, port and whether it's there: %v. Sign-ins: %v. Taught: %v", minute, got,
					w.query(t, `SELECT vlan AS a, port AS b, current AS c, count(*) AS d, max(last_seen) AS e FROM locations GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`),
					w.query(t, `SELECT count(*) AS a, min(last_at) AS b, max(last_at) AS c FROM signin_wifi`), w.query(t, `SELECT vlan AS a, count(*) AS b FROM wifi_seen GROUP BY 1 ORDER BY 1`))
			}
			if minute%30 == 7 && minute > begin {
				look(minute)
			}
		}
	}
	var strays int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(DISTINCT mac) FROM wifi_seen WHERE vlan = $1`, password).Scan(&strays); err != nil {
		t.Fatal(err)
	}
	t.Logf("of %d looks, %d were wrong. Of %d at people on Staff, %d didn't show it. %d of %d went astray into the dormitory's VLAN", looks, wrong, onStaff, missing, strays, len(movers))
	if strays > 2 {
		t.Errorf("the sign-ins of %d of %d taught the dormitory's VLAN", strays, len(movers))
	}
	if wrong > 0 {
		t.Errorf("%d times, somebody in the dormitory was shown on Staff", wrong)
	}
	if missing*10 > onStaff {
		t.Errorf("%d of %d times, somebody on Staff wasn't shown there", missing, onStaff)
	}
	if looks < 2500 || onStaff < 250 {
		t.Errorf("only %d looks, %d of them at Staff", looks, onStaff)
	}
}

// The search only says that a device is on a Wi-Fi while a switch has it there. So it hears when one doesn't any more, and when it has it again.
func TestIntegrationTheIndexHearsWhoLeavesAWiFi(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	w.onOneDay(30)
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	// pc has signed in, pc2 is in a VLAN with a name, and nothing is known about the printer.
	w.exec(t, `INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'nps', 'NPS', 'nps')`)
	w.exec(t, `INSERT INTO signin_wifi (org_id, mac, server_id, name, since, last_at, number, ticks, nas) VALUES ('acme', $1::text::macaddr, 'nps', 'Staff', $2, $2, 1, 1, '')`, pc, w.at(-60))
	w.exec(t, `INSERT INTO wifi_told (org_id, site_id, vlan, names) VALUES ('acme', 'hq', 40, '{Guests}')`)
	const versions = `SELECT m.mac AS a, d.version - (SELECT min(version) FROM devices WHERE kind = 'mac') AS b, l.current AS c FROM devices d JOIN device_macs m USING (org_id, device_id) JOIN locations l USING (org_id, mac) WHERE d.kind = 'mac' ORDER BY 1`
	w.want(t, "from the start", versions, pc+" 0 true", pc2+" 0 true", printer+" 0 true")
	quiet := func(is bool) {
		for _, mac := range []string{pc, pc2, printer} {
			n.hosts[mac].quiet = is
		}
	}
	quiet(true)
	w.one(t, i, only(n.read(t, w, w.at(5), "core-1", "access-1"), fdb)...)
	w.want(t, "when nobody is there", versions, pc+" 1 false", pc2+" 1 false", printer+" 0 false")
	quiet(false)
	w.one(t, i, only(n.read(t, w, w.at(10), "core-1", "access-1"), fdb)...)
	w.want(t, "when they're back", versions, pc+" 2 true", pc2+" 2 true", printer+" 0 true")
}
