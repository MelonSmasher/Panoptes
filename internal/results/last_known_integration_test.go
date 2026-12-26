//go:build integration

package results

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	lastKnown = `SELECT device_id || ' ' || address_space_id || ' ' || family || ' ' || host(ip) || ':' || port || ' ' || product || ' ' || version
		FROM device_last_services_now ORDER BY device_id, address_space_id, family, ip, port, transport`
	lastHeaders = `SELECT device_id || ' ' || address_space_id || ' ' || family || ' complete=' || complete || ' empty=' || empty || ' in_use=' || in_use || ' ips=' || array_to_string(settled_ips, ',')
		FROM device_last_scans_now ORDER BY device_id, address_space_id, family`
)

func TestIntegrationLastKnownServicesSurviveReuseAndReplace(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("laptop")
	w.device("phone")
	w.bind("laptop", "lan", "192.0.2.10")

	longBanner := "HTTP/1.1 200 OK\nServer: nginx/1.24.0\n\n" + strings.Repeat("<html>body</html>", 200)
	nginx := &enrichv1.Service{Protocol: "http", Product: "nginx", Version: "1.24.0", Data: longBanner, Cpes: []string{"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}}
	w.apply(w.found(w.ask("laptop", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 443: nginx}, nil, nil))
	w.want("after first scan", lastKnown,
		"laptop lan 4 192.0.2.10:22 OpenSSH 9.6",
		"laptop lan 4 192.0.2.10:443 nginx 1.24.0",
	)
	w.want("steady state has in_use=false", lastHeaders, "laptop lan 4 complete=true empty=false in_use=false ips=192.0.2.10")
	w.want("banner trimmed to headers", `SELECT data FROM device_last_services_now WHERE device_id = 'laptop' AND port = 443`, "HTTP/1.1 200 OK\nServer: nginx/1.24.0")

	// Laptop loses its address while still active (gap before stale): snapshot is immediately in_use=true.
	w.unbind("lan", "192.0.2.10")
	w.want("active without open binding uses snapshot", lastHeaders, "laptop lan 4 complete=true empty=false in_use=true ips=192.0.2.10")

	// Laptop ages to stale; phone takes its old address, is scanned there, and then leaves it free again.
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'laptop'`)
	w.step(time.Hour)
	w.bind("phone", "lan", "192.0.2.10")
	w.apply(w.found(w.ask("phone", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http", Product: "caddy", Version: "2.8"}}, nil, nil))
	w.clean()

	w.want("active_services belongs only to the new holder", services, "192.0.2.10:80 caddy 2.8 2 phone")
	w.want("laptop keeps its last-known software after IP reuse", lastKnown,
		"laptop lan 4 192.0.2.10:22 OpenSSH 9.6",
		"laptop lan 4 192.0.2.10:443 nginx 1.24.0",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.want("laptop snapshot in_use while phone holds IP", lastHeaders,
		"laptop lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
		"phone lan 4 complete=true empty=false in_use=false ips=192.0.2.10",
	)

	// Phone releases 192.0.2.10 so the address is free again: laptop STILL uses its snapshot.
	w.unbind("lan", "192.0.2.10")
	w.want("taken over and free again still uses snapshot", lastHeaders,
		"laptop lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
		"phone lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
	)

	// Laptop returns on a new address.
	w.step(time.Hour)
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'laptop'`)
	w.bind("laptop", "lan", "192.0.2.20")
	w.clean()

	// Part 1 of a scan at the new address finds port 22, then the scan is cut short:
	// neither part 1 nor the cut-short end replaces the existing complete snapshot, and in_use stays true.
	parts := inParts(w.found(w.ask("laptop", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{22: ssh("9.8")}, nil, nil), []uint16{22})
	w.apply(parts[0])
	w.want("part 1 at new address leaves old snapshot intact", lastKnown,
		"laptop lan 4 192.0.2.10:22 OpenSSH 9.6",
		"laptop lan 4 192.0.2.10:443 nginx 1.24.0",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.apply(parts[1])
	w.want("cut-short scan at new address leaves old snapshot intact", lastKnown,
		"laptop lan 4 192.0.2.10:22 OpenSSH 9.6",
		"laptop lan 4 192.0.2.10:443 nginx 1.24.0",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.want("in_use still true after cut-short at new IP", lastHeaders,
		"laptop lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
		"phone lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
	)

	// An early complete scan inside the booted window (15m) must not wipe an existing snapshot.
	w.apply(w.found(w.ask("laptop", "lan"), 0, complete, nil, []uint16{22}, nil))
	w.want("early booting scan does not wipe existing snapshot", lastKnown,
		"laptop lan 4 192.0.2.10:22 OpenSSH 9.6",
		"laptop lan 4 192.0.2.10:443 nginx 1.24.0",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)

	// Once past booted, a complete scan atomically replaces the snapshot and flips in_use=false.
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("laptop", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.8")}, nil, nil))
	w.want("complete scan past booted replaces snapshot", lastKnown,
		"laptop lan 4 192.0.2.20:22 OpenSSH 9.8",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.want("complete scan flips in_use=false", lastHeaders,
		"laptop lan 4 complete=true empty=false in_use=false ips=192.0.2.20",
		"phone lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
	)

	// Returning to the same address (new binding, opened_at > scanned_at) keeps in_use=true until rescanned
	// so carryOver never causes double counting with active_services.
	w.unbind("lan", "192.0.2.20")
	w.step(time.Minute)
	w.bind("laptop", "lan", "192.0.2.20")
	w.clean() // carryOver keeps active_services at 192.0.2.20
	w.want("back at same address has in_use=true until rescanned", lastHeaders,
		"laptop lan 4 complete=true empty=false in_use=true ips=192.0.2.20",
		"phone lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
	)
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("laptop", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.8")}, nil, nil))
	w.want("rescan after returning flips in_use=false", lastHeaders,
		"laptop lan 4 complete=true empty=false in_use=false ips=192.0.2.20",
		"phone lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
	)

	// Cut-short scan while in_use=false updates device_last_services without advancing scanned_at,
	// so the patched version survives when the device later goes away.
	w.step(time.Hour)
	w.apply(w.found(w.ask("laptop", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{22: ssh("9.9")}, nil, nil))
	w.unbind("lan", "192.0.2.20")
	w.want("short scan refreshed live snapshot before move", lastKnown,
		"laptop lan 4 192.0.2.20:22 OpenSSH 9.9",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.bind("laptop", "lan", "192.0.2.20")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("laptop", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.8")}, nil, nil))

	// Silent scan and refused scan leave the snapshot untouched.
	w.step(time.Hour)
	silent := w.found(w.ask("laptop", "lan"), 0, complete, nil, nil, nil)
	silent.Targets[0].Responded = false
	w.apply(silent)
	w.want("silent scan keeps snapshot", lastKnown,
		"laptop lan 4 192.0.2.20:22 OpenSSH 9.8",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)

	w.step(time.Hour)
	ref := w.found(w.ask("laptop", "lan"), 0, refused, nil, nil, nil)
	tgt := ref.GetTargets()[0]
	ref.Targets[0] = &enrichv1.TargetResult{Ip: tgt.GetIp(), Generation: tgt.GetGeneration(), Refusal: enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED}
	w.apply(ref)
	w.want("refused scan keeps snapshot", lastKnown,
		"laptop lan 4 192.0.2.20:22 OpenSSH 9.8",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)

	// Complete scan where port 22 is closed retains port during sameTime (doubted_closings),
	// then tellClosings removes it and marks header empty=true.
	w.step(time.Hour)
	w.apply(w.found(w.ask("laptop", "lan"), 0, complete, nil, []uint16{22}, nil))
	w.want("during sameTime doubted closing keeps port in snapshot", lastKnown,
		"laptop lan 4 192.0.2.20:22 OpenSSH 9.8",
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.step(sameTime + time.Minute)
	w.clean()
	w.want("after tellClosings clears port and marks header empty", lastKnown,
		"phone lan 4 192.0.2.10:80 caddy 2.8",
	)
	w.want("empty header recorded", lastHeaders,
		"laptop lan 4 complete=true empty=true in_use=false ips=192.0.2.20",
		"phone lan 4 complete=true empty=false in_use=true ips=192.0.2.10",
	)
}

func TestIntegrationLastKnownServicesNeverCompleteMovedInBatches(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("slow")
	w.device("other")
	w.bind("slow", "lan", "192.0.2.30")
	w.bind("slow", "lan", "192.0.2.31")

	// Device never completes a scan: only a cut-short scan finds ports on its two addresses.
	j := w.ask("slow", "lan")
	res := &contract.Result{
		Worker: contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: "w1"}, SentAt: w.now,
		Result: &enrichv1.Result{JobId: j.GetJobId(), DeviceId: "slow", RunId: "slow-1", Outcome: cutShort},
	}
	for i, tgt := range j.GetTargets() {
		port := uint16(22)
		svc := ssh("9.6")
		if i == 1 {
			port = 443
			svc = &enrichv1.Service{Protocol: "http", Product: "nginx", Version: "1.24.0"}
		}
		svc.Port, svc.Transport, svc.ObservedAt = uint32(port), enrichv1.Transport_TRANSPORT_TCP, timestamppb.New(w.now)
		res.Targets = append(res.Targets, &enrichv1.TargetResult{
			Ip: tgt.GetIp(), Generation: tgt.GetGeneration(),
			StartedAt: timestamppb.New(w.now), FinishedAt: timestamppb.New(w.now), Responded: true,
			Services: []*enrichv1.Service{svc},
			Tcp:      &enrichv1.Attempts{Attempted: contract.Ports(port).Ranges()},
		})
	}
	w.apply(res)
	w.want("cut-short scan writes no header yet", lastHeaders)

	// First address moves via load (other gets 192.0.2.30 and is scanned) while 192.0.2.31 is STILL open
	// with active_services: complete=false header must keep in_use=false so 192.0.2.31 stays visible.
	w.unbind("lan", "192.0.2.30")
	w.step(time.Minute)
	w.bind("other", "lan", "192.0.2.30")
	w.apply(w.found(w.ask("other", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http", Product: "caddy", Version: "2.8"}}, nil, nil))
	w.want("complete=false stays in_use=false while other open IP still has active_services", lastHeaders,
		"other lan 4 complete=true empty=false in_use=false ips=192.0.2.30",
		"slow lan 4 complete=false empty=false in_use=false ips=",
	)
	w.want("remaining live IP still visible in live_service_holders",
		`SELECT host(ip) || ':' || port FROM live_service_holders h JOIN active_services s USING (org_id, address_space_id, ip, generation) WHERE h.device_id = 'slow'`,
		"192.0.2.31:443",
	)

	// Second address moves later via endMoved (separate batch): once no open active_services remain,
	// in_use flips true and both moved batches belong to the same complete=false header.
	w.unbind("lan", "192.0.2.31")
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'slow'`)
	w.step(time.Minute)
	w.bind("other", "lan", "192.0.2.31")
	w.clean()

	w.want("both moved batches belong to one complete=false header", lastHeaders,
		"other lan 4 complete=true empty=false in_use=false ips=192.0.2.30",
		"slow lan 4 complete=false empty=false in_use=true ips=",
	)
	w.want("both ports preserved from separate batches", lastKnown,
		"other lan 4 192.0.2.30:80 caddy 2.8",
		"slow lan 4 192.0.2.30:22 OpenSSH 9.6",
		"slow lan 4 192.0.2.31:443 nginx 1.24.0",
	)
}

func TestIntegrationLastKnownServicesSpacesAndMultiIP(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)

	// Two addresses in one space: complete scan settles both; when one moves away, in_use flips true
	// so neither address's software disappears until the next complete scan settles.
	w.device("two")
	w.bind("two", "lan", "192.0.2.70")
	w.bind("two", "lan", "192.0.2.71")
	j := w.ask("two", "lan")
	res := &contract.Result{
		Worker: contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: "w1"}, SentAt: w.now,
		Result: &enrichv1.Result{JobId: j.GetJobId(), DeviceId: "two", RunId: "two-1", Outcome: complete},
	}
	for _, tgt := range j.GetTargets() {
		svc := ssh("9.6")
		svc.Port, svc.Transport, svc.ObservedAt = 22, enrichv1.Transport_TRANSPORT_TCP, timestamppb.New(w.now)
		res.Targets = append(res.Targets, &enrichv1.TargetResult{
			Ip: tgt.GetIp(), Generation: tgt.GetGeneration(),
			StartedAt: timestamppb.New(w.now), FinishedAt: timestamppb.New(w.now), Responded: true,
			Services: []*enrichv1.Service{svc},
			Tcp:      &enrichv1.Attempts{Attempted: contract.Ports(22).Ranges()},
		})
	}
	w.apply(res)
	w.want("both settled IPs held -> in_use=false", lastHeaders, "two lan 4 complete=true empty=false in_use=false ips=192.0.2.70,192.0.2.71")

	// Multi-IP scan where .70 answers and .71 is silent keeps .71 in settled_ips so moving .71 flips in_use=true.
	w.step(time.Hour)
	js := w.ask("two", "lan")
	silent71 := w.found(js, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
	t1 := w.found(js, 1, complete, nil, nil, nil).GetTargets()[0]
	t1.Responded = false
	silent71.Targets = append(silent71.Targets, t1)
	w.apply(silent71)
	w.want("silent IP stays in settled_ips", lastHeaders, "two lan 4 complete=true empty=false in_use=false ips=192.0.2.70,192.0.2.71")

	w.unbind("lan", "192.0.2.71")
	w.want("one of two settled IPs moved -> in_use=true", lastHeaders, "two lan 4 complete=true empty=false in_use=true ips=192.0.2.70,192.0.2.71")

	// Roamer leaves lan and moves to lab (no open binding in lan), is patched, and gets a complete scan in lab:
	// the complete scan writes an empty tombstone for lan so old lan active_services stay hidden even after roamer goes stale.
	w.device("roamer")
	w.bind("roamer", "lan", "192.0.2.50")
	w.apply(w.found(w.ask("roamer", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.unbind("lan", "192.0.2.50")
	w.step(time.Hour)
	w.bind("roamer", "lab", "198.51.100.50")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("roamer", "lab"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.8")}, nil, nil))
	w.want("complete scan in lab tombstones old lan header",
		`SELECT address_space_id || ' empty=' || empty || ' in_use=' || in_use FROM device_last_scans_now WHERE device_id = 'roamer' ORDER BY address_space_id`,
		"lab empty=false in_use=false",
		"lan empty=true in_use=true",
	)
	w.unbind("lab", "198.51.100.50")
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'roamer'`)
	w.want("stale roamer does not resurrect old lan active_services",
		`SELECT count(*) FROM live_service_holders WHERE device_id = 'roamer' AND address_space_id = 'lan'`,
		"0",
	)
	w.want("stale roamer keeps only lab snapshot services",
		`SELECT address_space_id || ' ' || host(ip) || ':' || port || ' ' || version FROM device_last_services_now WHERE device_id = 'roamer'`,
		"lab 198.51.100.50:22 9.8",
	)

	// Dual-stack host in lan: separate family 4 and 6 headers. Scanning IPv6 after IPv4 leaves must NOT
	// tombstone or clear the unbound IPv4 snapshot in the same space.
	w.device("dual")
	w.bind("dual", "lan", "192.0.2.60")
	w.bind("dual", "lan", "2001:db8::60")
	j2 := w.ask("dual", "lan")
	res2 := &contract.Result{
		Worker: contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: "w1"}, SentAt: w.now,
		Result: &enrichv1.Result{JobId: j2.GetJobId(), DeviceId: "dual", RunId: "dual-1", Outcome: complete},
	}
	for _, tgt := range j2.GetTargets() {
		ip, _ := contract.Addr(tgt.GetIp())
		svc := ssh("9.8")
		port := uint16(22)
		if ip.Is4() {
			svc = &enrichv1.Service{Protocol: "http", Product: "nginx", Version: "1.24.0"}
			port = 443
		}
		svc.Port, svc.Transport, svc.ObservedAt = uint32(port), enrichv1.Transport_TRANSPORT_TCP, timestamppb.New(w.now)
		res2.Targets = append(res2.Targets, &enrichv1.TargetResult{
			Ip: tgt.GetIp(), Generation: tgt.GetGeneration(),
			StartedAt: timestamppb.New(w.now), FinishedAt: timestamppb.New(w.now), Responded: true,
			Services: []*enrichv1.Service{svc},
			Tcp:      &enrichv1.Attempts{Attempted: contract.Ports(port).Ranges()},
		})
	}
	w.apply(res2)
	w.unbind("lan", "192.0.2.60")
	w.want("dual-stack IPv4 moves while IPv6 stays: only family 4 flips in_use=true",
		`SELECT family || ' in_use=' || in_use FROM device_last_scans_now WHERE device_id = 'dual' ORDER BY family`,
		"4 in_use=true",
		"6 in_use=false",
	)
	w.step(time.Hour)
	w.apply(w.found(w.ask("dual", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.8")}, nil, nil))
	w.want("subsequent IPv6 complete scan in lan preserves unbound IPv4 snapshot",
		`SELECT family || ' ' || host(ip) || ':' || port || ' ' || product FROM device_last_services_now WHERE device_id = 'dual' ORDER BY family`,
		"4 192.0.2.60:443 nginx",
		"6 2001:db8::60:22 OpenSSH",
	)
}

func TestIntegrationLastKnownServicesLifecycle(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	app := dbtest.AppOf(w.pool)
	deletiontest.Allow(t, app, "acme")
	w.device("d1")
	w.device("d2")
	w.device("d3")
	w.device("d4-target")
	w.bind("d1", "lan", "192.0.2.10")
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 8443: {Protocol: "http", Product: "tomcat", Version: "9.0"}}, nil, nil))
	w.unbind("lan", "192.0.2.10")

	w.step(time.Hour)
	w.bind("d2", "lan", "192.0.2.11")
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: {Protocol: "http", Product: "nginx", Version: "1.26"}}, nil, nil))

	// Merge d1 (older, closed binding) into d2 (newer): d2 keeps only the single newest set, never unioned.
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd2' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', $1)`, w.now)
	w.want("merge picks newest set only", lastKnown, "d2 lan 4 192.0.2.11:443 nginx 1.26")

	// Merge d3 (scanned) into d4-target (never scanned): d4-target inherits d3's set.
	w.bind("d3", "lan", "192.0.2.12")
	w.apply(w.found(w.ask("d3", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.5")}, nil, nil))
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd4-target' WHERE device_id = 'd3'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd3', 'd4-target', $1)`, w.now)
	w.want("unscanned merge target gets scanned part", lastKnown,
		"d2 lan 4 192.0.2.11:443 nginx 1.26",
		"d4-target lan 4 192.0.2.12:22 OpenSSH 9.5",
	)

	// Rescanning d2 with all ports closed records an empty header on d2 that beats d1's older snapshot
	// while keeping d1's own snapshot intact for undo.
	w.step(time.Hour)
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, nil, []uint16{443}, nil))
	w.step(sameTime + time.Minute)
	w.clean()
	w.want("merged device clean scan beats older part without resurrecting vulns", lastKnown, "d4-target lan 4 192.0.2.12:22 OpenSSH 9.5")
	w.want("d1 still has its pre-merge snapshot for undo", `SELECT count(*) FROM device_last_services WHERE device_id = 'd1'`, "2")

	// Undo merge of d1 from d2: d1 immediately regains its own pre-merge snapshot.
	w.exec(`DELETE FROM device_aliases WHERE old_device_id = 'd1'`)
	w.exec(`UPDATE devices SET status = 'active', merged_into = NULL WHERE device_id = 'd1'`)
	w.want("undo merge restores d1 pre-merge snapshot", lastKnown,
		"d1 lan 4 192.0.2.10:22 OpenSSH 9.6",
		"d1 lan 4 192.0.2.10:8443 tomcat 9.0",
		"d4-target lan 4 192.0.2.12:22 OpenSSH 9.5",
	)

	// Re-merge d1 into d2, scan d2 at 192.0.2.10 with port 8443 closed and port 22 updated to 9.9,
	// then Parted (undo) must update d1 without PK collision AND drop the closed port 8443.
	mergedAt := w.now
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd2' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', $1)`, mergedAt)
	w.bind("d2", "lan", "192.0.2.10")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.9")}, []uint16{8443}, nil))
	w.step(sameTime + time.Minute)
	w.clean()
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.9")}, []uint16{8443}, nil))
	w.exec(`DELETE FROM device_aliases WHERE old_device_id = 'd1'`)
	w.exec(`UPDATE devices SET status = 'active', merged_into = NULL WHERE device_id = 'd1'`)
	w.exec(`UPDATE bindings SET device_id = 'd1' WHERE ip = '192.0.2.10' AND closed_at IS NULL`)
	rec := &inventory.Record{Record: identity.Record{Goes: []identity.DeviceID{"d1"}}}
	if err := w.r.store.Update(t.Context(), identity.OrgID("acme"), func(ctx context.Context, tx *inventory.Tx) error {
		tx.Undoing(rec, mergedAt, w.now)
		return Parted(ctx, tx, identity.OrgID("acme"), identity.DeviceID("d2"), identity.DeviceID("d1"), rec)
	}); err != nil {
		t.Fatal(err)
	}
	w.want("Parted upsert avoids PK collision, updates d1, and drops closed port 8443", lastKnown,
		"d1 lan 4 192.0.2.10:22 OpenSSH 9.9",
		"d4-target lan 4 192.0.2.12:22 OpenSSH 9.5",
	)

	// Two-NIC merge Case A: closed newer part merged into open older survivor must NOT hide survivor's live IP.
	w.device("nicA1")
	w.device("nicA2")
	w.bind("nicA2", "lan", "192.0.2.81")
	w.apply(w.found(w.ask("nicA2", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: {Protocol: "http", Product: "nginx", Version: "1.24"}}, nil, nil))
	w.step(time.Hour)
	w.bind("nicA1", "lan", "192.0.2.80")
	w.apply(w.found(w.ask("nicA1", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http", Product: "caddy", Version: "2.8"}}, nil, nil))
	w.unbind("lan", "192.0.2.80")
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'nicA2' WHERE device_id = 'nicA1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'nicA1', 'nicA2', $1)`, w.now)
	w.want("merge Case A keeps survivor live IP visible (in_use=false)",
		`SELECT in_use::text FROM device_last_scans_now WHERE device_id = 'nicA2'`, "false")

	// Two-NIC merge Case B: two open NICs merged, then older part's IP moves -> unioned settled_ips flips in_use=true and preserves older NIC's service.
	w.device("nicB1")
	w.device("nicB2")
	w.bind("nicB1", "lan", "192.0.2.90")
	w.apply(w.found(w.ask("nicB1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.step(time.Hour)
	w.bind("nicB2", "lan", "192.0.2.91")
	w.apply(w.found(w.ask("nicB2", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http", Product: "caddy", Version: "2.8"}}, nil, nil))
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'nicB2' WHERE device_id = 'nicB1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'nicB1', 'nicB2', $1)`, w.now)
	w.unbind("lan", "192.0.2.90")
	w.clean()
	w.want("merge Case B flips in_use=true when merged open NIC moves",
		`SELECT in_use::text || ' ' || array_to_string(settled_ips, ',') FROM device_last_scans_now WHERE device_id = 'nicB2'`,
		"true 192.0.2.90,192.0.2.91")
	w.want("merge Case B preserves moved NIC service in snapshot",
		`SELECT host(ip) || ':' || port || ' ' || product FROM device_last_services_now WHERE device_id = 'nicB2' ORDER BY ip`,
		"192.0.2.90:22 OpenSSH",
		"192.0.2.91:80 caddy",
	)

	// Somebody splits that interface off again. The part that was merged has the same row for its own undo, and that one stays.
	w.device("nicB3")
	w.exec(`UPDATE bindings SET device_id = 'nicB3' WHERE ip = '192.0.2.90'`)
	if err := w.r.store.Update(t.Context(), identity.OrgID("acme"), func(ctx context.Context, tx *inventory.Tx) error {
		return Parted(ctx, tx, identity.OrgID("acme"), identity.DeviceID("nicB2"), identity.DeviceID("nicB3"), nil)
	}); err != nil {
		t.Fatal(err)
	}
	w.want("a split takes the row along, and a merged part keeps its own",
		`SELECT device_id || ' ' || host(ip) || ':' || port FROM device_last_services WHERE device_id LIKE 'nicB%' ORDER BY 1`,
		"nicB1 192.0.2.90:22", "nicB2 192.0.2.91:80", "nicB3 192.0.2.90:22")
	w.exec(`DELETE FROM device_last_scans WHERE device_id IN ('nicB1', 'nicB2', 'nicB3')`)

	// Past undo expiry (EvidenceKept): d4-target adopts d3's snapshot and d3's old row is pruned.
	w.step(inventory.EvidenceKept + time.Hour)
	w.clean()
	w.want("what a part ran before doesn't hide what the device has now, once it can't be undone",
		`SELECT in_use || ' ' || array_to_string(settled_ips, ',') FROM device_last_scans_now WHERE device_id = 'nicA2'`, "false 192.0.2.81")
	w.want("the part's own row is gone", `SELECT count(*) FROM device_last_scans WHERE device_id = 'nicA1'`, "0")
	w.exec(`DELETE FROM device_last_scans WHERE device_id = 'nicA2'`)
	w.want("d4-target adopted d3 snapshot after undo expired", `SELECT device_id FROM device_last_scans WHERE device_id IN ('d3', 'd4-target') ORDER BY 1`, "d4-target")
	w.want("d4-target still serves the adopted snapshot", lastKnown,
		"d1 lan 4 192.0.2.10:22 OpenSSH 9.9",
		"d4-target lan 4 192.0.2.12:22 OpenSSH 9.5",
	)

	// Split: a device with two IPs (one with port 22, one port-less) splits the port-less IP off;
	// Parted must remove the port-less IP from host's settled_ips so host stays in_use=false.
	w.device("host")
	w.device("split")
	w.bind("host", "lan", "192.0.2.40")
	w.bind("host", "lan", "192.0.2.41")
	hj := w.ask("host", "lan")
	hres := w.found(hj, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.7")}, nil, nil)
	hres.Targets = append(hres.Targets, w.found(hj, 1, complete, nil, []uint16{22}, nil).GetTargets()...)
	w.apply(hres)
	w.exec(`UPDATE bindings SET device_id = 'split' WHERE ip = '192.0.2.41'`)
	if err := w.r.store.Update(t.Context(), identity.OrgID("acme"), func(ctx context.Context, tx *inventory.Tx) error {
		return Parted(ctx, tx, identity.OrgID("acme"), identity.DeviceID("host"), identity.DeviceID("split"), nil)
	}); err != nil {
		t.Fatal(err)
	}
	w.want("splitting port-less IP updates host settled_ips and keeps in_use=false",
		`SELECT device_id || ' empty=' || empty || ' in_use=' || in_use || ' ips=' || array_to_string(settled_ips, ',') FROM device_last_scans_now WHERE device_id IN ('host', 'split') ORDER BY 1`,
		"host empty=false in_use=false ips=192.0.2.40",
		"split empty=true in_use=false ips=192.0.2.41",
	)

	// Retire removes it from the view immediately and clean removes the stored rows.
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'split'`)
	w.want("retired hidden from view", lastKnown,
		"d1 lan 4 192.0.2.10:22 OpenSSH 9.9",
		"d4-target lan 4 192.0.2.12:22 OpenSSH 9.5",
		"host lan 4 192.0.2.40:22 OpenSSH 9.7",
	)
	w.clean()
	w.want("retired rows cleaned", `SELECT count(*) FROM device_last_scans WHERE device_id = 'split'`, "0")

	// Delete leaves nothing behind.
	deletiontest.Delete(t, app, "acme", "d4-target")
	deletiontest.NothingLeft(t, app, w.ownerURL, "acme", "d4-target")
	w.want("deleted device gone", `SELECT count(*) FROM device_last_scans WHERE device_id IN ('d3', 'd4-target')`, "0")
}

// Whether a proxy passes something on, and whether it speaks HTTP/2, isn't in the columns of what's last known. It has to be there all the
// same, however a service gets there, and without the page.
func TestIntegrationLastKnownShowsWhoPassesItOn(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	forwarded := func(version string) *enrichv1.Service {
		return &enrichv1.Service{
			Protocol: "http", Product: "Apache httpd", Version: version, Cpes: []string{"cpe:2.3:a:apache:http_server:" + version + ":*:*:*:*:*:*:*"},
			Data: "HTTP/1.1 200 OK\nServer: Apache/" + version, Http: &enrichv1.Http{Status: 200, Html: "<p>somebody's words</p>"},
			Ssl: &enrichv1.Ssl{Alpn: []string{"h2"}, Cert: &enrichv1.Certificate{SubjectCn: "TRAEFIK DEFAULT CERT", Sha1: make([]byte, 20), Sha256: make([]byte, 32)}},
		}
	}
	shown := func(what, device string, want ...string) {
		t.Helper()
		rows, _ := w.pool.Query(t.Context(), `SELECT port, version, signs FROM device_last_services WHERE device_id = $1 ORDER BY port`, device)
		got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			var port int
			var version string
			var signs []byte
			if err := row.Scan(&port, &version, &signs); err != nil || signs == nil {
				return fmt.Sprintf("%d %s, nothing", port, version), err
			}
			s := &enrichv1.Service{}
			err := proto.Unmarshal(signs, s)
			p := proxies.Of(s)
			return fmt.Sprintf("%d %s, %s %t %q %q", port, version, p.Key, p.Behind(), s.GetSsl().GetAlpn(), s.GetHttp().GetHtml()), err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	const behind = `, traefik true ["h2"] ""`

	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 443: forwarded("2.4.70")}, nil, nil))
	shown("a complete scan", "d1", "22 9.6, nothing", "443 2.4.70"+behind)

	w.step(time.Hour)
	w.apply(w.found(w.ask("d1", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{443: forwarded("2.4.72")}, nil, nil))
	shown("a scan that was cut short", "d1", "22 9.6, nothing", "443 2.4.72"+behind)

	w.step(time.Hour)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, []uint16{443}, nil))
	shown("while it may only seem to be closed", "d1", "22 9.6, nothing", "443 2.4.72"+behind)

	w.exec(`DELETE FROM device_last_services WHERE port = 443`)
	w.exec(`UPDATE doubted_closings SET back = true`)
	w.clean()
	shown("it wasn't closed", "d1", "22 9.6, nothing", "443 2.4.72"+behind)

	// An upgrade has copied the whole service, because SQL can't read it.
	whole, err := proto.Marshal(forwarded("2.4.72"))
	if err != nil {
		t.Fatal(err)
	}
	w.exec(`UPDATE device_last_services SET signs = $1, signs_whole = true WHERE port = 443`, whole)
	shown("after an upgrade", "d1", "22 9.6, nothing", `443 2.4.72, traefik true ["h2"] "<p>somebody's words</p>"`)
	w.clean()
	shown("a minute later", "d1", "22 9.6, nothing", "443 2.4.72"+behind)
	w.want("none is whole", `SELECT count(*) FROM device_last_services WHERE signs_whole`, "0")

	// Two network cards of one computer, and apart again.
	w.device("d2")
	w.bind("d2", "lan", "192.0.2.11")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http", Product: "caddy", Version: "2.8"}}, nil, nil))
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd2' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', $1)`, w.now)
	shown("merged", "d2", "22 9.6, nothing", "80 2.8, nothing", "443 2.4.72"+behind)
	w.device("d3")
	w.exec(`UPDATE bindings SET device_id = 'd3' WHERE ip = '192.0.2.10'`)
	if err := w.r.store.Update(t.Context(), identity.OrgID("acme"), func(ctx context.Context, tx *inventory.Tx) error {
		return Parted(ctx, tx, identity.OrgID("acme"), identity.DeviceID("d2"), identity.DeviceID("d3"), nil)
	}); err != nil {
		t.Fatal(err)
	}
	shown("split off", "d3", "22 9.6, nothing", "443 2.4.72"+behind)

	// One that no scan ever got through, and one that takes over what a part had, once nobody can undo that any more.
	w.device("d4")
	w.bind("d4", "lan", "192.0.2.12")
	w.apply(w.found(w.ask("d4", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{443: forwarded("2.4.72")}, nil, nil))
	w.unbind("lan", "192.0.2.12")
	w.device("d5")
	w.bind("d5", "lan", "192.0.2.12")
	w.clean()
	shown("it has only moved", "d4", "443 2.4.72"+behind)
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd5' WHERE device_id = 'd4'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd4', 'd5', $1)`, w.now)
	w.step(inventory.EvidenceKept + time.Hour)
	w.clean()
	shown("taken over", "d5", "443 2.4.72"+behind)
}

// Some devices never get a scan that's complete. What was found at an address that one has lost only fills in for them until
// something is found at the next one, also once it's gone.
func TestIntegrationLastKnownGivesWayToWhatWasFoundLater(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("slow")
	w.device("other")
	const counts = `SELECT 'now ' || host(s.ip) || ' ' || s.version FROM live_service_holders h JOIN active_services s USING (org_id, address_space_id, ip, generation) WHERE h.device_id = 'slow'
		UNION ALL SELECT 'last ' || host(ip) || ' ' || version FROM device_last_services_now WHERE device_id = 'slow' AND in_use ORDER BY 1`
	short := func(version string) {
		t.Helper()
		w.apply(w.found(w.ask("slow", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{22: ssh(version)}, nil, nil))
	}

	w.bind("slow", "lan", "192.0.2.40")
	short("9.6")
	w.unbind("lan", "192.0.2.40")
	w.step(time.Hour)
	w.bind("slow", "lan", "192.0.2.41")
	w.clean()
	w.want("nothing was found at the new address yet", counts, "last 192.0.2.40 9.6")

	w.step(time.Hour)
	short("9.9")
	w.want("repaired at the new address", counts, "now 192.0.2.41 9.9")
	w.unbind("lan", "192.0.2.41")
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'slow'`)
	w.want("gone, and still repaired", counts, "now 192.0.2.41 9.9")

	w.step(time.Hour)
	w.bind("other", "lan", "192.0.2.41")
	w.clean()
	w.want("somebody else has the address, and what it ran before that isn't back", counts, "last 192.0.2.41 9.9")
}

// A device that was scanned at one site doesn't run any more what a scan that was cut short had found at another. Once it's back
// there, whatever is found counts again.
func TestIntegrationLastKnownElsewhereWithoutACompleteScan(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	w.device("laptop")
	w.device("other")
	const counts = `SELECT h.address_space_id || ' now ' || s.version FROM live_service_holders h JOIN active_services s USING (org_id, address_space_id, ip, generation) WHERE h.device_id = 'laptop'
		UNION ALL SELECT address_space_id || ' last ' || version FROM device_last_services_now WHERE device_id = 'laptop' AND in_use ORDER BY 1`
	status := func(s string) { w.exec(`UPDATE devices SET status = $1 WHERE device_id = 'laptop'`, s) }

	w.bind("laptop", "lan", "192.0.2.50")
	w.apply(w.found(w.ask("laptop", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.unbind("lan", "192.0.2.50")
	w.bind("laptop", "lab", "198.51.100.50")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("laptop", "lab"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.9")}, nil, nil))
	w.unbind("lab", "198.51.100.50")
	status("stale")
	w.want("repaired in the lab, and off", counts, "lab last 9.9")

	w.step(time.Hour)
	status("active")
	w.bind("laptop", "lan", "192.0.2.52")
	w.clean()
	w.want("back, and nobody has looked yet", counts, "lab last 9.9")
	w.step(time.Hour)
	w.apply(w.found(w.ask("laptop", "lan"), 0, cutShort, map[uint16]*enrichv1.Service{22: ssh("9.7")}, nil, nil))
	w.want("something was found since", counts, "lab last 9.9", "lan now 9.7")
	w.unbind("lan", "192.0.2.52")
	status("stale")
	w.want("and it's off again", counts, "lab last 9.9", "lan now 9.7")
	w.step(time.Hour)
	w.bind("other", "lan", "192.0.2.52")
	w.clean()
	w.want("and somebody else has the address", counts, "lab last 9.9", "lan last 9.7")
}

// Whoever cancels a scan doesn't make what it has found untrue.
func TestIntegrationLastKnownAfterACancelledScan(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("nas")
	w.bind("nas", "lan", "192.0.2.60")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("nas", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	for _, end := range []struct {
		outcome enrichv1.JobOutcome
		version string
	}{{cutShort, "9.8"}, {complete, "9.9"}} {
		w.step(24 * time.Hour)
		j := w.ask("nas", "lan")
		if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			_, err := Cancel(ctx, tx, "acme", "nas", w.now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		w.apply(w.found(j, 0, end.outcome, map[uint16]*enrichv1.Service{22: ssh(end.version)}, nil, nil))
		w.want("cancelled with "+end.version, lastKnown, "nas lan 4 192.0.2.60:22 OpenSSH "+end.version)
	}
}

// Two devices were merged yesterday, and then the clock jumps ahead by 20 days. Undoing that still gives the part back what it was last known to
// run, and only once somebody has said that the date is right is that too long ago.
func TestIntegrationLastKnownOutlastsAClockThatJumps(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d, Config{trusted: inventory.Trusted})
	clock := func(sql string) {
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	const kept = `SELECT device_id || ' ' || version FROM device_last_services ORDER BY 1`
	now := time.Now().UTC()
	merge := func() {
		t.Helper()
		w.exec(`UPDATE devices SET status = 'merged', merged_into = 'stays' WHERE device_id = 'part'`)
		w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'stays', $1)`, now.AddDate(0, 0, -21))
	}

	w.now = now.AddDate(0, 0, -22)
	w.device("part")
	w.device("stays")
	w.bind("part", "lan", "192.0.2.10")
	w.step(booted + time.Minute)
	w.apply(w.found(w.ask("part", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	merge()
	clock(`UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 20, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 19, person = true`)

	w.now = now
	w.clean()
	w.want("while there's doubt", kept, "part 9.6")
	w.exec(`DELETE FROM device_aliases`)
	w.exec(`UPDATE devices SET status = 'active', merged_into = NULL WHERE device_id = 'part'`)
	w.want("undone", lastKnown, "part lan 4 192.0.2.10:22 OpenSSH 9.6")

	merge()
	clock(`SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`)
	w.clean()
	w.want("once the date is right", kept, "stays 9.6")
}
