//go:build integration

package ingest

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	events "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
)

func readingRules(t *testing.T, w *world, n int, filter string) {
	w.exec(t, `INSERT INTO saved_searches(org_id,search_id,name,query,normalized,shared) VALUES('acme','measure','Battery',$1,$1,true)`, filter)
	w.exec(t, `INSERT INTO alert_rules(org_id,rule_id,name,search_id,mode,enabled) SELECT 'acme','alert'||n,'Battery '||n,'measure','new',true FROM generate_series(1,$1::int)n`, n)
}

func TestIntegrationReadingOrders(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	id := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3)
 VALUES('acme',$1,'current','lan','192.0.2.19',161,'east','meter',2,false)`, id)
	readingRules(t, w, 2, "runtime:<10")
	at := time.Now().UTC()
	source := int64(3)
	var delayed time.Duration
	poll := func(seq uint64, ticks int64) {
		at = at.Add(time.Minute)
		target := &pb.SingleTarget{DeviceId: id, ApprovalGeneration: "current", AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 19}, Port: 161}
		h := &pb.SnapshotHeader{Target: &pb.Target{Target: &pb.Target_Single{Single: target}}, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at), Complete: true}
		rows := &pb.SingleRows{Sequence: seq}
		for name, n := range map[string]int64{"sysUpTime": ticks, "upsEstimatedMinutesRemaining": 9, "upsOutputSource": source} {
			rows.Groups = append(rows.Groups, &pb.Group{MibObject: name, Sequence: seq, Complete: true, ObservedAt: timestamppb.New(at), Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: n}}}})
		}
		c := &pb.SnapshotChunk{Header: h, Rows: &pb.SnapshotChunk_Single{Single: rows}}
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
			return single.Accept(ctx, tx, "acme", "east", c, at.Add(delayed), at.Add(delayed))
		}); err != nil {
			t.Fatal(err)
		}
	}
	poll(1, 7000)
	w.exec(t, "DELETE FROM single_reindex")
	poll(2, 5000)
	w.want(t, "same values after reboot", "SELECT count(*) FROM single_reindex", "0")
	const pending = `SELECT count(*) FROM single_alerts WHERE states->'[]'->>'Pending'='true'`
	w.want(t, "restart", pending, "0")
	poll(3, 11000)
	w.want(t, "pending", pending, "2")
	w.exec(t, "UPDATE alert_rules SET name='Changed' WHERE rule_id='alert1'")
	w.want(t, "rename", pending, "2")
	w.exec(t, "UPDATE alert_rules SET enabled=false WHERE rule_id='alert1'")
	w.want(t, "turn off", pending, "1")
	w.exec(t, "UPDATE alert_rules SET enabled=true WHERE rule_id='alert1'")
	w.exec(t, "DELETE FROM alert_rules WHERE rule_id='alert2'")
	w.want(t, "delete", pending, "0")
	poll(4, 17000)
	poll(5, 23000)
	w.want(t, "again", pending, "1")
	w.exec(t, "UPDATE alert_rules SET updated_at=now(),mode=mode,enabled=enabled,search_id=search_id,repeat_every=interval '2 hours'")
	w.want(t, "unrelated edits", pending, "1")
	w.exec(t, "UPDATE alert_rules SET mode='every_time'")
	w.want(t, "mode changed", pending, "0")
	poll(6, 29000)
	poll(7, 35000)
	w.want(t, "new mode armed", pending, "1")
	// A saved-search edit must also cancel any pending delivery.
	w.exec(t, "UPDATE saved_searches SET normalized='power:battery',query='power:battery' WHERE search_id='measure'")
	w.want(t, "new search", pending, "0")
	source = 5
	delayed = 3 * time.Minute
	poll(8, 41000)
	delayed = 0
	w.want(t, "first battery observation", pending, "1")
	source = 6
	poll(9, 2000)
	poll(10, 8000)
	w.want(t, "power returned before any check", pending, "1")
	// A fresh runner has only the committed rows to work from.
	for range 2 {
		at = at.Add(3 * time.Minute)
		runner := rules.Runner{Pool: w.pool, Now: func() time.Time { return at }}
		if err := runner.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var raw []byte
	if err := w.pool.QueryRow(ctx, "SELECT event FROM events WHERE type='rule.matched'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var event events.Event
	if err := proto.Unmarshal(raw, &event); err != nil {
		t.Fatal(err)
	}
	detail := event.GetRuleMatched().GetMatches()[0]
	if detail.GetReadingValue() != "On battery" || detail.GetRestoredAt().AsTime().Sub(detail.GetObservedAt().AsTime()) != time.Minute {
		t.Fatal(detail)
	}
	w.want(t, "one alert after restart", "SELECT count(*) FROM events WHERE type='rule.matched'", "1")
	w.want(t, "no duplicate", pending, "0")
	source = 5
	poll(11, 47000)
	w.want(t, "rearmed", pending, "1")
	if err := i.indexReadings(ctx, "acme", at); err != nil {
		t.Fatal(err)
	}
	w.want(t, "drained", "SELECT count(*) FROM single_reindex", "0")
	for _, step := range []struct {
		minutes int
		want    string
	}{{1, "battery"}, {2, "empty"}, {10, "stale"}} {
		if err := i.indexReadings(ctx, "acme", at.Add(time.Duration(step.minutes)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		w.want(t, "indexed freshness", "SELECT coalesce(projection->>'power',projection->>'snmp','empty') FROM single_approvals", step.want)
	}
	if err := single.Expire(ctx, w.pool, "acme", at.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "expired projection", "SELECT count(*) FROM single_approvals WHERE projection IS NOT NULL", "0")
	deletiontest.Allow(t, w.pool, "acme")
	deletiontest.Delete(t, w.pool, "acme", id)
	w.want(t, "device deleted", "SELECT count(*) FROM single_alerts", "0")
	w.want(t, "queue deleted", "SELECT count(*) FROM single_reindex", "0")
}

func TestIntegrationReadingPrinterRestart(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	id := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3)
 VALUES('acme',$1,'current','lan','192.0.2.19',161,'east','meter',1,false)`, id)
	readingRules(t, w, 1, "toner:<15")
	at := time.Now().UTC()
	capacity := int64(100)
	var delayed time.Duration
	poll := func(seq uint64, ticks int64) {
		at = at.Add(time.Minute)
		target := &pb.SingleTarget{DeviceId: id, ApprovalGeneration: "current", AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 19}, Port: 161}
		h := &pb.SnapshotHeader{Target: &pb.Target{Target: &pb.Target_Single{Single: target}}, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at), Complete: true}
		rows := &pb.SingleRows{Sequence: seq}
		for name, n := range map[string]int64{"sysUpTime": ticks} {
			rows.Groups = append(rows.Groups, &pb.Group{MibObject: name, Sequence: seq, Complete: true, ObservedAt: timestamppb.New(at), Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: n}}}})
		}
		g := &pb.Group{MibObject: "prtMarkerSuppliesTable", Sequence: seq, Complete: true, ObservedAt: timestamppb.New(at)}
		for col, n := range map[string]int64{"Class": 3, "Type": 3, "Level": 10, "SupplyUnit": 19, "MaxCapacity": capacity} {
			g.Cells = append(g.Cells, &pb.Cell{Index: []uint32{1, 1}, Column: "prtMarkerSupplies" + col, Value: &pb.Cell_Number{Number: n}})
		}
		rows.Groups = append(rows.Groups, g)
		c := &pb.SnapshotChunk{Header: h, Rows: &pb.SnapshotChunk_Single{Single: rows}}
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
			return single.Accept(ctx, tx, "acme", "east", c, at.Add(delayed), at.Add(delayed))
		}); err != nil {
			t.Fatal(err)
		}
	}
	poll(1, 12000)
	poll(2, 18000)
	const active = "SELECT states->'[1 1]'->>'Active' FROM single_alerts"
	w.want(t, "low toner", active, "true")
	poll(3, 100)
	w.want(t, "same cartridge after restart", active, "true")
	capacity = 200
	poll(4, 50)
	w.want(t, "different cartridge", active, "false")
}

// On mains, many battery backups say 0 minutes, or nothing. That ends an alert about the time left, or the next outage would have none.
func TestIntegrationReadingTimeLeftOnMains(t *testing.T) {
	for what, says := range map[string]bool{"it says 0": true, "it says nothing": false} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t)
			w.deliver(t, w.ingest(t, Config{}), w.arp(w.at(2), macA, "192.0.2.19"))
			id := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
			w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
			w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3) VALUES('acme',$1,'current','lan','192.0.2.19',161,'east','meter',2,false)`, id)
			readingRules(t, w, 1, "runtime:<10")
			at, seq := time.Now().UTC(), uint64(0)
			poll := func(source, left int64) {
				t.Helper()
				at, seq = at.Add(time.Minute), seq+1
				target := &pb.SingleTarget{DeviceId: id, ApprovalGeneration: "current", AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 19}, Port: 161}
				rows := &pb.SingleRows{Sequence: seq}
				for name, n := range map[string]int64{"upsEstimatedMinutesRemaining": left, "upsOutputSource": source} {
					g := &pb.Group{MibObject: name, Sequence: seq, Complete: true, ObservedAt: timestamppb.New(at)}
					if name == "upsOutputSource" || source == 5 || says {
						g.Cells = []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: n}}}
					}
					rows.Groups = append(rows.Groups, g)
				}
				c := &pb.SnapshotChunk{Header: &pb.SnapshotHeader{Target: &pb.Target{Target: &pb.Target_Single{Single: target}}, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at), Complete: true}, Rows: &pb.SnapshotChunk_Single{Single: rows}}
				if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
					return single.Accept(t.Context(), tx, "acme", "east", c, at, at)
				}); err != nil {
					t.Fatal(err)
				}
			}
			told := func(want string) {
				t.Helper()
				runner := rules.Runner{Pool: w.pool, Now: func() time.Time { return at }}
				if err := runner.Check(t.Context()); err != nil {
					t.Fatal(err)
				}
				w.want(t, "alerts", "SELECT count(*) FROM events WHERE type='rule.matched'", want)
			}
			const active = "SELECT states->'[]'->>'Active' FROM single_alerts"
			poll(5, 8)
			poll(5, 6)
			told("1")
			poll(3, 0)
			w.want(t, "once on mains may be a moment", active, "true")
			poll(3, 0)
			w.want(t, "twice on mains", active, "false")
			told("1")
			poll(5, 8)
			poll(5, 6)
			told("2")
			// What it runs on isn't known, so it's no better either.
			poll(1, 0)
			poll(1, 0)
			w.want(t, "an unknown source", active, "true")
		})
	}
}

// If a full disk is left out of a reading, nobody knows how it is. So its alert neither ends nor comes again.
func TestIntegrationReadingOfADiskThatsLeftOut(t *testing.T) {
	w := newWorld(t)
	w.deliver(t, w.ingest(t, Config{}), w.arp(w.at(2), macA, "192.0.2.19"))
	id := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3) VALUES('acme',$1,'current','lan','192.0.2.19',161,'east','box',3,false)`, id)
	readingRules(t, w, 1, "volume:>=90")
	at, seq := time.Now().UTC(), uint64(0)
	poll := func(left uint32, full bool) {
		t.Helper()
		at, seq = at.Add(5*time.Minute), seq+1
		g := &pb.Group{MibObject: "hrStorageTable", Sequence: seq, Complete: true, ObservedAt: timestamppb.New(at), LeftOut: left}
		for index, used := range map[uint32]int64{1: 10, 2: 95} {
			if index == 2 && !full {
				continue
			}
			row := []uint32{index}
			g.Cells = append(g.Cells, &pb.Cell{Index: row, Column: "hrStorageType", Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}}, &pb.Cell{Index: row, Column: "hrStorageDescr", Value: &pb.Cell_Text{Text: "/mnt/tank" + strings.Repeat("/deep", int(index)-1)}})
			for column, n := range map[string]int64{"AllocationUnits": 1 << 30, "Size": 100, "Used": used} {
				g.Cells = append(g.Cells, &pb.Cell{Index: row, Column: "hrStorage" + column, Value: &pb.Cell_Number{Number: n}})
			}
		}
		target := &pb.SingleTarget{DeviceId: id, ApprovalGeneration: "current", AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 19}, Port: 161}
		c := &pb.SnapshotChunk{Header: &pb.SnapshotHeader{Target: &pb.Target{Target: &pb.Target_Single{Single: target}}, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at), Complete: true}, Rows: &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: seq, Groups: []*pb.Group{g}}}}
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
			return single.Accept(t.Context(), tx, "acme", "east", c, at, at)
		}); err != nil {
			t.Fatal(err)
		}
	}
	const active = "SELECT coalesce(states->'[2]'->>'Active','gone') FROM single_alerts"
	poll(0, true)
	poll(0, true)
	poll(0, true)
	w.want(t, "it's full", active, "true")
	poll(7, false)
	poll(7, false)
	w.want(t, "left out", active, "true")
	poll(0, false)
	w.want(t, "it's gone from the device", active, "gone")
}
