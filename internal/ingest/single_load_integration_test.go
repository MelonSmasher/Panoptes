//go:build integration

package ingest

import (
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
)

// Run alone with ws soak. The difference of WAL positions includes all activity
// on that Postgres. Count table writes inside each transaction as a cross-check.
func TestIntegrationSingleHour(t *testing.T) {
	if os.Getenv("PANOPTES_SINGLE_HOUR") != "1" {
		t.Skip("needs a dedicated soak database")
	}
	for _, mode := range []string{"changing", "multipart", "steady", "rules", "hourRules"} {
		t.Run(mode, func(t *testing.T) { measurePolls(t, mode) })
	}
}
func measurePolls(t *testing.T, mode string) {
	minutes := 10
	if mode == "rules" {
		minutes = 2
	}
	if mode == "steady" || mode == "hourRules" {
		minutes = 60
	}
	ctx := t.Context()
	w := newWorldOn(t, dbtest.New(t))
	w.exec(t, `INSERT INTO ranges(org_id,range_id,site_id,address_space_id,eye_id,kind,cidr,interface,anchor)
 VALUES('acme','meters','hq','lan','east','routed','198.18.0.0/22',NULL,'198.18.0.1')`)
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 SELECT 'acme','ups'||n,1,'mac','active',now(),false,now(),now(),now() FROM generate_series(1,1000) n`)
	w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3,engine_id)
 SELECT 'acme','ups'||n,'gen'||n,'lan','198.18.0.1'::inet+n,161,'east','meter',2,true,'meter' FROM generate_series(1,1000) n`)
	switch mode {
	case "rules":
		readingRules(t, w, 50, "runtime:<40")
	case "hourRules":
		readingRules(t, w, 10, "runtime:<10")
	}
	started := time.Now()
	start := time.Now().UTC()
	targets := make([]*pb.SingleTarget, 1000)
	ip := netip.MustParseAddr("198.18.0.2")
	for j := range targets {
		targets[j] = &pb.SingleTarget{DeviceId: fmt.Sprintf("ups%d", j+1), ApprovalGeneration: fmt.Sprintf("gen%d", j+1), AddressSpaceId: "lan", Ip: ip.AsSlice(), Port: 161}
		ip = ip.Next()
	}
	var mark string
	i := w.ingest(t, Config{})
	var before, after, writes int64
	var clock time.Time
	runner := rules.Runner{Pool: w.pool, Now: func() time.Time { return clock }}
	var approvals, values, inserts, deletes int64
	for minute := 0; minute <= minutes; minute++ {
		if minute == 1 {
			if err := w.pool.QueryRow(ctx, "SELECT count(*) FROM outbox").Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err := w.pool.QueryRow(ctx, "SELECT pg_current_wal_insert_lsn()::text").Scan(&mark); err != nil {
				t.Fatal(err)
			}
		}
		at := start.Add(time.Duration(minute) * time.Minute)
		seq := uint64(minute + 1)
		rows := &pb.SingleRows{Sequence: seq}
		for _, field := range []struct {
			name string
			n    int64
		}{{"upsOutputSource", 3}, {"upsBatteryStatus", 2}, {"upsSecondsOnBattery", 0}, {"upsEstimatedMinutesRemaining", 34}, {"upsEstimatedChargeRemaining", 100}, {"sysUpTime", int64(360000 + 6000*minute)}} {
			if mode == "changing" && field.name == "upsEstimatedChargeRemaining" {
				field.n -= int64(minute)
			}
			rows.Groups = append(rows.Groups, &pb.Group{MibObject: field.name, Sequence: seq, Complete: true, ObservedAt: timestamppb.New(at), Cells: []*pb.Cell{{Column: field.name, Value: &pb.Cell_Number{Number: field.n}}}})
		}
		for batch := 0; batch < 1000; batch += 100 {
			err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
				counts := func() (int64, int64, error) {
					var a, v int64
					err := tx.QueryRow(ctx, `SELECT n_tup_upd+n_tup_ins FROM pg_stat_xact_user_tables WHERE relid='single_approvals'::regclass`).Scan(&a)
					if err != nil {
						return 0, 0, err
					}
					err = tx.QueryRow(ctx, `SELECT n_tup_upd+n_tup_ins FROM pg_stat_xact_user_tables WHERE relid='single_values'::regclass`).Scan(&v)
					return a, v, err
				}
				chunkCounts := func() (int64, int64, error) {
					var ins, del int64
					err := tx.QueryRow(ctx, "SELECT n_tup_ins,n_tup_del FROM pg_stat_xact_user_tables WHERE relid='snapshot_chunks'::regclass").Scan(&ins, &del)
					return ins, del, err
				}
				beforeI, beforeD, err := chunkCounts()
				if err != nil {
					return err
				}
				beforeA, beforeV, err := counts()
				if err != nil {
					return err
				}
				for _, target := range targets[batch : batch+100] {
					ok, err := single.Lock(ctx, tx, "acme", "hq", "east", target, seq)
					if err != nil {
						return fmt.Errorf("approval %s: %w", target.GetDeviceId(), err)
					}
					if !ok {
						return fmt.Errorf("missing approval %s", target.GetDeviceId())
					}
					h := &pb.SnapshotHeader{Target: &pb.Target{Target: &pb.Target_Single{Single: target}}, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at), Complete: true, SnmpEngine: &pb.SnmpEngine{Id: []byte("meter"), Boots: 1}}
					c := &pb.SnapshotChunk{Header: h, Rows: &pb.SnapshotChunk_Single{Single: rows}}
					if mode == "multipart" {
						h.SnapshotId = fmt.Sprintf("%s-%d", target.GetDeviceId(), seq)
						for idx, part := range [][]*pb.Group{rows.Groups[:3], rows.Groups[3:]} {
							chunk := &pb.SnapshotChunk{Header: h, ChunkIndex: uint32(idx), ChunkCount: 2, Rows: &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: seq, Groups: part}}}
							r, err := takeChunk(ctx, tx, &message{origin: origin{"acme", "hq", "east"}, configVersion: 1, received: at, snapshot: chunk}, caps{unfinished: 10})
							if err != nil {
								return err
							}
							if idx == 1 {
								if r == nil {
									return fmt.Errorf("missing assembled poll")
								}
								c = r.rows
							}
						}
					}
					if err := single.Accept(ctx, tx, "acme", "east", c, at, at); err != nil {
						return err
					}
				}
				if minute > 0 {
					a, v, err := counts()
					if err != nil {
						return err
					}
					ins, del, err := chunkCounts()
					if err != nil {
						return err
					}
					inserts += ins - beforeI
					deletes += del - beforeD
					if mode == "hourRules" {
						var count int64
						if err := tx.QueryRow(ctx, "SELECT n_tup_ins+n_tup_upd+n_tup_del FROM pg_stat_xact_user_tables WHERE relid='single_alerts'::regclass").Scan(&count); err != nil {
							return err
						}
						writes += count
					}
					approvals += a - beforeA
					values += v - beforeV
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if mode == "hourRules" {
			if err := i.indexReadings(ctx, "acme", at); err != nil {
				t.Fatal(err)
			}
			if minute%2 == 0 {
				clock = at
				if err := runner.Check(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if mode == "hourRules" {
		if err := w.pool.QueryRow(ctx, "SELECT count(*) FROM outbox").Scan(&after); err != nil {
			t.Fatal(err)
		}
		t.Logf("steady outbox=%d elapsed including warmup=%s", after-before, time.Since(started))
		if after != before || writes != 0 {
			t.Fatalf("steady outbox=%d alert state writes=%d", after-before, writes)
		}
		w.want(t, "rules present", "SELECT count(*) FROM single_alerts", "10000")
	}
	var wal int64
	if err := w.pool.QueryRow(ctx, "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::pg_lsn)::bigint", mark).Scan(&wal); err != nil {
		t.Fatal(err)
	}
	if mode == "rules" {
		w.want(t, "pending", "SELECT count(*) FROM single_alerts WHERE states->'[]'->>'Pending'='true'", "50000")
		t.Logf("elapsed including warmup %s", time.Since(started))
	}
	polls := int64(minutes) * 1000
	t.Logf("%d polls: approvals=%d values=%d inserts=%d deletes=%d WAL=%d bytes", polls, approvals, values, inserts, deletes, wal)
	w.want(t, "approvals", fmt.Sprintf("SELECT count(*) FROM single_approvals WHERE high_sequence=%d", minutes+1), "1000")
	w.want(t, "values", "SELECT count(*) FROM single_values", "1000")
	var wantValues, wantChunks int64
	if mode == "changing" {
		wantValues = polls
	}
	if mode == "multipart" {
		wantChunks = 2 * polls
	}
	if approvals != polls || values != wantValues || inserts != wantChunks || deletes != wantChunks {
		t.Fatal("unexpected poll writes")
	}
}
