//go:build integration

package api

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	resultsdb "github.com/melonsmasher/panoptes/internal/results"
)

// Each round starts with a real job for the wired address. Race its result
// and changes to consent against a merge and either a split or an undo.
// Delete a separate device in the same organization while its default changes.
func TestIntegrationPictureContention(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO workers (org_id, worker_id, name, places, checked_at) VALUES ('acme', 'w-lan', 'One', 10, 'infinity')`)
	f.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w-lan', 'lan')`)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w-lan', 'U' || repeat('A', 55))`)
	f.exec(`INSERT INTO owned_networks(org_id,cidr) VALUES ('acme','10.0.0.0/24') ON CONFLICT DO NOTHING`)
	f.exec(`INSERT INTO deletion_settings(org_id,by_hand,set_at) VALUES('acme',true,now())`)
	cable, radio := f.laptop("acme")
	same := f.as("acme-member").same()
	admin := f.as("acme-admin")
	scans := admin.scans()
	devices := admin.devices()
	r, err := resultsdb.New(f.pool, nil, resultsdb.Config{Now: f.clock.now, Screens: true, Cameras: true}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var split, undo, deleted int
	for until := time.Now().Add(time.Minute); time.Now().Before(until); {
		f.clock.advance(50 * time.Millisecond)
		now := f.clock.now()
		f.exec(`UPDATE enrichment_schedule SET due_at='infinity' WHERE org_id='acme'`)
		f.exec(`INSERT INTO enrichment_schedule(org_id,device_id,address_space_id,due_at,reason,asked_at) VALUES ('acme',$1,'lan',$2,'requested',$2)
			ON CONFLICT(org_id,device_id,address_space_id) DO UPDATE SET due_at=$2,asked_at=$2,reason='requested'`, cable, now)
		if err := r.IssueForTest(ctx); err != nil {
			t.Fatal(err)
		}
		var b []byte
		if err := f.pool.QueryRow(ctx, `SELECT job FROM enrichment_jobs WHERE org_id='acme' AND device_id=$1 AND finished_at IS NULL ORDER BY issued_at DESC LIMIT 1`, cable).Scan(&b); err != nil {
			t.Fatal(err)
		}
		j := &enrichv1.Job{}
		if err := proto.Unmarshal(b, j); err != nil {
			t.Fatal(err)
		}
		target := j.GetTargets()[0]
		at := timestamppb.New(now)
		result := &contract.Result{Worker: contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: "w-lan"}, SentAt: now,
			Result: &enrichv1.Result{JobId: j.GetJobId(), DeviceId: cable, RunId: db.NewID(), Outcome: enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE,
				Targets: []*enrichv1.TargetResult{{Ip: target.GetIp(), Generation: target.GetGeneration(), StartedAt: at, FinishedAt: at, Responded: true,
					Tcp: &enrichv1.Attempts{Attempted: contract.Ports(5900).Ranges()}, Services: []*enrichv1.Service{{Port: 5900, Protocol: "vnc", Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: at}}}}}}
		var batch errgroup.Group
		race := func(work func() error) {
			batch.Go(func() error { time.Sleep(rand.N(12 * time.Millisecond)); return work() })
		}
		race(func() error {
			m, err := same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio}))
			if err != nil {
				return err
			}
			if rand.IntN(2) == 0 {
				undo++
				_, err = same.UndoDecision(ctx, connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: m.Msg.GetDecisionId()}))
			} else {
				split++
				_, err = same.SplitDevice(ctx, connect.NewRequest(&apiv1.SplitDeviceRequest{DeviceId: m.Msg.GetDeviceId(), Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}}}))
			}
			return err
		})
		race(func() error { return r.ApplyForTest(ctx, result) })
		race(func() error {
			_, err := scans.UpdatePictureSettings(ctx, connect.NewRequest(&apiv1.UpdatePictureSettingsRequest{CamerasAllowed: rand.IntN(2) == 0}))
			return err
		})
		race(func() error {
			_, err := scans.AllowVncPictures(ctx, connect.NewRequest(&apiv1.AllowVncPicturesRequest{DeviceId: cable, Allowed: rand.IntN(2) == 0}))
			return err
		})
		race(func() error {
			_, err := scans.AllowCameraPictures(ctx, connect.NewRequest(&apiv1.AllowCameraPicturesRequest{DeviceId: cable, Allowed: rand.IntN(2) == 0}))
			return err
		})
		if rand.IntN(3) == 0 {
			deleted++
			id := fmt.Sprintf("retired-%d", deleted)
			f.device("acme", id, "active")
			req := confirmedDeletion(t, devices, id)
			race(func() error {
				_, err := devices.DeleteDevice(ctx, connect.NewRequest(req))
				return err
			})
		}
		if err := batch.Wait(); err != nil {
			t.Fatalf("round %d: %v", undo+split, err)
		}
		radio = f.having("acme", wireless)
		// Keep the sustained rate below the API limit without spacing out competing writes.
		time.Sleep(120 * time.Millisecond)
	}
	t.Logf("%d merges and results, %d splits, %d undos, %d deletions", split+undo, split, undo, deleted)
	if min(split, undo, deleted) == 0 {
		t.Fatal("didn't exercise every operation")
	}
}
