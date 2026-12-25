//go:build integration

package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// What an eye finds where nobody has named a management network, or in one that names another eye, is dropped without a
// word to anybody: the network can have been taken away a moment ago. TestOpenRefuses has the same for a method that
// this program has never heard of.
func TestIntegrationWhatNobodyWantsIsDropped(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	before := w.query(t, `SELECT count(*) AS a FROM outbox`)
	of := func(id string, method envelopev1.Method) *envelopev1.Envelope {
		target := &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
			RangeId: id, AddressSpaceId: "lan", Prefix: &envelopev1.IpPrefix{NetworkIp: addr("192.0.2.0"), Length: 24},
		}}}
		return w.run("east", w.at(1), method, target, func(c *envelopev1.SnapshotChunk) {
			c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{Rows: []*envelopev1.EngineDiscoveryRow{{
				Ip: addr("192.0.2.10"), Engine: &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04made up")}, AnsweredAt: timestamppb.New(w.at(1)),
			}}}}
		})
	}
	for _, id := range []string{"gear", "office"} { // one that no range is called, and one that is
		if got := w.deliver(t, i, of(id, envelopev1.Method_METHOD_ENGINE_DISCOVERY))[0].refused; reasonOf(got) != ReasonUnassigned {
			t.Errorf("%s: %v, want %s", id, got, ReasonUnassigned)
		}
	}
	w.want(t, "none of it is stored", `SELECT count(*) AS a FROM collection_runs`, "0")
	w.want(t, "none of it is a gap", `SELECT count(*) AS a FROM collection_gaps`, "0")
	w.want(t, "nobody was found", `SELECT count(*) AS a FROM bindings`, "0")
	w.want(t, "nobody is told", `SELECT count(*) AS a FROM outbox`, before...)
}

// A run counts only if the config the eye had when it collected it, by the version it states, allowed
// that method on that target. A run the eye was never told to do is refused, with a gap of its own.
func TestIntegrationARunMustFitItsConfigVersion(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	// Version 1 of east's config let it ARP-sweep the office, and nothing else.
	scope := &enrollv1.EyeConfig{Ranges: []*enrollv1.Range{{
		RangeId: "office", AddressSpaceId: "lan",
		Prefix:    &envelopev1.IpPrefix{NetworkIp: addr("192.0.2.0"), Length: 24},
		Reach:     &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: "vlan30"}},
		Schedules: []*enrollv1.Schedule{{Method: envelopev1.Method_METHOD_ARP_SWEEP}},
	}}}
	raw, err := proto.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO eye_config_scopes (org_id, eye_id, version, scope) VALUES ('acme', 'east', 1, $1)`, raw)

	// The office sweep it was told to do is kept (every run carries config version 1 by default).
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.want(t, "the allowed run is stored", `SELECT count(*) AS a FROM collection_runs WHERE method = 'arp_sweep' AND target = 'office'`, "1")

	// An IP sweep of the annex, which that config didn't allow, is refused with a wrong_config gap.
	w.deliver(t, i, w.answers(w.at(1), "198.51.100.5"))
	w.want(t, "a run it wasn't told to do isn't stored", `SELECT count(*) AS a FROM collection_runs WHERE method = 'ip_sweep'`, "0")
	w.want(t, "and it leaves a wrong_config gap", `SELECT count(*) AS a FROM collection_gaps WHERE reason = 'wrong_config'`, "1")
	w.want(t, "its evidence isn't applied", `SELECT count(*) AS a FROM bindings WHERE ip = '198.51.100.5'`, "0")

	// A run from a version with no scope kept falls back to today's assignment, so an upgrade or a
	// deleted scope loses nothing.
	old := w.answers(w.at(2), "198.51.100.6")
	old.ConfigVersion = nil // the eye didn't say which config this was under
	w.deliver(t, i, old)
	w.want(t, "a run without a kept scope is still stored", `SELECT count(*) AS a FROM collection_runs WHERE method = 'ip_sweep'`, "1")
}
