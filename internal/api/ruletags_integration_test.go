//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// What Panoptes knows about a device's services gives it tags. People can search for those, and see
// whose they are, but saving a device never makes them the user's: that would keep it forever.
func TestIntegrationRuleTags(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.7", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag, created_at) VALUES ('acme', 'dev', 'approved', $1)`, noon)
	service, err := proto.Marshal(&enrichv1.Service{Protocol: "redis", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "cache.example", SelfSigned: true}}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen, cert_not_after, cert_warned_for)
		SELECT org_id, address_space_id, ip, 'tcp', 6379, generation, device_id, $1, 'w1', $2, $2, $2, $3, $3 FROM bindings WHERE device_id = 'dev'`, service, noon, noon.Add(240*time.Hour))
	made := []string{indexer.TagCertExpiring, indexer.TagDatabase, indexer.TagSelfSigned}

	b := f.as("acme-member")
	d := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"}).GetDevice()
	if !slices.Equal(d.GetRuleTags(), made) || !slices.Equal(d.GetEdits().GetTags(), []string{"approved"}) {
		t.Errorf("its tags are %q, and Panoptes' are %q", d.GetEdits().GetTags(), d.GetRuleTags())
	}
	// The way that the web UI adds one.
	d = call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "dev", Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: append(d.GetEdits().GetTags(), "cache")}}).GetDevice()
	if !slices.Equal(d.GetRuleTags(), made) {
		t.Errorf("after an edit, Panoptes' tags are %q", d.GetRuleTags())
	}
	rows, _ := f.pool.Query(t.Context(), `SELECT tag FROM device_tags ORDER BY tag`)
	if stored, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(stored, []string{"approved", "cache"}) {
		t.Errorf("the user's tags are %q, %v", stored, err)
	}

	devices, err := indexer.NewPostgres(f.pool).Devices(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "dev"}})
	if err != nil {
		t.Fatal(err)
	}
	x.store(append(devices, searchable("acme", "other", 0, func(d *indexer.Device) { d.Tags = []string{"database"} }))...)
	for query, want := range map[string]string{"tag:self-signed": "dev", "tag:cert-expiring": "dev", "tag:cert-expired": "", "tag:database": "dev other", "tag:database -tag:approved": "other"} {
		resp, ids := b.find(&apiv1.SearchRequest{Query: query + ""})
		all := strings.Fields(ids)
		if slices.Sort(all); strings.Join(all, " ") != want {
			t.Errorf("%s finds %q, want %q", query, ids, want)
		}
		for _, h := range resp.GetHits() {
			if h.GetDeviceId() == "dev" && (!slices.Equal(h.GetRuleTags(), made) || !slices.Equal(h.GetTags(), []string{"approved", "cache"})) ||
				h.GetDeviceId() == "other" && (h.GetRuleTags() != nil || !slices.Equal(h.GetTags(), []string{"database"})) {
				t.Errorf("%s: the tags are %q, and Panoptes' are %q", h.GetDeviceId(), h.GetTags(), h.GetRuleTags())
			}
		}
	}
	if got := b.file("tag:self-signed", "csv", "device"); !strings.Contains(got, `"approved, cache"`) || !strings.Contains(got, `"cert-expiring, database, self-signed"`) {
		t.Errorf("the file has %s", got)
	}
}
