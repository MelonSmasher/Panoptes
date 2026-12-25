package ingest

import (
	"path/filepath"
	"testing"

	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
)

// An eye that was cut off until its outbox was full may deliver all of it at once, whatever is in there.
// Small messages cost the most: far more than the room that they take in the outbox. So this goes by what
// a real one says about that.
func TestTheBurstTakesAFullOutbox(t *testing.T) {
	t.Parallel()
	costliest, most := "", 0.0
	for _, name := range exampleNames(t) {
		if name == "gap.json" {
			continue // there are only ever a few of those in an outbox
		}
		env := example(t, name)
		// IDs as long as real ones.
		producer := &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: db.NewID(), SiteId: proto.String(db.NewID()), ProducerId: db.NewID()}
		env.MessageId, env.Producer = db.NewID(), nil
		if i := env.GetPassive().GetInterface(); i.GetAddressSpaceId() != "" {
			i.AddressSpaceId = proto.String(db.NewID())
		}
		o, err := outbox.Open(filepath.Join(t.TempDir(), "outbox"), outbox.Options{Owner: "eye"})
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Add(env); err != nil {
			t.Fatal(err)
		}
		takes := o.Health().Bytes
		list, err := o.Next(1 << 20)
		if err != nil || len(list) != 1 || takes <= 0 {
			t.Fatalf("%s: the outbox has %d messages in %d bytes, and the error %v", name, len(list), takes, err)
		}
		data, err := list[0].Envelope(producer)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
		a := waiting{data: data, headerBytes: headerSize(nats.Header{nats.MsgIdHdr: {list[0].ID}})}
		if full := a.cost() / float64(takes) * outbox.DefaultMaxBytes; full > most {
			costliest, most = name, full
		}
	}
	t.Logf("a full outbox costs up to %.2f GiB, with nothing but %s in it", most/(1<<30), costliest)
	if costliest != "passive/netbios_query.json" {
		t.Errorf("%s costs the most for its size now, so TestIntegrationAFullOutboxIsntPaused has to use that", costliest)
	}
	if defaultAtOnce < most {
		t.Errorf("an eye may send %.2f GiB at once, and a full outbox costs up to %.2f GiB", float64(defaultAtOnce)/(1<<30), most/(1<<30))
	}
}
