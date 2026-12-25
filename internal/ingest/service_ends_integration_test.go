//go:build integration

package ingest

import (
	"io/fs"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// ptr says that a type of service has the instance that srv, txt and host are about, and no more.
func ptr() *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{Name: "_ipp._tcp.local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR, Section: answer, TtlSeconds: 4500,
		Data: &envelopev1.MdnsRecord_Ptr{Ptr: instance}}
}

// An eye notices that an mDNS service has gone without a goodbye because nobody answers for it any more. But
// what it asks for, it only remembers until it's started again. So a service that went meanwhile ends when
// nobody has announced it for a day.
func TestIntegrationServicesThatWentWhileTheirEyeWasRestarted(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	w.start = w.start.Add(-120 * time.Hour)
	i := w.ingest(t, Config{})
	const hour = 60.0
	// The eye listens to the router all the time.
	listens := func(from, to float64) {
		t.Helper()
		var list []*envelopev1.Envelope
		for minute := from; minute <= to; minute += 10 {
			list = append(list, w.arp(w.at(minute), macR, "192.0.2.1"))
		}
		w.deliver(t, i, list...)
	}
	left := func(minute float64, want ...string) {
		t.Helper()
		if err := i.expireServices(t.Context(), "acme", w.at(minute)); err != nil {
			t.Fatal(err)
		}
		w.want(t, "the services after "+w.at(minute).Sub(w.start).String(), `SELECT m.mac AS a, port AS b FROM passive_services JOIN device_macs m USING (device_id) ORDER BY 1`, want...)
	}
	other := func(r *envelopev1.MdnsRecord) *envelopev1.MdnsRecord { // the same of another host
		r = proto.CloneOf(r)
		r.Name = "second " + r.GetName()
		if r.GetSrv() != nil {
			r.GetSrv().Target = "second printer-1.local."
		}
		return r
	}
	listens(0, 20)
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macB, "192.0.2.11"))
	w.deliver(t, i, w.mdns(w.at(1), macA, "192.0.2.10", ptr(), srv(631, 120), txt("Example"), host("192.0.2.10")),
		w.mdns(w.at(2), macB, "192.0.2.11", other(srv(632, 120)), other(host("192.0.2.11"))))
	left(20, macA+" 631", macB+" 632")

	// The first one answers for long, though all it says is that it's there. That's not for somebody else to say.
	listens(30, 23*hour)
	for h := 1.0; h <= 23; h++ {
		w.deliver(t, i, w.mdns(w.at(h*hour), macA, "192.0.2.10", ptr()), w.mdns(w.at(h*hour), macR, "192.0.2.1", ptr()))
	}
	left(23*hour, macA+" 631", macB+" 632")
	listens(23*hour, 24*hour)
	left(24*hour, macA+" 631", macB+" 632")
	listens(24*hour, 24*hour+10)
	left(24*hour+10, macA+" 631")
	w.want(t, "how it ended", ended, "mdns 632 expired")

	// Then it's silent, but so is the eye, and that says nothing about the service. When the eye is back, the
	// service gets its time again.
	listens(24*hour+20, 46*hour)
	left(72*hour, macA+" 631")
	listens(72*hour, 96*hour)
	left(96*hour, macA+" 631")
	listens(96*hour, 96*hour+10)
	left(96*hour + 20)
	w.want(t, "how they ended", ended, "mdns 632 expired", "mdns 631 expired")
	w.deliver(t, i, w.arp(w.at(97*hour), macA, "192.0.2.10"), w.mdns(w.at(97*hour), macA, "192.0.2.10", ptr(), srv(631, 120), txt("Example"), host("192.0.2.10")))
	left(97*hour, macA+" 631") // and it's back
}

// The services that were there before they had an end get one.
func TestIntegrationServicesFromBeforeTheyEnded(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	w.deliver(t, i, w.mdns(w.at(1), macA, "192.0.2.10", srv(631, 120), txt("Example"), host("192.0.2.10")))
	w.exec(t, `UPDATE passive_services SET expires_at = NULL`)
	files, err := fs.Glob(db.Migrations(), "*_ingest_services_end.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration is %v, %v", files, err)
	}
	raw, err := fs.ReadFile(db.Migrations(), files[0])
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := strings.Cut(string(raw), "-- +goose Down")
	if _, err := d.Owner(t).Exec(t.Context(), up); err != nil {
		t.Fatal(err)
	}
	w.want(t, "how long that lasts", `SELECT port AS a, extract(epoch FROM expires_at - last_seen)::int / 3600 AS b FROM passive_services`, "631 24")
}
