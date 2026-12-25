//go:build integration

package ingest

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// merges makes one device of the two that have these MAC addresses, and returns what undoes that. The first one stays.
func (w *world) merges(t *testing.T, i *Ingest, stays, goes string, now time.Time, legacy ...bool) (undo func(now time.Time)) {
	t.Helper()
	var ids [2]identity.DeviceID
	for k, mac := range []string{stays, goes} {
		if err := w.pool.QueryRow(t.Context(), `SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, mac).Scan((*string)(&ids[k])); err != nil {
			t.Fatal(err)
		}
	}
	return w.mergesDevices(t, i, "merge", ids[0], ids[1], now, legacy...)
}

// mergesDevices is the same for their IDs, as the API does it. The decision needs an ID of its own.
func (w *world) mergesDevices(t *testing.T, i *Ingest, decision string, into, from identity.DeviceID, now time.Time, legacy ...bool) (undo func(now time.Time)) {
	t.Helper()
	update := func(f func(ctx context.Context, tx *inventory.Tx) error) {
		t.Helper()
		if err := i.store.Update(t.Context(), "acme", f); err != nil {
			t.Fatal(err)
		}
	}
	var rec *inventory.Record
	var past identity.Past
	var had identity.SplitOff
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'sam', 'sam', 'admin', '$argon2id$x') ON CONFLICT DO NOTHING`)
	update(func(ctx context.Context, tx *inventory.Tx) error {
		st, err := i.engine.LoadDevices(ctx, tx, "acme", into, from)
		if err != nil {
			return err
		}
		list, err := tx.Devices(ctx, "acme", nil, []identity.DeviceID{into, from})
		if err != nil {
			return err
		}
		if list[0].ID != into {
			list[0], list[1] = list[1], list[0]
		}
		past, had = list[0].Past(&list[1]), identity.SplitOff{}
		for _, m := range list[1].MACs {
			had.MACs = append(had.MACs, identity.OwnedMAC{MAC: m.MAC, Space: m.Space})
		}
		if rec, err = tx.Record(ctx, into, from); err != nil {
			return err
		}
		for _, b := range rec.Held {
			if b.Device == from && b.MAC.IsZero() && !slices.Contains(had.Addrs, b.Addr) {
				had.Addrs = append(had.Addrs, b.Addr)
			}
		}
		ch, err := i.engine.Merge(st, from, into, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, past, said, decided_by, decided_at, record)
			VALUES ('acme', $5, 'merge', $1, $2, '{}', '{}', '{}', 'sam', $3, $4)`, into, from, now, rec, decision); err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	})
	return func(at time.Time) {
		t.Helper()
		update(func(ctx context.Context, tx *inventory.Tx) error {
			was := past
			if len(legacy) > 0 && legacy[0] {
				raw, err := json.Marshal(past)
				if err != nil {
					return err
				}
				var fields map[string]json.RawMessage
				if err = json.Unmarshal(raw, &fields); err != nil {
					return err
				}
				delete(fields, "WasVisitor")
				delete(fields, "OtherVisitor")
				raw, err = json.Marshal(fields)
				if err != nil {
					return err
				}
				was = identity.Past{}
				if err = json.Unmarshal(raw, &was); err != nil {
					return err
				}
			}
			was.Record = rec.Engine()
			st, err := i.engine.LoadUnmerge(ctx, tx, "acme", into, from, was.Record, now)
			if err != nil {
				return err
			}
			ch, err := i.engine.Unmerge(st, from, had, was, at)
			if err != nil {
				return err
			}
			tx.Undoing(rec, now, at)
			if err := tx.Write(ctx, ch); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE device_decisions SET undone_at = $1, undone_by = 'sam', record = NULL WHERE decision_id = $2`, at, decision)
			return err
		})
	}
}

// UPnP's goodbyes don't say where the service was. If the other one's announcement has taken its place while the two were
// one, only the record of the merge knows. And who says goodbye doesn't speak for the other one.
func TestIntegrationGoodbyeOfOneOfTwoThatWereMerged(t *testing.T) {
	t.Parallel()
	const addrA, addrB = "192.0.2.10", "192.0.2.50"
	usn := "uuid:00000000-0000-0000-0000-000000000001::upnp:rootdevice"
	const alive, bye = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE
	for name, tt := range map[string]struct {
		both bool   // whether the one that stays had announced the same before
		from string // who says goodbye
		want []string
	}{
		"the one that goes":                              {false, macB, []string{addrA}},
		"the one that goes, and both had it":             {true, macB, []string{addrA}},
		"the one that stays, and both had it":            {true, macA, []string{addrB}},
		"the one that stays, after it had just begun it": {false, macA, []string{addrB}},
		"somebody else":                                  {false, macC, []string{addrA, addrB}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			i := w.ingest(t, Config{})
			upnp := func(at time.Time, mac, ip string, sub envelopev1.SsdpNotifySubtype) *envelopev1.Envelope {
				return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP, mac, ip, func(p *envelopev1.PassiveEvent) {
					e := &envelopev1.SsdpEvent{Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY, NotifySubtype: sub.Enum(), Usn: &usn, NotificationType: proto.String("upnp:rootdevice")}
					if sub == alive {
						e.Location, e.MaxAgeSeconds = proto.String("http://"+ip+":80/desc.xml"), proto.Uint32(1800)
					}
					p.Event = &envelopev1.PassiveEvent_Ssdp{Ssdp: e}
				})
			}
			sweep := func(at float64) {
				w.deliver(t, i, w.sweep(w.at(at), macA+" "+addrA, macB+" "+addrB, macC+" 192.0.2.12"))
			}
			sweep(0)
			if tt.both {
				w.deliver(t, i, upnp(w.at(1), macA, addrA, alive))
			}
			w.deliver(t, i, upnp(w.at(2), macB, addrB, alive))
			undo := w.merges(t, i, macA, macB, w.at(3))
			sweep(4)
			w.deliver(t, i, upnp(w.at(5), macA, addrA, alive))
			const where = `SELECT host(ip) AS a FROM passive_services WHERE protocol = 'upnp' ORDER BY ip`
			w.want(t, "where it is while they're one", where, addrA)
			w.deliver(t, i, upnp(w.at(6), tt.from, map[string]string{macA: addrA, macB: addrB, macC: "192.0.2.12"}[tt.from], bye))
			if tt.from == macB {
				w.want(t, "where it is after that", where, addrA)
			}
			sweep(7)
			undo(w.at(8))
			w.want(t, "where it is once they're two", where, tt.want...)
		})
	}
}

// It can have another address by the time that it says goodbye.
func TestIntegrationGoodbyeFromAnotherAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	says := func(at float64, mac, ip string, ttl uint32) {
		w.deliver(t, i, w.mdns(w.at(at), mac, ip, srv(631, ttl), txt("Laser"), host(ip)))
	}
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.50"))
	says(1, macB, "192.0.2.50", 4500)
	undo := w.merges(t, i, macA, macB, w.at(3))
	w.deliver(t, i, w.sweep(w.at(4), macA+" 192.0.2.10", macB+" 192.0.2.51"))
	says(5, macA, "192.0.2.10", 4500)
	w.want(t, "where it is while they're one", `SELECT host(ip) AS a FROM passive_services`, "192.0.2.10")
	says(6, macB, "192.0.2.51", 0)
	undo(w.at(8))
	w.want(t, "what comes back", `SELECT count(*) AS a FROM passive_services WHERE ip IN ('192.0.2.50', '192.0.2.51')`, "0")
}

// An eye that was away can have kept an announcement from expiring for weeks. If it ends while the two are one, that's in the
// history of the one that stays, and it's still the other one's.
func TestIntegrationWhatWasLastSeenLongBeforeAMerge(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	sweep := func(at float64) { w.deliver(t, i, w.sweep(w.at(at), macA+" 192.0.2.10", macB+" 192.0.2.50")) }
	sweep(0)
	w.deliver(t, i, w.mdns(w.at(1), macB, "192.0.2.50", srv(631, 4500), txt("Laser"), host("192.0.2.50")))
	w.exec(t, `UPDATE passive_services SET first_seen = first_seen - interval '30 days', last_seen = last_seen - interval '30 days'`)
	w.exec(t, `UPDATE bindings SET opened_at = opened_at - interval '40 days'`)
	undo := w.merges(t, i, macA, macB, w.at(3))
	if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return endServices(ctx, tx, `DELETE FROM passive_services WHERE org_id = 'acme' RETURNING `+endedColumns("")+`, $1::timestamptz, 'unwatched'`, w.at(5))
	}); err != nil {
		t.Fatal(err)
	}
	const whose = `SELECT m.mac AS a FROM passive_service_history h JOIN device_macs m USING (org_id, device_id) ORDER BY 1`
	undo(w.at(10))
	w.want(t, "whose it was", whose, macB)
	w.want(t, "what comes back", `SELECT count(*) AS a FROM passive_services`, "0")
}
