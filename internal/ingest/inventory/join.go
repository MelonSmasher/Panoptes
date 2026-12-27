package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// said is what people have said about a device, as package api keeps it with a merge. It goes by the same views, because what was
// said about a part of a device counts for all of it.
const said = `SELECT jsonb_build_object('name', coalesce((SELECT n.name FROM device_names n WHERE n.org_id = $1 AND n.device_id = d.device_id AND n.source = 'user' LIMIT 1), ''),
		'tags', ARRAY(SELECT t.tag FROM device_tags t WHERE t.org_id = $1 AND t.device_id = d.device_id ORDER BY t.tag), 'notes', d.notes, 'known', d.known,
		'type', coalesce((SELECT c.type FROM device_types_now c WHERE c.org_id = $1 AND c.device_id = d.device_id AND c.chosen), ''),
		'facts', coalesce((SELECT jsonb_object_agg(f.fact, f.value) FROM device_fact_choices_now f WHERE f.org_id = $1 AND f.device_id = d.device_id), '{}'))
	FROM devices d WHERE d.org_id = $1 AND d.device_id = $2`

// Because is what a device and the gear that it has turned out to be have in common, as it's stored.
type Because struct {
	// MAC is the one that the device was known by, and HeardBy the polled device that hears it under the gear's name. Both are empty
	// for a device that was nothing but an address. HostKey is only there for that one.
	MAC     string `json:"mac,omitempty"`
	HeardBy string `json:"heard_by,omitempty"`
	HostKey string `json:"host_key,omitempty"`
	// Named says that the gear has the addresses in the names of its interfaces, and that nothing spoke against it. There's no engine then,
	// and a host key only if a worker has found the same one.
	Named  bool   `json:"named,omitempty"`
	Engine string `json:"engine"`
	// At is where that answered.
	At []At `json:"at"`
}

// At is an address in an address space.
type At struct {
	Space string     `json:"space"`
	IP    netip.Addr `json:"ip"`
	// Left is when something else turned out to be there. Unset: it's still the gear.
	Left *time.Time `json:"left,omitempty"`
	// Same says that it left only because the gear has lost the MAC that's in the engine's ID. What answers there is what it was before.
	Same bool `json:"same,omitempty"`
}

// Is reports whether two are the same address.
func (a At) Is(o At) bool { return a.Space == o.Space && a.IP == o.IP }

// Join makes a device a part of gear that's polled, because it has turned out to be that. because says what the two have in
// common. It's written down like a merge that a person has decided, with all that it takes to undo it, but without a person.
func (t *Tx) Join(ctx context.Context, engine *identity.Engine, stays, goes identity.DeviceID, because Because, now time.Time) error {
	st, err := engine.LoadDevices(ctx, t, t.org, stays, goes)
	if err != nil {
		return fmt.Errorf("inventory: loading what is a polled device: %w", err)
	}
	list, err := t.Devices(ctx, t.org, nil, []identity.DeviceID{stays, goes})
	if err != nil {
		return err
	}
	at := func(id identity.DeviceID) int {
		return slices.IndexFunc(list, func(d identity.Device) bool { return d.ID == id })
	}
	if at(stays) < 0 || at(goes) < 0 {
		return ErrConflict
	}
	gear, other := &list[at(stays)], &list[at(goes)]
	past := gear.Past(other)
	record, err := t.Record(ctx, stays, goes)
	if err != nil {
		return err
	}
	var had identity.SplitOff
	for _, m := range other.MACs {
		had.MACs = append(had.MACs, identity.OwnedMAC{MAC: m.MAC, Space: m.Space})
	}
	for _, b := range record.Held {
		if b.MAC.IsZero() && b.Device == goes && !slices.Contains(had.Addrs, b.Addr) {
			had.Addrs = append(had.Addrs, b.Addr)
		}
	}
	people := func(id identity.DeviceID) (v json.RawMessage, err error) {
		if err = t.QueryRow(ctx, said, t.org, id).Scan(&v); err != nil {
			err = fmt.Errorf("inventory: reading what people said about a device: %w", err)
		}
		return v, err
	}
	was, err := people(stays)
	if err != nil {
		return err
	}
	theirs, err := people(goes)
	if err != nil {
		return err
	}
	name := other.PrimaryName().Name
	ch, err := engine.Join(st, goes, stays, now)
	if err != nil {
		return fmt.Errorf("inventory: making a device a part of a polled one: %w", err)
	}
	if because.Named { // there can be a hundred at once, and nothing has happened in the network
		for i := range ch.Events {
			ch.Events[i].Baseline = true
		}
	}
	if err := t.Write(ctx, ch); err != nil {
		return err
	}
	is, err := people(stays)
	if err != nil {
		return err
	}
	if _, err := t.Exec(ctx, `INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, other_name, had, past, said, decided_at, record, because)
		VALUES ($1, $2, 'merge', $3, $4, $5, $6, $7, $8, $9, $10, $11)`, t.org, db.NewID(), stays, goes, name, had, past,
		map[string]json.RawMessage{"device": was, "other": theirs, "merged": is}, now, record, because); err != nil {
		return fmt.Errorf("inventory: writing down why two devices are one: %w", err)
	}
	return nil
}
