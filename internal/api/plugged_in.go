package api

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// pluggedIn fills in what's plugged into each port itself, and how many are behind that. A switch's own page and the list of all ports
// say it alike, so it's decided here. The ports, by switch and name, have their neighbors and how many devices there are on them. It asks
// once for all of them, whether that one is among those devices.
func (s *Server) pluggedIn(ctx context.Context, q db.Querier, orgID string, ports map[string]map[string]*apiv1.GetSwitchResponse_Port) error {
	var polled, on, ids, macs []string
	var asked []*apiv1.GetSwitchResponse_PluggedIn
	for id, all := range ports {
		for _, p := range all {
			it, mac := announcedOn(p)
			p.PluggedIn = it
			if it == nil || p.GetRole() == apiv1.GetSwitchResponse_ROLE_UPLINK || p.GetAttachedCount() == 0 {
				continue
			}
			it.Behind = p.GetAttachedCount()
			polled, on, ids, macs, asked = append(polled, id), append(on, cmp.Or(p.GetLag(), p.GetName())), append(ids, it.GetDevice().GetId()), append(macs, mac), append(asked, it)
		}
	}
	if len(asked) == 0 {
		return nil
	}
	rows, _ := q.Query(ctx, `
		SELECT u.n FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) WITH ORDINALITY u (polled, port, device_id, mac, n)
		JOIN infrastructure_devices w ON w.org_id = $1 AND w.infrastructure_device_id = u.polled
		WHERE EXISTS (SELECT 1 FROM (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = u.device_id AND m.address_space_id IN ('', w.address_space_id) UNION ALL SELECT nullif(u.mac, '')::macaddr) own
			JOIN locations l ON l.org_id = $1 AND l.mac = own.mac AND l.infrastructure_device_id = u.polled AND l.port = u.port AND l.current)`, orgID, polled, on, ids, macs)
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&n}, func() error {
		asked[n-1].Behind--
		return nil
	}); err != nil {
		return fmt.Errorf("reading whether what's plugged in is on its port: %w", err)
	}
	return nil
}

// announcedOn is what announces itself on a port, and the MAC address that it does that with. It's nil if nobody can tell: with two of
// them on a cable, there's something in between. An uplink has one that it leads to anyway.
func announcedOn(p *apiv1.GetSwitchResponse_Port) (it *apiv1.GetSwitchResponse_PluggedIn, mac string) {
	all := p.GetNeighbors()
	if p.GetRole() != apiv1.GetSwitchResponse_ROLE_UPLINK && slices.ContainsFunc(all, func(n *apiv1.Neighbor) bool { return !sameNeighbor(all[0], n) }) {
		return nil, ""
	}
	for _, n := range all {
		if d := n.GetDevice().GetDevice(); d != nil {
			return &apiv1.GetSwitchResponse_PluggedIn{Device: d, Read: true}, n.GetMac()
		}
	}
	if d := p.GetLeadsTo(); d != nil {
		return &apiv1.GetSwitchResponse_PluggedIn{Device: d, Read: true}, ""
	}
	for _, n := range all {
		if d := n.GetKnown(); d != nil {
			return &apiv1.GetSwitchResponse_PluggedIn{Device: &apiv1.Named{Id: d.GetId(), Name: cmp.Or(d.GetName(), n.GetName(), n.GetMac())}}, n.GetMac()
		}
	}
	for _, n := range all {
		if n.GetName() != "" && slices.ContainsFunc(n.GetCapabilities(), func(c string) bool {
			return slices.Contains([]string{"bridge", "router", "telephone", "wlan_access_point"}, c)
		}) {
			return &apiv1.GetSwitchResponse_PluggedIn{Device: &apiv1.Named{Name: n.GetName()}}, n.GetMac()
		}
	}
	return nil, ""
}

// sameNeighbor says whether two announcements are one device's. Over LLDP and over CDP, it doesn't say quite the same.
func sameNeighbor(a, b *apiv1.Neighbor) bool {
	id := func(n *apiv1.Neighbor) string { return cmp.Or(n.GetDevice().GetDevice().GetId(), n.GetKnown().GetId()) }
	name := func(n *apiv1.Neighbor) string {
		short, _, _ := strings.Cut(strings.ToLower(n.GetName()), ".")
		return short
	}
	switch {
	case id(a) != "" && id(b) != "":
		return id(a) == id(b)
	case a.GetMac() != "" && b.GetMac() != "":
		return a.GetMac() == b.GetMac()
	}
	return name(a) == name(b)
}
