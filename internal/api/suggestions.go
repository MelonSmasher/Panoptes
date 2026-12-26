package api

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// suggestFor is how long a device is suggested after it was heard for the last time.
	suggestFor = 7 * 24 * time.Hour
	// maxSuggestions is more than anyone goes through.
	maxSuggestions = 1000
)

// worthReading are the capabilities of devices that know something about others.
var worthReading = []string{"bridge", "router", "wlan_access_point"}

// neighbor is a device that announced itself to a polled switch or to an eye.
type neighbor struct {
	by *apiv1.InfrastructureSuggestion_Sighting
	// Where whoever heard it is, and the eye that would read it.
	site, space, eye string
	// unclear is whether that knows several address spaces, and space is only the usual one. See vantage.
	unclear        bool
	id, name, says string
	mac            net.HardwareAddr
	capabilities   []string
	addresses      []netip.Addr
	lastSeen       time.Time
	polled         bool // it's known to be one that's read
}

type spaceAddress struct {
	space string
	ip    netip.Addr
}

// calledAt is a name and an address of a device, for when it isn't known which address space that's in.
type calledAt struct {
	name string
	ip   netip.Addr
}

// calledIn is what's compared of a name: some protocols add the domain to it, or a serial number.
func calledIn(name string, ip netip.Addr) calledAt {
	name = strings.ToLower(strings.TrimSpace(name))
	if end := strings.IndexAny(name, ".("); end > 0 {
		if _, err := netip.ParseAddr(name); err != nil {
			name = strings.TrimSpace(name[:end])
		}
	}
	return calledAt{name, ip}
}

// knownDevices are what's read already, and what must be left alone.
type knownDevices struct {
	addresses  map[spaceAddress]bool
	called     map[calledAt]bool
	macs       map[string]bool
	exclusions []leftAlone
	dismissals []dismissal
	ranges     []planRange
}

// dismissal is a device that somebody doesn't want to be suggested.
type dismissal struct {
	id   string
	keys []string
	at   time.Time
}

// is reports whether a device with these keys is the one that was dismissed. A MAC address says
// most: a new switch at the address of an old one is another device.
func (d *dismissal) is(keys []string) bool {
	mac := func(key string) bool { return strings.HasPrefix(key, macKey) }
	both := slices.ContainsFunc(keys, mac) && slices.ContainsFunc(d.keys, mac)
	return slices.ContainsFunc(keys, func(key string) bool { return (!both || mac(key)) && slices.Contains(d.keys, key) })
}

const macKey = "mac "

// keys are what a neighbor can be recognised by.
func (n *neighbor) keys() []string {
	var keys []string
	if n.mac != nil {
		keys = append(keys, macKey+n.mac.String())
	}
	for _, a := range n.addresses {
		keys = append(keys, "address "+n.space+" "+a.String())
	}
	if len(keys) == 0 { // names aren't unique, so they're only good for want of anything else
		keys = append(keys, "name "+n.space+" "+n.id+" "+n.name)
	}
	return keys
}

// keys is the same for when it can be unclear which address space a neighbor is in. Then its addresses and
// its name are only good for what one device or eye has heard, on one port or from somebody with one ID.
func (k *knownDevices) keys(n *neighbor) []string {
	if !n.unclear {
		return n.keys()
	}
	var keys []string
	if n.mac != nil {
		keys = append(keys, macKey+n.mac.String())
	}
	by := n.by.GetDevice().GetId() + n.by.GetEye().GetId()
	for _, a := range n.addresses {
		if v, sure := k.vantage(n, a); sure {
			keys = append(keys, "address "+v.space+" "+a.String())
		} else {
			keys = append(keys, fmt.Sprintf("address on %s %q %s", by, n.by.GetPort(), a), fmt.Sprintf("address from %s %q %s", by, n.id, a))
		}
	}
	if len(keys) == 0 {
		keys = append(keys, fmt.Sprintf("name from %s %q %q", by, n.id, n.name))
	}
	return keys
}

// candidate is a device that's worth reading.
type candidate struct {
	*apiv1.InfrastructureSuggestion
	keys []string
}

type leftAlone struct {
	space *string // nil: all of them
	cidr  netip.Prefix
}

// excluded is whether an address must be left alone. If it isn't certain which address space it's in, only
// what's excluded in all of them counts.
func (k *knownDevices) excluded(a spaceAddress, sure bool) bool {
	return slices.ContainsFunc(k.exclusions, func(x leftAlone) bool {
		return (x.space == nil || sure && *x.space == a.space) && x.cidr.Contains(a.ip)
	})
}

// sameDevices puts what was heard from the same device together, by the keys that it can be
// recognised by. The groups, and what's in them, keep the order of the list.
func sameDevices[T any](heard []T, keysOf func(*T) []string) [][]T {
	var groups [][]int
	in := map[string]int{} // which group goes by a key
	for i := range heard {
		// It can be what shows that two groups are the same device.
		to := -1
		keys := keysOf(&heard[i])
		for _, key := range keys {
			g, ok := in[key]
			switch {
			case !ok || g == to:
			case to < 0:
				to = g
			default:
				to, g = min(to, g), max(to, g)
				groups[to] = append(groups[to], groups[g]...)
				groups[g] = nil
				for k, was := range in {
					if was == g {
						in[k] = to
					}
				}
			}
		}
		if to < 0 {
			groups = append(groups, nil)
			to = len(groups) - 1
		}
		groups[to] = append(groups[to], i)
		for _, key := range keys {
			in[key] = to
		}
	}
	var out [][]T
	for _, g := range groups {
		if len(g) == 0 {
			continue
		}
		slices.Sort(g)
		var list []T
		for _, i := range g {
			list = append(list, heard[i])
		}
		out = append(out, list)
	}
	return out
}

// suggest finds out who is who among neighbors, and returns those that are worth reading and
// aren't read. The same device is often heard by several switches, on several ports, and in both
// protocols.
func suggest(heard []neighbor, known *knownDevices) []candidate {
	heard = slices.Clone(heard)
	slices.SortStableFunc(heard, func(a, b neighbor) int { return b.lastSeen.Compare(a.lastSeen) })
	groups := sameDevices(heard, known.keys)
	var out []candidate
	for _, g := range groups {
		s := known.suggestion(g)
		if s == nil {
			continue
		}
		f := candidate{InfrastructureSuggestion: s}
		for _, n := range g {
			f.keys = append(f.keys, known.keys(&n)...)
		}
		slices.Sort(f.keys)
		f.keys = slices.Compact(f.keys)
		// A MAC address says most, and is known in every address space.
		slices.SortStableFunc(f.keys, func(a, b string) int {
			rank := func(key string) int { return map[bool]int{true: 0, false: 1}[strings.HasPrefix(key, macKey)] }
			return cmp.Compare(rank(a), rank(b))
		})
		sum := sha256.Sum256([]byte(f.keys[0]))
		s.SuggestionId = base64.RawURLEncoding.EncodeToString(sum[:12])
		for _, d := range known.dismissals {
			if d.is(f.keys) {
				s.DismissedAt = timestamp(&d.at)
			}
		}
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b candidate) int {
		return cmp.Compare(strings.ToLower(a.GetSettings().GetName()), strings.ToLower(b.GetSettings().GetName()))
	})
	return out[:min(len(out), maxSuggestions)]
}

// suggestion is what's worth saying about one device, or nil.
func (k *knownDevices) suggestion(heard []neighbor) *apiv1.InfrastructureSuggestion {
	if len(heard) == 0 {
		return nil
	}
	slices.SortStableFunc(heard, func(a, b neighbor) int { return b.lastSeen.Compare(a.lastSeen) })
	s := &apiv1.InfrastructureSuggestion{LastSeen: timestamp(&heard[0].lastSeen)}
	// Where it is, going by who heard it last with an address. The address, the address space and the eye
	// go together: with ones of different sightings, its password would go to somebody else.
	where, first := vantage{heard[0].site, heard[0].space, heard[0].eye}, netip.Addr{}
	if heard[0].unclear {
		where.space = ""
	}
	var at []netip.Addr
	excluded := false
	for _, n := range heard {
		if n.polled || n.mac != nil && k.macs[n.mac.String()] {
			return nil
		}
		for _, ip := range n.addresses {
			v, sure := k.vantage(&n, ip)
			a := spaceAddress{v.space, ip}
			switch {
			case sure && k.addresses[a], !sure && k.called[calledIn(n.name, ip)]:
				return nil
			case k.excluded(a, sure):
				excluded = true
			case neverSwept(netip.PrefixFrom(ip, ip.BitLen())) == "":
				at = append(at, ip)
				if !sure {
					continue // people can see it, and decide for themselves
				}
				if !first.IsValid() {
					where = v
				}
				if v == where && (!first.IsValid() || ip.Less(first)) { // IPv4 comes first
					first = ip
				}
			}
		}
		s.Name, s.Description = or(s.GetName(), n.name), or(s.GetDescription(), n.says)
		if s.GetMac() == "" && n.mac != nil {
			s.Mac = n.mac.String()
		}
		s.Capabilities = append(s.Capabilities, n.capabilities...)
		if !slices.ContainsFunc(s.GetHeard(), func(o *apiv1.InfrastructureSuggestion_Sighting) bool {
			return o.GetPort() == n.by.GetPort() && o.GetProtocol() == n.by.GetProtocol() && o.GetDevice().GetId() == n.by.GetDevice().GetId() && o.GetEye().GetId() == n.by.GetEye().GetId()
		}) {
			s.Heard = append(s.Heard, n.by)
		}
	}
	slices.Sort(s.Capabilities)
	s.Capabilities = slices.Compact(s.GetCapabilities())
	switch {
	case !slices.ContainsFunc(worthReading, func(c string) bool { return slices.Contains(s.GetCapabilities(), c) }):
		return nil
	case slices.Contains(s.GetCapabilities(), "telephone") && !slices.Contains(s.GetCapabilities(), "router"):
		return nil // it has a port for a computer, which makes it a bridge
	case len(at) == 0 && excluded:
		return nil // somebody wants it left alone
	}
	slices.SortFunc(at, netip.Addr.Compare)
	for _, ip := range slices.Compact(at) {
		s.Addresses = append(s.Addresses, ip.String())
	}
	address := ""
	if first.IsValid() {
		address = first.String()
	}
	s.Settings = &apiv1.InfrastructureSettings{
		Name: or(tidyName(s.GetName()), or(address, s.GetMac())), Address: address, Port: snmpPort, Profile: "auto",
		SiteId: where.site, AddressSpaceId: where.space, PollerEyeId: where.eye,
	}
	return s
}

// vantage is where a neighbor was heard, and so where its addresses mean something.
type vantage struct{ site, space, eye string }

// vantage returns where an address of a neighbor means something, and whether that's certain. If an eye
// that knows several address spaces heard it, it's the one where the eye has a range with the address.
// For a router with VRFs in several, it's never certain: the eye that reads the router needn't know
// anything about the networks behind it, and can have a network of its own with the same addresses.
func (k *knownDevices) vantage(n *neighbor, ip netip.Addr) (v vantage, sure bool) {
	v = vantage{n.site, n.space, n.eye}
	if !n.unclear || n.by.GetDevice() != nil {
		return v, !n.unclear
	}
	for _, r := range k.ranges {
		switch {
		case r.eye != n.eye || !r.cidr.Contains(ip):
		case sure && r.space != v.space:
			return vantage{n.site, n.space, n.eye}, false
		default:
			v.space, sure = r.space, true
		}
	}
	return v, sure
}

// tidyName makes a name that a device gives itself fit for the settings.
func tidyName(name string) string {
	r := []rune(strings.Join(strings.Fields(name), " "))
	name = strings.TrimSpace(string(r[:min(len(r), maxSettingName)]))
	if !printable(name, maxSettingName) {
		return ""
	}
	return name
}

// ListInfrastructureSuggestions implements the service.
func (s infrastructureService) ListInfrastructureSuggestions(ctx context.Context, _ *connect.Request[apiv1.ListInfrastructureSuggestionsRequest]) (*connect.Response[apiv1.ListInfrastructureSuggestionsResponse], error) {
	resp := &apiv1.ListInfrastructureSuggestionsResponse{}
	// One moment for all of it, or a device that's being added could be in both or in neither.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		all, _, err := s.suggestions(ctx, tx, caller(ctx).orgID)
		for _, f := range all {
			if f.GetDismissedAt() == nil {
				resp.Suggestions = append(resp.Suggestions, f.InfrastructureSuggestion)
			} else {
				resp.Dismissed = append(resp.Dismissed, f.InfrastructureSuggestion)
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (s infrastructureService) suggestions(ctx context.Context, tx pgx.Tx, orgID string) ([]candidate, *knownDevices, error) {
	heard, err := listNeighbors(ctx, tx, orgID, s.now().Add(-suggestFor))
	if err != nil {
		return nil, nil, fmt.Errorf("listing neighbors: %w", err)
	}
	known := &knownDevices{addresses: map[spaceAddress]bool{}, called: map[calledAt]bool{}, macs: map[string]bool{}}
	if err := known.load(ctx, tx, orgID); err != nil {
		return nil, nil, fmt.Errorf("reading what's read already: %w", err)
	}
	return suggest(heard, known), known, nil
}

// withSuggestion changes something about one suggestion. A change to the settings can't happen at
// the same time.
func (s infrastructureService) withSuggestion(ctx context.Context, id string, do func(tx pgx.Tx, f candidate, known *knownDevices) error) error {
	return s.change(ctx, caller(ctx).orgID, func(tx pgx.Tx) error {
		all, known, err := s.suggestions(ctx, tx, caller(ctx).orgID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(f candidate) bool { return f.GetSuggestionId() == id })
		if i < 0 {
			return refuse(connect.CodeNotFound, "this device isn't suggested any more")
		}
		return do(tx, all[i], known)
	})
}

// DismissInfrastructureSuggestion implements the service.
func (s infrastructureService) DismissInfrastructureSuggestion(ctx context.Context, req *connect.Request[apiv1.DismissInfrastructureSuggestionRequest]) (*connect.Response[apiv1.DismissInfrastructureSuggestionResponse], error) {
	who := caller(ctx)
	err := s.withSuggestion(ctx, req.Msg.GetSuggestionId(), func(tx pgx.Tx, f candidate, _ *knownDevices) error {
		if f.GetDismissedAt() != nil {
			leaveOut(ctx)
			return nil // somebody else was faster
		}
		if _, err := tx.Exec(ctx, `INSERT INTO infrastructure_dismissals (org_id, dismissal_id, keys, dismissed_by, dismissed_at) VALUES ($1, $2, $3, $4, $5)`,
			who.orgID, db.NewID(), f.keys, who.id, s.now()); err != nil {
			return fmt.Errorf("dismissing a suggestion: %w", err)
		}
		return s.record(ctx, tx, logged{"suggestion.dismissed", f.GetSuggestionId(), f.GetName(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "dismissed a suggested device", "suggestion", req.Msg.GetSuggestionId(), "by", who.id)
	return connect.NewResponse(&apiv1.DismissInfrastructureSuggestionResponse{}), nil
}

// RestoreInfrastructureSuggestion implements the service.
func (s infrastructureService) RestoreInfrastructureSuggestion(ctx context.Context, req *connect.Request[apiv1.RestoreInfrastructureSuggestionRequest]) (*connect.Response[apiv1.RestoreInfrastructureSuggestionResponse], error) {
	who := caller(ctx)
	err := s.withSuggestion(ctx, req.Msg.GetSuggestionId(), func(tx pgx.Tx, f candidate, known *knownDevices) error {
		var ids []string
		for _, d := range known.dismissals {
			if d.is(f.keys) {
				ids = append(ids, d.id)
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_dismissals WHERE org_id = $1 AND dismissal_id = ANY ($2)`, who.orgID, ids); err != nil {
			return fmt.Errorf("restoring a suggestion: %w", err)
		}
		if len(ids) == 0 {
			leaveOut(ctx)
			return nil
		}
		return s.record(ctx, tx, logged{"suggestion.restored", f.GetSuggestionId(), f.GetName(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "suggests a device again", "suggestion", req.Msg.GetSuggestionId(), "by", who.id)
	return connect.NewResponse(&apiv1.RestoreInfrastructureSuggestionResponse{}), nil
}

func listNeighbors(ctx context.Context, tx pgx.Tx, orgID string, since time.Time) ([]neighbor, error) {
	rows, err := tx.Query(ctx, `
		SELECT true, d.infrastructure_device_id, d.name, n.port, d.site_id, d.address_space_id, coalesce(d.poller_eye_id, ''),
			n.protocol, n.neighbor, n.system_name, n.description, n.mac, n.capabilities, n.addresses, n.last_seen, n.remote_device_id IS NOT NULL,
			EXISTS (SELECT 1 FROM infrastructure_vrfs v WHERE v.org_id = d.org_id AND v.infrastructure_device_id = d.infrastructure_device_id AND v.address_space_id <> d.address_space_id)
		FROM infrastructure_neighbors n JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE n.org_id = $1 AND n.last_seen >= $2 AND `+inventory.InService("d")+`
		UNION ALL
		SELECT false, e.eye_id, e.name, n.interface, e.site_id,
			-- A frame that comes in on a port below VLAN interfaces is in no range.
			coalesce((SELECT r.address_space_id FROM ranges r WHERE r.org_id = n.org_id AND r.eye_id = n.eye_id AND r.interface = n.interface LIMIT 1), e.routed_address_space_id),
			e.eye_id, n.protocol, n.neighbor, n.system_name, n.description, n.mac, n.capabilities, n.addresses, n.last_seen, `+listedAndNamed+` IS NOT NULL,
			NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = n.org_id AND r.eye_id = n.eye_id AND r.interface = n.interface)
				AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = n.org_id AND r.eye_id = n.eye_id AND r.address_space_id <> e.routed_address_space_id)
		FROM eye_neighbors n JOIN eyes e USING (org_id, eye_id)
		WHERE n.org_id = $1 AND n.last_seen >= $2`, orgID, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (n neighbor, err error) {
		var device bool
		by := &apiv1.Named{}
		n.by = &apiv1.InfrastructureSuggestion_Sighting{}
		err = row.Scan(&device, &by.Id, &by.Name, &n.by.Port, &n.site, &n.space, &n.eye,
			&n.by.Protocol, &n.id, &n.name, &n.says, &n.mac, &n.capabilities, &n.addresses, &n.lastSeen, &n.polled, &n.unclear)
		if device {
			n.by.Device = by
		} else {
			n.by.Eye = by
		}
		return n, err
	})
}

func (k *knownDevices) load(ctx context.Context, tx pgx.Tx, orgID string) error {
	plan, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return err
	}
	k.ranges = plan.ranges
	rows, err := tx.Query(ctx, `
		SELECT x.address_space_id, x.ip, d.name, coalesce(s.system_name, '') FROM (`+believedAddresses+`) x
		JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = x.infrastructure_device_id
		LEFT JOIN infrastructure_state s ON s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id`, orgID)
	if err != nil {
		return err
	}
	var a spaceAddress
	var given, says string
	if _, err := pgx.ForEachRow(rows, []any{&a.space, &a.ip, &given, &says}, func() error {
		k.addresses[a] = true
		for _, name := range []string{given, says} {
			if name != "" {
				k.called[calledIn(name, a.ip)] = true
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if rows, err = tx.Query(ctx, `SELECT DISTINCT mac FROM (`+believedMACs+`) x`, orgID); err != nil {
		return err
	}
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error { k.macs[mac.String()] = true; return nil }); err != nil {
		return err
	}
	if rows, err = tx.Query(ctx, `SELECT address_space_id, cidr FROM exclusions WHERE org_id = $1`, orgID); err != nil {
		return err
	}
	if k.exclusions, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (x leftAlone, err error) {
		err = row.Scan(&x.space, &x.cidr)
		return x, err
	}); err != nil {
		return err
	}
	if rows, err = tx.Query(ctx, `SELECT dismissal_id, keys, dismissed_at FROM infrastructure_dismissals WHERE org_id = $1 ORDER BY dismissed_at`, orgID); err != nil {
		return err
	}
	k.dismissals, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (d dismissal, err error) {
		err = row.Scan(&d.id, &d.keys, &d.at)
		return d, err
	})
	return err
}
