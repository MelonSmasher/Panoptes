package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

// rangeScans is what decides whether the devices of a range are scanned: the workers, and what their hosts let them
// do.
type rangeScans struct {
	workers []scanWorker
	// inCharge returns the IDs of those that scan in an address space at a site.
	inCharge func(space, site string) []string
	// eyes are what the eyes say about themselves, and about the firewall guards on their hosts, by the eye's ID.
	eyes       map[string]*eyev1.Heartbeat
	exclusions []leftAlone
	// off are the ranges whose devices aren't to be scanned.
	off []leftAlone
	// addresses are for the first network that a guard lets a worker into.
	addresses *apiv1.GuardAddresses
}

type scanWorker struct {
	named  *apiv1.Named
	spaces []string
	online bool
	// waits: it scans nothing until its host's firewall guard limits where it may go.
	waits bool
	// yields: it waits, and nobody has chosen its sites. So nobody waits for it, and those without sites scan there.
	yields bool
	lately bool // it was heard within the last hour
	reach  *guardReach
}

// guardReach is what a worker says about the firewall guard on its host. See note_guard_reach in the database.
type guardReach struct {
	Host   string         `json:"host"`
	Only   bool           `json:"only"`
	Open   []guardNetwork `json:"open"`
	Closed []guardNetwork `json:"closed"`
	Allows bool           `json:"allows"`
}

type guardNetwork struct {
	Network   netip.Prefix `json:"network"`
	Interface string       `json:"interface"`
}

// lets says how much of a network a worker gets into.
func (g *guardReach) lets(n netip.Prefix) (all, some bool) {
	if g == nil {
		return true, true
	}
	covered := func(list []guardNetwork) (all, some bool) {
		for _, o := range list {
			if o.Network.Overlaps(n) {
				some = true
				all = all || o.Network.Bits() <= n.Bits()
			}
		}
		return all, some
	}
	if g.Only {
		return covered(g.Open)
	}
	allClosed, someClosed := covered(g.Closed)
	return !someClosed, !allClosed
}

// change is what somebody would have to add to the guard's configuration to let the worker into a network. The
// worker's own words are only good for the name of an interface that the network is on.
func (g *guardReach) change(n netip.Prefix, addresses *apiv1.GuardAddresses) *apiv1.GuardChange {
	c := &apiv1.GuardChange{Host: g.Host, Kind: apiv1.GuardChange_KIND_WORKER_ROUTED, Network: n.String(), CanAllow: g.Allows}
	for _, closed := range g.Closed {
		if closed.Network.Overlaps(n) {
			c.Kind, c.Interface = apiv1.GuardChange_KIND_WORKER_VLAN, closed.Interface
		}
	}
	if !g.Only {
		c.NoWorkerSection, c.Addresses = true, addresses
	}
	return c
}

// guardAddresses is where a worker always has to get to, for the first thing that a guard's configuration says about one: where it enrolls, and the
// message bus. Nil if nobody has said where one of them is: a wrong one would cut the worker off.
func guardAddresses(enroll string, nats []string) *apiv1.GuardAddresses {
	at := func(address, port string) string {
		u, err := url.Parse(address)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		return net.JoinHostPort(u.Hostname(), or(u.Port(), port))
	}
	out := &apiv1.GuardAddresses{Agent: at(enroll, "443")}
	for _, address := range nats {
		if full := at(address, "4222"); full != "" {
			out.Nats = append(out.Nats, full)
		}
	}
	if out.GetAgent() == "" || len(out.GetNats()) == 0 {
		return nil
	}
	return out
}

func (s *Server) loadScanning(ctx context.Context, q db.Querier, orgID string, now time.Time) (*rangeScans, error) {
	return loadScanning(ctx, q, orgID, now, guardAddresses(s.cfg.EnrollURL, s.cfg.EyeNATSURLs))
}

func loadScanning(ctx context.Context, q db.Querier, orgID string, now time.Time, addresses *apiv1.GuardAddresses) (*rangeScans, error) {
	s := &rangeScans{eyes: map[string]*eyev1.Heartbeat{}, addresses: addresses}
	fail := func(err error) (*rangeScans, error) {
		return nil, fmt.Errorf("finding out which ranges are scanned: %w", err)
	}
	rows, _ := q.Query(ctx, `
		SELECT w.worker_id, w.name, w.checked_at, k.enrolled_at, w.guard_reach,
			ARRAY(SELECT a.address_space_id FROM worker_address_spaces a WHERE a.org_id = w.org_id AND a.worker_id = w.worker_id),
			w.waits_for_guard <> '', w.waits_for_guard <> '' AND w.site_choice = 'itself' AND EXISTS (SELECT 1 FROM worker_sites l WHERE l.org_id = w.org_id AND l.worker_id = w.worker_id)
		FROM workers w JOIN worker_keys k ON k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL
		WHERE w.org_id = $1 ORDER BY lower(w.name), w.worker_id`, orgID)
	var err error
	if s.workers, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (scanWorker, error) {
		w := scanWorker{named: &apiv1.Named{}}
		var heard, enrolled *time.Time
		var reach []byte
		if err := row.Scan(&w.named.Id, &w.named.Name, &heard, &enrolled, &reach, &w.spaces, &w.waits, &w.yields); err != nil {
			return w, err
		}
		w.online = workerState(now, heard, enrolled, nil) == apiv1.WorkerState_WORKER_STATE_ONLINE
		w.lately = enrolled != nil && (enrolled.After(now.Add(-time.Hour)) || heard != nil && heard.After(now.Add(-time.Hour)))
		if reach != nil {
			w.reach = &guardReach{}
			return w, json.Unmarshal(reach, w.reach)
		}
		return w, nil
	}); err != nil {
		return fail(err)
	}
	if s.inCharge, err = scanning.InCharge(ctx, q, identity.OrgID(orgID), now); err != nil {
		return fail(err)
	}
	rows, _ = q.Query(ctx, `SELECT eye_id, heartbeat FROM eye_heartbeats WHERE org_id = $1 AND heartbeat IS NOT NULL`, orgID)
	var eye string
	var raw []byte
	if _, err := pgx.ForEachRow(rows, []any{&eye, &raw}, func() error {
		h := &eyev1.Heartbeat{}
		if err := proto.Unmarshal(raw, h); err != nil {
			return fmt.Errorf("the heartbeat of eye %s: %w", eye, err)
		}
		s.eyes[eye] = h
		return nil
	}); err != nil {
		return fail(err)
	}
	rows, _ = q.Query(ctx, `SELECT true, address_space_id, cidr FROM exclusions WHERE org_id = $1
		UNION ALL SELECT false, address_space_id, cidr FROM ranges WHERE org_id = $1 AND NOT port_scan`, orgID)
	var excluded bool
	var space *string // nil: all of them
	var cidr netip.Prefix
	if _, err := pgx.ForEachRow(rows, []any{&excluded, &space, &cidr}, func() error {
		if excluded {
			s.exclusions = append(s.exclusions, leftAlone{space, cidr})
		} else {
			s.off = append(s.off, leftAlone{space, cidr})
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	return s, nil
}

// of says whether the devices of a range at a site are scanned, and if they aren't, why.
func (s *rangeScans) of(space, site string, n netip.Prefix, off bool) *apiv1.PortScan {
	covers := func(list []leftAlone) bool {
		return slices.ContainsFunc(list, func(x leftAlone) bool {
			return (x.space == nil || *x.space == space) && x.cidr.Bits() <= n.Bits() && x.cidr.Overlaps(n)
		})
	}
	switch {
	case off || covers(s.off):
		return &apiv1.PortScan{State: apiv1.PortScan_STATE_OFF}
	case covers(s.exclusions):
		return &apiv1.PortScan{State: apiv1.PortScan_STATE_EXCLUDED}
	}
	out := &apiv1.PortScan{State: apiv1.PortScan_STATE_NO_WORKER}
	if slices.ContainsFunc(s.workers, func(w scanWorker) bool { return slices.Contains(w.spaces, space) }) {
		out.State = apiv1.PortScan_STATE_NO_WORKER_AT_SITE
	}
	// The best that any of the workers can do.
	rank := map[apiv1.PortScan_State]int{
		apiv1.PortScan_STATE_WORKER_OFFLINE: 1, apiv1.PortScan_STATE_WAITS_FOR_GUARD: 2, apiv1.PortScan_STATE_GUARDED: 3, apiv1.PortScan_STATE_PARTLY: 4, apiv1.PortScan_STATE_SCANNED: 5,
	}
	mine, others := s.inCharge(space, site), s.inCharge(space, "")
	getIn := func(list []string, lately bool) (in []string) {
		for _, w := range s.workers {
			if _, some := w.reach.lets(n); some && !w.yields && (w.lately || !lately) && slices.Contains(list, w.named.GetId()) {
				in = append(in, w.named.GetId())
			}
		}
		return in
	}
	// It's up to those of the site's own who get in. If there are none, or none was heard for an hour, it's up to those without sites who do. See
	// site_for_scans in the database. If nobody does, any of the site's own says why.
	if !slices.Equal(mine, others) {
		for _, in := range [][]string{getIn(mine, true), getIn(others, false), getIn(mine, false)} {
			if len(in) > 0 {
				mine = in
				break
			}
		}
	}
	for _, w := range s.workers {
		if !slices.Contains(mine, w.named.GetId()) {
			continue
		}
		p := &apiv1.PortScan{Worker: w.named}
		all, some := w.reach.lets(n)
		switch {
		case !w.online:
			p.State = apiv1.PortScan_STATE_WORKER_OFFLINE
		case w.waits:
			p.State = apiv1.PortScan_STATE_WAITS_FOR_GUARD
		case all:
			p.State = apiv1.PortScan_STATE_SCANNED
		case some:
			p.State, p.Change = apiv1.PortScan_STATE_PARTLY, w.reach.change(n, s.addresses)
		default:
			p.State, p.Change = apiv1.PortScan_STATE_GUARDED, w.reach.change(n, s.addresses)
		}
		if rank[p.GetState()] > rank[out.GetState()] {
			out = p
		}
	}
	return out
}

// eyeChange is what's missing in the firewall guard's configuration on an eye's host before the eye can collect on an
// interface, or nil if nothing is, or if nobody knows.
func (s *rangeScans) eyeChange(eye, iface string) *apiv1.GuardChange {
	h := s.eyes[eye]
	g := h.GetGuard()
	if iface == "" || g.GetState() != eyev1.GuardState_GUARD_STATE_OK || slices.Contains(g.GetVlanInterfaces(), iface) || slices.Contains(g.GetManagementInterfaces(), iface) {
		return nil
	}
	kind := apiv1.GuardChange_KIND_EYE_MANAGEMENT
	if isVLAN(h, iface) {
		kind = apiv1.GuardChange_KIND_EYE_VLAN
	}
	return &apiv1.GuardChange{Kind: kind, Interface: iface, CanAllow: g.GetCanAllow()}
}

// vlanName is what interfaces on VLANs are usually called, such as eth0.30 and vlan30.
var vlanName = regexp.MustCompile(`(?i)vlan|\.\d{1,4}$`)

// isVLAN says whether an interface of an eye's host is on a VLAN that the guard should keep apart. One that the host's default
// route goes through never is, or nobody could reach the host any more. An eye that doesn't say leaves only the name.
func isVLAN(h *eyev1.Heartbeat, iface string) bool {
	if slices.ContainsFunc(h.GetDefaultGateways(), func(g *eyev1.DefaultGateway) bool { return g.GetInterface() == iface }) {
		return false
	}
	for _, a := range h.GetHostAddresses() {
		if a.GetInterface() == iface && a.Vlan != nil {
			return a.GetVlan()
		}
	}
	return vlanName.MatchString(iface)
}
