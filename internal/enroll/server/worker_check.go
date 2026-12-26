package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// maxGuardProblem is how much is kept of what a worker says about its host's firewall guard.
const maxGuardProblem = 500

// printable returns text without what can't be shown, and no more than so many letters of it.
func printable(text string, most int) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, text)
	if letters := []rune(text); len(letters) > most {
		text = string(letters[:most-1]) + "…"
	}
	return text
}

// maxHostName is how much is kept of the name of a worker's host.
const maxHostName = 253

// guardInterface is what an interface can be called in hostguard's configuration. People are shown the name, and
// may copy it into that file.
var guardInterface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

// reachOf returns what a worker says about where it gets to, as the database keeps it, or nil if it doesn't
// say. A worker can be somebody else's by now, so what makes no sense counts as nothing said: a part of it could
// say the opposite.
func reachOf(r *enrollv1.GuardReach) ([]byte, error) {
	if r == nil || len(r.GetOpen())+len(r.GetClosed()) > enroll.MaxGuardNetworks {
		return nil, nil
	}
	type network struct {
		Network   netip.Prefix `json:"network"`
		Interface string       `json:"interface"`
	}
	kept := struct {
		Host   string    `json:"host"`
		Only   bool      `json:"only"`
		Open   []network `json:"open"`
		Closed []network `json:"closed"`
		Allows bool      `json:"allows,omitempty"`
	}{printable(r.GetHost(), maxHostName), r.GetOnly(), []network{}, []network{}, r.GetCanAllow()}
	for from, to := range map[*[]*enrollv1.GuardNetwork]*[]network{&r.Open: &kept.Open, &r.Closed: &kept.Closed} {
		for _, n := range *from {
			ip, ok := netip.AddrFromSlice(n.GetNetwork().GetNetworkIp())
			p := netip.PrefixFrom(ip, int(min(n.GetNetwork().GetLength(), 1000)))
			if !ok || !p.IsValid() || p != p.Masked() || !guardInterface.MatchString(n.GetInterface()) {
				return nil, nil
			}
			*to = append(*to, network{p, n.GetInterface()})
		}
	}
	return json.Marshal(kept)
}

// CheckWorker implements the service.
func (s *Server) CheckWorker(ctx context.Context, req *connect.Request[enrollv1.CheckWorkerRequest]) (*connect.Response[enrollv1.CheckWorkerResponse], error) {
	r := req.Msg
	if !s.checkNonce(r.GetNkey(), r.GetNonce(), time.Now()) {
		return nil, refusal(connect.CodeUnauthenticated, "the nonce isn't one of ours, or took too long to come back")
	}
	if err := enroll.CheckProof(r.GetNkey(), enroll.WorkerCheckProof(r.GetNonce()), r.GetSignature()); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}
	id, err := activeWorker(ctx, s.cfg.Pool, r.GetNkey())
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, refusal(connect.CodePermissionDenied, "this key isn't enrolled, or has been revoked")
	}
	if err != nil {
		return nil, s.fail(ctx, "checking a worker", err)
	}
	// First of all: from the moment that it counts as being there, whoever sends the jobs has to know whether it goes by its sites.
	if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_worker_sites($1, $2, $3)`, r.GetNkey(), r.GetSites(), printable(r.GetWaitsForGuard(), maxGuardProblem)); err != nil {
		return nil, s.fail(ctx, "noting whether a worker goes by its sites", err)
	}
	// Before it counts as being there.
	if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_worker_joined($1)`, r.GetNkey()); err != nil {
		return nil, s.fail(ctx, "noting that a worker is there", err)
	}
	version := r.GetVersion()
	if !validName(version) {
		version = ""
	}
	resp := &enrollv1.CheckWorkerResponse{SiteIds: id.sites}
	if resp.AddressSpaces, err = s.check(ctx, r.GetNkey(), version, min(r.GetJobs(), 10_000)); err != nil {
		return nil, s.fail(ctx, "reading what a worker must leave alone", err)
	}
	if err := s.cancelled(ctx, r.GetNkey(), resp.GetAddressSpaces()); err != nil {
		return nil, s.fail(ctx, "looking for jobs that were cancelled", err)
	}
	if err := s.share(ctx, r, resp.GetAddressSpaces()); err != nil {
		return nil, s.fail(ctx, "finding out how many workers share the routers", err)
	}
	// Whole blocks default off until explicitly known otherwise, and a failure in whole-block
	// helper queries must never fail an ordinary worker check.
	for _, l := range resp.GetAddressSpaces() {
		l.BlocksOff = true
	}
	if blocksOn, err := s.blockStops(ctx, r.GetNkey(), resp.GetAddressSpaces()); err != nil {
		s.cfg.Log.WarnContext(ctx, "reading which whole blocks are stopped failed; keeping blocks off", "error", err)
	} else if blocksOn {
		if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_worker_blocks($1, $2)`, r.GetNkey(), r.GetWholeBlocks()); err != nil {
			s.cfg.Log.WarnContext(ctx, "noting whether a worker supports whole blocks failed", "error", err)
		}
	}
	if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_bus_names($1, $2)`, r.GetNkey(), min(r.GetBusNames(), 10_000)); err != nil {
		return nil, s.fail(ctx, "noting which names a worker uses", err)
	}
	if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_guard_problem($1, $2)`, r.GetNkey(), printable(r.GetGuardProblem(), maxGuardProblem)); err != nil {
		return nil, s.fail(ctx, "noting what a worker says about its host's firewall guard", err)
	}
	if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_worker_places($1, $2)`, r.GetNkey(), min(r.GetPlaces(), 10_000)); err != nil {
		return nil, s.fail(ctx, "noting how many jobs a worker does at a time", err)
	}
	reach, err := reachOf(r.GetGuardReach())
	if err != nil {
		return nil, s.fail(ctx, "reading what a worker says about where it gets to", err)
	}
	if _, err := s.cfg.Pool.Exec(ctx, `SELECT note_guard_reach($1, $2)`, r.GetNkey(), reach); err != nil {
		return nil, s.fail(ctx, "noting where a worker gets to", err)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(resp)
	if err != nil {
		return nil, s.fail(ctx, "encoding what a worker must leave alone", err)
	}
	digest := sha256.Sum256(b)
	if bytes.Equal(r.GetKnownDigest(), digest[:]) {
		return connect.NewResponse(&enrollv1.CheckWorkerResponse{Unchanged: true}), nil
	}
	resp.Digest = digest[:]
	return connect.NewResponse(resp), nil
}

// check notes that a worker has asked, and reads what it has to leave alone in each of its address
// spaces, all as of one moment. What that is, the function check_worker in the database says: this
// process may read no table. To change it, replace the function in a migration.
func (s *Server) check(ctx context.Context, nkey, version string, jobs uint32) ([]*enrollv1.AddressSpaceLimits, error) {
	rows, _ := s.cfg.Pool.Query(ctx, `SELECT address_space_id, leave_alone FROM check_worker($1, $2, $3)`, nkey, version, jobs)
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrollv1.AddressSpaceLimits, error) {
		l := &enrollv1.AddressSpaceLimits{}
		var cidrs []netip.Prefix
		if err := row.Scan(&l.AddressSpaceId, &cidrs); err != nil {
			return nil, err
		}
		for _, c := range cidrs {
			l.Exclusions = append(l.Exclusions, prefix(c))
		}
		return l, nil
	})
}

// defaultRouted is how many connections in a second all workers of an address space start together that go through
// routers. Each takes up an entry in a router's table for minutes, and small ones have room for a few thousand.
const defaultRouted = 30

// share divides that among the workers that are there. One that has just been stopped still counts for two minutes. One
// that has just joined gets next to nothing until all others say that they go by their smaller share, or else they'd be
// over it together. They ask every 20 seconds, so that takes up to 40.
func (s *Server) share(ctx context.Context, r *enrollv1.CheckWorkerRequest, spaces []*enrollv1.AddressSpaceLimits) error {
	all := s.cfg.Routed
	if all <= 0 {
		all = defaultRouted
	}
	goesBy := r.GetRoutedPerMinute()
	if len(goesBy) > permissions.MaxSpaces || goesBy == nil {
		goesBy = map[string]uint32{} // it makes no sense
	}
	rows, _ := s.cfg.Pool.Query(ctx, `SELECT space, share FROM share_routers($1, $2, $3)`, r.GetNkey(), goesBy, all*60)
	shares := map[string]uint32{}
	var space string
	var n uint32
	if _, err := pgx.ForEachRow(rows, []any{&space, &n}, func() error { shares[space] = n; return nil }); err != nil {
		return err
	}
	for _, l := range spaces {
		l.RoutedPerMinute = max(shares[l.GetAddressSpaceId()], 1) // zero would mean that the server doesn't say
	}
	return nil
}

// cancelled adds the jobs that somebody has cancelled.
func (s *Server) cancelled(ctx context.Context, nkey string, spaces []*enrollv1.AddressSpaceLimits) error {
	rows, _ := s.cfg.Pool.Query(ctx, `SELECT address_space_id, job_id FROM cancelled_jobs($1)`, nkey)
	var space, job string
	_, err := pgx.ForEachRow(rows, []any{&space, &job}, func() error {
		for _, l := range spaces {
			if l.GetAddressSpaceId() == space {
				l.CancelledJobIds = append(l.CancelledJobIds, job)
			}
		}
		return nil
	})
	return err
}

// blockStops adds what holds for whole blocks only: whether whole blocks are off for the space, and which
// addresses or ranges must not receive blocks right now. It reports whether the organization has whole blocks on.
func (s *Server) blockStops(ctx context.Context, nkey string, spaces []*enrollv1.AddressSpaceLimits) (bool, error) {
	rows, _ := s.cfg.Pool.Query(ctx, `SELECT address_space_id, blocks_off, leave_alone FROM worker_block_stops($1)`, nkey)
	var space string
	var off, enabled bool
	var cidrs []netip.Prefix
	_, err := pgx.ForEachRow(rows, []any{&space, &off, &cidrs}, func() error {
		enabled = true
		for _, l := range spaces {
			if l.GetAddressSpaceId() == space {
				l.BlocksOff = off
				for _, c := range cidrs {
					l.BlockExclusions = append(l.BlockExclusions, prefix(c))
				}
			}
		}
		return nil
	})
	if err != nil {
		// Leave every space safely off if the read failed partway through.
		for _, l := range spaces {
			l.BlocksOff = true
			l.BlockExclusions = nil
		}
		return false, err
	}
	return enabled, nil
}
