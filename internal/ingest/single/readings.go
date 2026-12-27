package single

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/singlemib"
)

const lifetime = 30 * 24 * time.Hour

type Stamp struct {
	Ticks    *int64 `json:",omitempty"`
	At       time.Time
	Sequence uint64
	Failed   bool
}
type stamp = Stamp
type snapshot struct {
	Previous  map[string]stamp
	From      map[string]string
	Forgotten bool
	Disks     map[string]Disk
	Stamps    map[string]stamp
	Readings  map[string][]byte
	Boots     uint32
}

func interval(k cfg.SingleDevice_Kind) time.Duration {
	switch k {
	case cfg.SingleDevice_KIND_UPS:
		return time.Minute
	case cfg.SingleDevice_KIND_STORAGE:
		return 5 * time.Minute
	default:
		return 15 * time.Minute
	}
}

// Refusal is a bounded reason suitable for counters and logs. Never include a device-supplied label.
type Refusal string

func (r Refusal) Error() string { return string(r) }
func accepts(k cfg.SingleDevice_Kind, name string) bool {
	for _, o := range objects {
		if o.Kind == k && o.Name == name {
			return true
		}
	}
	return false
}

func isOwn(name string) bool { return name == singlemib.OwnModel || name == singlemib.OwnVersion }

// takeOwn takes what a box says at its maker's own place out of the groups. That's no reading with an age that people see, but goes to
// what the device is. It's not ok if there's something in it that no eye sends.
func takeOwn(groups map[string]*pb.Group) (model, version string, ok bool) {
	for name, to := range map[string]*string{singlemib.OwnModel: &model, singlemib.OwnVersion: &version} {
		g := groups[name]
		delete(groups, name)
		if len(g.GetCells()) == 0 {
			continue
		}
		c := g.GetCells()[0]
		if _, text := c.GetValue().(*pb.Cell_Text); len(g.GetCells()) != 1 || !text || c.GetColumn() != name || len(c.GetIndex()) != 0 || len(c.GetText()) > 200 {
			return "", "", false
		}
		*to = strings.TrimSpace(plain(c.GetText()))
	}
	return model, version, true
}

// forgetIdleRuntime drops "0 minutes left" unless the same reading says that it runs on battery. The standard has no 0 there. Some
// send it when less than a minute is left, and some whenever they're on mains, where it would wake somebody.
func forgetIdleRuntime(groups map[string]*pb.Group) {
	left := groups["upsEstimatedMinutesRemaining"]
	if len(left.GetCells()) != 1 || left.GetCells()[0].GetNumber() != 0 {
		return
	}
	if source := groups["upsOutputSource"]; source.GetComplete() && len(source.GetCells()) == 1 && source.GetCells()[0].GetNumber() == 5 {
		return
	}
	left.Cells = nil
}

// plain is a sentence of the eye's, for the page. Postgres has no text with a zero in it.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300])
	}
	return s
}

func valid(at, issued, received time.Time) bool {
	return !at.Before(issued) && !at.Before(received.Add(-7*24*time.Hour)) && !at.After(received.Add(time.Minute))
}

func (s *snapshot) replace(g *pb.Group, at time.Time) error {
	name := g.GetMibObject()
	if !g.GetComplete() {
		if _, ok := s.Stamps[name]; !ok {
			s.Stamps[name] = stamp{At: at, Sequence: g.GetSequence(), Failed: true}
		}
		return nil
	}
	if name == "sysUpTime" || name == "hrSystemUptime" {
		st := stamp{At: at, Sequence: g.GetSequence()}
		if ticks, ok := uptimeTicks(g); ok {
			st.Ticks = &ticks
		}
		s.Stamps[name] = st
		return nil
	}
	raw, err := proto.Marshal(&pb.Group{MibObject: name, Cells: g.GetCells(), LeftOut: min(g.GetLeftOut(), 9999)})
	if err != nil {
		return err
	}
	s.Readings[name] = raw
	s.Stamps[name] = stamp{At: at, Sequence: g.GetSequence()}
	return nil
}

// Lock before saving even a partial chunk. Revocation also drops unfinished snapshots. After a restore, an eye can still have a
// config from before, and read whoever has the address now.
func Lock(ctx context.Context, tx pgx.Tx, org, site, eye string, t *pb.SingleTarget, sequence uint64) (bool, error) {
	var ok bool
	ip, _ := netip.AddrFromSlice(t.GetIp())
	err := tx.QueryRow(ctx, `SELECT true FROM single_approvals a JOIN eyes e USING(org_id,eye_id)
 WHERE a.org_id=$1 AND e.site_id=$2 AND a.eye_id=$3 AND a.device_id=$4 AND a.generation=$5 AND a.address_space_id=$6
 AND a.ip=$7 AND a.port=$8 AND a.high_sequence<$9 AND NOT a.auth_failed AND a.restored_at IS NULL FOR UPDATE OF a`,
		org, site, eye, t.GetDeviceId(), t.GetApprovalGeneration(), t.GetAddressSpaceId(), ip, t.GetPort(), sequence).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// Accept runs after assembly, while holding the approval lock.
func Accept(ctx context.Context, tx pgx.Tx, org, eye string, c *pb.SnapshotChunk, received, assembled time.Time) error {
	h := c.GetHeader()
	t := h.GetTarget().GetSingle()
	seq := c.GetSingle().GetSequence()
	ip, _ := netip.AddrFromSlice(t.GetIp())
	a := Approval{Org: org, Device: t.GetDeviceId(), Space: t.GetAddressSpaceId(), Eye: eye, IP: ip, Port: t.GetPort()}
	var issued time.Time
	var pinned []byte
	var authRefusedSince *time.Time
	var authRefusalCount int
	var s snapshot
	err := tx.QueryRow(ctx, `SELECT kind,v3,login_id,issued_at,engine_id,stamps,disks,disks_forgotten,auth_refused_since,auth_refusal_count FROM single_approvals WHERE org_id=$1 AND device_id=$2 AND generation=$3 AND high_sequence<$4 AND restored_at IS NULL FOR UPDATE`, org, a.Device, t.GetApprovalGeneration(), seq).Scan(&a.Kind, &a.V3, &a.Login, &issued, &pinned, &s.Stamps, &s.Disks, &s.Forgotten, &authRefusedSince, &authRefusalCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return Refusal("generation")
	}
	if err != nil {
		return err
	}
	ok, err := eligible(ctx, tx, a, len(pinned) > 0)
	if err != nil {
		return err
	}
	if !ok {
		// Its own address isn't that of network gear, or it would have ended by itself. But it can have got another one that is.
		var gear bool
		if err := tx.QueryRow(ctx, `SELECT is_network_gear($1,$2,$3,$4)`, org, a.Device, a.Space, a.IP).Scan(&gear); err != nil {
			return err
		}
		if gear {
			if err := endFor(ctx, tx, org, a.Device, isGear); err != nil {
				return err
			}
			return Refusal("approval_ended")
		}
		// Such as an exclusion that wasn't there when it was read. That can be over soon, and until then the config keeps the
		// login back. Whatever else is for good ends the approval by itself, or can't be saved while there is one.
		return Refusal("not_now")
	}
	start, end := h.GetStartedAt().AsTime(), h.GetCompletedAt().AsTime()
	if !valid(start, issued, received) || !valid(end, issued, received) || end.Before(start) {
		return Refusal("clock")
	}
	groups := map[string]*pb.Group{}
	complete := false
	whole := h.GetComplete()
	for _, problem := range h.GetErrors() {
		if problem.GetCode() != pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED {
			whole = false
		}
	}
	for _, g := range c.GetSingle().GetGroups() {
		complete = complete || g.GetComplete()
		whole = whole && g.GetComplete()
		name := g.GetMibObject()
		at := g.GetObservedAt().AsTime()
		if !accepts(a.Kind, name) && (a.Kind != cfg.SingleDevice_KIND_STORAGE || !isOwn(name)) || g.GetSequence() != seq || !valid(at, issued, received) || at.Before(start) || at.After(end) || len(g.GetCells()) > 4096 {
			return Refusal("group")
		}
		if prev := groups[name]; prev != nil {
			if !proto.Equal(prev.GetObservedAt(), g.GetObservedAt()) || prev.GetComplete() != g.GetComplete() || len(prev.GetCells())+len(g.GetCells()) > 4096 {
				return Refusal("split_group")
			}
			prev.Cells = append(prev.Cells, g.GetCells()...)
		} else {
			groups[name] = g
		}
	}
	ownModel, ownVersion, ok := takeOwn(groups)
	if !ok {
		return Refusal("cell")
	}
	for _, g := range groups {
		if !validCells(g) {
			return Refusal("cell")
		}
	}
	forgetIdleRuntime(groups)
	engine := h.GetSnmpEngine()
	id := engine.GetId()
	auth, failed := false, false
	why := ""
	// The earliest receipt bounds the device clock. A restart or a slow last
	// chunk can make a failure obsolete before the whole poll is available.
	if assembled.Before(received) {
		assembled = received
	}
	fresh := !end.Before(assembled.Add(-2 * interval(a.Kind)))
	for _, problem := range h.GetErrors() {
		switch problem.GetCode() {
		case pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
			if a.V3 && len(pinned) > 0 {
				// Unsigned SNMPv3 discovery reports can be forged on-path; do not revoke a pinned
				// v3 approval on a single OTHER_DEVICE report. Advance high_sequence if fresh and
				// let the page say since when that's so.
				if fresh {
					if _, err := tx.Exec(ctx, `UPDATE single_approvals SET high_sequence=$3, other_since=coalesce(other_since,$4) WHERE org_id=$1 AND device_id=$2`, org, a.Device, seq, end); err != nil {
						return err
					}
				}
				return Refusal("other_device")
			}
			if fresh {
				if err := endFor(ctx, tx, org, a.Device, otherDevice); err != nil {
					return err
				}
				return Refusal("approval_ended")
			}
			return Refusal("other_device")
		case pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
			// Whoever answers one question has let the eye in, whatever it says to another.
			if !complete {
				auth, failed, why = fresh, true, plain(problem.GetMessage())
			}
		}
	}
	if !failed && (complete || whole) && a.V3 && len(pinned) > 0 && len(id) > 0 && !bytes.Equal(id, pinned) {
		if !fresh {
			return Refusal("engine_conflict")
		}
		if err := endFor(ctx, tx, org, a.Device, otherDevice); err != nil {
			return err
		}
		return Refusal("approval_ended")
	}
	// SnapshotHeader.snmp_engine is reserved for signed answers. A
	// discovery engine or an incomplete group alone is never proof.
	success := !failed && (whole || complete)
	if !success && !fresh {
		return Refusal("obsolete_failure")
	}
	if a.V3 && success && (len(id) < 5 || len(id) > 32) {
		return Refusal("missing_engine")
	}
	if auth {
		if err := s.advance(ctx, tx, a, t.GetApprovalGeneration(), seq, assembled, false, false); err != nil {
			return err
		}
		// Nothing about a refusal is signed, so anybody in the network can forge one. A single one only counts. Nobody asks any
		// more once there have been three, and over an hour, because some devices lock a user out who keeps trying.
		since := end
		if authRefusedSince != nil && authRefusedSince.Before(since) {
			since = *authRefusedSince
		}
		count := authRefusalCount + 1
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET auth_refused_since=$3, auth_refusal_count=$4, high_sequence=$5, refused_why=$6 WHERE org_id=$1 AND device_id=$2`,
			org, a.Device, since, count, seq, why); err != nil {
			return err
		}
		if count >= 3 && end.Sub(since) >= time.Hour {
			// On its own, because a trigger has the eye's config written anew for it.
			_, err = tx.Exec(ctx, `UPDATE single_approvals SET auth_failed=true WHERE org_id=$1 AND device_id=$2`, org, a.Device)
		}
		return err
	}
	if a.V3 && success && len(pinned) == 0 {
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET engine_id=$3 WHERE org_id=$1 AND device_id=$2`, org, a.Device, id); err != nil {
			return err
		}
	}
	err = tx.QueryRow(ctx, `SELECT readings,boots FROM single_values WHERE org_id=$1 AND device_id=$2`, org, a.Device).Scan(&s.Readings, &s.Boots)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	s.Previous = maps.Clone(s.Stamps)
	old := maps.Clone(s.Readings)
	oldBoots := s.Boots
	reset := s.Readings == nil || success && (engine != nil && engine.GetBoots() != s.Boots || s.restarted(groups))
	if reset {
		s.Stamps = map[string]stamp{}
		s.Readings = map[string][]byte{}
		s.Boots = engine.GetBoots()
	}
	for _, g := range groups {
		at := g.GetObservedAt().AsTime()
		if at.After(received) {
			at = received
		}
		if err := s.replace(g, at); err != nil {
			return err
		}
	}
	s.updateDisks(groups["hrStorageTable"], reset || s.Previous["hrStorageTable"].At.IsZero() || s.Previous["hrStorageTable"].Failed)
	empty := h.GetComplete() && len(groups) == 0 && success
	if empty {
		if !reset {
			clear(s.Disks)
			s.Forgotten = false
		}
		s.Stamps = map[string]stamp{}
		s.Readings = map[string][]byte{}
	}
	if success && whole && a.Kind == cfg.SingleDevice_KIND_UPS {
		reported := false
		for _, g := range groups {
			reported = reported || reportsUPS(g)
		}
		if !reported {
			s.dropUPS()
			if end.After(received) {
				end = received
			}
			s.Stamps["poll"] = stamp{At: end, Sequence: seq}
		} else {
			delete(s.Stamps, "poll")
		}
	} else if len(groups) == 0 && (len(s.Stamps) == 0 || len(s.Stamps) == 1 && !s.Stamps["poll"].At.IsZero()) {
		if end.After(received) {
			end = received
		}
		s.Stamps["poll"] = stamp{At: end, Sequence: seq, Failed: !success}
	} else if len(groups) > 0 {
		delete(s.Stamps, "poll")
	}
	if success && answersAs(a.Kind, groups) {
		if err := noteKind(ctx, tx, org, a.Device, a.Kind, received); err != nil {
			return err
		}
	}
	if err := s.advance(ctx, tx, a, t.GetApprovalGeneration(), seq, assembled, reset, empty); err != nil {
		return err
	}
	// Advancing the poll writes one row. Keep the potentially large values
	// in a separate row, untouched even when uptime advances every minute.
	projection, last, next, err := s.project(a.Kind, assembled)
	if err != nil {
		return err
	}
	if success {
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET stamps=$3, high_sequence=$4, disks=$5, projection=$6, last_read_at=$7, refresh_after=$8, disks_forgotten=$9, auth_refused_since=NULL, auth_refusal_count=0, refused_why='', other_since=NULL WHERE org_id=$1 AND device_id=$2`,
			org, a.Device, s.Stamps, seq, s.Disks, projection, last, next, s.Forgotten); err != nil {
			return err
		}
	} else {
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET stamps=$3, high_sequence=$4, disks=$5, projection=$6, last_read_at=$7, refresh_after=$8, disks_forgotten=$9 WHERE org_id=$1 AND device_id=$2`,
			org, a.Device, s.Stamps, seq, s.Disks, projection, last, next, s.Forgotten); err != nil {
			return err
		}
	}
	if success && ownVersion != "" {
		// A trigger has the device classified anew. If the eye says nothing about it, it hasn't asked this time, or got no answer.
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET said_model=$3, said_version=$4 WHERE org_id=$1 AND device_id=$2 AND told_maker<>'' AND (said_model,said_version) IS DISTINCT FROM ($3,$4)`,
			org, a.Device, ownModel, ownVersion); err != nil {
			return err
		}
	}
	if old != nil && oldBoots == s.Boots && maps.EqualFunc(old, s.Readings, bytes.Equal) {
		return nil
	}
	_, err = tx.Exec(ctx, `INSERT INTO single_values(org_id,device_id,boots,readings) VALUES($1,$2,$3,$4)
 ON CONFLICT(org_id,device_id) DO UPDATE SET boots=excluded.boots,readings=excluded.readings`, org, a.Device, s.Boots, s.Readings)
	return err
}

type Reading struct {
	Kind, Object string
	Token        string
	Hidden       bool
	Sequence     uint64
	OnBattery    bool
	Line
	At    time.Time
	Stale bool
}

func Current(ctx context.Context, q db.Querier, org, device string, now time.Time) ([]Reading, error) {
	var s snapshot
	var kind cfg.SingleDevice_Kind
	err := q.QueryRow(ctx, `SELECT a.kind,v.readings,a.stamps,a.disks,a.disks_forgotten FROM single_values v JOIN single_approvals a USING(org_id,device_id) WHERE org_id=$1 AND device_id=$2`, org, device).Scan(&kind, &s.Readings, &s.Stamps, &s.Disks, &s.Forgotten)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.lines(kind, now)
}

// Preview says what Current would after a first reading with these groups, so that a test shows what the page will.
func Preview(kind cfg.SingleDevice_Kind, groups []*pb.Group, now time.Time) ([]Reading, error) {
	s := snapshot{Stamps: map[string]stamp{}, Readings: map[string][]byte{}}
	whole, reported := len(groups) > 0, false
	byName := map[string]*pb.Group{}
	for _, g := range groups {
		if !accepts(kind, g.GetMibObject()) || !validCells(g) {
			return nil, Refusal("cell")
		}
		byName[g.GetMibObject()] = g
	}
	forgetIdleRuntime(byName)
	for _, g := range groups {
		// All of them are from one reading, whatever number the eye gave it.
		one := &pb.Group{MibObject: g.GetMibObject(), Sequence: 1, Complete: g.GetComplete(), Cells: g.GetCells(), LeftOut: g.GetLeftOut()}
		if err := s.replace(one, now); err != nil {
			return nil, err
		}
		whole = whole && g.GetComplete()
		reported = reported || reportsUPS(g)
	}
	if kind == cfg.SingleDevice_KIND_UPS && whole && !reported {
		s.dropUPS()
		s.Stamps["poll"] = stamp{At: now, Sequence: 1}
	}
	return s.lines(kind, now)
}

// answersAs is whether a device has what it's read as. An empty answer to the question is none.
func answersAs(kind cfg.SingleDevice_Kind, groups map[string]*pb.Group) bool {
	for name, g := range groups {
		if !g.GetComplete() {
			continue
		}
		switch kind {
		case cfg.SingleDevice_KIND_PRINTER:
			if strings.HasPrefix(name, "prtMarker") && len(Measure(g)) > 0 || name == "prtGeneralTable" && len(Measure(g)) > 0 {
				return true
			}
		case cfg.SingleDevice_KIND_UPS:
			if reportsUPS(g) {
				return true
			}
		case cfg.SingleDevice_KIND_STORAGE:
			// Everything has a memory.
			if name == "hrStorageTable" && slices.ContainsFunc(Measure(g), func(l Line) bool { return l.Percent != nil || l.diskAtLimit }) {
				return true
			}
		}
	}
	return false
}

// noteKind remembers that. Most of the time it's known already, and then nothing is written.
func noteKind(ctx context.Context, tx pgx.Tx, org, device string, kind cfg.SingleDevice_Kind, at time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO single_kinds(org_id,device_id,kind,since) SELECT $1,$2,$3,$4
 WHERE NOT EXISTS (SELECT FROM single_kinds WHERE org_id=$1 AND device_id=$2 AND kind=$3)
 ON CONFLICT(org_id,device_id) DO UPDATE SET kind=excluded.kind,since=excluded.since`, org, device, int32(kind), at)
	return err
}

// reportsUPS is whether there's anything in a group that the standard for battery backups has.
func reportsUPS(g *pb.Group) bool {
	return strings.HasPrefix(g.GetMibObject(), "ups") && g.GetComplete() && len(Measure(g)) > 0
}

func (s *snapshot) dropUPS() {
	for name := range s.Stamps {
		if strings.HasPrefix(name, "ups") {
			delete(s.Stamps, name)
			delete(s.Readings, name)
		}
	}
}

// lines says what there is to show of a snapshot.
func (s *snapshot) lines(kind cfg.SingleDevice_Kind, now time.Time) ([]Reading, error) {
	var names []string
	for k, st := range s.Stamps {
		if now.Sub(st.At) < lifetime {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	var out []Reading
	var leftOut uint32
	var colors map[colorKey]string
	if stamp := s.Stamps["prtMarkerColorantTable"]; stamp.Sequence != 0 && stamp.Sequence == s.Stamps["prtMarkerSuppliesTable"].Sequence && now.Sub(stamp.At) < lifetime {
		var group pb.Group
		if err := proto.Unmarshal(s.Readings["prtMarkerColorantTable"], &group); err != nil {
			return nil, err
		}
		colors = colorants(&group)
	}
	for _, name := range names {
		st := s.Stamps[name]
		var g pb.Group
		if err := proto.Unmarshal(s.Readings[name], &g); err != nil {
			return nil, err
		}
		if name == "hrStorageTable" {
			leftOut = g.GetLeftOut()
		}
		if name == "sysUpTime" && now.Sub(s.Stamps["hrSystemUptime"].At) < lifetime && s.Stamps["hrSystemUptime"].Ticks != nil {
			continue
		}
		if name == "hrSystemUptime" && st.Ticks == nil && s.Stamps["sysUpTime"].Ticks != nil && now.Sub(s.Stamps["sysUpTime"].At) < lifetime {
			continue
		}
		if name == "upsSecondsOnBattery" && len(g.GetCells()) == 1 && g.GetCells()[0].GetNumber() == 0 {
			continue
		}
		if name == "prtMarkerColorantTable" {
			continue
		}
		lines := measure(&g, colors)
		if st.Ticks != nil {
			label := "Running for"
			if name == "sysUpTime" {
				label = "SNMP running for"
			}
			// Stale devices must not appear to keep running after the last observation.
			lines = []Line{{Label: label, Value: elapsed(time.Duration(*st.Ticks) * 10 * time.Millisecond)}}
		}
		if len(lines) == 0 {
			value := "Not reported"
			if st.Failed {
				value = "Couldn’t read"
			} else if kind == cfg.SingleDevice_KIND_UPS && name == "poll" {
				value = "This device reports no standard UPS readings."
			}
			label := map[string]string{"poll": "UPS", "prtGeneralTable": "Serial number", "prtMarkerTable": "Pages", "prtMarkerSuppliesTable": "Supplies", "hrStorageTable": "Disks", "upsOutputSource": "Power", "upsBatteryStatus": "Battery", "upsEstimatedMinutesRemaining": "Time left", "upsEstimatedChargeRemaining": "Charge", "upsSecondsOnBattery": "On battery", "sysUpTime": "SNMP running for", "hrSystemUptime": "Running for"}[name]
			if name == "poll" && kind != cfg.SingleDevice_KIND_UPS {
				label = "Status"
			}
			lines = []Line{{Label: label, Value: value}}
		}
		for _, line := range lines {
			category := map[cfg.SingleDevice_Kind]string{cfg.SingleDevice_KIND_UPS: "ups", cfg.SingleDevice_KIND_STORAGE: "storage", cfg.SingleDevice_KIND_PRINTER: "printer"}[kind]
			onBattery := name == "upsOutputSource" && len(g.GetCells()) == 1 && g.GetCells()[0].GetNumber() == 5
			var d Disk
			if line.Field == "volume" {
				d = s.Disks[line.Index]
			}
			out = append(out, Reading{Token: d.Token, Hidden: d.Hidden, Line: line, At: st.At, Stale: now.Sub(st.At) >= 2*interval(kind), Kind: category, Object: name, Sequence: st.Sequence, OnBattery: onBattery})
		}
	}
	if leftOut > 0 && len(out) > 0 {
		what, them := fmt.Sprintf("%s more disks aren’t shown", grouped(int64(leftOut))), "them"
		if leftOut == 1 {
			what, them = "One more disk isn’t shown", "it"
		}
		out = append(out, Reading{Kind: "storage", Object: "poll", Line: Line{Value: what + ", and no alert watches " + them + ". There are too many for one reading, so the deepest folders are left out."}, At: out[0].At, Sequence: out[0].Sequence, Stale: out[0].Stale})
	}
	if s.Forgotten && len(out) > 0 {
		out = append(out, Reading{Kind: "storage", Object: "poll", Line: Line{Value: "Some hidden disks couldn’t be identified after a restart. Check which disks to hide again."}, At: out[0].At, Sequence: out[0].Sequence, Stale: out[0].Stale})
	}
	return out, nil
}

func Expire(ctx context.Context, q db.Querier, org string, now time.Time) error {
	// In the same order as everybody else. What somebody has right now is for the next time.
	_, err := q.Exec(ctx, `WITH due AS (
 SELECT org_id,device_id FROM single_approvals
 WHERE org_id=$1 AND EXISTS (SELECT FROM jsonb_each(stamps) WHERE (value->>'At')::timestamptz<=$2)
 ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE SKIP LOCKED
 ), trimmed AS (
 UPDATE single_approvals a SET
 projection=CASE WHEN last_read_at<=$2 THEN NULL ELSE projection END,
 refresh_after=CASE WHEN last_read_at<=$2 THEN NULL ELSE refresh_after END,
 last_read_at=CASE WHEN last_read_at<=$2 THEN NULL ELSE last_read_at END,
 disks=CASE WHEN (stamps->'hrStorageTable'->>'At')::timestamptz<=$2 THEN '{}'::jsonb ELSE disks END,stamps=stamps-ARRAY(SELECT key FROM jsonb_each(a.stamps) WHERE (value->>'At')::timestamptz<=$2)
 FROM due WHERE a.org_id=due.org_id AND a.device_id=due.device_id
 RETURNING a.org_id,a.device_id,a.stamps
 ), removed AS (
 DELETE FROM single_values v USING trimmed t WHERE v.org_id=t.org_id AND v.device_id=t.device_id AND t.stamps='{}'
 )
 UPDATE single_values v SET readings=readings-ARRAY(SELECT k FROM jsonb_object_keys(v.readings) k WHERE NOT t.stamps ? k)
 FROM trimmed t WHERE v.org_id=t.org_id AND v.device_id=t.device_id AND t.stamps<>'{}'`, org, now.Add(-lifetime))
	return err
}

func uptimeTicks(g *pb.Group) (int64, bool) {
	if !g.GetComplete() || len(g.GetCells()) != 1 {
		return 0, false
	}
	n, ok := g.GetCells()[0].GetValue().(*pb.Cell_Number)
	if !ok || n.Number < 0 || n.Number > math.MaxUint32 {
		return 0, false
	}
	return n.Number, true
}

func (s snapshot) restarted(groups map[string]*pb.Group) bool {
	for _, name := range []string{"hrSystemUptime", "sysUpTime"} {
		g := groups[name]
		ticks, ok := uptimeTicks(g)
		if previous := s.Stamps[name].Ticks; ok && previous != nil && ticks < *previous {
			return true
		}
	}
	return false
}
