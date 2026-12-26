package single

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"maps"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/query"
)

// A new token also invalidates a form left open across a restart or row reuse.
type Disk struct {
	Identity, Token string
	Hidden          bool
	Uncertain       bool `json:",omitempty"`
}

type Crossing struct {
	Label, Value string
	At           time.Time
	Restored     time.Time `json:",omitzero"`
}

type State struct {
	Identity         string `json:",omitempty"`
	Streak, Recovery int
	Active, Pending  bool
	HealthySince     time.Time  `json:",omitzero"`
	Told             time.Time  `json:",omitzero"`
	Events           []Crossing `json:",omitempty"`
}

func (s *State) observe(term query.Term, line Line, previous, at, now time.Time, span, repeat time.Duration) {
	power := term.Field.Name == "power"
	if previous.IsZero() || !at.Before(previous.Add(span)) || !now.Before(previous.Add(span)) {
		s.Streak, s.Recovery = 0, 0
	}
	if line.Number == nil {
		if !power || line.Value == "" {
			s.Streak, s.Recovery = 0, 0
		}
		return
	}
	match := term.MatchesReading(*line.Number)
	if power && len(s.Events) > 0 {
		last := &s.Events[len(s.Events)-1]
		if match && s.Active {
			last.Restored = time.Time{}
		} else if !match && last.Restored.IsZero() && !at.Before(last.At) {
			last.Restored = at
		}
	}
	if !now.Before(at.Add(span)) && (!power || !match) {
		s.Streak, s.Recovery = 0, 0
		return
	}
	if !match {
		s.Streak = 0
		if s.Active {
			s.Recovery++
			if s.Recovery >= 2 {
				s.Active = false
				s.Recovery = 0
			}
		}
		return
	}
	s.Recovery = 0
	if !s.Active && !power && s.Streak == 0 {
		s.Streak = 1
		return
	}
	s.Streak = 0
	if !s.Active || repeat > 0 && !s.Pending && !s.Told.IsZero() && at.Sub(s.Told) >= repeat {
		if !s.Pending || power {
			s.Events = append(s.Events, Crossing{Label: line.Label, Value: line.Value, At: at})
		}
		s.Pending = true
	}
	s.Active = true
}

// recover is observe for a reading that has no value because all is well again. Two in a row end an alert, as they do with one.
func (s *State) recover(previous, at, now time.Time, span time.Duration) {
	s.Streak = 0
	if previous.IsZero() || !at.Before(previous.Add(span)) {
		s.Recovery = 0
	}
	if !s.Active || !now.Before(at.Add(span)) {
		s.Recovery = 0
		return
	}
	if s.Recovery++; s.Recovery >= 2 {
		s.Active, s.Recovery = false, 0
	}
}

// offBattery is whether the same reading says that a battery backup doesn't run on battery. Many have no time left to tell then,
// or say 0.
func (s snapshot) offBattery(seq uint64) bool {
	st := s.Stamps["upsOutputSource"]
	if st.Failed || st.Sequence != seq {
		return false
	}
	var g pb.Group
	if proto.Unmarshal(s.Readings["upsOutputSource"], &g) != nil || len(g.GetCells()) != 1 {
		return false
	}
	switch g.GetCells()[0].GetNumber() {
	case 3, 4, 6, 7: // on mains, past the battery, and with a voltage that's raised or lowered
		return true
	}
	return false
}

var groupOf = map[string]string{"toner": "prtMarkerSuppliesTable", "ink": "prtMarkerSuppliesTable", "volume": "hrStorageTable", "power": "upsOutputSource", "runtime": "upsEstimatedMinutesRemaining"}

// The index and the immutable columns identify a row. Never use display text
// alone, nor include counters whose ordinary changes would reset a streak.
func identity(r row) string {
	h := sha256.New()
	for _, k := range []string{"hrStorageType", "hrStorageDescr", "prtMarkerSuppliesMarkerIndex", "prtMarkerSuppliesColorantIndex", "prtMarkerSuppliesType", "prtMarkerSuppliesDescription", "prtMarkerSuppliesSupplyUnit", "prtMarkerSuppliesMaxCapacity"} {
		if c := r[k]; c != nil {
			_, _ = fmt.Fprintf(h, "%q:%d:%q:%q;", k, c.GetNumber(), c.GetText(), c.GetOid())
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// After a restart the row number is no evidence. Only a unique match in
// both tables can transfer a hidden choice or an active rule to another index.
func (s *snapshot) updateDisks(g *pb.Group, reset bool) {
	if !g.GetComplete() {
		return
	}
	next := map[string]Disk{}
	old := map[string]string{}
	counts := map[string]int{}
	for k, d := range s.Disks {
		old[d.Identity] = k
		counts[d.Identity]++
	}
	lines := linesFor(g, nil, true)
	current := map[string]int{}
	for _, l := range lines {
		if l.Field == "volume" {
			current[l.Identity]++
		}
	}
	s.From = map[string]string{}
	reused := map[string]bool{}
	for _, l := range lines {
		if l.Field != "volume" {
			continue
		}
		k := l.Index
		if reset {
			k = ""
			if counts[l.Identity] == 1 && current[l.Identity] == 1 {
				k = old[l.Identity]
			}
		}
		d := s.Disks[k]
		if d.Identity != l.Identity && !reset && counts[l.Identity] == 1 && current[l.Identity] == 1 {
			if leftKey := leftDiskPrefix + l.Identity; s.Disks[leftKey].Identity == l.Identity {
				k, d = leftKey, s.Disks[leftKey]
			}
		}
		if d.Identity != l.Identity {
			d = Disk{Identity: l.Identity, Token: rand.Text()}
		} else {
			s.From[l.Index] = k
			reused[k] = true
			if reset {
				d.Token = rand.Text()
			}
		}
		next[l.Index] = d
	}
	// One that the eye has left out this time, because there are too many, is still there. What somebody has said about it stays.
	// If another disk took its old row number (for instance after a restart), a uniquely identified disk is kept by its identity
	// until it fits in the table again.
	if g.GetLeftOut() > 0 {
		for k, d := range s.Disks {
			if reused[k] || len(next) >= maxDisks {
				continue
			}
			if reset {
				d.Token = rand.Text()
			}
			if _, taken := next[k]; !taken {
				next[k] = d
			} else if counts[d.Identity] == 1 && current[d.Identity] == 0 {
				next[leftDiskPrefix+d.Identity] = d
			}
		}
	}
	s.Forgotten = false
	if reset {
		ambiguous := map[string]bool{}
		for _, d := range s.Disks {
			if (d.Hidden || d.Uncertain) && (counts[d.Identity] != 1 || current[d.Identity] != 1) {
				ambiguous[d.Identity] = true
			}
		}
		for k, d := range next {
			if ambiguous[d.Identity] {
				d.Uncertain = true
				next[k] = d
			}
		}
	}
	for _, d := range next {
		s.Forgotten = s.Forgotten || d.Uncertain
	}
	s.Disks = next
}

// maxDisks is as many as an eye looks at.
const maxDisks = 1024

// leftDiskPrefix marks disks kept by identity while left out of a truncated table after their old row number was reused.
const leftDiskPrefix = "left:"

type ruleState struct {
	ID, Search, Mode string
	Repeat           time.Duration
	Rows             map[string]State
}

// Read without tuple locks on the steady path. Only a transition takes
// rule locks. Re-read after locking so a concurrent edit or delivery wins.
func (s snapshot) advance(ctx context.Context, tx pgx.Tx, a Approval, gen string, seq uint64, now time.Time, reset, empty bool) error {
	var changed []string
	for pass := 0; pass < 2; pass++ {
		sql := `SELECT r.rule_id,q.normalized,r.mode,r.repeat_every FROM alert_rules r JOIN saved_searches q USING(org_id,search_id)
 WHERE r.org_id=$1 AND r.enabled AND q.normalized ~ '^(power|runtime|toner|ink|volume):' AND ($2::text[] IS NULL OR r.rule_id=ANY($2))
 ORDER BY r.rule_id`
		if pass == 1 {
			sql += " FOR SHARE OF r,q"
		}
		rows, err := tx.Query(ctx, sql, a.Org, changed)
		if err != nil {
			return err
		}
		rules, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r ruleState, err error) {
			err = row.Scan(&r.ID, &r.Search, &r.Mode, &r.Repeat)
			return
		})
		if err != nil || len(rules) == 0 {
			return err
		}
		states := map[string]map[string]State{}
		rows, err = tx.Query(ctx, `SELECT rule_id,states FROM single_alerts WHERE org_id=$1 AND generation=$2 AND ($3::text[] IS NULL OR rule_id=ANY($3))`, a.Org, gen, changed)
		if err != nil {
			return err
		}
		var id string
		var state map[string]State
		_, err = pgx.ForEachRow(rows, []any{&id, &state}, func() error { states[id] = state; state = nil; return nil })
		if err != nil {
			return err
		}
		var saves []ruleState
		terms := map[string]query.Term{}
		values := map[string][]Line{}
		leftOut := map[string]bool{}
		for _, r := range rules {
			term, ok := terms[r.Search]
			if !ok {
				var mixed bool
				term, mixed = query.ParseStored(r.Search, 7).ReadingRule()
				if mixed || term.Field == nil {
					continue
				}
				terms[r.Search] = term
			}
			field := term.Field.Name
			name := groupOf[field]
			if !accepts(a.Kind, name) {
				continue
			}
			st := s.Stamps[name]
			if r.Mode != "every_time" {
				r.Repeat = 0
			}
			r.Rows = maps.Clone(states[r.ID])
			for k, v := range r.Rows {
				v.Events = append([]Crossing(nil), v.Events...)
				if reset {
					v.Streak, v.Recovery = 0, 0
					if field == "runtime" {
						v.Active = false
					}
				}
				r.Rows[k] = v
			}
			if r.Rows == nil {
				r.Rows = map[string]State{}
			}
			if st.Sequence != seq || st.Failed {
				if empty && (field == "volume" || field == "ink" || field == "toner") {
					clear(r.Rows)
				}
				for k, v := range r.Rows {
					v.Streak, v.Recovery = 0, 0
					r.Rows[k] = v
				}
			} else {
				if _, ok := values[name]; !ok {
					var g pb.Group
					if err := proto.Unmarshal(s.Readings[name], &g); err != nil {
						return err
					}
					var colors map[colorKey]string
					if name == "prtMarkerSuppliesTable" && s.Stamps["prtMarkerColorantTable"].Sequence == seq {
						var c pb.Group
						if err := proto.Unmarshal(s.Readings["prtMarkerColorantTable"], &c); err != nil {
							return err
						}
						colors = colorants(&c)
					}
					values[name], leftOut[name] = linesFor(&g, colors, true), g.GetLeftOut() > 0
				}
				next := map[string]State{}
				for _, l := range values[name] {
					if l.Field != field || field == "volume" && s.Disks[l.Index].Hidden {
						continue
					}
					k := l.Index
					if field == "volume" {
						k = s.From[l.Index]
					}
					v := r.Rows[k]
					if v.Identity != l.Identity {
						v = State{Identity: l.Identity}
					}
					v.observe(term, l, s.Previous[name].At, st.At, now, 2*interval(a.Kind), r.Repeat)
					next[l.Index] = v
				}
				// Nobody knows how a disk is that was left out this time, so an alert about it neither ends nor comes again.
				reusedAlert := map[string]bool{}
				if field == "volume" {
					for _, l := range values[name] {
						if l.Field == field {
							if prevKey := s.From[l.Index]; prevKey != "" {
								reusedAlert[prevKey] = true
							}
						}
					}
				}
				for k, v := range r.Rows {
					if reusedAlert[k] || !leftOut[name] || !v.Active || len(next) >= maxDisks {
						continue
					}
					v.Streak, v.Recovery = 0, 0
					if _, there := next[k]; !there {
						next[k] = v
					} else if field == "volume" {
						if leftKey := leftDiskPrefix + v.Identity; s.Disks[leftKey].Identity == v.Identity {
							next[leftKey] = v
						}
					}
				}
				if field == "power" || field == "runtime" {
					if len(next) == 0 {
						v := r.Rows["[]"]
						if field == "runtime" && s.offBattery(seq) {
							v.recover(s.Previous[name].At, st.At, now, 2*interval(a.Kind))
						} else {
							v.Streak, v.Recovery = 0, 0
						}
						next["[]"] = v
					}
				}
				r.Rows = next
			}
			if len(r.Rows) == 0 && len(states[r.ID]) == 0 || reflect.DeepEqual(r.Rows, states[r.ID]) {
				continue
			}
			if pass == 0 {
				changed = append(changed, r.ID)
			} else {
				saves = append(saves, r)
			}
		}
		if len(changed) == 0 {
			return nil
		}
		if len(saves) == 0 {
			continue
		}
		_, err = tx.Exec(ctx, `INSERT INTO single_alerts(org_id,device_id,generation,rule_id,states)
 SELECT $1,$2,$3,x->>'ID',x->'Rows' FROM jsonb_array_elements($4::jsonb) x
 ON CONFLICT(org_id,generation,rule_id) DO UPDATE SET states=excluded.states WHERE single_alerts.states IS DISTINCT FROM excluded.states`, a.Org, a.Device, gen, saves)
		return err
	}
	return nil
}

func Fresh(kind cfg.SingleDevice_Kind, stamps map[string]Stamp, field string, now time.Time) bool {
	st := stamps[groupOf[field]]
	return !st.Failed && now.Sub(st.At) < 2*interval(kind)
}
