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
		if d.Identity != l.Identity {
			d = Disk{Identity: l.Identity, Token: rand.Text()}
		} else {
			s.From[l.Index] = k
			if reset {
				d.Token = rand.Text()
			}
		}
		next[l.Index] = d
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
					values[name] = linesFor(&g, colors, true)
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
				if field == "power" || field == "runtime" {
					if len(next) == 0 {
						v := r.Rows["[]"]
						v.Streak, v.Recovery = 0, 0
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
