package single

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// SearchValues contains only currently searchable values. The approval holds
// the next transition time. The index changes only on a transition.
type SearchValues struct {
	Power   string    `json:"power,omitempty"`
	Runtime []float64 `json:"runtime,omitempty"`
	Toner   []float64 `json:"toner,omitempty"`
	Ink     []float64 `json:"ink,omitempty"`
	Volume  []float64 `json:"volume,omitempty"`
	Stale   string    `json:"snmp,omitempty"`
}

func Silence(kind cfg.SingleDevice_Kind) time.Duration { return max(10*time.Minute, 5*interval(kind)) }

func (s snapshot) project(kind cfg.SingleDevice_Kind, now time.Time) (*SearchValues, *time.Time, *time.Time, error) {
	var last, next *time.Time
	out := &SearchValues{}
	schedule := func(at time.Time) {
		if now.Before(at) && (next == nil || at.Before(*next)) {
			next = &at
		}
	}
	for name, st := range s.Stamps {
		if st.Failed || name == "poll" || name == "prtMarkerColorantTable" || now.Sub(st.At) >= lifetime {
			continue
		}
		var g pb.Group
		if err := proto.Unmarshal(s.Readings[name], &g); err != nil {
			return nil, nil, nil, err
		}
		measured := st.Ticks != nil
		for _, l := range Measure(&g) {
			if name == "hrStorageTable" && (l.Field != "volume" || s.Disks[l.Index].Hidden) {
				continue
			}
			measured = true
			if l.Number == nil || now.Sub(st.At) >= 2*interval(kind) {
				continue
			}
			schedule(st.At.Add(2 * interval(kind)))
			n := *l.Number
			switch l.Field {
			case "power":
				if n == 5 {
					out.Power = "battery"
				}
			case "runtime":
				out.Runtime = []float64{n}
			case "toner":
				out.Toner = append(out.Toner, n)
			case "ink":
				out.Ink = append(out.Ink, n)
			case "volume":
				out.Volume = append(out.Volume, n)
			}
		}
		if measured && (last == nil || st.At.After(*last)) {
			last = &st.At
		}
	}
	if last == nil {
		return nil, nil, nil, nil
	}
	if now.Sub(*last) >= Silence(kind) {
		out.Stale = "stale"
		schedule(last.Add(lifetime))
	} else {
		schedule(last.Add(Silence(kind)))
	}
	return out, last, next, nil
}

// Refresh updates deadlines only under the same approval lock as poll acceptance.
func Refresh(ctx context.Context, tx pgx.Tx, org, device string, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT a.device_id,a.kind,a.stamps,a.disks,v.readings FROM single_approvals a JOIN single_values v USING(org_id,device_id)
 WHERE a.org_id=$1 AND (($2='' AND a.refresh_after<=$3) OR a.device_id=$2)
 ORDER BY a.refresh_after LIMIT 1000 FOR UPDATE OF a SKIP LOCKED`, org, device, now)
	if err != nil {
		return err
	}
	type due struct {
		id   string
		kind cfg.SingleDevice_Kind
		snapshot
	}
	batch, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (d due, err error) {
		err = r.Scan(&d.id, &d.kind, &d.Stamps, &d.Disks, &d.Readings)
		return
	})
	if err != nil {
		return err
	}
	for _, d := range batch {
		values, last, next, err := d.project(d.kind, now)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET projection=$3,last_read_at=$4,refresh_after=$5 WHERE org_id=$1 AND device_id=$2`, org, d.id, values, last, next); err != nil {
			return err
		}
	}
	return nil
}

// HideDisk validates the opaque token under the same lock as acceptance.
// Returning to the alert set always starts with a new streak.
func HideDisk(ctx context.Context, tx pgx.Tx, org, id, token string, hidden bool, now time.Time) (bool, error) {
	var disks map[string]Disk
	var stamps map[string]Stamp
	err := tx.QueryRow(ctx, `SELECT disks,stamps FROM single_approvals WHERE org_id=$1 AND device_id=$2 AND kind=3 FOR UPDATE`, org, id).Scan(&disks, &stamps)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if now.Sub(stamps["hrStorageTable"].At) >= lifetime {
		return false, nil
	}
	for k, d := range disks {
		if d.Token != token || token == "" {
			continue
		}
		if d.Hidden == hidden {
			return true, nil
		}
		for index, row := range disks {
			row.Uncertain = false
			disks[index] = row
		}
		d.Uncertain = false
		d.Hidden = hidden
		disks[k] = d
		if _, err = tx.Exec(ctx, `UPDATE single_approvals SET disks=$3,disks_forgotten=false WHERE org_id=$1 AND device_id=$2`, org, id, disks); err != nil {
			return false, err
		}
		_, err = tx.Exec(ctx, `UPDATE single_alerts SET states=states-$3::text WHERE org_id=$1 AND device_id=$2 AND states ? $3`, org, id, k)
		if err == nil {
			err = Refresh(ctx, tx, org, id, now)
		}
		return true, err
	}
	return false, nil
}
