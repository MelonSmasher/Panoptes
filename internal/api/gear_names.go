package api

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/called"
)

// genericGearName matches placeholder hostnames such as localhost, unknown, none, default, or openwrt.
var genericGearName = regexp.MustCompile(called.Reads())

// usableGearName returns a cleaned name for gear that was put in by itself, or "" if the name says nothing:
// empty, unprintable, one of systemd-resolved's made-up names, a bare IP address, a generic placeholder such
// as localhost, or the device's own model or maker.
func usableGearName(raw, model, maker string) string {
	s := cutTo(strings.Join(strings.Fields(raw), " "), 60)
	s, err := checkSettingName(s)
	if err != nil || s == "" || identity.Nobodys(s) {
		return ""
	}
	trimmed := strings.TrimSuffix(s, ".")
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return ""
	}
	label, _, _ := strings.Cut(trimmed, ".")
	if genericGearName.MatchString(label) {
		return ""
	}
	if model != "" && strings.EqualFold(trimmed, strings.TrimSpace(model)) {
		return ""
	}
	if maker != "" && strings.EqualFold(trimmed, strings.TrimSpace(maker)) {
		return ""
	}
	return s
}

// gearNameWithAddress appends an address in parentheses, trimming the base if needed to stay within maxSettingName.
func gearNameWithAddress(name, address string) string {
	room := maxSettingName - len(address) - 3
	if room < 1 {
		return cutTo(address, maxSettingName)
	}
	return fmt.Sprintf("%s (%s)", cutTo(name, room), address)
}

// gearNameCandidates returns candidate names in order of preference for gear with cleaned usable name (or "").
func gearNameCandidates(name, address, suffix string) []string {
	var out []string
	if name != "" {
		out = append(out, name, gearNameWithAddress(name, address))
	}
	out = append(out, address)
	for n := 2; n < 100; n++ {
		out = append(out, fmt.Sprintf("%s (%d)", address, n))
	}
	if suffix != "" {
		out = append(out, gearNameWithAddress(address, suffix))
	}
	return out
}

// freeGearNameExcluding picks a free in-service name for gear, ignoring excludeID (empty for a new record).
func freeGearNameExcluding(ctx context.Context, tx pgx.Tx, orgID, excludeID, raw, address string) (string, error) {
	name := usableGearName(raw, "", "")
	for _, candidate := range gearNameCandidates(name, address, randomPart(db.NewID())) {
		n, err := checkSettingName(candidate)
		if err != nil {
			continue
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices WHERE org_id = $1 AND name = $2 AND out_of_service_at IS NULL AND infrastructure_device_id <> $3)`, orgID, n, excludeID).Scan(&taken); err != nil {
			return "", fmt.Errorf("looking for a name: %w", err)
		}
		if !taken {
			return n, nil
		}
	}
	return "", fmt.Errorf("there's no free name for the device at %s", address)
}

// gearNamed is one in-service device considered when keeping auto-added gear named by what it calls itself.
type gearNamed struct {
	id, name, deviceID string
	at                 netip.Addr
	auto               bool
	system             string
	model              string
	maker              string
}

type gearModelMaker struct {
	model, maker string
}

// loadGearModelMaker reads model and maker facts for the given inventory device IDs in one query.
func (t *tender) loadGearModelMaker(ctx context.Context, deviceIDs []string) (map[string]gearModelMaker, error) {
	out := make(map[string]gearModelMaker, len(deviceIDs))
	if len(deviceIDs) == 0 {
		return out, nil
	}
	rows, err := t.tx.Query(ctx, `SELECT device_id, fact, value FROM device_facts_now
		WHERE org_id = $1 AND device_id = ANY ($2) AND fact IN ('model', 'maker') AND value <> ''`, t.org, deviceIDs)
	if err != nil {
		return nil, fmt.Errorf("reading gear model and maker: %w", err)
	}
	var id, fact, value string
	if _, err := pgx.ForEachRow(rows, []any{&id, &fact, &value}, func() error {
		mm := out[id]
		switch fact {
		case "model":
			mm.model = value
		case "maker":
			mm.maker = value
		}
		out[id] = mm
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading gear model and maker: %w", err)
	}
	return out, nil
}

type gearRename struct {
	id, from, to string
}

// planGearNames computes a stable, collision-free set of renames for auto-added gear.
// Devices that already hold their preferred name keep it; duplicates get "name (address)" deterministically
// without taking turns; "name (address)" drops the address once no other device holds "name"; and devices
// stuck with one of systemd-resolved's made-up names fall back to their address even without a usable sysName.
func planGearNames(all []gearNamed) []gearRename {
	taken := make(map[string]string, len(all))
	cur := make([]string, len(all))
	want := make([]string, len(all))
	for i, d := range all {
		cur[i] = d.name
		taken[d.name] = d.id
		if d.auto {
			want[i] = usableGearName(d.system, d.model, d.maker)
		}
	}
	move := func(i int, next string) {
		delete(taken, cur[i])
		cur[i] = next
		taken[next] = all[i].id
	}
	directWins := func() {
		for {
			progress := false
			for i, d := range all {
				if !d.auto || want[i] == "" || cur[i] == want[i] {
					continue
				}
				if taken[want[i]] == "" {
					move(i, want[i])
					progress = true
				}
			}
			if !progress {
				return
			}
		}
	}
	pickFree := func(i int, base string) {
		d := all[i]
		for _, candidate := range gearNameCandidates(base, d.at.String(), randomPart(d.id)) {
			n, err := checkSettingName(candidate)
			if err != nil {
				continue
			}
			if owner := taken[n]; owner == "" || owner == d.id {
				if n != cur[i] {
					move(i, n)
				}
				return
			}
		}
	}

	// Pass 1: let everyone whose preferred name is free take it directly, repeating so freed names cascade.
	directWins()

	// Pass 2: resolve remaining auto devices whose preferred name is taken (or whose current name is nobody's).
	for i, d := range all {
		if !d.auto {
			continue
		}
		switch {
		case want[i] != "":
			if cur[i] == want[i] {
				continue
			}
			if taken[want[i]] != "" && cur[i] == gearNameWithAddress(want[i], d.at.String()) {
				continue // already disambiguated at its current address; stay put
			}
			pickFree(i, want[i])
		case identity.Nobodys(cur[i]):
			pickFree(i, "")
		}
	}

	// Pass 3: if Pass 2 broke a swap cycle, let devices claim their now-free preferred names.
	directWins()

	var out []gearRename
	for i, d := range all {
		if cur[i] != d.name {
			out = append(out, gearRename{id: d.id, from: d.name, to: cur[i]})
		}
	}
	return out
}

// nameByItself updates the names of in-service gear that was put in by itself and that nobody has named by hand,
// so each goes by what it calls itself (system_name). It writes at most one entry in the log of changes per
// renamed device and emits no events or alerts.
func (t *tender) nameByItself(ctx context.Context) error {
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id, d.name, coalesce(d.device_id, ''), d.address,
			d.by_network AND NOT d.was_by_hand AND NOT d.name_by_hand AND d.same_as IS NULL
				AND NOT coalesce(s.first_look, false)
				AND NOT EXISTS (SELECT 1 FROM infrastructure_devices p WHERE p.org_id = d.org_id AND p.split_into = d.infrastructure_device_id AND p.out_of_service_at IS NULL),
			coalesce(st.system_name, '')
		FROM infrastructure_devices d
		LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_state st USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.out_of_service_at IS NULL
		ORDER BY d.infrastructure_device_id COLLATE "C"`, t.org)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d gearNamed, err error) {
		err = row.Scan(&d.id, &d.name, &d.deviceID, &d.at, &d.auto, &d.system)
		d.at = d.at.Unmap()
		return d, err
	})
	if err != nil {
		return fmt.Errorf("reading gear names: %w", err)
	}

	// Only load model and maker for auto devices that are actually up for a rename.
	taken := make(map[string]string, len(all))
	for _, d := range all {
		taken[d.name] = d.id
	}
	var needFacts []string
	for _, d := range all {
		if !d.auto || d.deviceID == "" {
			continue
		}
		base := usableGearName(d.system, "", "")
		if base == "" || d.name == base {
			continue
		}
		if taken[base] != "" && d.name == gearNameWithAddress(base, d.at.String()) {
			continue
		}
		needFacts = append(needFacts, d.deviceID)
	}
	if len(needFacts) > 0 {
		facts, err := t.loadGearModelMaker(ctx, needFacts)
		if err != nil {
			return err
		}
		for i := range all {
			if mm, ok := facts[all[i].deviceID]; ok {
				all[i].model, all[i].maker = mm.model, mm.maker
			}
		}
	}

	renames := planGearNames(all)
	if len(renames) == 0 {
		return nil
	}

	// Track live DB names so chains and swaps never trip infrastructure_devices_one_per_name.
	live := make(map[string]string, len(all))
	curName := make(map[string]string, len(all))
	for _, d := range all {
		live[d.name] = d.id
		curName[d.id] = d.name
	}
	apply := func(id, next string) error {
		if err := t.exec(ctx, "naming gear by what it calls itself", `UPDATE infrastructure_devices SET name = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, id, next); err != nil {
			return err
		}
		delete(live, curName[id])
		curName[id] = next
		live[next] = id
		return nil
	}

	pending := renames
	for len(pending) > 0 {
		var next []gearRename
		progressed := false
		for _, r := range pending {
			if live[r.to] != "" {
				next = append(next, r)
				continue
			}
			if err := apply(r.id, r.to); err != nil {
				return err
			}
			if err := t.logged(ctx, logged{"switch.changed", r.id, r.from, compare(facts{"name": r.from}, facts{"name": r.to})}); err != nil {
				return err
			}
			progressed = true
		}
		if !progressed {
			// Pure cycle (e.g. two switches swapped names): park one on a guaranteed-free name without logging.
			r := next[0]
			var tmp string
			for {
				candidate := gearNameWithAddress(r.from, randomPart(db.NewID()))
				if live[candidate] == "" {
					tmp = candidate
					break
				}
			}
			if err := apply(r.id, tmp); err != nil {
				return err
			}
		}
		pending = next
	}
	return nil
}
