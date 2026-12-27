package api

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	reverse "github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

// facts returns what's known about a device besides its type, or nil if that's nothing.
func (s *Server) facts(ctx context.Context, orgID, id string) (*apiv1.Device_Facts, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.fact, f.value, f.several, f.probably, f.version, f.built_on, f.built_on_version, f.reasons, f.clue,
			-- When the clue was last seen. The fact isn't written again just because it was.
			CASE f.clue
				WHEN 'port' THEN (SELECT a.last_seen FROM active_services a WHERE (a.org_id, a.address_space_id, a.ip, a.transport, a.port) =
					(f.org_id, f.place->>'space', (f.place->>'ip')::inet, f.place->>'transport', (f.place->>'port')::int))
				WHEN 'announcement' THEN (SELECT a.heard_at FROM device_announcements a WHERE (a.org_id, a.mac, a.address_space_id, a.kind, a.name) =
					(f.org_id, (f.place->>'mac')::macaddr, f.place->>'space', f.place->>'kind', coalesce(f.place->>'name', '')))
				WHEN 'neighbor' THEN NULL -- see below
				WHEN 'directory' THEN CASE f.rule WHEN '`+classify.BySignIn+`'
					THEN (SELECT max(d.last_good_at) FROM device_macs m JOIN signin_seen s ON s.org_id = m.org_id AND s.mac = m.mac AND s.kind = 'computer'
						JOIN directory_computers c ON c.org_id = s.org_id AND c.object_sid = s.identity_key AND c.object_sid <> '' JOIN directory_computer_sources d ON d.org_id = c.org_id AND d.source_id = c.source_id AND d.enabled
						WHERE m.org_id = f.org_id AND m.device_id = f.device_id)
					ELSE (SELECT max(d.last_good_at) FROM device_macs m JOIN directory_computer_places p ON p.org_id = m.org_id AND p.mac = m.mac AND p.ended_at IS NULL
						JOIN directory_computers c ON c.org_id = p.org_id AND c.object_id = p.object_id JOIN directory_computer_sources d ON d.org_id = c.org_id AND d.source_id = c.source_id AND d.enabled
						WHERE m.org_id = f.org_id AND m.device_id = f.device_id) END
				ELSE (SELECT CASE f.clue WHEN 'units' THEN t.units_at WHEN 'snmp' THEN t.system_at END
					FROM infrastructure_devices i JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
					WHERE i.org_id = f.org_id AND i.device_id = f.device_id ORDER BY t.answered_at DESC LIMIT 1)
			END, coalesce(s.ends::text, ''), coalesce(s.regular::text, ''), coalesce(s.probable, false), coalesce(s.shared, false)
		FROM device_facts_now f LEFT JOIN device_support s
			ON f.fact = 'os' AND s.org_id = f.org_id AND s.device_id = f.device_id
		WHERE f.org_id = $1 AND f.device_id = $2`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("reading what's known about a device: %w", err)
	}
	out := &apiv1.Device_Facts{}
	some := false
	var told []*apiv1.Device_Fact
	var name, value, version, on, onVersion, clue string
	var several []string
	var probably, probable, shared bool
	var ends, regular string
	today, until := query.SupportWindow(s.now())
	var raw []byte
	var read *time.Time
	_, err = pgx.ForEachRow(rows, []any{&name, &value, &several, &probably, &version, &on, &onVersion, &raw, &clue, &read, &ends, &regular, &probable, &shared}, func() error {
		some = true
		f := &apiv1.Device_Fact{Value: value, Several: several, Probably: probably, ReadAt: timestamp(read), Source: clue}
		if clue == classify.ClueNeighbor {
			told = append(told, f)
		}
		several = nil // the next row gets a list of its own
		var reasons []classify.FactReason
		if err := json.Unmarshal(raw, &reasons); err != nil {
			return err
		}
		for _, r := range reasons {
			says := r.Says
			if name == classify.OS {
				says = classify.SystemName(says)
			}
			f.Reasons = append(f.Reasons, &apiv1.Device_Reason{Rule: r.Rule, Type: says, Because: r.Because, Overruled: r.Overruled, Why: cmp.Or(whyRules()[r.Rule], reverse.Why(r.Rule))})
		}
		switch name {
		case classify.Maker:
			out.Maker = f
		case classify.Model:
			out.Model = f
		case classify.Firmware:
			out.Firmware = f
		case classify.Serial:
			out.SerialNumber = f
		case classify.Asset:
			out.AssetId = f
		case classify.OS:
			f.Key, f.Value, f.Version = value, classify.SystemName(value), version
			for i, key := range f.GetSeveral() {
				f.Several[i] = classify.SystemName(key)
			}
			f.BuiltOn, f.BuiltOnVersion, f.Product = classify.SystemName(on), onVersion, classify.IsProductLine(value)
			if shared && ends != "" && ends < today {
				f.SupportEnd, f.SupportEnded, f.AllEditions = ends, true, true
			} else if !shared && regular != "" && regular <= until {
				f.SupportEnd, f.SupportEnded = regular, ends < today
				if ends != regular {
					f.PaidUntil, f.RegularEnded = ends, regular < today
				}
			}
			f.SupportProbable = probable && f.SupportEnd != ""
			out.System = f
		case classify.Virtual:
			f.Key, f.Value, f.ValueProbably = value, classify.HypervisorName(value), version == classify.HypervisorProbably
			out.Virtual = f
		case classify.ReverseProxy:
			f.Key, f.Value = value, reverse.Name(value)
			for i, key := range f.GetSeveral() {
				f.Several[i] = reverse.Name(key)
			}
			out.ReverseProxy = f
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading what's known about a device: %w", err)
	}
	if len(told) > 0 { // to the switch, and it has to be the same neighbor that the facts are from
		at, err := devices.ToldSwitchAt(ctx, s.pool, identity.OrgID(orgID), identity.DeviceID(id), s.now())
		if err != nil {
			return nil, fmt.Errorf("reading when a device told its switch what it is: %w", err)
		}
		for _, f := range told {
			f.ReadAt = timestamp(at)
		}
	}
	if !some {
		return nil, nil //nolint:nilnil // see above
	}
	out.Logo = s.cfg.Logos.of(out.GetMaker(), out.GetModel(), out.GetSystem())
	return out, nil
}

// hitFacts puts what's known about a device into a search result.
func hitFacts(h *apiv1.Hit, facts []indexer.Fact) {
	for _, f := range facts {
		x := &apiv1.HitFact{Value: f.Value, Several: f.Several, Probably: f.Probably}
		switch f.Fact {
		case classify.Maker:
			h.Maker = x
		case classify.Model:
			h.Model = x
		case classify.OS:
			if f.Value == "" { // it says two things, and there's no room here to say so
				continue
			}
			x.Key, x.Value, x.Version, x.Product = f.Value, classify.SystemName(f.Value), classify.OneVersion(f.Version), classify.IsProductLine(f.Value)
			h.System = x
		case classify.ReverseProxy:
			if f.Value != classify.NoProxy {
				x.Key, x.Value = f.Value, reverse.Name(f.Value)
				x.Several = slices.Clone(f.Several)
				for i, key := range x.Several {
					x.Several[i] = reverse.Name(key)
				}
				h.ReverseProxy = x
			}
		case classify.Virtual:
			if f.Value != classify.NotVirtual {
				x.Key, x.Value, x.ValueProbably = f.Value, classify.HypervisorName(f.Value), f.Version == classify.HypervisorProbably
				h.Virtual = x
			}
		}
	}
}

// ListSystems implements the service.
func (s deviceService) ListSystems(context.Context, *connect.Request[apiv1.ListSystemsRequest]) (*connect.Response[apiv1.ListSystemsResponse], error) {
	out := &apiv1.ListSystemsResponse{}
	for _, key := range classify.Systems() {
		out.Systems = append(out.Systems, &apiv1.ListSystemsResponse_System{Key: key, Name: classify.SystemName(key)})
	}
	slices.SortFunc(out.Systems, func(a, b *apiv1.ListSystemsResponse_System) int {
		return cmp.Compare(strings.ToLower(a.GetName()), strings.ToLower(b.GetName()))
	})
	return connect.NewResponse(out), nil
}

// shownFacts returns what people see of a device's maker, model, system and the like right now, by fact.
func shownFacts(ctx context.Context, tx pgx.Tx, orgID, id string) (map[string]string, error) {
	rows, _ := tx.Query(ctx, `SELECT fact, value, several FROM device_facts_now WHERE org_id = $1 AND device_id = $2`, orgID, id)
	out := map[string]string{}
	var fact, value string
	var several []string
	if _, err := pgx.ForEachRow(rows, []any{&fact, &value, &several}, func() error {
		if value != "" {
			several = []string{value}
		}
		for i := range several {
			several[i] = nameOfFact(fact, several[i])
		}
		out[fact] = strings.Join(several, ", ")
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what's known about a device: %w", err)
	}
	return out, nil
}

// nameOfFact is what people call a value: Debian for the system debian.
func nameOfFact(fact, value string) string {
	switch {
	case fact == classify.OS:
		return classify.SystemName(value)
	case fact == classify.ReverseProxy && value == classify.NoProxy:
		return "no reverse proxy"
	case fact == classify.ReverseProxy && reverse.Name(value) != "":
		return "reverse proxy with " + reverse.Name(value)
	case fact == classify.ReverseProxy && value != "":
		return "reverse proxy"
	case fact != classify.Virtual || value == "":
		return value
	case value == classify.NotVirtual:
		return "no virtual machine"
	case classify.HypervisorName(value) == "":
		return "virtual machine"
	}
	return "virtual machine on " + classify.HypervisorName(value)
}
