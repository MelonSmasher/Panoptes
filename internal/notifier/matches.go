package notifier

import (
	"context"
	"fmt"
	"net/url"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// matched describes what an alert rule's search found. The rule can be gone by now, and so can the
// devices.
func (n *Notifier) matched(ctx context.Context, q db.Querier, orgID string, r *eventsv1.RuleMatched, devices map[string]*device, what *alert.Event) error {
	rule := alert.Ref{ID: r.GetRuleId(), Name: r.GetRuleName()}
	what.Details["rule"], what.Details["total"] = rule, r.GetTotal()
	if r.SiteId != nil {
		site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, r.GetSiteId())
		if err != nil {
			return err
		}
		what.Site = &site
	}
	if n.cfg.PublicURL != "" && what.Device != nil && len(r.GetMatches()) > 0 && r.GetMatches()[0].GetObservedAt() != nil {
		what.URL = n.cfg.PublicURL + "/device/" + url.PathEscape(what.Device.ID)
	} else if n.cfg.PublicURL != "" {
		rows, err := q.Query(ctx, `
			SELECT s.normalized FROM alert_rules r JOIN saved_searches s USING (org_id, search_id) WHERE r.org_id = $1 AND r.rule_id = $2`, orgID, rule.ID)
		if err != nil {
			return fmt.Errorf("notifier: looking up a rule: %w", err)
		}
		var query string
		if _, err := pgx.ForEachRow(rows, []any{&query}, func() error {
			what.URL = n.cfg.PublicURL + "/?q=" + url.QueryEscape(query)
			return nil
		}); err != nil {
			return fmt.Errorf("notifier: looking up a rule: %w", err)
		}
	}

	matches := []map[string]any{}
	var first alert.Text
	for i, m := range r.GetMatches() {
		d := &device{Device: alert.Device{ID: m.GetDeviceId()}}
		if known := devices[m.GetDeviceId()]; known != nil {
			d = known
		}
		one := map[string]any{"device_id": d.ID, "name": d.Name}
		who, at := d.label()
		text := join(who)
		if m.GetPort() != 0 {
			transport := transportName(m.GetTransport())
			one["port"], one["transport"], one["protocol"] = m.GetPort(), transport, m.GetProtocol()
			if m.Ip != nil {
				one["ip"] = addr(m.GetIp())
				place := value(endpoint(m.GetIp(), m.GetPort(), m.GetTransport()))
				if text = alert.Say(place); d.Name != "" {
					text = join(who, ", ", place)
				}
			} else {
				text = join(who, fmt.Sprintf(", port %d/%s", m.GetPort(), transport))
			}
			if m.GetProtocol() != "" {
				text = join(text, " (", alert.From(m.GetProtocol()), ")")
			}
		} else if at != nil {
			text = join(who, " at ", at)
		}
		if m.GetObservedAt() != nil {
			observed := m.GetObservedAt().AsTime().UTC()
			one["label"], one["value"], one["observed_at"] = m.GetReadingLabel(), m.GetReadingValue(), observed
			text = join(text, ", ", alert.From(m.GetReadingLabel()), " · ", alert.From(m.GetReadingValue()), " at ", observed.Format("2006-01-02 15:04 MST"))
			if m.GetRestoredAt() != nil {
				restored := m.GetRestoredAt().AsTime().UTC()
				one["restored_at"] = restored
				text = join(text, ", power back at ", restored.Format("2006-01-02 15:04 MST"))
			}
		}
		matches = append(matches, one)
		if i == 0 {
			first = text
		}
		if i < maxHosts {
			what.Facts = append(what.Facts, alert.Fact{Label: "Match", Value: text})
		}
	}
	what.Details["matches"] = matches
	name := alert.From(rule.Name)
	if r.GetTotal() == 1 {
		what.Title = join(name, ": ", first)
		return nil
	}
	what.Title = join(name, fmt.Sprintf(": %d matches", r.GetTotal()))
	if more := int(r.GetTotal()) - min(len(matches), maxHosts); more > 0 {
		what.Facts = append(what.Facts, alert.Fact{Label: "And", Value: alert.Say(fmt.Sprintf("%d more", more))})
	}
	return nil
}
