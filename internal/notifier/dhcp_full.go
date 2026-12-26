package notifier

import (
	"context"
	"fmt"
	"net/url"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutDHCPNetwork describes a network in which DHCP has nearly run out of addresses, or has room again.
func (n *Notifier) aboutDHCPNetwork(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.DhcpNetwork, full bool, what *alert.Event) error {
	space, err := named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, orgID, ev.GetAddressSpaceId())
	if err != nil {
		return err
	}
	if ev.GetSiteId() != "" {
		site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
		if err != nil {
			return err
		}
		what.Site = &site
	}
	all := ev.GetInUse() + ev.GetFree()
	percent := 100 * ev.GetInUse() / max(all, 1)
	what.Title = alert.Say("DHCP has room again in ", value(ev.GetNetwork()))
	what.Details["state"] = "freed"
	if full {
		what.Title = alert.Say(fmt.Sprintf("DHCP is %d%% full in ", percent), value(ev.GetNetwork()))
		what.Details["state"] = "full"
	}
	what.Facts = append(what.Facts, alert.Fact{Label: "Free", Value: alert.Say(fmt.Sprintf("%d of %d addresses", ev.GetFree(), all))})
	what.Details["network"], what.Details["address_space"], what.Details["in_use"], what.Details["free"] = ev.GetNetwork(), space, ev.GetInUse(), ev.GetFree()
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/dhcp"
		if ev.GetRangeId() != "" {
			what.URL = n.cfg.PublicURL + "/range/" + url.PathEscape(ev.GetRangeId())
		}
	}
	return nil
}
