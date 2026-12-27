package notifier

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

const (
	// Of what a device has many of, an alert shows a few.
	maxAddresses = 10
	maxHosts     = 10
)

// triggerOf returns the trigger that an event sets off, or "" if it's none that people can
// subscribe to.
func triggerOf(ev *eventsv1.Event) alert.Trigger {
	switch ev.GetDetail().(type) {
	case *eventsv1.Event_DeviceNew:
		return alert.NewDevice
	case *eventsv1.Event_DeviceStale:
		if unwatched(ev) {
			return ""
		}
		return alert.DeviceGone
	case *eventsv1.Event_DeviceIpChanged:
		return alert.IPChanged
	case *eventsv1.Event_DeviceIpConflict:
		if ev.GetDeviceIpConflict().GetDisputed() {
			return "" // that's told once for all of them, see aboutDisagreement
		}
		return alert.IPConflict
	case *eventsv1.Event_DeviceConflict:
		return alert.MACConflict
	case *eventsv1.Event_DeviceHostnameChanged:
		return alert.HostnameChanged
	case *eventsv1.Event_DhcpRogueServer:
		return alert.RogueDHCP
	case *eventsv1.Event_GatewayNew:
		return alert.NewGateway
	case *eventsv1.Event_DhcpNetworkFull, *eventsv1.Event_DhcpNetworkFreed:
		return alert.DHCPFull
	case *eventsv1.Event_EyeOffline, *eventsv1.Event_EyeOnline, *eventsv1.Event_EyeUnapproved, *eventsv1.Event_EyeCopied, *eventsv1.Event_EyeElsewhere, *eventsv1.Event_EyeBack, *eventsv1.Event_EyeOverrun,
		*eventsv1.Event_EyeLastWatch, *eventsv1.Event_EyeDisagreement, *eventsv1.Event_SwitchClaimsHost, *eventsv1.Event_BusFilling, *eventsv1.Event_BusSetAside, *eventsv1.Event_DiskFilling, *eventsv1.Event_DiskFreed,
		*eventsv1.Event_DeletionAnnounced, *eventsv1.Event_DeletionDone,
		*eventsv1.Event_BusSuspended, *eventsv1.Event_BusUnguarded, *eventsv1.Event_BusGuarded, *eventsv1.Event_WorkerUnguarded, *eventsv1.Event_WorkerGuarded:
		return alert.EyeOffline
	case *eventsv1.Event_SearchUnreliable, *eventsv1.Event_SearchReliable:
		return alert.EyeOffline
	case *eventsv1.Event_SwitchUnread, *eventsv1.Event_SwitchReadAgain:
		return alert.EyeOffline
	case *eventsv1.Event_GearQuestion, *eventsv1.Event_SwitchPortErrors, *eventsv1.Event_SwitchPowerShort, *eventsv1.Event_SwitchPowerRefused:
		return alert.NetworkGear // nobody has to get up for that
	case *eventsv1.Event_SigninGuessing:
		return alert.Guessing
	case *eventsv1.Event_NotificationFailed: // a line of its own, because the list above gets longer all the time
		return alert.EyeOffline
	case *eventsv1.Event_DeviceMoved:
		return alert.MACMoved
	case *eventsv1.Event_DeviceVlanChanged:
		return alert.VLANChanged
	case *eventsv1.Event_DeviceNewOnPort:
		return alert.NewOnPort
	case *eventsv1.Event_SwitchOnPort:
		return alert.SwitchOnPort
	case *eventsv1.Event_ServiceOpened:
		return alert.NewService
	case *eventsv1.Event_ServiceClosed:
		return alert.ServiceGone
	case *eventsv1.Event_ServiceCertChanged:
		return alert.CertChanged
	case *eventsv1.Event_ServiceCertExpiring:
		return alert.CertExpiring
	case *eventsv1.Event_ServiceHostkeyChanged:
		return alert.HostkeyChanged
	case *eventsv1.Event_ServiceDatabaseOpen:
		return alert.OpenDatabase
	case *eventsv1.Event_ServiceUncommon:
		return alert.Uncommon
	case *eventsv1.Event_ServicePageChanged, *eventsv1.Event_ServiceSiteChanged:
		return alert.PageChanged
	case *eventsv1.Event_WorkerShutOut, *eventsv1.Event_RangeRoundsStopped, *eventsv1.Event_DeviceRoundsOff:
		return alert.EveryPort
	case *eventsv1.Event_VulnNew:
		return alert.NewVuln
	case *eventsv1.Event_VulnKev:
		return alert.KEVMatch
	case *eventsv1.Event_VulnNamed:
		return alert.KEVNamed
	case *eventsv1.Event_VulnEpss:
		return alert.EPSSAlarm
	case *eventsv1.Event_RuleMatched:
		return alert.ForRule(ev.GetRuleMatched().GetRuleId())
	case *eventsv1.Event_RuleFailing, *eventsv1.Event_RuleWorksAgain:
		return alert.EyeOffline // or that of a rule: see tellOfRules
	}
	return ""
}

// device is what the database says about a device now.
type device struct {
	alert.Device
	site     *alert.Ref
	lastSeen time.Time
}

// label is what to call the device in a title, and where it is, if that says more.
func (d *device) label() (who, at alert.Text) {
	if len(d.Addresses) > 0 {
		at = alert.Say(value(d.Addresses[0].IP))
	}
	switch {
	case d.Name != "":
		return alert.Say(alert.From(d.Name)), at
	case at != nil:
		return at, nil
	case len(d.MACs) > 0:
		return alert.Say(value(d.MACs[0].MAC)), nil
	}
	return alert.Say("a device without a name"), nil
}

func value(s string) alert.Part { return alert.Part{Text: s, Kind: alert.Value} }

func join(texts ...any) alert.Text {
	var all alert.Text
	for _, t := range texts {
		switch t := t.(type) {
		case alert.Text:
			all = append(all, t...)
		default:
			all = append(all, alert.Say(t)...)
		}
	}
	return all
}

// describe says what an event is about, with what the database knows by now. randomized
// reports whether it's about a device that makes up its MAC address.
func (n *Notifier) describe(ctx context.Context, q db.Querier, ev *eventsv1.Event, trigger alert.Trigger) (what *alert.Event, randomized bool, err error) {
	what = &alert.Event{ID: ev.GetEventId(), Trigger: trigger, OccurredAt: ev.GetOccurredAt().AsTime().UTC(), Details: map[string]any{}}
	ids := []string{}
	if ev.DeviceId != nil {
		ids = append(ids, ev.GetDeviceId())
	}
	for _, h := range ev.GetDeviceIpConflict().GetHosts() {
		if h.GetGateway() == nil {
			ids = append(ids, h.GetDeviceId())
		}
	}
	for _, m := range ev.GetRuleMatched().GetMatches() {
		ids = append(ids, m.GetDeviceId())
	}
	ids = append(ids, ev.GetEyeDisagreement().GetDeviceIds()...)
	if c := ev.GetSwitchClaimsHost(); c != nil {
		ids = append(ids, c.GetClaimedDeviceId())
	}
	devices, err := n.devices(ctx, q, ev.GetOrgId(), ids)
	if err != nil {
		return nil, false, err
	}
	d := &device{Device: alert.Device{ID: ev.GetDeviceId()}}
	if known := devices[ev.GetDeviceId()]; known != nil {
		d = known
		what.Device, what.Site = &d.Device, d.site
	}
	who, at := d.label()
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: join(v...)})
	}
	about := func() {
		if d.Name != "" {
			fact("Device", alert.From(d.Name))
		}
	}
	addresses := func(label string) {
		for _, a := range d.Addresses {
			fact(label, value(a.IP))
		}
	}
	macs := func() {
		for _, m := range d.MACs {
			switch {
			case d.Randomized:
				fact("MAC address", value(m.MAC), " (random)")
			case m.Vendor != "":
				fact("MAC address", value(m.MAC), ", ", alert.From(m.Vendor))
			default:
				fact("MAC address", value(m.MAC))
			}
		}
	}

	switch detail := ev.GetDetail().(type) {
	case *eventsv1.Event_DeviceNew:
		what.Title = join("New device: ", who)
		if at != nil {
			what.Title = join(what.Title, " at ", at)
		}
		if since := ev.GetDeviceNew().GetVisitorSince(); since != nil {
			fact("Was a visitor since", since.AsTime().UTC().Format("2 January 2006"))
		}
		about()
		addresses("IP address")
		macs()

	case *eventsv1.Event_DeviceStale:
		seen := detail.DeviceStale.GetLastSeenAt().AsTime().UTC()
		what.Details["last_seen_at"] = seen
		what.Title = join("Device gone: ", who)
		if at != nil {
			what.Title = join(what.Title, ", last at ", at)
		}
		about()
		fact("Last seen", seen.Format("2006-01-02 15:04 MST"))
		addresses("Last IP address")
		macs()

	case *eventsv1.Event_DeviceIpChanged:
		c := detail.DeviceIpChanged
		from, to := addr(c.GetOldIp()), addr(c.GetNewIp())
		space, err := named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, ev.GetOrgId(), c.GetAddressSpaceId())
		if err != nil {
			return nil, false, err
		}
		what.Details["new_ip"], what.Details["address_space"] = to, space
		if d.Name == "" {
			// It would go by the address that's in the title already.
			if who = alert.Say("a device without a name"); len(d.MACs) > 0 {
				who = alert.Say(value(d.MACs[0].MAC))
			}
		}
		what.Title = join("IP address changed: ", who, " is now at ", value(to))
		about()
		if from != "" {
			what.Details["old_ip"] = from
			fact("Old IP address", value(from))
		}
		fact("New IP address", value(to))
		macs()

	case *eventsv1.Event_DeviceIpConflict:
		c := detail.DeviceIpConflict
		ip := addr(c.GetIp())
		space, err := named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, ev.GetOrgId(), c.GetAddressSpaceId())
		if err != nil {
			return nil, false, err
		}
		what.Title = alert.Say("IP address conflict: several devices use ", value(ip))
		fact("IP address", value(ip))
		// Whoever takes over the address of a network's gateway gets to see everybody's traffic.
		if id := c.GetPolledDeviceId(); id != "" {
			if known := devices[id]; known != nil {
				id = known.ID // it may have been merged
			}
			polled, err := named(ctx, q, `SELECT name FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2`, ev.GetOrgId(), id)
			if err != nil {
				return nil, false, err
			}
			what.Title = join("Somebody else uses the address of ", alert.From(polled.Name), ": ", value(ip))
			what.Details["polled_device"] = polled
		}
		if slices.ContainsFunc(c.GetHosts(), func(h *eventsv1.DeviceIpConflict_Host) bool { return h.GetGateway() != nil }) {
			what.Title = alert.Say("Somebody else uses the address of a gateway: ", value(ip))
			if ev.DeviceId == nil {
				what.Title = alert.Say("Several virtual gateways use ", value(ip))
			}
		}
		var hosts []map[string]any
		for i, h := range c.GetHosts() {
			mac, name, id := net.HardwareAddr(h.GetMac()).String(), "", h.GetDeviceId()
			if known := devices[id]; known != nil {
				name, id = known.Name, known.ID
			}
			host := map[string]any{"device_id": id, "name": name, "mac": mac}
			hosts = append(hosts, host)
			var protocol string
			var group uint32
			if h.GetGateway() != nil {
				protocol, group = groupOf(h.GetGateway())
				host["gateway"] = map[string]any{"protocol": strings.ToLower(protocol), "group": group}
			}
			if i >= maxHosts {
				continue
			}
			if protocol != "" {
				fact("Used by", "the virtual gateway of ", protocol, " group ", group, ", ", value(mac))
			} else if name != "" {
				fact("Used by", alert.From(name), ", ", value(mac))
			} else {
				fact("Used by", value(mac))
			}
		}
		what.Details["ip"], what.Details["address_space"], what.Details["hosts"] = ip, space, hosts
		if len(c.GetAlsoIps()) > 0 {
			var also []string
			for i, b := range c.GetAlsoIps() {
				if also = append(also, addr(b)); i < maxAddresses {
					fact("They also share", value(addr(b)))
				}
			}
			what.Details["also_ips"] = also
			fact("What it can be", "mostly one machine with two network cards in the same network, such as by cable and over Wi-Fi. But somebody who answers for both looks the same")
			fact("What to do", "if it's one machine, nothing. If you don't know both of them, find out what's there")
		}

	case *eventsv1.Event_DeviceConflict:
		if err := inSeveralNetworks(ctx, q, ev.GetOrgId(), detail.DeviceConflict, d, what); err != nil {
			return nil, false, err
		}

	case *eventsv1.Event_DeviceHostnameChanged:
		c := detail.DeviceHostnameChanged
		what.Details["old_hostname"], what.Details["new_hostname"] = c.GetOldHostname(), c.GetNewHostname()
		if c.GetNewHostname() == "" {
			what.Title = alert.Say("Hostname gone: ", alert.From(c.GetOldHostname()))
			fact("Old hostname", alert.From(c.GetOldHostname()))
		} else {
			what.Title = alert.Say("Hostname changed: ", alert.From(c.GetOldHostname()), " is now ", alert.From(c.GetNewHostname()))
			fact("Old hostname", alert.From(c.GetOldHostname()))
			fact("New hostname", alert.From(c.GetNewHostname()))
		}
		addresses("IP address")
		macs()

	case *eventsv1.Event_DhcpRogueServer:
		if err := rogue(ctx, q, ev.GetOrgId(), detail.DhcpRogueServer, what); err != nil {
			return nil, false, err
		}
		if n.cfg.PublicURL != "" {
			what.URL = n.cfg.PublicURL + "/monitor/events?type=dhcp.rogue_server"
		}

	case *eventsv1.Event_GatewayNew:
		if err := gateway(ctx, q, ev.GetOrgId(), detail.GatewayNew, d, what); err != nil {
			return nil, false, err
		}

	case *eventsv1.Event_EyeOffline, *eventsv1.Event_EyeOnline:
		if err := n.aboutEyes(ctx, q, ev, what); err != nil {
			return nil, false, err
		}

	case *eventsv1.Event_DeviceMoved, *eventsv1.Event_DeviceVlanChanged, *eventsv1.Event_DeviceNewOnPort:
		about()
		if err := aboutPlace(ctx, q, ev, who, what); err != nil {
			return nil, false, err
		}
		addresses("IP address")
		macs()

	case *eventsv1.Event_SwitchOnPort:
		if err := aboutSwitchOnPort(ctx, q, ev.GetOrgId(), detail.SwitchOnPort, what); err != nil {
			return nil, false, err
		}

	case *eventsv1.Event_RuleMatched:
		if err := n.matched(ctx, q, ev.GetOrgId(), detail.RuleMatched, devices, what); err != nil {
			return nil, false, err
		}

	case *eventsv1.Event_RuleFailing, *eventsv1.Event_RuleWorksAgain:
		n.aboutTroubledRules(ev, what)

	case *eventsv1.Event_EyeUnapproved:
		if err := n.aboutUnapproved(ctx, q, ev.GetOrgId(), detail.EyeUnapproved, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_EyeElsewhere, *eventsv1.Event_EyeBack:
		u := ev.GetEyeElsewhere()
		state, words := "elsewhere", " is in another network than before, so nothing is read there."
		if u == nil {
			u, state, words = ev.GetEyeBack(), "back", " is back."
		}
		site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, ev.GetOrgId(), u.GetSiteId())
		if err != nil {
			return nil, false, err
		}
		what.Site = &site
		what.Title = alert.Say("The eye ", alert.From(u.GetName()), words)
		what.Details["state"] = state
		what.Details["eyes"] = []map[string]any{{"id": u.GetEyeId(), "name": u.GetName()}}
		if n.cfg.PublicURL != "" {
			what.URL = n.cfg.PublicURL + "/settings/eyes/" + u.GetEyeId()
		}
	case *eventsv1.Event_EyeCopied:
		if err := n.aboutCopied(ctx, q, ev.GetOrgId(), detail.EyeCopied, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_EyeOverrun:
		if err := n.aboutOverrun(ctx, q, ev.GetOrgId(), detail.EyeOverrun, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_EyeDisagreement:
		if err := n.aboutDisagreement(ctx, q, ev.GetOrgId(), detail.EyeDisagreement, devices, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_SwitchClaimsHost:
		if err := aboutClaim(ctx, q, ev.GetOrgId(), detail.SwitchClaimsHost, devices, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_EyeLastWatch:
		if err := n.aboutLastWatch(ctx, q, ev.GetOrgId(), detail.EyeLastWatch, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_BusFilling:
		aboutFilling(detail.BusFilling, what)
	case *eventsv1.Event_SigninGuessing:
		n.aboutGuessing(detail.SigninGuessing, who, what)
	case *eventsv1.Event_BusSetAside:
		aboutSetAside(detail.BusSetAside, what)
	case *eventsv1.Event_BusSuspended:
		if err := n.aboutSuspended(ctx, q, ev.GetOrgId(), detail.BusSuspended, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_BusUnguarded:
		aboutUnguarded(detail.BusUnguarded, what)
	case *eventsv1.Event_WorkerUnguarded:
		n.aboutUnguardedWorker(detail.WorkerUnguarded, what)
	case *eventsv1.Event_SwitchUnread:
		n.aboutUnread(detail.SwitchUnread, what)
	case *eventsv1.Event_GearQuestion:
		n.aboutGear(detail.GearQuestion, what)
	case *eventsv1.Event_SwitchPortErrors:
		n.aboutPortErrors(detail.SwitchPortErrors, what.OccurredAt, what)
	case *eventsv1.Event_SwitchPowerShort:
		n.aboutPowerShort(detail.SwitchPowerShort, what)
	case *eventsv1.Event_SwitchPowerRefused:
		n.aboutPowerRefused(detail.SwitchPowerRefused, what)
	case *eventsv1.Event_WorkerShutOut:
		n.aboutShutOut(detail.WorkerShutOut, what)
	case *eventsv1.Event_RangeRoundsStopped:
		if err := n.aboutStoppedRounds(ctx, q, ev.GetOrgId(), detail.RangeRoundsStopped, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_DeviceRoundsOff:
		what.Title = join("Not scanning every port any more: ", who)
		if detail.DeviceRoundsOff.GetUntil() != nil {
			what.Title = join("Stopped answering while every port was being scanned: ", who)
		}
		about()
		addresses("IP address")
		roundsOff(detail.DeviceRoundsOff, what)
	case *eventsv1.Event_SwitchReadAgain:
		s := detail.SwitchReadAgain
		what.Title = alert.Say("It's read again: ", alert.From(s.GetName()))
		n.aboutSwitch("switch_read_again", s.GetInfrastructureDeviceId(), s.GetName(), what)
	case *eventsv1.Event_WorkerGuarded:
		w := detail.WorkerGuarded
		what.Title = alert.Say("The firewall guard on a worker's host is in place again: ", alert.From(w.GetName()))
		n.aboutWorker("worker_guarded", w.GetWorkerId(), w.GetName(), what)
	case *eventsv1.Event_BusGuarded:
		what.Title = alert.Say("Somebody looks for floods on the message bus again")
		what.Details["state"] = "bus_guarded"
	case *eventsv1.Event_DiskFilling:
		aboutDisk(detail.DiskFilling, what)

	case *eventsv1.Event_SearchUnreliable:
		aboutSearch(detail.SearchUnreliable, what)

	case *eventsv1.Event_SearchReliable:
		what.Title, what.Details["state"] = alert.Say("The search is all right again"), "search_reliable"
	case *eventsv1.Event_DiskFreed:
		aboutRoom(detail.DiskFreed, what)
	case *eventsv1.Event_DhcpNetworkFull:
		if err := n.aboutDHCPNetwork(ctx, q, ev.GetOrgId(), detail.DhcpNetworkFull, true, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_DhcpNetworkFreed:
		if err := n.aboutDHCPNetwork(ctx, q, ev.GetOrgId(), detail.DhcpNetworkFreed, false, what); err != nil {
			return nil, false, err
		}
	case *eventsv1.Event_DeletionAnnounced:
		n.aboutDeletion(detail.DeletionAnnounced, what)
	case *eventsv1.Event_DeletionDone:
		n.aboutDeleted(detail.DeletionDone, what)
	case *eventsv1.Event_NotificationFailed:
		n.aboutBroken(detail.NotificationFailed, what)
	}
	if v := vulnerabilitiesOf(ev); v != nil {
		if err := aboutVulnerabilities(ctx, q, ev, v, d, what); err != nil {
			return nil, false, err
		}
	}
	if at := serviceOf(ev); at != nil {
		if err := aboutService(ctx, q, ev, at, d, what); err != nil {
			return nil, false, err
		}
	}
	if err := siteOfSwitch(ctx, q, ev.GetOrgId(), what); err != nil {
		return nil, false, err
	}
	if what.Site != nil {
		fact("Site", alert.From(what.Site.Name))
	}
	return what, d.Randomized, nil
}

// rogue describes a DHCP server that isn't supposed to be there. It's where the eye is that
// heard it.
func rogue(ctx context.Context, q db.Querier, orgID string, d *eventsv1.DhcpRogueServer, what *alert.Event) error {
	server := alert.Text{}
	switch s := d.GetServer().(type) {
	case *eventsv1.DhcpRogueServer_ServerIp:
		ip := addr(s.ServerIp)
		what.Details["server_ip"] = ip
		server = alert.Say(value(ip))
	case *eventsv1.DhcpRogueServer_ServerDuid:
		duid := hex.EncodeToString(s.ServerDuid)
		what.Details["server_duid"] = duid
		if len(duid) > 64 {
			duid = duid[:64] + "…"
		}
		server = alert.Say("the DUID ", value(duid))
	}
	eye, err := heardBy(ctx, q, orgID, d.GetEyeId(), what)
	if err != nil {
		return err
	}
	what.Details["interface"] = d.GetInterface()
	what.Title = join("Unknown DHCP server: ", server)
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Server", Value: server},
		alert.Fact{Label: "Heard by", Value: alert.Say("the eye ", alert.From(eye.Name), " on ", alert.From(d.GetInterface()))})
	if d.RangeId != nil {
		what.Details["range_id"] = d.GetRangeId()
		cidr, err := named(ctx, q, `SELECT cidr::text FROM ranges WHERE org_id = $1 AND range_id = $2`, orgID, d.GetRangeId())
		if err != nil {
			return err
		}
		if cidr.Name != cidr.ID {
			what.Facts = append(what.Facts, alert.Fact{Label: "Network", Value: alert.Say(value(cidr.Name))})
		}
	}
	return nil
}

// heardBy looks up the eye that an event is from. Where it is, is where that happened.
func heardBy(ctx context.Context, q db.Querier, orgID, id string, what *alert.Event) (alert.Ref, error) {
	eye := alert.Ref{ID: id, Name: id}
	var siteID, site *string
	rows, err := q.Query(ctx, `
		SELECT e.name, s.site_id, s.name FROM eyes e LEFT JOIN sites s USING (org_id, site_id) WHERE e.org_id = $1 AND e.eye_id = $2`, orgID, id)
	if err == nil {
		_, err = pgx.ForEachRow(rows, []any{&eye.Name, &siteID, &site}, func() error { return nil })
	}
	if err != nil {
		return eye, fmt.Errorf("notifier: looking up an eye: %w", err)
	}
	if siteID != nil {
		what.Site = &alert.Ref{ID: *siteID, Name: *site}
	}
	what.Details["eye"] = eye
	return eye, nil
}

// groupOf is what people call a virtual gateway: its protocol, whichever version of it, and its group.
func groupOf(g *eventsv1.VirtualGateway) (protocol string, group uint32) {
	return strings.TrimRight(strings.TrimPrefix(g.GetProtocol().String(), "PROTOCOL_"), "0123456789"), g.GetGroup()
}

// gateway describes a virtual gateway that nobody had seen before.
func gateway(ctx context.Context, q db.Querier, orgID string, g *eventsv1.GatewayNew, d *device, what *alert.Event) error {
	eye, err := heardBy(ctx, q, orgID, g.GetEyeId(), what)
	if err != nil {
		return err
	}
	space, err := named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, orgID, g.GetAddressSpaceId())
	if err != nil {
		return err
	}
	at, err := placeOf(ctx, q, orgID, g.GetPluggedIn())
	if err != nil {
		return err
	}
	ip, mac := addr(g.GetIp()), net.HardwareAddr(g.GetMac()).String()
	protocol, group := groupOf(g.GetGateway())
	what.Title = alert.Say("New virtual gateway: ", value(ip))
	fact := func(label string, v alert.Text) { what.Facts = append(what.Facts, alert.Fact{Label: label, Value: v}) }
	fact("Address space", alert.Say(alert.From(space.Name)))
	fact("Set up as", alert.Say(protocol, " group ", group, ", with ", value(mac)))
	seen := alert.Say("the eye ", alert.From(eye.Name))
	if g.GetInterface() != "" {
		seen = join(seen, " on ", alert.From(g.GetInterface()))
		what.Details["interface"] = g.GetInterface()
	}
	fact("Seen by", seen)
	if g.SaidBy != nil {
		from := net.HardwareAddr(g.GetSaidBy()).String()
		what.Details["said_by"] = from
		said := alert.Say(value(from))
		if d.Name != "" {
			said = join(alert.From(d.Name), ", ", said)
		}
		if at != nil {
			what.Details["plugged_in"] = at
			said = join(said, ", ", at.where())
		}
		fact("Announced by", said)
	}
	fact("What to do", alert.Say("nothing, if somebody has set up routers that share this address. If not, find out who wants to be the gateway there"))
	what.Details["ip"], what.Details["address_space"], what.Details["mac"] = ip, space, mac
	what.Details["protocol"], what.Details["group"] = strings.ToLower(protocol), group
	return nil
}

// addr writes an address that came in bytes. "" means there was none.
func addr(b []byte) string {
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return ""
	}
	return a.Unmap().String()
}

// named looks up what something is called. If it's not there any more, that's its ID.
func named(ctx context.Context, q db.Querier, sql, orgID, id string) (alert.Ref, error) {
	ref := alert.Ref{ID: id, Name: id}
	rows, err := q.Query(ctx, sql, orgID, id)
	if err == nil {
		_, err = pgx.ForEachRow(rows, []any{&ref.Name}, func() error { return nil })
	}
	if err != nil {
		return ref, fmt.Errorf("notifier: looking up a name: %w", err)
	}
	return ref, nil
}

// devices looks devices up. One that was merged into another is found under its old ID, and is
// the other one.
func (n *Notifier) devices(ctx context.Context, q db.Querier, orgID string, ids []string) (map[string]*device, error) {
	found := map[string]*device{}
	if len(ids) == 0 {
		return found, nil
	}
	fail := func(err error) (map[string]*device, error) {
		return nil, fmt.Errorf("notifier: looking up devices: %w", err)
	}
	rows, err := q.Query(ctx, `
		SELECT i.id, d.device_id, d.randomized, d.last_seen, s.site_id, s.name,
			coalesce(`+called.Own+`, '')
		FROM (SELECT DISTINCT unnest($2::text[]) AS id) i
		LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = i.id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, i.id)
		LEFT JOIN sites s ON s.org_id = $1 AND s.site_id = d.site_id`, orgID, ids)
	if err != nil {
		return fail(err)
	}
	var asked string
	var d device
	var siteID, site *string
	byID := map[string][]*device{}
	_, err = pgx.ForEachRow(rows, []any{&asked, &d.ID, &d.Randomized, &d.lastSeen, &siteID, &site, &d.Name}, func() error {
		c := d
		if siteID != nil {
			c.site = &alert.Ref{ID: *siteID, Name: *site}
		}
		if n.cfg.PublicURL != "" {
			c.URL = n.cfg.PublicURL + "/device/" + c.ID
		}
		found[asked] = &c
		byID[c.ID] = append(byID[c.ID], &c)
		return nil
	})
	if err != nil {
		return fail(err)
	}
	var known []string
	for id := range byID {
		known = append(known, id)
	}

	// The addresses it has, or else the last one in each address space.
	rows, err = q.Query(ctx, `
		SELECT device_id, host(ip), address_space_id, name FROM (
			SELECT b.device_id, b.ip, b.address_space_id, coalesce(s.name, b.address_space_id) AS name,
				b.closed_at IS NULL AS held, bool_or(b.closed_at IS NULL) OVER (PARTITION BY b.device_id) AS holds,
				row_number() OVER (PARTITION BY b.device_id, b.address_space_id, b.closed_at IS NULL ORDER BY b.last_held DESC, b.ip) AS nth,
				row_number() OVER (PARTITION BY b.device_id, b.closed_at IS NULL ORDER BY `+inventory.AddressRank+`, b.ip, b.address_space_id) AS place
			FROM bindings b LEFT JOIN address_spaces s USING (org_id, address_space_id)
			WHERE b.org_id = $1 AND b.device_id = ANY ($2) AND (b.closed_at IS NULL OR b.close_reason NOT IN ('contested', 'merged'))
		) q WHERE held AND place <= $3 OR NOT holds AND nth = 1
		ORDER BY device_id, place, address_space_id`, orgID, known, maxAddresses)
	if err != nil {
		return fail(err)
	}
	var id string
	var a alert.Address
	if _, err := pgx.ForEachRow(rows, []any{&id, &a.IP, &a.Space.ID, &a.Space.Name}, func() error {
		for _, d := range byID[id] {
			d.Addresses = append(d.Addresses, a)
		}
		return nil
	}); err != nil {
		return fail(err)
	}

	rows, err = q.Query(ctx, `
		SELECT DISTINCT device_id, mac::text, vendor FROM device_macs WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY 1, 2`, orgID, known)
	if err != nil {
		return fail(err)
	}
	var m alert.MAC
	if _, err := pgx.ForEachRow(rows, []any{&id, &m.MAC, &m.Vendor}, func() error {
		for _, d := range byID[id] {
			if len(d.MACs) < maxAddresses {
				d.MACs = append(d.MACs, m)
			}
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	return found, nil
}
