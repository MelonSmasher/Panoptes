package results

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/results/commonports"
	"github.com/melonsmasher/panoptes/internal/results/databases"
)

// openDatabase returns what kind of database a service is, if anyone can use it without a login.
func openDatabase(s *enrichv1.Service) string {
	if s.GetAccess() != enrichv1.Access_ACCESS_OPEN {
		return ""
	}
	return databases.Kind(s.GetProtocol(), s.GetProduct())
}

func summary(c *enrichv1.Certificate) *eventsv1.CertificateSummary {
	return &eventsv1.CertificateSummary{Name: c.GetSubjectCn(), Sha256: c.GetSha256(), NotAfter: c.GetNotAfter()}
}

// notable returns what's worth telling about a service, apart from its port having opened. old is
// what was there before, or nil. again says that a database was there before it couldn't be recognized
// for a while. common is asked only if it matters.
func notable(space string, ip []byte, transport eventsv1.Transport, old, s *enrichv1.Service, again bool, common func() (bool, error)) ([]func(*eventsv1.Event), error) {
	var out []func(*eventsv1.Event)
	port := s.GetPort()
	if old == nil {
		usual, err := common()
		if err != nil {
			return nil, err
		}
		if !usual {
			out = append(out, func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceUncommon{ServiceUncommon: &eventsv1.ServiceUncommon{
					AddressSpaceId: space, Ip: ip, Transport: transport, Port: port, Protocol: s.GetProtocol(),
				}}
			})
		}
	}
	if kind := openDatabase(s); kind != "" && openDatabase(old) == "" && !again {
		out = append(out, func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_ServiceDatabaseOpen{ServiceDatabaseOpen: &eventsv1.ServiceDatabaseOpen{
				AddressSpaceId: space, Ip: ip, Transport: transport, Port: port, Protocol: kind, PassedOn: proxies.Of(s).Behind(),
			}}
		})
	}
	// Both have to be known. A service that didn't say anything this time hasn't changed.
	if a, b := old.GetSsl().GetCert(), s.GetSsl().GetCert(); !foundByName(old, s) && len(a.GetSha256()) > 0 && len(b.GetSha256()) > 0 && string(a.GetSha256()) != string(b.GetSha256()) {
		out = append(out, func(ev *eventsv1.Event) {
			if anotherSite(old, s) {
				outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_OTHER_SITE)
			}
			ev.Detail = &eventsv1.Event_ServiceCertChanged{ServiceCertChanged: &eventsv1.ServiceCertChanged{
				AddressSpaceId: space, Ip: ip, Transport: transport, Port: port, Old: summary(a), New: summary(b),
			}}
		})
	}
	if a, b := old.GetSsh().GetFingerprint(), s.GetSsh().GetFingerprint(); a != "" && b != "" && a != b {
		out = append(out, func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_ServiceHostkeyChanged{ServiceHostkeyChanged: &eventsv1.ServiceHostkeyChanged{
				AddressSpaceId: space, Ip: ip, Transport: transport, Port: port, OldFingerprint: a, NewFingerprint: b,
			}}
		})
	}
	return out, nil
}

// usual reports whether a port is nothing special where a device is.
func (a *applier) usual(ctx context.Context, device identity.DeviceID, transport string, port uint32) (bool, error) {
	if a.common == nil {
		var site *string
		if err := a.QueryRow(ctx, `SELECT site_id FROM devices WHERE org_id = $1 AND device_id = $2`, a.org, device).Scan(&site); err != nil {
			return false, fmt.Errorf("results: finding out where a device is: %w", err)
		}
		if site == nil {
			site = new(string)
		}
		common, err := commonports.At(ctx, a, string(a.org), *site)
		if err != nil {
			return false, err
		}
		a.common = &common
	}
	return a.common.Has(transport, port), nil
}

// warnAboutCertificates sends an event for each certificate that expires soon, once in each place.
// It's no news if that's how its address was found when it was looked at for the first time. The
// device is indexed again either way: from now on until its certificate is replaced or runs out,
// cert_warned_for is the same as cert_not_after, and that's what gives it the tag cert-expiring.
func (r *Results) warnAboutCertificates(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	rows, _ := tx.Query(ctx, `
		UPDATE active_services s SET cert_warned_for = s.cert_not_after
		WHERE s.org_id = $1 AND NOT s.cert_expired AND s.cert_not_after > $2 AND s.cert_not_after <= $3 AND s.cert_warned_for IS DISTINCT FROM s.cert_not_after
		RETURNING `+holder+`, s.address_space_id, s.ip, s.transport, s.port, s.service,
			s.since >= s.cert_not_after - ($3::timestamptz - $2::timestamptz) AND NOT EXISTS (SELECT 1 FROM enriched_addresses e
				WHERE e.org_id = s.org_id AND e.address_space_id = s.address_space_id AND e.ip = s.ip AND e.first_looked_at < s.since), s.first_seen`,
		org, now, now.Add(r.cfg.CertWarning))
	type due struct {
		device, space, transport string
		ip                       netip.Addr
		port                     uint32
		service                  []byte
		baseline                 bool
		found                    time.Time
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d due, err error) {
		return d, row.Scan(&d.device, &d.space, &d.ip, &d.transport, &d.port, &d.service, &d.baseline, &d.found)
	})
	if err != nil {
		return fmt.Errorf("results: looking for certificates that expire: %w", err)
	}
	slices.SortFunc(list, func(a, b due) int {
		return strings.Compare(fmt.Sprint(a.space, a.ip, a.transport, a.port), fmt.Sprint(b.space, b.ip, b.transport, b.port))
	})
	for _, d := range list {
		s := &enrichv1.Service{}
		if err := proto.Unmarshal(d.service, s); err != nil {
			return fmt.Errorf("results: reading a service: %w", err)
		}
		tx.Touch(identity.DeviceID(d.device))
		news := false
		if d.baseline {
			// It's only from the first scan of the device if that wasn't over when the service was found.
			if err := tx.QueryRow(ctx, `SELECT `+arrivalWasNews("$2")+` AND NOT EXISTS (SELECT 1 FROM enrichment_schedule
				WHERE org_id = $1 AND device_id = $2 AND first_complete_at < $3)`, org, d.device, d.found).Scan(&news); err != nil {
				return fmt.Errorf("results: finding out whether a device is new: %w", err)
			}
		}
		tx.Event(&eventsv1.Event{
			OccurredAt: timestamppb.New(now), DeviceId: &d.device, Baseline: d.baseline, FirstScan: d.baseline && news,
			Detail: &eventsv1.Event_ServiceCertExpiring{ServiceCertExpiring: &eventsv1.ServiceCertExpiring{
				AddressSpaceId: d.space, Ip: d.ip.Unmap().AsSlice(), Transport: eventTransports[d.transport], Port: d.port, Certificate: summary(s.GetSsl().GetCert()),
			}},
		})
	}
	return nil
}
