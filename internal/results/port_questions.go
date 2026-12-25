package results

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

const (
	// askPortAgain is how long after a question a port that said nothing gets the same one again.
	askPortAgain = 30 * 24 * time.Hour
	// maxAskedPorts is how many silent ports of a device get questions in one job. A worker takes no more either.
	maxAskedPorts = 16
)

// portQuestions are all that a silent port can be asked.
var portQuestions = []enrichv1.Question{
	enrichv1.Question_QUESTION_RTSP, enrichv1.Question_QUESTION_SMB, enrichv1.Question_QUESTION_POSTGRESQL, enrichv1.Question_QUESTION_REDIS, enrichv1.Question_QUESTION_RDP,
}

// addPortQuestions says what a worker may ask on the ports of a job's device on top of the usual. It's only for computers,
// servers and storage, and only if that's certain: whatever else there is may take harm from a question that it doesn't
// know. Whoever calls it has made sure that the device is no machine, and can't be one without anybody knowing. The known
// ports have to be in the job by now.
//
//   - A port gets the question that it answered the last time, at the addresses where it did, if nobody would ask for that
//     otherwise.
//   - A port that has said nothing to anything, at any address, gets all of them, once a month.
//
// The ports that a printer prints from get none, whatever their number.
func addPortQuestions(ctx context.Context, q db.Querier, job *enrichv1.Job, now time.Time) error {
	is, err := devices.KnownToBe(ctx, q, job.GetOrgId(), job.GetDeviceId(), classify.General, "storage-misc")
	if err != nil {
		return fmt.Errorf("results: looking whether a device is a computer: %w", err)
	}
	if !is {
		return nil
	}
	_, not, err := announcedPorts(ctx, q, job)
	if err != nil {
		return err
	}
	known := map[uint32]*enrichv1.KnownPort{}
	for _, k := range job.GetKnownPorts() {
		if port := uint16(k.GetPort()); k.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && !dial.ReadOnly(port) && !not.Has(port) { //nolint:gosec // the database has only ports
			known[k.GetPort()] = k
		}
	}
	lost, err := unanswered(ctx, q, job, now.Add(-askPortAgain))
	if err != nil {
		return err
	}
	asked := func(port uint32, one enrichv1.Question) bool {
		return slices.ContainsFunc(lost, func(j *enrichv1.Job) bool {
			return slices.ContainsFunc(j.GetKnownPorts(), func(k *enrichv1.KnownPort) bool {
				return k.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && k.GetPort() == port && slices.Contains(k.GetQuestions(), one)
			})
		})
	}
	// A port is silent if it is at each of the addresses where it's open. Those that have had their questions don't count,
	// so everyone has a turn in the end.
	rows, _ := q.Query(ctx, `
		SELECT s.port, s.protocol = '' AND s.data = '' AS silent, array_agg(s.ip ORDER BY s.ip), s.protocol,
			count(*) = sum(count(*)) OVER (PARTITION BY s.port) AS everywhere,
			coalesce((SELECT array_agg(DISTINCT p.question) FROM port_questions p WHERE p.org_id = $1 AND `+isDevice("p.device_id", "$2")+` AND p.port = s.port AND p.asked_at > $4), '{}')
		FROM active_services s WHERE s.org_id = $1 AND `+isDevice("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.transport = 'tcp'
		GROUP BY s.port, s.protocol, s.protocol = '' AND s.data = '' ORDER BY s.port`,
		job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), now.Add(-askPortAgain))
	var port uint32
	var silent, everywhere bool
	var at []netip.Addr
	var protocol string
	var had []string
	ports := 0
	if _, err := pgx.ForEachRow(rows, []any{&port, &silent, &at, &protocol, &everywhere, &had}, func() error {
		k := known[port]
		switch one := contract.QuestionFor(protocol); {
		case k == nil:
		case one != enrichv1.Question_QUESTION_UNSPECIFIED && protocol == k.GetProtocol():
			k.Questions = []enrichv1.Question{one}
			if !everywhere {
				for _, ip := range at[:min(len(at), contract.MaxTargets)] {
					k.At = append(k.At, ip.Unmap().AsSlice())
				}
			}
		case silent && everywhere && ports < maxAskedPorts:
			k.Questions = slices.DeleteFunc(slices.Clone(portQuestions), func(one enrichv1.Question) bool { return slices.Contains(had, one.String()) || asked(port, one) })
			if len(k.GetQuestions()) > 0 {
				ports++
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("results: looking for silent ports: %w", err)
	}
	return nil
}

// noteSettled remembers what a job's device was asked on a port, so that it isn't asked again soon.
func (a *applier) noteSettled(ctx context.Context, s *enrichv1.Service, at time.Time) error {
	for _, one := range s.GetSettled() {
		if _, err := a.Exec(ctx, `INSERT INTO port_questions AS q (org_id, device_id, port, question, asked_at)
			SELECT org_id, device_id, $3, $4, $5 FROM devices WHERE org_id = $1 AND device_id = $2
			ON CONFLICT (org_id, device_id, port, question) DO UPDATE SET asked_at = greatest(q.asked_at, EXCLUDED.asked_at)`,
			a.org, a.job.GetDeviceId(), s.GetPort(), one.String(), at); err != nil {
			return fmt.Errorf("results: keeping what port %d was asked: %w", s.GetPort(), err)
		}
	}
	return nil
}
