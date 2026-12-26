package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// machineRules are the classifier's rules for what runs machines and buildings, for medical devices, and for adapters with
// something unknown on their serial port. Their type alone doesn't say it: a smart lamp has the same one as a controller.
var machineRules = []string{"industry-vendor", "industry-protocol", "serial-server-page", "serial-server-vendor", "serial-server-setup"}

// announcedByMachines are the services that only machines and medical devices announce, whatever port they put them on.
var announcedByMachines = func() (list []string) {
	for _, s := range takesAnything {
		if s != "_pdl-datastream._tcp" && s != "_printer._tcp" {
			list = append(list, s, strings.TrimSuffix(s, "_tcp")+"_udp")
		}
	}
	return list
}()

// askAgain is how long after a question a device gets the same one again. It's a day, with room for a scan that comes a
// bit earlier than the one before.
const askAgain = 20 * time.Hour

// wrongPortWait is how long a port that answered as something else is skipped before starting the candidate list again.
const wrongPortWait = 30 * 24 * time.Hour

// polledLately is how long an answer to a poll says that a device is a router or a switch.
const polledLately = 7 * 24 * time.Hour

// Withheld is why a device isn't asked anything on top of the usual.
type Withheld string

const (
	// WithheldMachine: something says that it runs machines, or is a medical device.
	WithheldMachine Withheld = "machine"
	// WithheldUnclassified: nobody has worked out yet what kind of device it is.
	WithheldUnclassified Withheld = "unclassified"
	// WithheldAddress: it has an address that isn't looked at, so nobody knows what's there.
	WithheldAddress Withheld = "address"
	// WithheldPorts: the job doesn't try all of the ports that a machine can have.
	WithheldPorts Withheld = "ports"
)

// orNull returns nil for the zero value, which the database has as NULL.
func orNull[T comparable](v T) *T {
	if v == *new(T) {
		return nil
	}
	return &v
}

// withheld is a reason, with the address if it's one.
type withheld struct {
	why Withheld
	ip  netip.Addr
}

// addQuestions says which questions a job's device may be asked, and its ports. A worker still asks one only where a first
// sign fits. Machines and medical devices get none, nor does a device that could be one for all that's known by now. Then it
// returns why. Whoever wanted a login for a question doesn't get it again, and everybody else gets it once a day, unless
// somebody wants a scan now.
func addQuestions(ctx context.Context, q db.Querier, job *enrichv1.Job, now time.Time) (withheld, error) {
	if is, err := isMachine(ctx, q, job.GetOrgId(), job.GetDeviceId()); err != nil || is {
		return withheld{why: WithheldMachine}, err
	}
	if why, err := isUnknown(ctx, q, job, now); err != nil || why.why != "" {
		return why, err
	}
	if err := addPortQuestions(ctx, q, job, now); err != nil {
		return withheld{}, err
	}
	rows, _ := q.Query(ctx, `SELECT question, asked_at, login_at IS NOT NULL, wrong_ports FROM questions_asked WHERE org_id = $1 AND `+isDevice("device_id", "$2"),
		job.GetOrgId(), job.GetDeviceId())
	type state struct {
		askedAt time.Time
		login   bool
		wrong   *contract.PortSet
	}
	seen := map[string]*state{}
	var qid string
	var askedAt time.Time
	var wantedLogin bool
	var wrongPorts []int32
	if _, err := pgx.ForEachRow(rows, []any{&qid, &askedAt, &wantedLogin, &wrongPorts}, func() error {
		st := seen[qid]
		if st == nil {
			st = &state{wrong: &contract.PortSet{}}
			seen[qid] = st
		}
		st.login = st.login || wantedLogin
		if askedAt.After(st.askedAt) {
			st.askedAt = askedAt
		}
		if askedAt.After(now.Add(-wrongPortWait)) {
			for _, p := range wrongPorts {
				if p > 0 && p <= 65535 {
					st.wrong.Add(uint16(p)) //nolint:gosec // checked right above
				}
			}
		}
		return nil
	}); err != nil {
		return withheld{}, fmt.Errorf("results: looking for the questions that a device has had: %w", err)
	}
	requested := job.GetReason() == enrichv1.JobReason_JOB_REASON_REQUESTED
	cutoff := now.Add(-askAgain)
	lost, err := unanswered(ctx, q, job, cutoff)
	if err != nil {
		return withheld{}, err
	}
	told, never, err := toldAlready(ctx, q, job.GetOrgId(), job.GetDeviceId())
	if err != nil {
		return withheld{}, err
	}
	for _, one := range about.Default().Questions() {
		if one.Tells != "" && (never || told[one.Tells]) {
			continue
		}
		st := seen[one.ID]
		if st != nil && (st.login || st.askedAt.After(cutoff) && !requested) {
			continue
		}
		if !requested && slices.ContainsFunc(lost, func(j *enrichv1.Job) bool { return slices.Contains(j.GetQuestions(), one.ID) }) {
			continue
		}
		job.Questions = append(job.Questions, one.ID)
		if st != nil {
			if ranges := st.wrong.Ranges(); len(ranges) > 0 {
				job.SkippedPorts = append(job.SkippedPorts, &enrichv1.SkippedPorts{Question: one.ID, Ports: ranges})
			}
		}
	}
	return withheld{}, nil
}

// toldAlready returns what a device has said without a question: "os" for the version of its system, and "firmware". What only an answer
// has said doesn't count, or else nobody would ask for the next version. never says that it's a printer or a visitor, whom nobody asks for that.
func toldAlready(ctx context.Context, q db.Querier, org, device string) (told map[string]bool, never bool, err error) {
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_types_now WHERE org_id = $1 AND device_id = $2 AND type IN ('printer', 'print server'))
		OR EXISTS (SELECT 1 FROM devices WHERE org_id = $1 AND device_id = $2 AND (untold OR visitor_since IS NOT NULL AND is_visitor(org_id, device_id)))`, org, device).Scan(&never); err != nil {
		return nil, false, fmt.Errorf("results: looking whether a device is a printer or a visitor: %w", err)
	}
	if never {
		return nil, true, nil
	}
	rows, _ := q.Query(ctx, `SELECT f.fact, coalesce(r ->> 'rule', '') FROM device_facts f CROSS JOIN LATERAL jsonb_array_elements(f.reasons) r
		WHERE f.org_id = $1 AND f.device_id = $2 AND coalesce(r ->> 'overruled', '') <> 'true' AND (f.fact = 'firmware' OR f.fact = 'os' AND r ->> 'version' <> '')`, org, device)
	told = map[string]bool{}
	var fact, rule string
	if _, err := pgx.ForEachRow(rows, []any{&fact, &rule}, func() error {
		told[fact] = told[fact] || !classify.Default().FromAnswer(rule)
		return nil
	}); err != nil {
		return nil, false, fmt.Errorf("results: looking for what a device has said by itself: %w", err)
	}
	return told, false, nil
}

// unanswered returns the jobs of a device since some time that have never ended. Their workers can have asked everything, and
// died before they could say so. So the questions of a job count as asked until somebody knows better, as with pictures. A job
// for a block alone asks nothing, and one that's at its block by now has said what it asked.
func unanswered(ctx context.Context, q db.Querier, job *enrichv1.Job, since time.Time) ([]*enrichv1.Job, error) {
	rows, _ := q.Query(ctx, `SELECT job FROM enrichment_jobs WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND issued_at > $3 AND finished_at IS NULL AND NOT block_only AND NOT phase1_done`,
		job.GetOrgId(), job.GetDeviceId(), since)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrichv1.Job, error) {
		var b []byte
		j := &enrichv1.Job{}
		return j, errors.Join(row.Scan(&b), proto.Unmarshal(b, j))
	})
	if err != nil {
		return nil, fmt.Errorf("results: looking for jobs that never ended: %w", err)
	}
	return list, nil
}

// isUnknown returns why a device could be a machine without anybody knowing, if it could: the job doesn't try all of a
// machine's ports, the classifier hasn't had its turn, or the device has an address that the job doesn't look at, whether
// it's excluded, contested or in another address space. A link-local one doesn't count: none is ever scanned, and nearly
// everybody has one.
func isUnknown(ctx context.Context, q db.Querier, job *enrichv1.Job, now time.Time) (why withheld, err error) {
	// A worker only knows of a machine's port if the job has it. Not every job has all of the usual ones.
	ports, err := contract.PortsIn(job.GetProfile().GetTcpPorts())
	if err != nil || !contract.Ports(dial.Machines()...).Within(ports) {
		return withheld{why: WithheldPorts}, err
	}
	var is bool
	if err := q.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM device_types WHERE org_id = $1 AND device_id = $2)
		OR EXISTS (SELECT 1 FROM classify_queue WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`)`, job.GetOrgId(), job.GetDeviceId()).Scan(&is); err != nil || is {
		if err != nil {
			err = fmt.Errorf("results: looking whether the classifier has seen a device: %w", err)
		}
		return withheld{why: WithheldUnclassified}, err
	}
	looked := map[netip.Addr]bool{}
	for _, t := range contract.Targets(job) {
		if ip, ok := contract.Addr(t.GetIp()); ok {
			looked[ip] = true
		}
	}
	// A router's address on the internet is never scanned, because the provider can give it to somebody else any day. That
	// would keep every router from being asked. One that has answered a poll with the login that was set for it is no
	// machine, and a port that's open on its internet side is somebody's port forwarding. If a person has excluded the address,
	// there may be a reason for that. What the installation keeps every worker away from says nothing about this one: that can
	// be the whole internet.
	var polled bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices i JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		WHERE i.org_id = $1 AND i.device_id = $2 AND t.answered_at > $3)`, job.GetOrgId(), job.GetDeviceId(), now.Add(-polledLately)).Scan(&polled); err != nil {
		return why, fmt.Errorf("results: looking whether a device is polled: %w", err)
	}
	rows, _ := q.Query(ctx, `SELECT b.address_space_id, b.ip, NOT b.contested AND NOT `+inventory.Ours+` AND NOT `+inventory.Near+`
			AND NOT EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = b.org_id AND (x.address_space_id IS NULL OR x.address_space_id = b.address_space_id) AND x.cidr >>= b.ip)
		FROM bindings b WHERE b.org_id = $1 AND `+isDevice("b.device_id", "$2")+` AND b.closed_at IS NULL ORDER BY family(b.ip), b.ip`, job.GetOrgId(), job.GetDeviceId())
	var space string
	var ip netip.Addr
	var never bool
	if _, err := pgx.ForEachRow(rows, []any{&space, &ip, &never}, func() error {
		ip = ip.Unmap()
		switch here := space == job.GetAddressSpaceId(); {
		case ip.IsLinkLocalUnicast(), here && looked[ip]:
		case here && polled && never && isPublic(ip):
		case why.why == "": // the first one will do
			why = withheld{WithheldAddress, ip}
		}
		return nil
	}); err != nil {
		return why, fmt.Errorf("results: looking for the addresses of a device: %w", err)
	}
	return why, nil
}

// shared is for internet providers, who give the same ones to many customers.
var shared = netip.MustParsePrefix("100.64.0.0/10")

func isPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !shared.Contains(ip)
}

// isMachine reports whether anything says that a device runs machines, or is a medical one: a rule of the classifier, even
// if another one knew better, a port that it has or had at any of its addresses, or something that it announces.
func isMachine(ctx context.Context, q db.Querier, org, device string) (is bool, err error) {
	rows, _ := q.Query(ctx, `
		SELECT DISTINCT port FROM (
			SELECT port FROM active_services WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = 'tcp'
			UNION ALL SELECT port FROM active_service_history WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = 'tcp'
			UNION ALL SELECT port FROM passive_services WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = 'tcp'
			UNION ALL SELECT port FROM passive_service_history WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = 'tcp') p`, org, device)
	ports, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return false, fmt.Errorf("results: looking for the ports of a machine: %w", err)
	}
	if slices.ContainsFunc(ports, func(p int32) bool { return dial.Machine(uint16(p)) }) { //nolint:gosec // the database has only ports
		return true, nil
	}
	err = q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_types t CROSS JOIN LATERAL jsonb_array_elements(t.reasons) r
			WHERE t.org_id = $1 AND `+isDevice("t.device_id", "$2")+` AND r ->> 'rule' = ANY ($3))
		OR EXISTS (SELECT 1 FROM passive_services WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND lower(fields ->> 'service') = ANY ($4))
		OR EXISTS (SELECT 1 FROM passive_service_history WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND lower(fields ->> 'service') = ANY ($4))`,
		org, device, machineRules, announcedByMachines).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("results: looking whether a device is a machine: %w", err)
	}
	return is, nil
}

// noteAsked remembers which questions a job's device was asked at an address, and which it wanted a login for. That holds
// whatever has become of the address since, and whether or not there's a later look at it. Only what something else has
// answered in place of the device says nothing about it, as far as this worker knows. What another one has found out doesn't
// count: that one can be behind a router that this one isn't behind, and then the device would be asked at every scan.
func (a *applier) noteAsked(ctx context.Context, ip netip.Addr, t *enrichv1.TargetResult) error {
	if !slices.ContainsFunc(t.GetServices(), func(s *enrichv1.Service) bool { return len(s.GetAsked())+len(s.GetSettled()) > 0 }) {
		return nil
	}
	stood, _, err := a.standing(ctx, ip)
	if err != nil {
		return err
	}
	for _, s := range t.GetServices() {
		if p := (place{transportName(s.GetTransport()), s.GetPort()}); !s.GetCompared() && (stood[p] || contract.Wordless(s) && stood[place{transport: p.transport}]) {
			continue
		}
		at := a.when(s.GetObservedAt().AsTime())
		if err := a.noteSettled(ctx, s, at); err != nil {
			return err
		}
		requested := a.job.GetReason() == enrichv1.JobReason_JOB_REASON_REQUESTED
		for _, one := range s.GetAsked() {
			var wrongPort int32
			answered := one.GetOutcome() == enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED
			if one.GetOutcome() == enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE || answered {
				wrongPort = int32(s.GetPort()) //nolint:gosec // port is checked to fit uint16
			}
			// The device can be gone by now.
			if _, err := a.Exec(ctx, `INSERT INTO questions_asked AS q (org_id, device_id, question, asked_at, login_at, wrong_ports)
				SELECT org_id, device_id, $3, $4::timestamptz, CASE WHEN $5 THEN $4::timestamptz END,
					CASE WHEN $6 > 0 AND NOT $7 THEN ARRAY[$6::integer] ELSE '{}'::integer[] END
				FROM devices WHERE org_id = $1 AND device_id = $2
				ON CONFLICT (org_id, device_id, question) DO UPDATE SET
					asked_at = greatest(q.asked_at, EXCLUDED.asked_at),
					login_at = coalesce(q.login_at, EXCLUDED.login_at),
					wrong_ports = CASE
						WHEN EXCLUDED.asked_at < q.asked_at THEN q.wrong_ports
						WHEN q.asked_at <= EXCLUDED.asked_at - interval '30 days' THEN EXCLUDED.wrong_ports
						WHEN $6 = 0 THEN q.wrong_ports
						WHEN $7 THEN array_remove(q.wrong_ports, $6::integer)
						WHEN $8 AND $6::integer = ANY(q.wrong_ports) THEN EXCLUDED.wrong_ports
						WHEN $6::integer = ANY(q.wrong_ports) THEN q.wrong_ports
						ELSE array_append(q.wrong_ports, $6::integer)
					END`,
				a.org, a.job.GetDeviceId(), one.GetRule(), at, one.GetOutcome() == enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED, wrongPort, answered, requested); err != nil {
				return fmt.Errorf("results: keeping what a device was asked: %w", err)
			}
			if answered && wrongPort > 0 {
				if _, err := a.Exec(ctx, `UPDATE questions_asked SET wrong_ports = array_remove(wrong_ports, $5::integer)
					WHERE org_id = $1 AND question = $3 AND asked_at <= $4::timestamptz
						AND device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)`,
					a.org, a.job.GetDeviceId(), one.GetRule(), at, wrongPort); err != nil {
					return fmt.Errorf("results: clearing wrong ports on merged devices: %w", err)
				}
			}
		}
	}
	return nil
}
