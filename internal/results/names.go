package results

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

const (
	// namesGiven is how many names of an address go with a job. Each that doesn't fit costs a connection.
	namesGiven = 3
	// unaskedLooks is how many looks in a row what a name got stays, if nobody could ask by it: the device waits for the
	// classifier, say.
	unaskedLooks = 7
	// directoryNamesFor is how long it counts what DNS said about the name of a directory's computer. It's asked about once a day.
	directoryNamesFor = 14 * 24 * time.Hour
)

// addNames says what a job's web servers may be asked by, for each address: first what got an answer there the last time, so that a
// port doesn't go from one of its sites to another, then what others say, reverse DNS before a directory and leases, and then
// the names in certificates that the address has shown itself. It comes after addQuestions: whoever gets no questions
// gets no names either.
func addNames(ctx context.Context, q db.Querier, job *enrichv1.Job, now time.Time) error {
	targets, addresses := map[netip.Addr]*enrichv1.Target{}, []netip.Addr{}
	for _, t := range job.GetTargets() {
		if ip, ok := contract.Addr(t.GetIp()); ok {
			targets[ip], addresses = t, append(addresses, ip)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	worked, shown, told := map[netip.Addr][]string{}, map[netip.Addr][]string{}, map[netip.Addr][]string{}
	var ip netip.Addr
	var generation int64
	var stored []byte
	rows, _ := q.Query(ctx, `SELECT ip, generation, service FROM active_services
		WHERE org_id = $1 AND address_space_id = $2 AND ip = ANY ($3::inet[]) AND transport = 'tcp' AND (protocol = 'http' OR cert_not_after IS NOT NULL) ORDER BY ip, port`,
		job.GetOrgId(), job.GetAddressSpaceId(), addresses)
	if _, err := pgx.ForEachRow(rows, []any{&ip, &generation, &stored}, func() error {
		ip, s := ip.Unmap(), &enrichv1.Service{}
		if readable := proto.Unmarshal(stored, s) == nil; !readable || targets[ip].GetGeneration() != generation {
			return nil // it was somebody else's, or says nothing
		}
		worked[ip] = append(worked[ip], s.GetAskedAs())
		if c := s.GetSsl().GetCert(); c != nil {
			shown[ip] = append(append(shown[ip], c.GetSubjectCn()), c.GetSubjectAltNames()...)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("results: looking for the names of web servers: %w", err)
	}
	var name string
	rows, _ = q.Query(ctx, `
		SELECT ip, name FROM (
			SELECT b.ip, n.name, 1 AS trust, l.at, n.nr FROM bindings b
				CROSS JOIN LATERAL (SELECT x -> 'names' AS names, x ->> 'at' AS at FROM jsonb_array_elements(b.lookups) x WHERE jsonb_typeof(x -> 'names') = 'array') l
				CROSS JOIN LATERAL jsonb_array_elements_text(l.names) WITH ORDINALITY n (name, nr)
				WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = ANY ($3::inet[]) AND b.closed_at IS NULL AND NOT b.contested
			UNION ALL
			-- What DNS has for the name of a directory's computer. It doesn't say in which address space that is.
			SELECT t.ip, c.dns_host_name, 2, c.dns_asked_at::text, 1 FROM directory_computers c CROSS JOIN LATERAL unnest(c.dns_ips) t (ip)
				WHERE c.org_id = $1 AND c.dns_ips && $3::inet[] AND t.ip = ANY ($3::inet[]) AND c.gone_at IS NULL AND c.disabled IS NOT TRUE AND c.dns_asked_at > $5::timestamptz - $6::interval
					AND (SELECT count(*) FROM bindings b WHERE b.org_id = c.org_id AND b.ip = t.ip AND b.closed_at IS NULL) = 1
			UNION ALL
			SELECT l.ip, l.name, 3, l.confirmed_at::text, 1 FROM dhcp_leases l JOIN lease_servers s USING (org_id, server_id)
				WHERE l.org_id = $1 AND s.address_space_id = $2 AND s.removed_at IS NULL AND l.ip = ANY ($3::inet[]) AND l.state <> 'reserved_inactive' AND (l.until_at IS NULL OR l.until_at > $5)
					AND EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = l.org_id AND m.mac = l.mac AND `+isDevice("m.device_id", "$4")+`)) n
		ORDER BY ip, trust, at DESC, nr`, job.GetOrgId(), job.GetAddressSpaceId(), addresses, job.GetDeviceId(), now, directoryNamesFor)
	if _, err := pgx.ForEachRow(rows, []any{&ip, &name}, func() error {
		told[ip.Unmap()] = append(told[ip.Unmap()], name)
		return nil
	}); err != nil {
		return fmt.Errorf("results: looking for the names of addresses: %w", err)
	}
	all := map[netip.Addr][]string{}
	for ip := range targets {
		all[ip] = siteNames(worked[ip], told[ip], shown[ip])
	}
	without, err := addSites(ctx, q, job, targets, addresses, all, now)
	if err != nil {
		return err
	}
	for ip, t := range targets {
		// What a port is known by should be one of its sites, if it has any.
		none := func(name string) bool { return slices.Contains(without[ip], name) }
		names := slices.Concat(slices.DeleteFunc(slices.Clone(all[ip]), none), slices.DeleteFunc(slices.Clone(all[ip]), func(name string) bool { return !none(name) }))
		t.Names = names[:min(len(names), namesGiven)]
	}
	return nil
}

// foundByName reports whether a site has been found by its name on a port that had nothing for whoever named none. It was there
// before, so it's no news. Workers from before they said that a server hangs up found nothing at all there. If the port has
// something for everybody all of a sudden, that is news.
func foundByName(old, s *enrichv1.Service) bool {
	if old == nil || s.GetAskedAs() == "" || old.GetAskedAs() != "" {
		return false
	}
	if old.GetUnfinished() { // the first part of a result, sent before anybody asked by name
		old = proto.CloneOf(old)
		old.Unfinished = false
	}
	return contract.WantsName(old) || contract.Wordless(old) && contract.HangsUp(s.GetPort())
}

// anotherSite reports whether the name that got an answer on a port before gets none any more, and another one does. That's for the
// digest: mostly somebody has taken a site away, and a device that answers to a name of its own choice instead shouldn't
// go unnoticed.
func anotherSite(old, s *enrichv1.Service) bool {
	return old.GetAskedAs() != "" && s.GetAskedAs() != "" && old.GetAskedAs() != s.GetAskedAs()
}

// nobodyNamed reports whether a port that got an answer by a name before has none now only because nobody could ask by that name:
// the job didn't have it, or there was no time for it.
func nobodyNamed(job *enrichv1.Job, ip netip.Addr, old, s *enrichv1.Service) bool {
	if old.GetAskedAs() == "" || (s.GetHttp() != nil || s.GetSsl().GetCert() != nil) && !contract.WantsName(s) {
		return false
	}
	if s.GetUnfinished() {
		return true
	}
	return contract.WantsName(s) && !slices.ContainsFunc(contract.Targets(job), func(t *enrichv1.Target) bool {
		at, _ := contract.Addr(t.GetIp())
		return at == ip && slices.Contains(t.GetNames(), old.GetAskedAs())
	})
}
