package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// maxImport is how many switches one import can have. All of them are added in one transaction,
// and nobody else can change the settings while it runs.
const maxImport = 10_000

// SwitchImport adds many switches and routers at once, from what another program knew about them.
// Each goes through what the switches page checks, so nothing gets in that the page would refuse.
type SwitchImport struct{ s infrastructureService }

// NewSwitchImport returns an import for a command. It reads PANOPTES_SECRETS_KEY, PANOPTES_CURVE_KEY and
// PANOPTES_GEAR_READS_ITSELF, which are the same as the role api's: it writes the configs of eyes, too.
func NewSwitchImport(env *roles.Env) (*SwitchImport, error) {
	cfg := Config{Log: env.Log, ReadsGear: env.Settings.On("GEAR_READS_ITSELF")}
	var err error
	if cfg.Pool, err = env.DB(); err != nil {
		return nil, err
	}
	if cfg.Configs, err = configsFromSettings(env.Settings); err != nil {
		return nil, err
	}
	if cfg.Secrets, err = secrets.FromSettings(env.Settings); err != nil {
		return nil, err
	}
	s, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return &SwitchImport{infrastructureService{s}}, nil
}

// ImportedSwitch is a switch or router that another program knew.
type ImportedSwitch struct {
	Address netip.Addr
	// Name is what the other program called it. A name that somebody gave the device in Panoptes
	// takes its place.
	Name string
	Port uint32 // 0: the usual one
	// Access is what it takes to read it. It's never in a result, nor in an error.
	Access *apiv1.SnmpAccess
	// Problem says why it can't be taken over, if that's clear already. Then all that's left to
	// find out is whether it's there anyway.
	Problem string
}

// ImportState is what became of a switch in an import.
type ImportState int

// The states of a switch in an import.
const (
	ImportRefused ImportState = iota
	ImportPresent             // it was there before, and nothing about it changes
	ImportAdded
)

// ImportResult is what became of one switch.
type ImportResult struct {
	State ImportState
	// Name is what Panoptes calls it.
	Name string
	// Eye is the name of the eye that reads it. A switch that was there before may have none.
	Eye string
	// Why says why it was refused.
	Why string
	// Doubt says why somebody should look at this one before agreeing, or is empty. If it's because of the
	// device that's there, Holder is what that one is called, which can be a name that it has given itself.
	Doubt, Holder string
	// Unseen means that Panoptes has never seen anybody at the address.
	Unseen bool
}

var errNotConfirmed = errors.New("not confirmed")

// Run adds the switches that aren't there yet, in one transaction, and returns what became of each,
// in the order of the list. Nothing has changed unless confirm returns true for that. It gets the results,
// and 32 bytes that stand for everything that's about to be done: every switch that would be added, with
// where it is, who reads it and the credentials. They're the same next time only if all of that is, and say
// nothing about the credentials to anybody.
//
// A switch is read by an eye that has a range with its address in it. The eye called fallback, if
// it isn't empty, reads those that no range has, and those that ranges in several address spaces
// have if one of them is its own.
func (i *SwitchImport) Run(ctx context.Context, list []ImportedSwitch, fallback string, confirm func(results []ImportResult, stamp []byte) bool) ([]ImportResult, error) {
	if len(list) > maxImport {
		return nil, fmt.Errorf("that's %d devices, and up to %d can be added at once", len(list), maxImport)
	}
	var results, approved []ImportResult
	var approvedStamp []byte
	var approvedOrg string
	attempt := func() error {
		orgID, err := i.organization(ctx)
		if err != nil {
			return err
		}
		return pgx.BeginFunc(ctx, i.s.pool, func(tx pgx.Tx) error { // nobody is signed in on the host
			if err := lockSwitchSettings(ctx, tx, orgID); err != nil {
				return err
			}
			var stamp []byte
			if results, stamp, err = i.add(ctx, tx, orgID, list, fallback); err != nil {
				return err
			}
			// A deadlock at commit can come after confirmation. Only reuse
			// the answer for exactly what was shown to the operator.
			if approvedOrg != "" {
				if approvedOrg != orgID || !slices.Equal(approved, results) || !bytes.Equal(approvedStamp, stamp) {
					return errors.New("the import changed while waiting, review it again")
				}
				return nil
			}
			if !confirm(slices.Clone(results), bytes.Clone(stamp)) {
				return errNotConfirmed
			}
			approvedOrg, approved, approvedStamp = orgID, results, stamp
			return nil
		})
	}
	var err error
	for try := 1; ; try++ {
		err = attempt()
		if try == manyTries || !retryChange(err) {
			break
		}
	}
	if err != nil && !errors.Is(err, errNotConfirmed) {
		if why, ok := refusal(err); ok {
			return nil, errors.New(why)
		}
		return nil, err
	}
	return results, nil
}

// refusal returns what an error says to people, if it's for them.
func refusal(err error) (string, bool) {
	var refused *connect.Error
	if !errors.As(err, &refused) {
		return "", false
	}
	return refused.Message(), true
}

func (i *SwitchImport) organization(ctx context.Context) (string, error) {
	rows, err := i.s.pool.Query(ctx, `SELECT org_id FROM organizations LIMIT 2`)
	if err != nil {
		return "", fmt.Errorf("looking up the organization: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	switch {
	case err != nil:
		return "", fmt.Errorf("looking up the organization: %w", err)
	case len(ids) == 0:
		return "", refuse(connect.CodeFailedPrecondition, "Panoptes isn't set up yet; open it in a browser first")
	case len(ids) > 1:
		return "", refuse(connect.CodeFailedPrecondition, "there are several organizations, so this can't tell which one is meant")
	}
	return ids[0], nil
}

// importing is what an import has to know about an installation.
type importing struct {
	*plan
	fallback string            // an eye's ID
	spaces   map[string]string // the names of the address spaces
	present  map[netip.Addr][]presentSwitch
	given    map[spaceAddress]string // the names that people gave devices
	shutOut  map[string]bool         // eyes that read nothing until they enroll again
	seen     map[spaceAddress]bool   // whether anybody has ever been at an address
	holders  map[spaceAddress]holding
}

// holding is what Panoptes knows about whoever has an address.
type holding struct{ kind, name string }

// readable are the types of devices that it's no surprise to read as a switch or a router.
var readable = []string{"", "bridge", "broadband router", "firewall", "hub", "load balancer", "router", "switch", "terminal server", "WAP"}

// doubt says what speaks against a device at an address being a switch or a router. A list from elsewhere can
// claim anything about an address, but not change what Panoptes has seen there itself.
func (in *importing) doubt(at spaceAddress, outside bool) (why, holder string) {
	var all []string
	if h := in.holders[at]; !slices.Contains(readable, h.kind) {
		all, holder = append(all, "what's there looks like another kind of device: "+h.kind), h.name
	}
	if outside {
		all = append(all, "it's in none of the ranges")
	}
	return strings.Join(all, "; "), holder
}

type presentSwitch struct{ space, name, eye string }

func (i *SwitchImport) add(ctx context.Context, tx pgx.Tx, orgID string, list []ImportedSwitch, fallback string) (_ []ImportResult, stamp []byte, err error) {
	in, err := i.load(ctx, tx, orgID, list, fallback)
	if err != nil {
		return nil, nil, err
	}
	var doing bytes.Buffer
	results, eyes := make([]ImportResult, len(list)), map[string]bool{}
	for n := range list {
		sw, result := &list[n], &results[n]
		address := sw.Address.Unmap()
		result.Name = sw.Name
		eye, space, why := in.reader(address)
		if there := in.at(address, space); there != nil {
			*result = ImportResult{State: ImportPresent, Name: there.name, Eye: there.eye}
			continue
		}
		result.Name = cmp.Or(in.given[spaceAddress{space, address}], sw.Name)
		if result.Why = cmp.Or(sw.Problem, why); result.Why != "" {
			continue
		}
		result.Eye = in.eyes[eye].Name
		var d infrastructure
		err := pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) (err error) { // a savepoint: the others go on
			d, err = i.addOne(ctx, tx, orgID, in.plan, sw, &apiv1.InfrastructureSettings{
				Name: result.Name, Address: address.String(), Port: sw.Port, AddressSpaceId: space, PollerEyeId: eye,
			})
			return err
		})
		if why, ok := refusal(err); ok {
			result.Why = why
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if err := describeTo(&doing, &d, sw.Access); err != nil {
			return nil, nil, err
		}
		at := spaceAddress{space, address}
		result.Doubt, result.Holder = in.doubt(at, !in.inRange(address))
		result.Unseen = !in.seen[at]
		result.State, eyes[eye] = ImportAdded, true
		in.present[address] = append(in.present[address], presentSwitch{space, result.Name, result.Eye})
	}
	ids := make([]string, 0, len(eyes))
	for id := range eyes {
		ids = append(ids, id)
	}
	if len(eyes) == 0 { // nothing would be done, and there may be no key: that can be why
		return results, make([]byte, sha256.Size), nil
	}
	if stamp, err = i.s.cfg.Secrets.Stamp("import of switches", doing.Bytes()); err != nil {
		return nil, nil, i.s.noKey(err)
	}
	return results, stamp, i.s.tellPollers(ctx, tx, orgID, ids...)
}

// describeTo writes down everything that's about to be done with a switch. Each part has its length in front,
// so that no two switches can be written the same way.
func describeTo(out *bytes.Buffer, d *infrastructure, access *apiv1.SnmpAccess) error {
	credentials, err := proto.MarshalOptions{Deterministic: true}.Marshal(access)
	if err != nil {
		return errors.New("the credentials can't be encoded") // and nothing about them
	}
	for _, part := range []string{d.name, d.address.String(), strconv.Itoa(d.port), d.site, d.space, d.eye, d.profile, string(credentials)} {
		_, _ = fmt.Fprintf(out, "%d:%s", len(part), part)
	}
	return nil
}

// addOne does what CreateInfrastructureDevice does, except for telling the eye. It returns the switch as it's
// stored.
func (i *SwitchImport) addOne(ctx context.Context, tx pgx.Tx, orgID string, p *plan, sw *ImportedSwitch, set *apiv1.InfrastructureSettings) (infrastructure, error) {
	d, err := checkInfrastructure(set)
	if err != nil {
		return d, err
	}
	a, err := checkAccess(sw.Access, &d)
	if err != nil {
		return d, err
	}
	if a == nil {
		return d, refuse(connect.CodeInvalidArgument, "there's no login for it")
	}
	d.id = db.NewID()
	d.nameByHand = true
	if err := d.placeIn(ctx, tx, orgID, p); err != nil {
		return d, err
	}
	if err := i.s.save(ctx, tx, orgID, &d, a); err != nil {
		return d, err
	}
	return d, i.s.writeLogged(ctx, tx, orgID, "host", "", "", logged{"switch.added", d.id, set.GetName(), compare(nil, facts{
		"name": set.GetName(), "address": set.GetAddress(), "eye": p.eyes[set.GetPollerEyeId()].Name,
	})})
}

func (i *SwitchImport) load(ctx context.Context, tx pgx.Tx, orgID string, list []ImportedSwitch, fallback string) (*importing, error) {
	in := &importing{spaces: map[string]string{}, present: map[netip.Addr][]presentSwitch{}, given: map[spaceAddress]string{}, shutOut: map[string]bool{},
		seen: map[spaceAddress]bool{}, holders: map[spaceAddress]holding{}}
	var err error
	if in.plan, err = loadPlan(ctx, tx, orgID); err != nil {
		return nil, err
	}
	if fallback != "" {
		for id, e := range in.eyes {
			if e.Name == fallback {
				in.fallback = id
			}
		}
		if in.fallback == "" {
			return nil, refuse(connect.CodeNotFound, "there's no eye called %q", fallback)
		}
	}

	addresses := make([]netip.Addr, len(list))
	for n := range list {
		addresses[n] = list[n].Address.Unmap()
	}
	var id, name, space, eye, kind string
	var address netip.Addr
	for _, q := range []struct {
		what, sql string
		args      []any
		into      []any
		keep      func()
	}{
		{
			"address spaces", `SELECT address_space_id, name FROM address_spaces WHERE org_id = $1`, []any{orgID},
			[]any{&id, &name}, func() { in.spaces[id] = name },
		},
		{
			"eyes that were shut out", `
			SELECT eye_id FROM eye_keys WHERE org_id = $1 GROUP BY eye_id HAVING bool_and(revoked_at IS NOT NULL)`, []any{orgID},
			[]any{&id}, func() { in.shutOut[id] = true },
		},
		{
			"switches that are there", `
			SELECT d.address, d.address_space_id, d.name, coalesce(e.name, '') FROM infrastructure_devices d
			LEFT JOIN eyes e ON e.org_id = d.org_id AND e.eye_id = d.poller_eye_id WHERE d.org_id = $1 AND d.out_of_service_at IS NULL`, []any{orgID},
			[]any{&address, &space, &name, &eye}, func() {
				address = address.Unmap()
				in.present[address] = append(in.present[address], presentSwitch{space, name, eye})
			},
		},
		{
			"names that people gave", `
			SELECT b.address_space_id, b.ip, n.name FROM bindings b
			JOIN device_names n ON n.org_id = b.org_id AND n.device_id = b.device_id AND n.source = 'user'
			WHERE b.org_id = $1 AND b.closed_at IS NULL AND b.ip = ANY ($2)`, []any{orgID, addresses},
			[]any{&space, &address, &name}, func() { in.given[spaceAddress{space, address.Unmap()}] = name },
		},
		{
			// Not those that only a switch says it has.
			"addresses that somebody has had", `
			SELECT address_space_id, ip FROM addresses WHERE org_id = $1 AND ip = ANY ($2) AND (generation > 0 OR claim_since IS NOT NULL)`, []any{orgID, addresses},
			[]any{&space, &address}, func() { in.seen[spaceAddress{space, address.Unmap()}] = true },
		},
		{
			"devices at these addresses", `
			SELECT b.address_space_id, b.ip, t.type, coalesce(` + calledName + `, '') FROM bindings b
			JOIN devices d ON d.org_id = b.org_id AND d.device_id = b.device_id
			JOIN device_types_now t ON t.org_id = d.org_id AND t.device_id = d.device_id
			WHERE b.org_id = $1 AND b.closed_at IS NULL AND b.ip = ANY ($2)`, []any{orgID, addresses},
			[]any{&space, &address, &kind, &name}, func() { in.holders[spaceAddress{space, address.Unmap()}] = holding{kind, name} },
		},
	} {
		rows, err := tx.Query(ctx, q.sql, q.args...)
		if err == nil {
			_, err = pgx.ForEachRow(rows, q.into, func() error { q.keep(); return nil })
		}
		if err != nil {
			return nil, fmt.Errorf("reading the %s: %w", q.what, err)
		}
	}
	return in, nil
}

// at returns the switch that's at an address already. Without an address space, any will do.
func (in *importing) at(address netip.Addr, space string) *presentSwitch {
	for _, p := range in.present[address] {
		if space == "" || p.space == space {
			return &p
		}
	}
	return nil
}

// inRange reports whether an eye that isn't shut out has a range with an address in it.
func (in *importing) inRange(address netip.Addr) bool {
	return slices.ContainsFunc(in.ranges, func(r planRange) bool { return r.cidr.Contains(address) && !in.shutOut[r.eye] })
}

// reader returns the eye that reads a device at an address, and the address space that it's in, or
// why there's none.
func (in *importing) reader(address netip.Addr) (eye, space, why string) {
	var reach []planRange
	spaces := map[string]bool{}
	for _, r := range in.ranges {
		if r.cidr.Contains(address) && !in.shutOut[r.eye] {
			reach = append(reach, r)
			spaces[r.space] = true
		}
	}
	if own := slices.DeleteFunc(slices.Clone(reach), func(r planRange) bool { return r.eye != in.fallback }); len(own) > 0 && len(spaces) > 1 {
		reach, spaces = own, map[string]bool{}
		for _, r := range own {
			spaces[r.space] = true
		}
	}
	switch {
	case len(reach) == 0 && in.fallback != "":
		return in.fallback, in.eyes[in.fallback].Routed, ""
	case len(reach) == 0:
		return "", "", "no eye reaches it: none has a range with this address in it"
	case len(spaces) > 1:
		var names []string
		for id := range spaces {
			names = append(names, in.spaces[id])
		}
		slices.Sort(names)
		return "", "", "it can't tell which one is meant, because eyes have this address in " + strings.Join(names, " and in ")
	}
	best := slices.MinFunc(reach, func(a, b planRange) int {
		if a.attached != b.attached { // there's no router in between
			if a.attached {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.cidr.Bits(), a.cidr.Bits()), strings.Compare(in.eyes[a.eye].Name, in.eyes[b.eye].Name), strings.Compare(a.id, b.id))
	})
	return best.eye, best.space, ""
}
