package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

// Whoever lets devices into the network knows of some that no eye, switch or router ever shows: behind a wireless controller, or at a
// site that nobody watches. That a server has let one in is proof enough that it exists. So it gets a place in the inventory, with its
// MAC address, and package nps then finds the device for the sign-ins that wait.
//
// That's all it's proof of. It gives no address, nobody is alerted, and once anybody else sees the device, only they count: see
// identity.MethodSignIn. Nothing comes from a sign-in that was refused, because anybody can try one, from a MAC address that a phone
// has made up, or from a network that is for visitors, or may be.

const (
	// signInsAtOnce is how many devices are worked in at once, and signInsLookedAt among how many they're chosen.
	signInsAtOnce, signInsLookedAt = 200, 1000
	// newForAccount and newForServer are how many devices there can be new in a day because of one account, and of all of a server's. It
	// takes a login to get in at all, but whoever has one can make up MAC addresses. A computer has an account of its own.
	newForAccount, newForServer = 10, 20000
	// failuresInARow is after how many sign-ins that fail one after the other nobody tries the rest of a page.
	failuresInARow = 5
)

// takeSignIns puts the devices into the inventory that sign in to the network and that nobody knows, and keeps those there that only
// sign-ins show. What goes wrong with some of them holds up no others.
func (i *Ingest) takeSignIns(ctx context.Context, org string, now time.Time) error {
	var errs []error
	n, err := loadNetwork(ctx, i.pool, org)
	if err != nil || n.pending { // what's for visitors is being worked out anew, and then all of them still wait
		return err
	}
	var room *signInRoom // it's the same for all pages, until something new has come
	for behind := ""; ; {
		list, next, err := nps.Unknown(ctx, i.pool, org, behind, signInsLookedAt, now)
		if err == nil && room == nil {
			room, err = loadSignInRoom(ctx, i.pool, org, now, nil)
		}
		if err == nil {
			list, err = fitting(ctx, i.pool, org, n, list, room)
		}
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		errs = append(errs, i.eachSignIn(ctx, org, list, func(ctx context.Context, tx *inventory.Tx, list []nps.SignedIn) error {
			return i.newBySignIn(ctx, tx, org, now, list)
		}))
		if len(list) > 0 {
			room = nil
		}
		if behind = next; next == "" {
			break
		}
	}
	for behind := ""; ; {
		list, next, err := nps.Again(ctx, i.pool, org, behind, nil, signInsLookedAt, now)
		if err == nil {
			list, err = fitting(ctx, i.pool, org, n, list, nil)
		}
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		errs = append(errs, i.eachSignIn(ctx, org, list, func(ctx context.Context, tx *inventory.Tx, list []nps.SignedIn) error {
			return i.againBySignIn(ctx, tx, org, now, list)
		}))
		if behind = next; next == "" {
			break
		}
	}
	return errors.Join(errs...)
}

// fitting returns those that can be worked in now. Nearly all that waits for longer can't: addresses that phones have made up, Wi-Fis that may
// be for visitors, and accounts with no room left. So these don't cost a transaction each time.
func fitting(ctx context.Context, q db.Querier, org string, n *network, list []nps.SignedIn, room *signInRoom) ([]nps.SignedIn, error) {
	if room != nil {
		list = slices.DeleteFunc(list, func(s nps.SignedIn) bool { return !room.has(s) })
	}
	there, err := placeSignIns(ctx, q, org, n, list, room != nil)
	if err != nil {
		return nil, err
	}
	out := make([]nps.SignedIn, len(there))
	for i, s := range there {
		out[i] = s.SignedIn
	}
	return out, nil
}

// eachSignIn works in some sign-ins together, or one by one if that fails. So one that nobody can work in takes no others along. The error
// says which one it was, and nothing of what's in it.
func (i *Ingest) eachSignIn(ctx context.Context, org string, list []nps.SignedIn, work func(context.Context, *inventory.Tx, []nps.SignedIn) error) error {
	update := func(some []nps.SignedIn) error {
		return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error { return work(ctx, tx, some) })
	}
	var errs []error
	for page := range slices.Chunk(list, signInsAtOnce) {
		err := update(page)
		if err == nil {
			continue
		}
		if ctx.Err() != nil || i.pool.Ping(ctx) != nil {
			return errors.Join(append(errs, err)...)
		}
		i.log.WarnContext(ctx, "couldn't work in some sign-ins together, so it's one by one", "sign-ins", len(page), "error", withoutValues(err))
		failed := 0 // in a row. If it's that many, it isn't about one of them, and the others would only take long
		for _, s := range page {
			if err := update([]nps.SignedIn{s}); err == nil {
				failed = 0
			} else {
				failed++
				errs = append(errs, fmt.Errorf("ingest: working in sign-in %d of the server %s: %w", s.Number, s.Server, withoutValues(err)))
			}
			if ctx.Err() != nil || failed == failuresInARow {
				return errors.Join(errs...)
			}
		}
	}
	return errors.Join(errs...)
}

// withoutValues leaves out what the database quotes of the record when it refuses something.
func withoutValues(err error) error {
	var refused *pgconn.PgError
	if errors.As(err, &refused) {
		return fmt.Errorf("the database refuses it with %s %s", refused.Code, refused.ConstraintName)
	}
	return err
}

// newBySignIn makes devices of those that nobody knows, if there's room for them.
func (i *Ingest) newBySignIn(ctx context.Context, tx *inventory.Tx, org string, now time.Time, list []nps.SignedIn) error {
	macs := make([]string, len(list))
	for n, s := range list {
		macs[n] = s.MAC
	}
	unknown, err := nps.StillUnknown(ctx, tx, org, macs) // somebody can have seen one of them since
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(slices.Clone(list), func(s nps.SignedIn) bool { return !slices.Contains(unknown, s.MAC) })
	if len(list) == 0 {
		return nil
	}
	room, err := loadSignInRoom(ctx, tx, org, now, list)
	if err != nil {
		return err
	}
	return i.signedIn(ctx, tx, org, now, list, room)
}

// againBySignIn notes that devices are still there that nobody else sees.
func (i *Ingest) againBySignIn(ctx context.Context, tx *inventory.Tx, org string, now time.Time, list []nps.SignedIn) error {
	macs := make([]string, len(list))
	for n, s := range list {
		macs[n] = s.MAC
	}
	list, _, err := nps.Again(ctx, tx, org, "", macs, len(macs)+1, now)
	if err != nil {
		return err
	}
	return i.signedIn(ctx, tx, org, now, list, nil)
}

// signedIn has the engine take in some sign-ins. room is nil for devices that are known.
func (i *Ingest) signedIn(ctx context.Context, tx *inventory.Tx, org string, now time.Time, list []nps.SignedIn, room *signInRoom) error {
	if len(list) == 0 {
		return nil
	}
	n, err := loadNetwork(ctx, tx, org)
	if err != nil || n.pending { // what's for visitors is being worked out anew, and then they still wait
		return err
	}
	n.caps = i.cfg.caps
	there, err := placeSignIns(ctx, tx, org, n, list, room != nil)
	if err != nil || len(there) == 0 {
		return err
	}
	macs := map[string][]identity.MAC{} // by address space
	for _, s := range there {
		macs[s.at.space] = append(macs[s.at.space], s.mac)
	}
	e := newEvidence(org, now, n, &i.cfg, nil)
	if err := e.lookForDeletions(ctx, tx); err != nil {
		return err
	}
	gone := map[string]map[identity.MAC]time.Time{}
	for space, list := range macs {
		if gone[space], err = e.deletedAmong(ctx, tx, space, list); err != nil {
			return err
		}
	}
	for _, s := range there {
		if e.tooOld(s.At) || s.At.Before(gone[s.at.space][s.mac]) || room != nil && !room.take(s.SignedIn) {
			continue
		}
		space := identity.SpaceID(s.at.space)
		// Whoever is new is in no network for visitors: see ordinary. Of the others it's known already whether they are ones.
		e.batch.Observations = append(e.batch.Observations, identity.Observation{
			Space: space, Site: identity.SiteID(s.at.site), MAC: s.mac, Method: identity.MethodSignIn, Reporter: s.Server, ObservedAt: s.At, ReceivedAt: now,
			Place: identity.Place{Ordinary: room != nil},
		})
		if s.Computer != "" {
			e.batch.Names = append(e.batch.Names, identity.NameObservation{
				Space: space, MAC: s.mac, Source: identity.NameSignIn, Name: s.Computer, Reporter: s.Server, ObservedAt: s.NamedAt, ReceivedAt: now,
			})
		}
	}
	if len(e.batch.Observations) == 0 {
		return nil
	}
	if err := i.correlate(ctx, tx, e, nil); err != nil {
		return err
	}
	if err := room.store(ctx, tx, org); err != nil {
		return err
	}
	return e.deletedSince(ctx, tx)
}

// placedSignIn is a sign-in, with where it was.
type placedSignIn struct {
	nps.SignedIn
	mac identity.MAC
	at  askedAt
}

// placeSignIns finds out where some sign-ins were, and leaves out those that say nothing. isNew says that nobody knows the devices. Then it
// matters whether they could be visitors.
func placeSignIns(ctx context.Context, q db.Querier, org string, n *network, list []nps.SignedIn, isNew bool) ([]placedSignIn, error) {
	var out []placedSignIn
	for _, s := range list {
		if mac, err := identity.ParseMAC(s.MAC); err == nil && canSignIn(n.macs, mac) {
			out = append(out, placedSignIn{SignedIn: s, mac: mac})
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	where, err := loadAskers(ctx, q, org, out)
	if err != nil {
		return nil, err
	}
	there := out[:0]
	for _, s := range out {
		at, ok := where.of(s.NAS)
		if !ok && s.Space != "" {
			at, ok = askedAt{space: s.Space}, true
		}
		if ok && (!isNew || where.ordinary(n, at, s.SignedIn)) {
			s.at = at
			there = append(there, s)
		}
	}
	return there, nil
}

// canSignIn reports whether a MAC address is one that a device has for itself. A phone makes up others, and a new one each time.
func canSignIn(rules *identity.MACRules, mac identity.MAC) bool {
	_, gateway := identity.ParseVirtualGateway(mac)
	_, never := rules.Filter(mac, netip.Addr{})
	return !gateway && !never && rules.Classify(mac) != identity.MACRandomized
}

// askedAt is an access point or a switch that asked a server whether to let somebody in: where it is.
type askedAt struct{ space, site string }

// askedFrom says where the sign-ins of some records came from.
type askedFrom struct {
	at map[netip.Addr]askedAt
	// only is the organization's only address space, and its site if it has one, or nothing.
	only askedAt
	// vlans are those of each Wi-Fi, by its name, wherever somebody has entered it. entered has the sites with their Wi-Fis.
	vlans   map[string][]uint32
	entered map[[2]string]bool
}

// loadAskers finds the access points and switches in the inventory. If one's address is in several address spaces, it isn't there.
func loadAskers(ctx context.Context, tx db.Querier, org string, list []placedSignIn) (*askedFrom, error) {
	out := &askedFrom{at: map[netip.Addr]askedAt{}, vlans: map[string][]uint32{}, entered: map[[2]string]bool{}}
	var ips []netip.Addr
	var names []string
	for _, s := range list {
		if s.NAS.IsValid() {
			ips = append(ips, s.NAS)
		}
		if s.Wifi != "" {
			names = append(names, s.Wifi)
		}
	}
	if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT min(address_space_id) FROM address_spaces WHERE org_id = $1 HAVING count(*) = 1), ''),
		coalesce((SELECT min(site_id) FROM sites WHERE org_id = $1 HAVING count(*) = 1), '')`, org).Scan(&out.only.space, &out.only.site); err != nil {
		return nil, fmt.Errorf("ingest: loading the address spaces: %w", err)
	}
	rows, _ := tx.Query(ctx, `SELECT ip, min(space), coalesce(max(site), '') FROM (
			SELECT b.ip, b.address_space_id AS space, d.site_id AS site FROM bindings b JOIN devices d ON d.org_id = b.org_id AND d.device_id = b.device_id
				WHERE b.org_id = $1 AND b.ip = ANY ($2::inet[]) AND b.closed_at IS NULL
			UNION ALL SELECT a.ip, a.address_space_id, i.site_id FROM infrastructure_addresses a JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				WHERE a.org_id = $1 AND a.ip = ANY ($2::inet[])) x GROUP BY ip HAVING count(DISTINCT space) = 1`, org, ips)
	var ip netip.Addr
	var at askedAt
	if _, err := pgx.ForEachRow(rows, []any{&ip, &at.space, &at.site}, func() error { out.at[ip.Unmap()] = at; return nil }); err != nil {
		return nil, fmt.Errorf("ingest: finding out where devices signed in: %w", err)
	}
	rows, _ = tx.Query(ctx, `SELECT site_id, name, vlan FROM wifi_names WHERE org_id = $1 AND name = ANY ($2)`, org, names)
	var site, name string
	var vlan uint32
	if _, err := pgx.ForEachRow(rows, []any{&site, &name, &vlan}, func() error {
		out.vlans[name], out.entered[[2]string{site, name}] = append(out.vlans[name], vlan), true
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: loading the names of Wi-Fis: %w", err)
	}
	return out, nil
}

// of returns where somebody signed in. Nobody can tell if there are several address spaces and it isn't known in which one the access
// point is.
func (a *askedFrom) of(nas netip.Addr) (askedAt, bool) {
	at, ok := a.at[nas]
	if !ok {
		at = a.only
	}
	if at.site == "" && at.space == a.only.space {
		at.site = a.only.site
	}
	return at, at.space != ""
}

// ordinary reports whether somebody signed in to a network that surely isn't for visitors. With a cable, it isn't. Of a Wi-Fi, its VLANs say
// so, if it's known which ones it has. Nobody knows at which site or in which address space a Wi-Fi really is: a controller can ask for all of
// them, from a network of its own. So none of its VLANs may be the visitors', anywhere. And if it isn't entered where the access point is, it
// can be another one there.
func (a *askedFrom) ordinary(n *network, at askedAt, s nps.SignedIn) bool {
	if !s.Wireless || len(n.visitors) == 0 {
		return true
	}
	vlans := a.vlans[s.Wifi]
	if s.Wifi == "" || len(vlans) == 0 || at.site != "" && !a.entered[[2]string{at.site, s.Wifi}] {
		return false
	}
	spaces := []string{at.space}
	for _, v := range n.visitors {
		spaces = append(spaces, v.Space)
	}
	for _, vlan := range vlans {
		if slices.ContainsFunc(spaces, func(space string) bool { return !n.placeInVLAN(space, vlan).Ordinary }) {
			return false
		}
	}
	return true
}

// signInRoom is how many new devices each account and each server have brought today.
type signInRoom struct {
	day              string
	account, servers map[string]int
	took             []nps.SignedIn
}

// loadSignInRoom is about the accounts of a list, or about all of them if it's empty.
func loadSignInRoom(ctx context.Context, tx db.Querier, org string, now time.Time, list []nps.SignedIn) (*signInRoom, error) {
	r := &signInRoom{day: now.UTC().Format(time.DateOnly), account: map[string]int{}, servers: map[string]int{}}
	keys := []string{}
	for _, s := range list {
		keys = append(keys, s.Key)
	}
	rows, _ := tx.Query(ctx, `SELECT true, identity_key, count(*) FROM signin_newcomers WHERE org_id = $1 AND day = $2 AND (cardinality($3::text[]) = 0 OR identity_key = ANY ($3)) GROUP BY identity_key
		UNION ALL SELECT false, server_id, count(*) FROM signin_newcomers WHERE org_id = $1 AND day = $2 GROUP BY server_id`, org, r.day, keys)
	var isAccount bool
	var key string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&isAccount, &key, &n}, func() error {
		if isAccount {
			r.account[key] = n
		} else {
			r.servers[key] = n
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: counting the devices that came by a sign-in: %w", err)
	}
	return r, nil
}

func (r *signInRoom) has(s nps.SignedIn) bool {
	return r.account[s.Key] < newForAccount && r.servers[s.Server] < newForServer
}

// take reports whether there's room for a new device. If not, its sign-in goes on waiting.
func (r *signInRoom) take(s nps.SignedIn) bool {
	if !r.has(s) {
		return false
	}
	r.account[s.Key]++
	r.servers[s.Server]++
	r.took = append(r.took, s)
	return true
}

func (r *signInRoom) store(ctx context.Context, tx pgx.Tx, org string) error {
	if r == nil || len(r.took) == 0 {
		return nil
	}
	n := len(r.took)
	macs, servers, keys := make([]string, n), make([]string, n), make([]string, n)
	for i, s := range r.took {
		macs[i], servers[i], keys[i] = s.MAC, s.Server, s.Key
	}
	if _, err := tx.Exec(ctx, `INSERT INTO signin_newcomers (org_id, day, mac, server_id, identity_key)
		SELECT $1, $2, x.mac, x.server, x.key FROM unnest($3::text[]::macaddr[], $4::text[], $5::text[]) x (mac, server, key) ORDER BY x.mac ON CONFLICT DO NOTHING`, org, r.day, macs, servers, keys); err != nil {
		return fmt.Errorf("ingest: noting the devices that came by a sign-in: %w", err)
	}
	return nil
}
