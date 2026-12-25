package api

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/oui"
)

// What announces itself over LLDP, CDP or EDP names an address where it's managed. By the time that somebody sends a community string
// there, something else can have that address: the switch is gone, and its announcement is remembered for a while. So who has the address
// has to be who announced it.

const (
	somethingElse     = "something else has this address now than what has announced that it's managed there"
	somethingElseHelp = "wait: it's looked at again by itself, once what announces itself has the address"
)

// oneBlock is how far apart two MAC addresses of one device can be at most. Its maker numbers its ports and itself in a row, and the
// largest chassis have a few thousand.
const oneBlock = 4096

// devicesOf returns whose some MAC addresses are in the inventory.
func devicesOf(ctx context.Context, tx pgx.Tx, orgID, space string, macs []string) (map[string]string, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT ON (m.mac) m.mac::text, m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.address_space_id IN ('', $2) AND m.mac = ANY ($3::text[]::macaddr[]) ORDER BY m.mac, m.address_space_id DESC`, orgID, space, macs)
	of := map[string]string{}
	var mac, device string
	if _, err := pgx.ForEachRow(rows, []any{&mac, &device}, func() error { of[mac] = device; return nil }); err != nil {
		return nil, fmt.Errorf("reading whose MAC addresses have announced themselves: %w", err)
	}
	return of, nil
}

// canHaveAnnounced reports whether who has an address can be what announced it, by the MAC addresses of both. Many switches announce
// themselves by the one of their chassis, and have another one where they're managed. If either isn't in the inventory yet, that's one
// device if both are of one maker of network gear who makes little else. If they make much else, such as phones and printers, both have to be
// from one block of numbers too. An announcement without a MAC address only says that some gear is there.
func canHaveAnnounced(announced, has string) bool {
	if announced == has {
		return true
	}
	if announced == "" {
		return gearMaker(has) != ""
	}
	a, err := identity.ParseMAC(announced)
	if err != nil {
		return false
	}
	b, err := identity.ParseMAC(has)
	if err != nil {
		return false
	}
	by := oui.Embedded().Lookup(a).Registered
	if by == "" || by != oui.Embedded().Lookup(b).Registered || !classify.MakesNetworkGear(by) {
		return false
	}
	return !classify.MakesMuchElse(by) || apart(a, b) < oneBlock
}

func apart(a, b identity.MAC) uint64 {
	var x, y uint64
	for i := range a {
		x, y = x<<8|uint64(a[i]), y<<8|uint64(b[i])
	}
	return max(x, y) - min(x, y)
}

// elsewhereWords says of something in a network that sends its community string by itself that it isn't sent, because something else has the
// address than what was announced there.
func (n *gearNetwork) elsewhereWords(f *find) {
	if n.sendsV2C && f.somebodyElse && f.Record == nil && f.GetV2C().GetCannot() == "" && f.GetV2C() != nil && !n.madeForThat(f) &&
		(f.GetState() == apiv1.GearState_GEAR_STATE_WAITS || f.GetState() == apiv1.GearState_GEAR_STATE_UNREACHABLE) {
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_WAITS, somethingElse, somethingElseHelp
	}
}
