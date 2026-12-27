package mayuse

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Daily applies the same permission checks as a regular reading, for the
// last assigned eye. After retirement the address is free. An old approval
// for the address alone no longer entitles anyone there to a login. Who
// needs the check is up to the caller: this only says who may get it.
func Daily(ctx context.Context, q db.Querier, org, eye string) (map[string]Device, error) {
	return mayCheck(ctx, q, dailySQL+" AND NOT "+Elsewhere("d.org_id", "d.last_poller_eye_id"), org, eye)
}

// DailyIfRetired says which of these devices are checked every day, or could be if they went out of service at this moment. It's the same query as
// Daily, so a condition added there also keeps gear from going out without a way back.
func DailyIfRetired(ctx context.Context, q db.Querier, org string, ids []string) (map[string]Device, error) {
	allowed, err := mayCheck(ctx, q, dailySQL+` AND d.infrastructure_device_id=ANY($3)`, org, "", ids)
	if err != nil {
		return nil, err
	}
	in, err := mayCheck(ctx, q, ifRetiredSQL, org, "", ids)
	if err != nil {
		return nil, err
	}
	maps.Copy(allowed, in)
	return allowed, nil
}

func mayCheck(ctx context.Context, q db.Querier, query, org, eye string, more ...any) (map[string]Device, error) {
	all, err := readFacts(ctx, q, org, eye, query, more...)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]Device)
	for _, d := range all {
		if May(d.Asked) != Yes || d.Withheld != "" || d.Contested || d.ContestedSilent || d.Unsettled || d.OtherHardware || d.OurOwn || d.Virtual || d.NoGear || d.ContestHeld {
			continue
		}
		if d.Login == V3 && len(d.Engine) > 0 || d.Login == V2C && len(d.MACs) > 0 && !d.TookV3 {
			allowed[d.ID] = d
		}
	}
	return allowed, nil
}

// NobodyDeleted is an SQL condition: nobody has deleted the device d. If somebody has and it's there all the same, a restore has brought it back,
// and what was only out of service because it was silent then stays out for good. This goes by its ID, so it's no matter what it says of
// itself. Somebody who has added the same hardware again since has given it another ID.
func NobodyDeleted(d string) string {
	return `NOT EXISTS (SELECT 1 FROM deleted_gear dg WHERE dg.org_id = ` + d + `.org_id AND dg.records && ARRAY[` + d + `.infrastructure_device_id])`
}

// TakesNew says that a check may also go out with the new login of a device whose login is being changed. The two take turns, one each day: one
// that was off meanwhile only knows the one that worked last, and somebody can have entered the new one on it since. A user of SNMPv3 in place of a
// community string isn't tried, because nobody knows the engine that it would be for.
func (d Device) TakesNew() bool { return d.Next != nil && *d.Next == d.Login && d.Given().Next }

// LastEngine is an SQL expression: the SNMPv3 engine of the device d, with its row s of
// infrastructure_snmp. A new passphrase for a shared login clears the one there.
// The one that signed with its hardware is still the only one that may be asked.
const LastEngine = `coalesce(s.engine_id,(SELECT z.engine_id FROM infrastructure_hardware z WHERE z.org_id=d.org_id AND z.infrastructure_device_id=d.infrastructure_device_id ORDER BY z.first_at DESC LIMIT 1))`

var dailySQL = strings.ReplaceAll(checked("d.out_of_service_at"), "d.poller_eye_id", "d.last_poller_eye_id") + `
 AND d.retired_after IS NOT NULL AND d.out_of_service_at IS NOT NULL
 AND NOT EXISTS (SELECT FROM gear_tries t WHERE t.org_id=$1 AND t.address_space_id=d.address_space_id AND t.ip=d.address AND t.state='trying')`

var ifRetiredSQL = checked("now()") + ` AND d.out_of_service_at IS NULL AND d.infrastructure_device_id=ANY($3)`

// checked is factsSQL for a check of a device that's out of service since then.
func checked(since string) string {
	return strings.Replace(factsSQL, "s.engine_id, s.told_engine", LastEngine+", s.told_engine", 1) + `
 AND d.same_as IS NULL AND d.split_into IS NULL AND ` + NobodyDeleted("d") + `
 AND NOT EXISTS (SELECT FROM eye_pauses p WHERE p.org_id=$1 AND p.eye_id=d.poller_eye_id AND now() BETWEEN p.paused_from AND p.paused_until)
 AND NOT EXISTS (SELECT FROM infrastructure_devices o WHERE o.org_id=$1 AND o.address_space_id=d.address_space_id AND o.address=d.address
    AND o.infrastructure_device_id<>d.infrastructure_device_id AND (o.out_of_service_at IS NULL OR o.out_of_service_at>=` + since + `))
 AND EXISTS (SELECT FROM infrastructure_hardware h WHERE h.org_id=$1 AND h.infrastructure_device_id=d.infrastructure_device_id
    AND h.first_at=(SELECT max(z.first_at) FROM infrastructure_hardware z WHERE z.org_id=$1 AND z.infrastructure_device_id=d.infrastructure_device_id)
    AND h.unclear_since IS NULL AND h.part_since IS NULL AND (cardinality(h.serial_numbers)>0 OR cardinality(h.port_macs)>0)
    AND ((` + VersionInUse("s") + `)<>'v3' OR h.engine_id=` + LastEngine + `))
 -- Over SNMPv3, whoever has the address gets the opening question only, unless it's this engine. A community string only goes to approved MAC
 -- addresses. What's known to be something else isn't asked at all.
 AND NOT ` + StrangerAt("d")
}

// KnownOther is an SQL condition: the row y of device_types says that a device is something else than network gear.
func KnownOther(y string) string {
	return `coalesce(` + y + `.network_type,` + y + `.type,'') NOT IN ('','switch','router','WAP','firewall','broadband router','bridge','load balancer')`
}

// ownMAC is an SQL condition: a MAC address is one of the device d, as it was last read or as somebody has approved.
func ownMAC(d, mac string) string {
	return `(EXISTS (SELECT FROM infrastructure_interfaces oi WHERE oi.org_id=` + d + `.org_id AND oi.infrastructure_device_id=` + d + `.infrastructure_device_id AND oi.mac=` + mac + `)
    OR EXISTS (SELECT FROM infrastructure_hardware oh WHERE oh.org_id=` + d + `.org_id AND oh.infrastructure_device_id=` + d + `.infrastructure_device_id AND ` + mac + `=ANY(oh.port_macs))
    OR EXISTS (SELECT FROM infrastructure_snmp os WHERE os.org_id=` + d + `.org_id AND os.infrastructure_device_id=` + d + `.infrastructure_device_id AND ` + mac + `=ANY(os.approved_macs)))`
}

// StrangerAt is an SQL condition: the address of the device d belongs to something by now that's surely no network gear, a printer, say. If that's
// only probable, or nobody knows what it is, it can still be the device with another management card.
//
// It isn't written with EXISTS, because Postgres would make a join of that, and without statistics go through all addresses for each device.
func StrangerAt(d string) string {
	return `coalesce((SELECT true FROM bindings sb JOIN device_types sy USING (org_id,device_id) WHERE sb.org_id=` + d + `.org_id AND sb.address_space_id=` + d + `.address_space_id AND sb.ip=` + d + `.address
    AND sb.closed_at IS NULL AND NOT sb.contested AND sb.mac IS NOT NULL AND ` + KnownOther("sy") + ` AND sy.confidence>=` + fmt.Sprint(classify.Certainly) + `::real AND NOT ` + ownMAC(d, "sb.mac") + ` LIMIT 1),false)`
}

// SetUp is an SQL condition: somebody has set up the device d by hand, whether its network looks after it by now or not.
func SetUp(d string) string { return `(NOT ` + d + `.by_network OR ` + d + `.was_by_hand)` }

// StaysOut is an SQL condition for a device d that Panoptes has taken out of service: it's no matter whether there's a way back for it. Somebody else
// has its address: something that's no network gear, another entry, or gear that names it as its own. Or an administrator has excluded
// that, or left the network alone that found it.
func StaysOut(d string) string {
	return `(` + StrangerAt(d) + `
    OR EXISTS (SELECT FROM infrastructure_devices so WHERE so.org_id=` + d + `.org_id AND so.address_space_id=` + d + `.address_space_id AND so.address=` + d + `.address AND so.infrastructure_device_id<>` + d + `.infrastructure_device_id
        AND so.same_as IS NULL AND so.out_of_service_at IS NULL AND so.displaced_at IS NULL)
    OR EXISTS (SELECT FROM infrastructure_devices so WHERE so.org_id=` + d + `.org_id AND so.address_space_id=` + d + `.address_space_id AND so.address=` + d + `.address AND so.infrastructure_device_id<>` + d + `.infrastructure_device_id
        AND so.same_as IS NULL AND so.out_of_service_at>` + d + `.out_of_service_at)
    -- By the address first, which few have, and not by the device.
    OR EXISTS (SELECT FROM (SELECT sa.infrastructure_device_id FROM infrastructure_addresses sa WHERE sa.org_id=` + d + `.org_id AND sa.address_space_id=` + d + `.address_space_id AND sa.ip=` + d + `.address OFFSET 0) sa
        JOIN infrastructure_devices so ON so.org_id=` + d + `.org_id AND so.infrastructure_device_id=sa.infrastructure_device_id
        WHERE so.infrastructure_device_id<>` + d + `.infrastructure_device_id AND so.out_of_service_at IS NULL AND so.displaced_at IS NULL AND so.poller_eye_id IS NOT NULL)
    OR EXISTS (SELECT FROM exclusions sx WHERE sx.org_id=` + d + `.org_id AND (sx.address_space_id IS NULL OR sx.address_space_id=` + d + `.address_space_id) AND sx.cidr>>=` + d + `.address)
    OR ` + d + `.by_network AND EXISTS (SELECT FROM management_networks sm WHERE sm.org_id=` + d + `.org_id AND sm.address_space_id=` + d + `.address_space_id AND sm.cidr>>=` + d + `.address AND sm.left_alone_at IS NOT NULL))`
}

// SignAt is an SQL expression for a device d that an administrator has set up, and that Panoptes has taken out of service since: 'other' if another
// SNMPv3 engine has answered at its address, 'seen' if one of its own MAC addresses is there again, or its engine after a daily check that nobody
// has answered, and otherwise an empty text.
func SignAt(d, snmp string) string {
	return `CASE WHEN (` + VersionInUse(snmp) + `)='v3' AND EXISTS (SELECT FROM engine_answers sa WHERE sa.org_id=` + d + `.org_id AND sa.address_space_id=` + d + `.address_space_id AND sa.ip=` + d + `.address AND sa.answered_at>` + d + `.out_of_service_at
        AND NOT EXISTS (SELECT FROM infrastructure_hardware sh WHERE sh.org_id=` + d + `.org_id AND sh.infrastructure_device_id=` + d + `.infrastructure_device_id AND sh.engine_id=sa.engine_id)) THEN 'other'
    WHEN (` + VersionInUse(snmp) + `)='v3' AND EXISTS (SELECT FROM engine_answers sa JOIN gear_daily sg ON sg.org_id=sa.org_id WHERE sa.org_id=` + d + `.org_id AND sa.address_space_id=` + d + `.address_space_id AND sa.ip=` + d + `.address
        AND sg.infrastructure_device_id=` + d + `.infrastructure_device_id AND sg.closed AND sg.last_version IS NULL AND sg.asked_at>` + d + `.out_of_service_at AND sa.answered_at>sg.asked_at) THEN 'seen'
    -- By the address first, which one has at most, and not by the MAC addresses.
    WHEN EXISTS (SELECT FROM (SELECT sb.mac FROM bindings sb WHERE sb.org_id=` + d + `.org_id AND sb.address_space_id=` + d + `.address_space_id AND sb.ip=` + d + `.address AND sb.closed_at IS NULL AND NOT sb.contested
        AND sb.last_confirmed_alive>` + d + `.out_of_service_at OFFSET 0) sb WHERE ` + ownMAC(d, "sb.mac") + ` AND NOT EXISTS (SELECT FROM infrastructure_interfaces ti JOIN infrastructure_devices td USING (org_id,infrastructure_device_id)
            WHERE ti.org_id=` + d + `.org_id AND ti.mac=sb.mac AND ti.infrastructure_device_id<>` + d + `.infrastructure_device_id AND td.out_of_service_at IS NULL)) THEN 'seen' ELSE '' END`
}

// Unheard is an SQL condition: the device d went out of service because it was silent, and is back without having been read since.
func Unheard(d string) string {
	return `(` + d + `.unheard_since IS NOT NULL AND ` + d + `.out_of_service_at IS NULL AND NOT EXISTS (SELECT FROM infrastructure_state ut WHERE ut.org_id=` + d + `.org_id AND ut.infrastructure_device_id=` + d + `.infrastructure_device_id AND ut.answered_at>` + d + `.unheard_since))`
}

// NoSign is an SQL condition: the device d is Unheard, and nothing else has shown that it's there since either.
func NoSign(d string) string {
	return `(` + Unheard(d) + ` AND NOT EXISTS (SELECT FROM infrastructure_contact uc WHERE uc.org_id=` + d + `.org_id AND uc.infrastructure_device_id=` + d + `.infrastructure_device_id AND uc.confirmed_at>` + d + `.unheard_since))`
}

// MACsSeen is an SQL condition: somebody sees which MAC addresses are in a network, for SQL expressions of the
// organization, of the address space and of the network. What only a switch says about itself doesn't count.
func MACsSeen(org, space, network string) string {
	return `(EXISTS (SELECT FROM ranges sr WHERE sr.org_id=` + org + ` AND sr.address_space_id=` + space + ` AND sr.kind='attached' AND sr.cidr && ` + network + `)
    OR EXISTS (SELECT FROM bindings sb WHERE sb.org_id=` + org + ` AND sb.address_space_id=` + space + ` AND sb.ip <<= ` + network + ` AND sb.closed_at IS NULL AND sb.mac IS NOT NULL AND ` + seenByOthers("sb") + `))`
}
