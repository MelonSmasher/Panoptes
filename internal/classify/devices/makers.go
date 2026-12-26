package devices

import (
	"context"
	"maps"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/oui"
)

// builtIn knows the locally administered addresses that nobody has to guess about: those that software gives out, such as
// Docker's, and those of stacks of switches, whose maker is known.
var builtIn = identity.NewMACRules()

// guess is who probably made a device, by one of its addresses, and what else speaks for it.
type guess struct{ maker, because string }

// guessMakers writes down who probably made the device, for each of its addresses that's locally administered.
func guessMakers(ctx context.Context, tx *inventory.Tx, j job, ev classify.Evidence, d classify.Decision) error {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT mac::text FROM device_macs WHERE org_id = $1 AND device_id = $2 AND mac & '03:00:00:00:00:00' = '02:00:00:00:00:00' ORDER BY 1 LIMIT 1000`, j.org, j.id)
	macs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var match *classify.MakerMatcher
	now := map[string]guess{}
	for _, text := range macs {
		mac, err := identity.ParseMAC(text)
		if err != nil {
			return err
		}
		if builtIn.Classify(mac) != identity.MACRandomized {
			continue
		}
		mac[0] &^= 0x02 // the block that it was made from, if it was
		v := oui.Embedded().Lookup(mac)
		if !classify.MakesNetworkGear(v.Registered) {
			continue
		}
		if match == nil {
			match = classify.NewMakerMatcher(ev, d)
		}
		if because, ok := match.ProbablyMadeBy(v.Registered, v.Name); ok {
			now[text] = guess{v.Name, printable(because)}
		}
	}

	rows, _ = tx.Query(ctx, `SELECT mac::text, maker, because FROM probable_makers WHERE org_id = $1 AND device_id = $2`, j.org, j.id)
	before := map[string]guess{}
	var mac string
	var g guess
	if _, err := pgx.ForEachRow(rows, []any{&mac, &g.maker, &g.because}, func() error { before[mac] = g; return nil }); err != nil {
		return err
	}
	if maps.Equal(now, before) {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM probable_makers WHERE org_id = $1 AND device_id = $2`, j.org, j.id); err != nil {
		return err
	}
	for mac, g := range now {
		if _, err := tx.Exec(ctx, `INSERT INTO probable_makers (org_id, device_id, mac, maker, because) VALUES ($1, $2, $3::text::macaddr, $4, $5)`, j.org, j.id, mac, g.maker, g.because); err != nil {
			return err
		}
	}
	tx.Touch(j.id)
	return nil
}

// printable drops what a database or a page can't take, because a device chose the text.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}
