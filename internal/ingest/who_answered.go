package ingest

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// How somebody noticed an address, besides an eye's own methods.
const (
	howHeard     = "heard"
	howSpokenFor = "spoken_for"

	howLearned = "learned"
	howEntered = "entered"
	howOwn     = "own"
)

// witness is who noticed somebody at an address, and how: an eye, or a router in one of its caches.
type witness struct {
	eye, router, context, how string
}

// eyeRun is the eye that a run is from.
func eyeRun(r *run) witness { return witness{eye: r.eye, how: r.method()} }

// block is what one witness noticed in 256 addresses in a row, on one day.
type block struct {
	witness
	space, day string
	net        netip.Prefix
}

// hosts has a bit for each of the 256.
type hosts [256]bool

func (h *hosts) String() string {
	b := make([]byte, len(h))
	for i, there := range h {
		b[i] = '0'
		if there {
			b[i] = '1'
		}
	}
	return string(b)
}

// signBy is sign for a sign that a witness noticed. An answer to a run is on the day that the run began, so that it's
// on the same day as the run.
func (e *evidence) signBy(w witness, kind signKind, space string, ip netip.Addr, at, began, received time.Time) {
	if !e.sign(kind, space, ip, at, received) {
		return
	}
	if kind == spokenFor {
		w.how = howSpokenFor
	}
	ip = ip.Unmap()
	day, _ := hold(began, received)
	b := block{w, space, day.UTC().Format(dateLayout), netip.PrefixFrom(ip, 24).Masked()}
	if e.noticed[b] == nil {
		e.noticed[b] = &hosts{}
	}
	e.noticed[b][ip.As4()[3]] = true
}

// noteAnswers writes down who noticed whom. Most of it is known already on the same day, and then nothing is written.
func (e *evidence) noteAnswers(ctx context.Context, tx pgx.Tx) error {
	keys := make([]block, 0, len(e.noticed))
	for b := range e.noticed {
		keys = append(keys, b)
	}
	slices.SortFunc(keys, func(a, b block) int {
		return cmp.Or(strings.Compare(a.space, b.space), a.net.Addr().Compare(b.net.Addr()), strings.Compare(a.eye, b.eye), strings.Compare(a.router, b.router),
			strings.Compare(a.context, b.context), strings.Compare(a.how, b.how), strings.Compare(a.day, b.day))
	})
	for _, t := range []struct {
		table, who string
		of         func(block) string
	}{
		{"eye_answers", "eye_id", func(b block) string { return b.eye }},
		{"router_answers", "infrastructure_device_id", func(b block) string { return b.router }},
	} {
		var spaces, whose, contexts, hows, days, bits []string
		var nets []netip.Prefix
		for _, b := range keys {
			if t.of(b) != "" {
				spaces, whose, contexts, hows = append(spaces, b.space), append(whose, t.of(b)), append(contexts, b.context), append(hows, b.how)
				days, bits, nets = append(days, b.day), append(bits, e.noticed[b].String()), append(nets, b.net)
			}
		}
		if len(whose) == 0 {
			continue
		}
		key := "address_space_id, net, " + t.who + ", how, day"
		same := "o.address_space_id = k.address_space_id AND o.net = k.net AND o." + t.who + " = k." + t.who + " AND o.how = k.how AND o.day = k.day"
		if t.table == "router_answers" {
			key, same = "context, "+key, "o.context = k.context AND "+same
		}
		// Looking first keeps rows that stay as they are from being locked, which is a write as well.
		if _, err := tx.Exec(ctx, `
			INSERT INTO `+t.table+` AS a (org_id, `+key+`, hosts)
			SELECT $1::text, `+"k."+strings.ReplaceAll(key, ", ", ", k.")+`, k.hosts
			FROM (SELECT address_space_id, net, who AS `+t.who+`, context, how, day::date AS day, hosts::bit(256) AS hosts, n
				FROM unnest($2::text[], $3::cidr[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) WITH ORDINALITY u (address_space_id, net, who, context, how, day, hosts, n)) k
			LEFT JOIN `+t.table+` o ON o.org_id = $1 AND `+same+`
			WHERE o.hosts IS NULL OR o.hosts | k.hosts <> o.hosts
			ORDER BY k.n
			ON CONFLICT (org_id, `+key+`) DO UPDATE SET hosts = a.hosts | EXCLUDED.hosts`,
			string(e.batch.Org), spaces, nets, whose, contexts, hows, days, bits); err != nil {
			return fmt.Errorf("ingest: writing down who noticed whom: %w", err)
		}
	}
	return nil
}

// sampleSize is how many MAC addresses are enough to tell one network from another, even across weekend/weekday laptop surges.
const sampleSize = 64

// sampleOf picks some MAC addresses, the same ones wherever they are. Virtual ones are left out, because many networks
// have the same.
func sampleOf(macs []identity.MAC) []int32 {
	out := []int32{}
	for _, m := range macs {
		if _, virtual := identity.ParseVirtualGateway(m); virtual || m.IsZero() {
			continue
		}
		sum := sha256.Sum256(m[:])
		out = append(out, int32(binary.BigEndian.Uint32(sum[:4])>>1)) //nolint:gosec // 31 bits
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), sampleSize)]
}
