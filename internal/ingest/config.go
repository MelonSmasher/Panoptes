package ingest

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Config says how ingest works. Zero values mean the defaults.
type Config struct {
	// StreamBytes and Replicas are for the stream of observations, if this process has to make
	// it. Defaults: relay.DefaultObservationBytes, and 1.
	StreamBytes int64
	Replicas    int

	// ProxyARPAddresses is how many addresses one MAC has to answer for in one ARP sweep to
	// count as answering for others. Default 16.
	ProxyARPAddresses int
	// NewDevices is how many new devices there's room for on an interface at first, apart from
	// one for each address in its ranges, and in a switch's tables after their first reading.
	// NewDevicesPerHour is how fast that fills up again. Defaults 500 and 200.
	NewDevices, NewDevicesPerHour int
	// EyeBytes is how much an eye may send at once, and EyeBytesPerHour how fast that fills up
	// again, with EyeBytesPerSwitch more for each switch that the eye polls. An eye can have limits
	// of its own, in eye_allowances. Defaults: nine times what an outbox holds, 200 MiB and 48 MiB.
	EyeBytes, EyeBytesPerHour, EyeBytesPerSwitch int
	// DHCPSightings is how often a segment's first DHCP server has to be heard before its
	// allowlist counts as learned. Default 5.
	DHCPSightings int
	// Freshness is how long a device can go unseen before it's stale, while its eyes are
	// listening. If it's found less often than twice in that time, two of the intervals count
	// instead. Default 1 h.
	Freshness time.Duration
	// FirstCycle is how long after a switch was first read hosts and moves there count as found
	// with it, so that they're summed up instead of being news one by one. It has to be enough to
	// read all of its tables once. Default 5 min.
	FirstCycle time.Duration
	// NetBIOSFreshness is how long NetBIOS names last without being heard again. Default 24 h:
	// hosts that keep theirs say so a few times a day at best.
	NetBIOSFreshness time.Duration
	// SearchDomains are dropped from the end of names before comparing them.
	SearchDomains []string
	// HistoryKept is how long history stays. Default inventory.DefaultHistoryKept.
	HistoryKept time.Duration
	// Deletions is a directory outside of the database, for the IDs of devices that people have deleted. After a restore,
	// those are deleted again. Empty: they come back with it.
	Deletions string

	// Tick is how often things that happen by themselves are looked at: claims that run out,
	// contests, absence, and services that expire. Default 30 s, or less for a short Freshness.
	Tick time.Duration

	// Vendor returns who a MAC's block is registered to, or "". Nil: nobody knows.
	Vendor func(identity.MAC) string
	// Enrich asks for a look at a device that's new or has another address. See
	// inventory.Config. Nil: nobody looks at devices.
	Enrich func(context.Context, pgx.Tx, identity.OrgID, identity.EnrichRequest) error

	// Now is the clock. Default time.Now.
	Now func() time.Time

	// received returns when a message arrived, for simulations. Nil: when the bus says it did.
	received func(jetstream.Msg) time.Time
	// trusted is inventory.Trusted, unless a simulation says that its own time can be trusted.
	trusted func(context.Context, db.Querier, time.Time) (time.Time, error)
	// trustedAtFirst is inventory.TrustedAtFirst, or trusted if a simulation has set that.
	trustedAtFirst func(context.Context, db.Querier, time.Time) (time.Time, error)
	// retry is how long a message waits that failed for no reason but itself. Default 10 s.
	retry time.Duration
	// deleteFor is how long one run of deleting old devices can take. Default deletion.RunFor.
	deleteFor time.Duration
	// caps are defaultCaps, unless a test wants others.
	caps caps
}

// defaultIntervals are for runs that aren't on any schedule: the one that they were on has
// been taken away since, or somebody asked for them.
var defaultIntervals = map[string]time.Duration{
	"arp_sweep":      30 * time.Minute,
	"arp_refresh":    5 * time.Minute,
	"ip_sweep":       30 * time.Minute,
	"ipv6_probe":     30 * time.Minute,
	"neighbor_table": 5 * time.Minute,

	// Pollers keep to these by themselves, or go more slowly if a device is slow.
	"snmp_system":     time.Hour,
	"snmp_interfaces": 15 * time.Minute,
	"snmp_lldp":       15 * time.Minute,
	"snmp_cdp":        15 * time.Minute,
	"snmp_edp":        15 * time.Minute,
	"snmp_addresses":  time.Hour,
	"snmp_neighbors":  5 * time.Minute,
	"snmp_fdb":        5 * time.Minute,
}

func (c Config) withDefaults() Config {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	defInt := func(n *int, v int) {
		if *n <= 0 {
			*n = v
		}
	}
	defInt(&c.Replicas, 1)
	defInt(&c.ProxyARPAddresses, 16)
	defInt(&c.NewDevices, 500)
	defInt(&c.NewDevicesPerHour, 200)
	defInt(&c.EyeBytes, defaultAtOnce)
	defInt(&c.EyeBytesPerHour, defaultPerHour)
	defInt(&c.EyeBytesPerSwitch, bytesPerSwitch)
	defInt(&c.DHCPSightings, 5)
	def(&c.Freshness, time.Hour)
	def(&c.FirstCycle, 5*time.Minute)
	def(&c.NetBIOSFreshness, 24*time.Hour)
	def(&c.HistoryKept, inventory.DefaultHistoryKept)
	def(&c.Tick, min(30*time.Second, c.Freshness/10))
	def(&c.retry, 10*time.Second)
	def(&c.deleteFor, deletion.RunFor)
	if c.caps == (caps{}) {
		c.caps = defaultCaps
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.trustedAtFirst == nil {
		c.trustedAtFirst = inventory.TrustedAtFirst
		if c.trusted != nil {
			c.trustedAtFirst = c.trusted
		}
	}
	if c.trusted == nil {
		c.trusted = inventory.Trusted
	}
	return c
}
