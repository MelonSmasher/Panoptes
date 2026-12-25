package snmp

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A router's ARP cache is the first to know of a new host in any of its networks, and nobody else may ever hear of
// it. So it's read every minute, where that's no burden: the device has to be a router for a network that's scanned,
// and the last reading has to have been quick. All others are read as rarely as before.

const (
	quickEvery = time.Minute
	// quickReading is the most that a reading can take: 5% of the minute.
	quickReading = 3 * time.Second
	// quickPause is for how long a device is read as rarely as others after a reading that wasn't quick, or wasn't
	// complete. If only a packet was lost, that's just until the next one.
	quickPause = time.Hour
	// maxQuick is how many entries a cache can have to be read every minute. Each reading takes that many answers, and nobody
	// has tried it on a large router. usuallyQuick is how long half of the last quickTimes readings can take at most.
	maxQuick     = 1000
	usuallyQuick = time.Second
	quickTimes   = 10
	// fewHosts is how many hosts a cache has to have in a network for the device to be a router there.
	fewHosts = 3
	// sendEvery is how often a reading is sent that has nobody new.
	sendEvery = 5 * time.Minute
	// rememberFor is how long somebody isn't new after they were in a cache last.
	rememberFor = time.Hour
	// maxRemembered is how many are remembered for that long, besides those of the last reading.
	maxRemembered = 100_000
)

// quickCache is what's known about reading a router's cache every minute. The device's mu is held for all of it.
type quickCache struct {
	scanned []netip.Prefix
	anchors []netip.Addr
	own     map[netip.Addr]bool // the router's addresses
	// behind has the hosts of each of its networks that its cache had, at the last complete reading, by their MACs.
	behind  map[netip.Prefix]map[string]bool
	pause   time.Time
	entries int             // at the last complete reading
	took    []time.Duration // the last readings, the newest at the end
	on      bool
	why     string    // why it isn't, if the device is a router and somebody may want to know
	asked   time.Time // when a sweep has finished, or somebody wanted to know
	sent    map[string]*sentCache
}

// sentCache is when the last reading of a cache that was sent began, and who was in any reading, and when last.
type sentCache struct {
	started time.Time
	hosts   map[cachedHost]time.Time
}

// cachedHost is an entry of a cache, without how sure the router is of it. That changes all the time.
type cachedHost struct {
	ifIndex      uint32
	ip, mac, vrf string
	kind         envelopev1.RouterNeighborType
}

// see notes which of the router's networks a part of its cache has hosts of.
func (q *quickCache) see(subnets []netip.Prefix, c *envelopev1.SnapshotChunk) {
	if !c.Header.Complete {
		return
	}
	if c.Header.Target.GetDevice().Context == nil {
		q.behind, q.entries = map[netip.Prefix]map[string]bool{}, 0 // the first of the run's snapshots
	}
	q.entries += len(c.GetSnmpNeighbors().GetEntries())
	for _, e := range c.GetSnmpNeighbors().GetEntries() {
		ip, ok := netip.AddrFromSlice(e.Ip)
		if ip = ip.Unmap(); !ok || !ip.Is4() || q.own[ip] || e.GetType() == envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL ||
			e.GetType() == envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_INVALID {
			continue
		}
		for _, p := range subnets {
			if p.Contains(ip) {
				if q.behind[p] == nil {
					q.behind[p] = map[string]bool{}
				}
				q.behind[p][string(e.Mac)] = true
			}
		}
	}
}

// routes is whether the device is a router for a network that's scanned, with hosts of that in its cache. Then it's
// what the network is reached by, or it has hosts in another one of its networks as well.
//
// Switches and access points have caches too, and there can be hundreds of them. They can also have an address in
// several networks. But in each, they only know whom they talk to themselves: a gateway, and maybe whoever manages
// them. So it takes a few hosts for a network to count.
func (q *quickCache) routes() bool {
	nets, scanned := 0, false
	for p, hosts := range q.behind {
		if len(hosts) >= fewHosts {
			nets++
			scanned = scanned || slices.ContainsFunc(q.scanned, p.Overlaps)
		}
	}
	return scanned && (nets > 1 || slices.ContainsFunc(q.anchors, func(a netip.Addr) bool { return q.own[a.Unmap()] }))
}

// judge decides after a reading whether the next one can be a minute later.
func (q *quickCache) judge(took time.Duration, complete bool, repeated int, now time.Time) {
	if took > quickReading || !complete {
		q.pause = now.Add(quickPause)
	}
	if q.took = append(q.took, took); len(q.took) > quickTimes {
		q.took = q.took[1:]
	}
	q.on, q.why = false, ""
	switch {
	case !q.routes():
	case q.entries > maxQuick:
		q.why = fmt.Sprintf("it's read every 5 minutes and not every minute, because its cache has %d entries, which is more than %d", q.entries, maxQuick)
	case len(q.took) == quickTimes && median(q.took) > usuallyQuick:
		q.why = fmt.Sprintf("it's read every 5 minutes and not every minute, because it usually takes %.1f s to answer", median(q.took).Seconds())
	case now.Before(q.pause):
		q.why = "it's read every 5 minutes for an hour and not every minute, because a reading took long or wasn't complete"
	default:
		q.on = repeated == 0
	}
}

// median returns the middle one of some times, or of two in the middle the longer one.
func median(list []time.Duration) time.Duration {
	list = slices.Clone(list)
	slices.Sort(list)
	return list[len(list)/2]
}

// send is whether a reading has to be sent, after it was judged. It has to be if somebody's in it who wasn't in any for
// a while: that's what all of this is for. Most of what else changes is hosts that the router forgets and learns again,
// and each reading costs the centre about the same, however little is new. So the rest waits for sendEvery, when one is
// sent in any case, because the hosts are still there. So is the first one after a sweep: what isn't in that isn't there.
func (q *quickCache) send(c *envelopev1.SnapshotChunk) bool {
	if !c.Header.Complete {
		return true
	}
	at, started := c.Header.Target.GetDevice().GetContext().GetVrf(), c.Header.StartedAt.AsTime()
	sent := q.sent[at]
	if sent == nil {
		if q.sent == nil {
			q.sent = map[string]*sentCache{}
		}
		sent = &sentCache{hosts: map[cachedHost]time.Time{}}
		q.sent[at] = sent
	}
	news := false
	for _, e := range c.GetSnmpNeighbors().GetEntries() {
		h := cachedHost{e.IfIndex, string(e.Ip), string(e.Mac), e.GetVrf(), e.GetType()}
		news = news || started.Sub(sent.hosts[h]) > rememberFor
		sent.hosts[h] = started
	}
	keep := rememberFor
	if len(sent.hosts) > maxRemembered {
		keep = 0 // somebody makes them up, and then it doesn't matter who's new
	}
	maps.DeleteFunc(sent.hosts, func(_ cachedHost, last time.Time) bool { return started.Sub(last) > keep })
	if q.on && !news && sent.started.After(q.asked) && started.Add(quickEvery/2).Before(sent.started.Add(sendEvery)) {
		return false
	}
	sent.started = started
	return true
}
