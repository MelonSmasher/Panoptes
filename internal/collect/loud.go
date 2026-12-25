package collect

import "time"

const (
	// macEvents is how many events a second the frames of one MAC can make, and macBurst how
	// many can come at once. A large one counts as several. So one device gets a tenth of what its interface can report, and a
	// loud or hostile one doesn't keep its neighbors from being heard.
	//
	// The burst is for a device that has just started, and for one that repeats what others say,
	// such as an mDNS reflector: when the eye asks for services, all of their answers come from
	// its MAC.
	macEvents = 20
	macBurst  = 400
	// maxSources is how many MACs are followed at a time. Anyone can make them up, so when there
	// are more, the others only fall under the interface's limit.
	maxSources = 1 << 12
)

// sources keeps each MAC on an interface under its limit.
type sources struct {
	// by has the MACs that were heard lately. One that has all of its burst left isn't needed.
	by     map[macAddr]*source
	tidied time.Time
}

type source struct {
	// clear is when the MAC has all of its burst again.
	clear   time.Time
	dropped uint64 // since it's being followed
}

func newSources() *sources { return &sources{by: map[macAddr]*source{}} }

// allow is whether a MAC may make another event, which counts as cost of them. If it may not,
// dropped is how many that makes since it last kept quiet.
func (s *sources) allow(mac macAddr, at time.Time, cost int) (ok bool, dropped uint64) {
	const each = time.Second / macEvents
	from := s.by[mac]
	if from == nil {
		if len(s.by) >= maxSources && !s.tidy(at) {
			return true, 0
		}
		from = &source{}
		s.by[mac] = from
	}
	if from.clear.Before(at) {
		from.clear, from.dropped = at, 0
	}
	if from.clear.Sub(at) > time.Duration(macBurst-cost)*each {
		from.dropped++
		return false, from.dropped
	}
	from.clear = from.clear.Add(time.Duration(cost) * each)
	return true, 0
}

// tidy forgets the MACs that have kept quiet, and says whether there's room then. It does that
// once a second at most, because with many made-up MACs it's asked for every frame.
func (s *sources) tidy(at time.Time) bool {
	if since := at.Sub(s.tidied); since >= 0 && since < time.Second {
		return false
	}
	s.tidied = at
	for mac, from := range s.by {
		if !from.clear.After(at) {
			delete(s.by, mac)
		}
	}
	return len(s.by) < maxSources
}
