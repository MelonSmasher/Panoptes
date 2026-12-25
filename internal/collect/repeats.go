package collect

import (
	"crypto/sha256"
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// repeatWindow is how long an event isn't reported again if nothing about it is new. A
	// busy host asks for its gateway every few seconds, all day long.
	repeatWindow = time.Minute
	// maxRepeats is how many events are remembered. When there are more, all are forgotten.
	maxRepeats = 1 << 15
)

// repeats finds events that say again what has just been reported.
type repeats struct {
	last    map[[sha256.Size]byte]time.Time
	holders map[netip.Addr]macAddr // the MAC that each address was last reported with
	newest  [sha256.Size]byte      // the event that was looked at last, if it can repeat
}

func newRepeats() *repeats {
	return &repeats{last: map[[sha256.Size]byte]time.Time{}, holders: map[netip.Addr]macAddr{}}
}

// repeated is whether an event is one. ip and mac are the pair that it shows, if any.
//
// If two hosts take turns on one address, every turn is reported: that's how it's found out
// that there are two.
func (r *repeats) repeated(event *envelopev1.PassiveEvent, ip netip.Addr, mac macAddr, at time.Time) bool {
	r.newest = [sha256.Size]byte{}
	if !canRepeat(event) {
		return false
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(event)
	if err != nil {
		return false
	}
	key := sha256.Sum256(b)
	last, known := r.last[key]
	turn := ip.IsValid() && r.holders[ip] != mac
	if known && !turn && at.Sub(last) < repeatWindow {
		return true
	}
	if len(r.last) >= maxRepeats || len(r.holders) >= maxRepeats {
		clear(r.last)
		clear(r.holders)
	}
	r.last[key], r.newest = at, key
	if ip.IsValid() {
		r.holders[ip] = mac
	}
	return false
}

// unsaid takes back the event that was looked at last, because it wasn't reported after all. So
// it's still news when it comes again.
func (r *repeats) unsaid() { delete(r.last, r.newest) }

// canRepeat is whether an event says nothing new if it comes again. An announcement does: it
// says that a service is still there, or is there again after a goodbye.
func canRepeat(event *envelopev1.PassiveEvent) bool {
	switch e := event.Event.(type) {
	case *envelopev1.PassiveEvent_Arp, *envelopev1.PassiveEvent_Ndp:
		return true
	case *envelopev1.PassiveEvent_Mdns:
		return !e.Mdns.GetMessage().GetResponse()
	case *envelopev1.PassiveEvent_Ssdp:
		return e.Ssdp.Type == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH
	case *envelopev1.PassiveEvent_Netbios:
		return e.Netbios.Type == envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY
	}
	return false
}
