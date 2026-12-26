package snmp

import (
	"fmt"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// stillMissing is how long a part of a device has to be missing before anybody hears of it. A member of a stack that restarts takes
// some minutes, and after an update, all of them do that one after the other.
const stillMissing = 30 * time.Minute

// madeOf is what a device was made of when it last said so.
type madeOf struct {
	parts map[string]bool // by serial number, or if there's none, by place
	// lackingSince is since when some of it is missing, or a member of a stack is down.
	lackingSince time.Time
	own          ownSaid
}

// believes is whether a list of all units can be passed on. Whoever gets it takes what isn't in it for gone, and what a device is made of
// is only read once a day. So if something is missing, it's read again soon, and it's only believed if it's missing for a while.
// down says that the device has a place for a member that isn't there. An eye that has just started doesn't know who that was.
func (m *madeOf) believes(units []*envelopev1.PhysicalUnitRow, down bool) bool {
	if len(units) == 0 {
		return false
	}
	parts := map[string]bool{}
	for _, u := range units {
		id := u.GetSerialNumber()
		if id == "" {
			id = fmt.Sprintf("%v %d", u.GetClass(), u.GetIndex())
		}
		parts[id] = true
	}
	lacking := down
	for id := range m.parts {
		lacking = lacking || !parts[id]
	}
	switch {
	case !lacking:
		m.lackingSince = time.Time{}
	case m.lackingSince.IsZero():
		m.lackingSince = time.Now()
		return false
	case time.Since(m.lackingSince) < stillMissing:
		return false
	}
	m.parts = parts
	return true
}
