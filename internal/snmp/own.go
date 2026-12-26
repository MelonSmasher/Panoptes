package snmp

import (
	"strings"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

const (
	// ownEvery is how often a device is asked at its maker's own place, and ownAgain when it's asked once more after a question that was
	// cut short.
	ownEvery, ownAgain = 24 * time.Hour, time.Hour
	// ownTries is how often a question is sent there if nothing comes back.
	ownTries = 2
)

// ownAsked says when a device may be asked what only its maker's devices have. That's once a day, and after it has started anew, because it
// can have another version then. If nothing comes back, or the device goes down over it, it's asked once more that day and not again.
type ownAsked struct {
	at, next time.Time // when it was asked last, and the earliest time for the next question
	cut      bool      // whether the last question was cut short, and the one before wasn't
	up       uint64    // its uptime at the last reading, in hundredths of a second
}

// due is whether to ask now, or this much earlier than it would be time to. up is how long the device has been up, or 0 if it hasn't said so.
func (a *ownAsked) due(up uint64, early time.Duration) bool {
	if a == nil {
		return true
	}
	now := time.Now()
	if up > 0 {
		// Whoever starts right after the question may have gone down over it.
		if up < a.up && now.Add(-time.Duration(min(up, 1<<32))*tick).Sub(a.at) >= ownAgain { //nolint:gosec // it's small enough
			a.next, a.cut = time.Time{}, false
		}
		a.up = up
	}
	return !now.Add(early).Before(a.next)
}

// begins notes the question before it's sent, so that it counts whatever happens then.
func (a *ownAsked) begins() {
	if a != nil {
		a.at = time.Now()
		a.next = a.at.Add(ownEvery)
	}
}

// ends notes whether the device has answered, also if it has nothing there.
func (a *ownAsked) ends(answered bool) {
	if a == nil {
		return
	}
	if a.cut = !answered && !a.cut; a.cut {
		a.next = a.at.Add(ownAgain)
	}
}

// ownSaid is what network gear has said there, for when a question comes to nothing.
type ownSaid struct {
	asked                 ownAsked
	maker, model, version string
}

// ownPlaces puts what the device says at its maker's own place into the one unit that it is. If it can't be asked, that's what it has said
// before.
func (r *reading) ownPlaces(rows *envelopev1.SnmpSystemRows) {
	maker, said := r.session.device.KnownMaker, &r.session.limits.madeOf.own
	if len(makers.Of(maker)) == 0 {
		return
	}
	if said.maker != maker {
		*said = ownSaid{maker: maker}
	}
	// The units are read once a day as well, and that can be some minutes earlier than the day before.
	if said.asked.due(r.session.limits.uptime, ownAgain/2) {
		said.asked.begins()
		model, version := r.own(maker)
		if said.asked.ends(!r.over()); !r.over() {
			said.model, said.version = model, version
		}
	}
	if said.version == "" {
		return
	}
	var is *envelopev1.PhysicalUnitRow
	last := uint32(0)
	for _, u := range rows.Units {
		last = max(last, u.GetIndex())
		if u.GetClass() != envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS {
			continue
		}
		if is != nil {
			return // several boxes, and nobody can tell which one speaks
		}
		is = u
	}
	if is == nil {
		is = &envelopev1.PhysicalUnitRow{Index: last + 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS}
		rows.Units = append(rows.Units, is)
	}
	model, version := said.model, said.version
	is.SoftwareVersion = &version
	if is.Model == nil && model != "" {
		is.Model = &model
	}
}

// own asks a maker's own places for the model and the version, with the name of the system in front of that. If nothing answers with a
// version, both are empty.
func (r *reading) own(maker string) (model, version string) {
	s := r.session
	defer func(tries int) { s.tries = tries }(s.tries)
	s.tries = min(s.tries, ownTries)
	for _, p := range makers.Of(maker) {
		names := []oid.OID{oid.MustParse(p.Version)}
		if p.Model != "" {
			names = append(names, oid.MustParse(p.Model))
		}
		got := r.several(names...)
		text, ok := got[0].text()
		if text = strings.TrimSpace(text); !ok || text == "" {
			continue
		}
		if !strings.HasPrefix(text, p.System) {
			text = p.System + " " + text
		}
		if len(got) > 1 {
			if m, ok := got[1].text(); ok {
				model = strings.TrimSpace(m)
			}
		}
		return model, text
	}
	return "", ""
}
