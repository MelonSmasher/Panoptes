package whose

import (
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// changes reports whether the answer is another one. That somebody has signed in on one more day isn't, and neither is another
// computer: that only says why.
func (r result) changes() bool {
	a, b := orNothing(r.answer), orNothing(r.stored)
	return a.Ownership != b.Ownership || a.Use != b.Use || a.Person != b.Person || a.Account != b.Account
}

func orNothing(r *row) row {
	if r == nil {
		return row{Ownership: string(Unknown)}
	}
	return *r
}

// tell writes into the device's timeline whose it is now, or who has it. What somebody has said by hand stands above that, so
// that it would be something else is no news. That nobody knows any more whose it is is some, or the last word there would be wrong.
// Neither has it that nobody has it any more, though people see that as well: shown says whether there's anything else to see.
func tell(tx *inventory.Tx, r result, now time.Time) (shown bool) {
	is, was := orNothing(r.answer), orNothing(r.stored)
	if r.Said != "" {
		is.Ownership, was.Ownership = string(r.Said), string(r.Said)
	}
	if r.hasByHand {
		was.Person, was.Account, was.Use = is.Person, is.Account, is.Use
	}
	shown = is.Ownership != was.Ownership || is.Person != was.Person || is.Account != was.Account || is.Use != was.Use
	whose := is.Ownership != was.Ownership
	who := is.Person != was.Person && is.Person != ""
	if merged := r.answer == nil && r.macs == 0; merged || !whose && !who { // it's a part of another one, which has its own
		return shown
	}
	detail := &eventsv1.DeviceWhoseChanged{Ownership: is.Ownership, Account: is.Account, OldAccount: was.Account}
	if r.stored != nil {
		detail.OldOwnership = was.Ownership
	}
	tx.Event(&eventsv1.Event{
		OccurredAt: timestamppb.New(now), DeviceId: proto.String(r.id),
		Baseline: r.stored == nil, // the first answer of all
		Detail:   &eventsv1.Event_DeviceWhoseChanged{DeviceWhoseChanged: detail},
	})
	return shown
}
