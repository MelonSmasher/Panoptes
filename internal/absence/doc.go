// Package absence decides when silence means that something is gone: which bindings are over,
// and which devices are stale.
//
// Like package identity, it's a pure library, with no database, network or clock. It decides,
// and the identity engine carries the decision out. All of this belongs in one transaction,
// after the evidence of the same batch has been written:
//
//	run = rules.Record(run, now)    // for each run that finished: store it
//	gone, err := rules.Decide(ctx, loader, absence.Batch{Org: org, Now: now, Runs: runs})
//	st, err := engine.LoadAbsence(ctx, identityLoader, gone)
//	changes, err := engine.ApplyAbsence(st, gone, now)
//	// write changes
//
// A batch without runs looks at whatever has been quiet for a while. A timer should apply one
// every few minutes, because some things only end with time.
//
// # When a binding is over
//
// Either two runs in a row missed it, or nothing has observed it for the freshness interval.
//
// Only some runs can miss a binding. They have to be complete, to have probed its address,
// and to use a method that would have found it (see Run). An address that answered an IP sweep
// wasn't missed, even if nobody could tell whose answer it was. Two misses only count together
// if the same eye looked twice in the same way: with the same method, at the same range. An ARP
// sweep and an ARP refresh a minute apart are two looks at the same moment, not two misses in
// a row. A run that failed in between is no coverage, so it neither counts nor starts the
// count over.
//
// A host that nothing has confirmed to be alive at its address, because only a router says that it's
// there, can be missed too: by the ARP sweeps of an eye that has found it that way before.
//
// Only a direct answer resets the count. It's never stored: the misses are the runs that
// began since the binding was last confirmed alive, so it doesn't matter in what order runs
// and answers arrive.
//
// # No coverage
//
// Silence only means something if somebody was listening. For the freshness rules, each eye that
// saw something lately is judged by itself, and one of them is enough: neither an outage nor a gap
// of the others holds it up. An eye's time counts while every collector that it saw it with was
// running and could be heard from. That's what a Watch says, and without one nothing ever goes
// quiet: missing data never makes a device disappear. What a switch or a router has forgotten only
// counts if no eye saw it, because their tables forget quiet hosts on their own schedule. For the
// methods that work in runs, time counts from one
// complete run that found nothing to the next. So a range whose path check fails has no
// coverage, however healthy its eye is.
//
// A Gap says that an eye had to throw evidence away. What was lost may have been an answer, so
// everything starts over after it: the count of misses, and the freshness interval.
//
// # Nobody watches any more
//
// An outage ends, and then the eye shows who's still there. But an eye that was revoked or taken
// away never comes back, and waiting for it would keep everything open that it saw last, whatever
// it made up included. That's what a Post is for: it says where somebody is to look, and until
// when. Once all of those who saw something lately have left, whoever else is to look there takes
// over, or has seen it there before. If there's nobody, it ends after the freshness interval, and
// identity.CloseUnwatched and identity.Staleness.Unwatched say why: nobody can tell whether the
// host is still there. Nobody has to be told about each of those devices.
//
// An eye that hasn't been heard for longer than its outbox keeps anything counts as gone too:
// nothing can still arrive that would show otherwise. If it does come back, what it sees from then
// on opens things again as usual.
//
// # What the caller supplies
//
//   - Runs: every arp_sweep, arp_refresh and ip_sweep run that finished, the failed ones too.
//     They, the watches and the gaps can be deleted after identity.Config.Horizon.
//   - Answers: for each address, the probe that got the newest answer from an IP sweep.
//   - Watches, from heartbeats. One ends when the eye goes quiet, when its guard fails, or when
//     the collector reports an error, and another starts when that's over. If a collector only fails
//     for some of an eye's ranges, there's a watch for each of the others. An address that's in none of
//     them has nobody listening. A router is a reporter too, for what its ARP or neighbor cache
//     says. It's watched from one complete poll to the next, so a watch ends at the last one
//     before its polls fail.
//   - Gaps, from gap markers, as RecordGap returns them. An eye has to send a marker ahead of
//     what it collected after the loss, or a decision can come before it.
//   - Posts, if the Loader is a PostLoader: where every eye and switch is to look, and since when
//     it isn't any more. They're kept for good, because something can still be open that was seen
//     from there last.
package absence
