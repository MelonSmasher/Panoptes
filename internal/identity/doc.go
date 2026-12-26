// Package identity decides which device a piece of evidence belongs to.
//
// It is a pure library: no database, no network and no clock of its own. The caller
// passes in the rows an evidence batch touches and the time it is processing them, and
// gets back the rows to write and the events to emit, to be applied in one transaction:
//
//	st, err := engine.Load(ctx, loader, batch)
//	changes, err := engine.Apply(st, batch)
//	// write changes, with an outbox row for each event, index trigger and job
//
// Some things happen because time passes, or because a sweep's schedule changed: a claim's
// hold runs out, or a contest ends because the address isn't swept any more. An empty batch
// is enough for those, so a timer should apply one now and then for each organization, along
// with the absence rules.
//
// Seven operations start from something other than a batch. Merge, Unmerge and Split are for users, and
// Expire is for a periodic job; they work on what LoadDevices returns. ApplyAbsence carries
// out what the absence rules decide, on what LoadAbsence returns. ApplyPoll makes a switch or
// a router that's polled over SNMP a device of its own kind, on what LoadPoll returns, and
// Release undoes that when nobody polls it any more.
//
// # Who holds an address
//
// The MAC that was seen using it last, by observation time. The MACs of one device count as
// one. Evidence that names an address and no MAC never decides that. It joins the binding
// from around its time, and is placed once.
//
// Two hosts can use one IPv4 address by mistake, and then every sweep would hand it to the
// other one. So once one of them is seen between two sightings of another, the address is
// contested: whoever has it keeps it, no enrichment job targets it, and evidence without a
// MAC isn't given to anyone. That ends after three sweeps in a row that find only one of
// them. See Contest.
//
// # Router caches
//
// On a range that's only reached through a router, the router's ARP or neighbor cache is what
// names the MACs. An entry has no time of its own, and it can outlive its host by hours. So one
// poll proves little, and what counts is the run of polls that list a pair: a Listing. The
// router learned the pair after the listing's Floor, the last poll without it, and by First,
// the first one with it. Who has an address follows from all the listings and sightings there,
// in the order things happened:
//
//   - A host that was seen itself has the address, whatever routers remember from before that.
//   - A listing opens an address that nobody has, if it began after the address was found free.
//     A provisional device doesn't count as having it.
//   - A listing takes the address from another device if it's surely the newer one: its floor is
//     no earlier than the first poll that listed the holder, or the holder's own last sighting.
//   - Once no router lists the holder any more, the one host that they do list takes over.
//   - When somebody answers at an address that was found free, and the routers that list it
//     before and after the answer agree on a host, it's that one again. So a laptop that slept
//     gets its address back.
//   - A listing that goes on for a day after nobody was found at the address says as much: the
//     host may just have stopped answering. That takes a router that's known to forget the hosts
//     that are gone, because Linux keeps them for good on a small network (see AgingLoader). And
//     it takes an address that no ARP sweep covers. Where one does, the host was asked itself.
//   - The first poll of a table can list what the router learned long ago. So by itself, it
//     doesn't open an address where nobody was found before.
//   - A listing of the holder counts as observing it. It's no answer, so it never makes a
//     binding harder to take, and never resets a miss. Listings don't start or end contests.
//
// Where the hosts themselves can't be asked, two that use one address show up only as an
// address that keeps changing hands. If it changes back within three contest windows, it's
// unsettled, until one host has kept it for a day or nobody has it: device.ip_conflict is sent
// once, and jobs and device.ip_changed wait until it's settled.
//
// The known limits: when a host changes while its router can't be polled, that shows at the
// next poll. If the only router that's polled isn't the one that delivers, a host can look
// present for as long as that router remembers it. The same goes for a host that only a router ever
// had, however well its address is swept: some networks keep their hosts from answering each other.
// And a listing that arrives late can be
// swallowed by an absence closure that was decided without it.
//
// The caller keeps three kinds of rows for this: PollTime, Listing and Unsettled. Its Loader
// implements RouterLoader too, and then every batch that touches an address takes them into
// account. If it implements AgingLoader, a listing that lasts can show that a host is there.
//
// # Who's against whom
//
// At an address, a MAC is on somebody's side: its device's, with all of that device's MACs, or that of a
// virtual gateway. Each redundancy group is one, whichever router answers for it at the moment and with
// which of its virtual MACs, so a failover isn't news. Two sides that use an address in turns are a
// contest.
//
//   - Polled routers aren't against anybody, except at an address of their own (Address.Router). In
//     particular, they aren't against a gateway that they're behind, or against each other.
//   - At a polled device's own address, whoever has one of the MACs that the device lists is that device, also if
//     another polled one has it too, or it's the one that somebody has approved for it (Address.Shared). Where the device is read (Address.Polled), any other polled one
//     is somebody else.
//     A MAC that it doesn't list counts as it too, as long as it's the only one there: some devices
//     leave a few out. One that another device has only does if the polled one has answered a reading
//     there since (Address.Answered). Or else it has left, and somebody else has got its address.
//     If a listed one is seen there as well, or another one, or a gateway, it's somebody else, who takes
//     part in a contest but doesn't get the address: the device answers there.
//   - Once the device hasn't answered there, and nothing has been seen there that could be it, for as long as contests
//     look back, whoever is there has the address like any other host, until the device is seen there again.
//   - A MAC that nobody has is somebody else's then as well, if a reading has failed since it came (Address.Failed): the
//     device was asked, and it wasn't there. They stay two unless the device lists that MAC. While nobody asks, silence
//     says nothing, and whoever counts as the device goes on doing so.
//   - Somebody else who's seen there first counts as the device until then. That's put right when
//     they're seen again. If it's them, then the device, and then them again, that's a contest.
//
// # What a polled device is believed about
//
// The MACs that a polled device lists as its interfaces' are its own, unless something speaks against it: it can
// list anybody's. Poll.whose decides, by one table for the MACs that a device may get, for those that it may
// keep, and for those that it has to give back. If it can't be told whose one is, nothing changes. It only goes
// by what eyes have seen (see Seen), and by names.
//
// # What users decide
//
// Two network cards of one computer are two devices here, because nothing that can't be made up says that
// they're one. A user can say so, and can also say that one device is two. That stays until they take it back:
//
//   - Every MAC of the devices that they decided about has DeviceMAC.ByHand. No poll takes one of those
//     away from its device, or makes that device a part of another. If the device itself is what answers a
//     poll, it becomes the polled one, with all of its MACs.
//   - A polled device can have an interface that it doesn't list an address for. If a user has merged that
//     into it, what's seen of the MAC counts at any address, and not just at those that are listed.
//   - Unmerge gives a device back under the ID that it had, with what has been seen of its MACs since. What
//     it brought along is for the caller to remember.
//   - An address without a MAC can be merged into a device too, but once it goes quiet, nobody can tell
//     whether it's the same one that answers there later. So then it's a new device.
//
// # Visitors
//
// A device that has only been seen in networks for visitors is a visitor (see Config.Places). It's retired after a
// day without a sign of it. The first time that it's seen in any other network, it's announced as new, because
// nobody had heard of it, and from then on it's a device like all the others. A part of a device that's split off, or
// that comes back from a merge, is a visitor if the whole was one by then.
//
// # Reporters that contradict each other
//
// Two eyes can go on reporting different hosts at one address, or that a host is there and that it
// isn't. Mostly, they're on two networks with the same addresses that somebody has put into one address
// space. But one may also be broken, or in the wrong hands, and then every change that it makes up would
// be stored. Which of them is right can't be told. So:
//
//   - A change is put down to whoever reports it (see Charge). The first time that somebody else takes it
//     back within the hour, nobody pays for that: either of the two may be the one that's wrong.
//   - After that, the address stays with its host for as long as somebody else has seen it there within
//     the hour. Whoever contradicts that isn't believed, whichever host they name, nothing is written, and
//     Changes.Disputes says so once. The other host is still a device, just without that address.
//   - Where hosts can be asked, that's a contest, which stays with the holder in the same way. If nobody
//     has seen both hosts, it's in Changes.Disputes too.
//   - It's the same with a device's name: the one that somebody has given within the hour stays.
//
// This is the one exception to the rule that the order in which evidence arrives doesn't matter. There's
// no truth to be had from that order here, but none from anything else either. So a report that wasn't
// believed may be if it comes again, after others have said something else about the address.
//
// # What the caller supplies
//
//   - Every complete arp_sweep run, as a Sweep, in the same transaction as its replies, and with
//     the times it was received at.
//   - Coverage: which addresses an arp_sweep is scheduled for, and since when. Only those can
//     be contested.
//   - Reverse DNS results, as LookupObservations, from the eyes that count for the address.
//   - Every complete poll of a router's table, as a CachePoll, without the entries that aren't
//     evidence. A poll that failed or was cut short is left out: it must not look as if the
//     table had been empty.
//   - A Chance, once every router that serves a range has been polled after an IP sweep of it.
//   - Address.Router and Address.Jobs, and Device.Curated, which it keeps up itself.
//
// # What the absence rules must know
//
// They count misses and decide; nothing here does. Package absence has them. They must leave
// out bindings with Contested set. When a contest ends, the engine closes the address itself
// if two sweeps that began after the last sighting had missed everyone, so the rules should
// agree on that. Otherwise the count starts over, from Binding.GenerationAt.
//
// They also say when nobody is left to look for something. Then it ends as well, but for a
// reason of its own, CloseUnwatched: silence from where nobody listens says nothing about the
// host. For everything else that's the same as CloseAbsent.
package identity
