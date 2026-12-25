# What a change costs an eye

**Context.** An eye's allowance counted bytes only (see 20261222-ingest-eye-allowances.md). But a message can change
far more than it is long. In 9 KB, a sweep can say that each address of a /24 has another known host now. That ends 254
bindings and begins 254 others, which are kept for years. Whoever has a stolen eye on a network that no other eye
sees isn't contradicted by anybody, and could send 20,000 of those sweeps an hour. All other eyes would have to wait
for as long as ingest works on them.

**Decision.**

- **Each change costs 10 KB** of the allowance that what brought it about came under. A change is a binding that begins
  or ends, or another name for a device. What a router says is paid for by the eye that reads it.
- **It's charged after the engine, in the same transaction,** because nobody knows before how many changes there will
  be. So an allowance can go below zero, by what one batch of messages changes. Then the eye is paused as usual.
- **Free are** hosts that are new, which have a limit of their own, evidence that's delivered again, and the first time that
  somebody else takes a change back (see "Reporters that contradict each
  other" in internal/identity).
- **Reading many changes again costs 200 bytes for each,** beyond the first 100 that one reporter has made at one
  address. Whoever reported them pays, whoever's message it is that they're read for.
- **Changes don't count for the early notice,** or networks with 2,000 phones would get it all the time.

**Why 10 KB.** A change takes 1 to 4.3 KB in the database, with its indexes: the least for sweeps, and the most for
phones with many IPv6 addresses. By contradicting another eye, an eye can bring about two changes for free with each one
that it pays for. So it pays for three, which is 3 to 13 KB.

**The attack, for real.** One eye, alone on a /24, sends a sweep every 4 seconds in which each address has another host. To
keep the runs short, it could only send a tenth of the usual 4.5 GiB at once. The 200 MiB an hour are the real ones.

| | Without charging | With 10 KB a change |
|---|---|---|
| Sweeps taken in the first hour, of 900 | all of the 665 until the run was stopped | 132 |
| Changes | 338,000 | 67,000 |
| What the database grew by | 350 MB | 67 MB |
| Work for ingest | an hour for those 665 | 2.6 minutes |
| In each hour after that | the same again | 32 to 44 sweeps, 15 to 23 MB, 1 to 2 minutes |

900 sweeps an hour are far from what the bytes allow. Without charging, an hour's allowance would do for 20,000 of them,
which comes to 12 to 15 GB. With it, an eye that stayed just below its allowance for 36 hours stored 19 MB an hour.

**Reading it all again.** All that has changed at an address in the last while is read again for each message about it,
because late evidence can still concern it. That's an hour and a half, or longer if sweeps are more than half an hour apart. In
the attack above, that took a sweep from 3 seconds to 13. Whoever used up all that an eye may send at once on a few
addresses could have kept ingest busy for the better part of a day. Now the eye pays for that too. This is one eye with
the usual 4.5 GiB at once and a sweep for every second, as fast as ingest takes them:

| Addresses that change hands | Paused after | Ingest had worked for | The last sweeps took | Without paying for reading (calculated) |
|---|---|---|---|---|
| 254 | 427 sweeps | 22 minutes | 5 seconds | 950 sweeps, almost 2 hours |
| 14 | 1,876 sweeps | 25 minutes | 1.6 seconds | 17,000 sweeps, 20 hours or more |

With 2 addresses, it had taken 4,000 sweeps after 23 minutes, and 1,855 of 4,832 MB were left. After that, an hour's
allowance is good for 1 to 2 minutes of work (calculated).

**Why 100 and 200 bytes.** The most that was read of one address was 9 on the network with 1,000 phones below, 2 for the
week's backlog, and 21 with two eyes whose networks have the same addresses. Two devices that fight over one address for
hours, and say so every 2 seconds, make 24 an hour. With sweeps every half hour that stays below 100, so they pay
nothing. With one sweep a day, over more than three days, each of those sweeps cost 0.1 to 0.2 MB more, and the messages
in between nothing.

**Honest networks, for real,** with the usual limits. Everybody is on one interface, and what's left is the least that any
allowance had, of 4,832 MB. The same messages were taken with and without charging, and nobody was told anything.

| | Changes for each phone | Left without charging | Left with it |
|---|---|---|---|
| 1,000 phones with 2 IPv6 addresses each: a Wi-Fi morning | 3 | 4,832 MB | 4,830 MB |
| Then a power cut, and everybody has other addresses | 4 | 4,832 MB | 4,803 MB |
| Two more within half an hour | 4 each | 4,832 MB | 4,803 MB |
| 3,500 phones with 4 each: a Wi-Fi morning | 5 | 4,832 MB | 4,733 MB |
| Then a power cut | 6 | 4,821 MB | 4,611 MB |
| Two more within half an hour | 6 each | 4,821 MB | 4,239 MB |

**1,000 guests who are all new each day,** on a /22, with 4 IPv6 addresses each and the IPv4 addresses of the day before:
4 changes for each of them, or 40 MB in the hour in which they all arrive. That fills up again in 12 minutes, so networks
for guests need no allowance of their own.

**An eye that was cut off for a week** and then delivers everything within two hours, for 3,800 phones that connect 5 times
a day with 3 new IPv6 addresses each time: all 798,000 messages were taken, and 3,625 MB were left. Most of the later
addresses weren't stored, because there was no room for so many new ones at once (see
20261222-ingest-room-for-addresses.md), so they cost nothing either. People are told about that, with or without charging.

**What gets close.** None of these. In the long run, an hour's allowance is good for about 20,000 changes, and what an eye
may send at once for 480,000. An eye with far more than 3,800 phones on one interface may need a higher
PANOPTES_INGEST_EYE_BYTES, or there have to be more eyes. That hasn't been measured.

**When people are told.** An eye that stays just below its allowance stores 19 MB an hour, and nobody would hear of it. So
they do if it reports more than 50 changes for each of its hosts in 24 hours, and if it was like that in the 24 hours
that ended a day and a half ago too. In the run above, that was after 36 hours.

- **50 is from the networks above:** phones that connect 5 times a day make 15 to 25, a power cut adds 4 to 6, and with
  leases of 10 minutes it's up to 40. The attack makes 2,000 on a /24, and still 120 on a /20.
- **Twice, because of eyes that were cut off.** A week that's delivered at once is far more than 50 for each host, but
  only once. Whoever wants to stay out of one of the two times has to stop for two and a half days after each day.
- **Hosts are counted by their IPv4 addresses** in the eye's own ranges, or by what a switch or router that it reads has
  listed, and as 100 at least. So on a network with only IPv6, people may be told of 250 phones that are fine, and the
  alert says so.
- **It misses** an eye with ranges larger than a /18, where the allowance isn't enough for 50 for each address, and one
  that makes up hosts behind a router that it reads.

**Rules out.** Charging before the engine by what a message could change: a sweep that changes nothing looks the same
as one that changes everything. And a limit on changes of its own, which would need a pause and an alert of its own.
