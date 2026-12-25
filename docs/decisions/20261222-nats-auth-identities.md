# Who may do what on the message bus

**Context.** Every lane that talks to NATS needs an identity, and JetStream has ways around
subject permissions. Changing a stream, or creating a consumer that pushes, makes the server
copy messages to any subject. So who creates streams and consumers is a question of security.

**Decision.**

- `internal/natsauth/permissions` has every permission. The NATS server refuses the rest.
- **Only the relay creates or changes streams, and the consumers on them.** The api creates
  the consumers of eye configs, and nothing else. Everyone else reads through a durable
  consumer that's already there:

  | Stream | Consumer | Reader |
  |---|---|---|
  | `OBS` (`obs.>`) | `ingest` | ingest |
  | `RESULTS` (`results.>`) | `results` | results |
  | `EVT` | `notifier` | notifier |
  | `IDX` | `indexer` | indexer |
  | `ENRICH` | `<org>=<aspace>` | that address space's workers |
  | `KV_eye-config` | `<org>=<eye>` | that eye |

- A role that needs a stream or a consumer adds it to `relay.EnsureStreams`.
- Eyes and workers can't look their consumer up, only fetch from it. In nats.go, that's
  `PullSubscribe("", "", nats.Bind(stream, consumer), nats.SkipConsumerLookup())`.
- Heartbeats (`hb.<org>.<eye>`) are in the stream `HB`, in memory, which keeps only the newest of each
  eye, for a minute. The api takes what's there once a second, and the notifier every 5 seconds without
  the contents, through `bus.Listen`. When they subscribed directly, an eye could send more than they can
  take, with large heartbeats. The server then cut off their connection, which all central services share.
- **`HB` must never confirm what it gets** (`NoAck`), and never allow batches. It's the one stream that
  isn't behind a service, so an eye could aim those answers at any subject in the central account.
  `TestHeartbeatsAreNeverAnswered` tries it.
- **The role `nats-auth` is the only one with the operator's key**, and runs in a process of
  its own. It creates the keys, writes the server's `auth.conf` and the credentials file of
  each central process, and tells the server who's revoked.
- A process that runs several central services has one identity, which may do what each of
  them may. Run them apart to keep them apart.
- Signing keys are lists. The first one signs, and all of them are trusted.
- **The keys for eyes and workers are scoped.** The enrollment endpoint has them, and strangers can
  talk to it. The account has a template for each, and the server refuses a JWT from one of them that
  brings permissions or limits of its own. A JWT only has tags, such as `org:acme` and `eye:east`,
  which the server puts into the template. The key for services has no template, and never leaves
  `nats-auth`.
- **Eyes and workers have accounts of their own**, apart from the central services and from each other.
  Only what `internal/natsauth/permissions/accounts.go` lists gets across. The central account has
  all streams, and the other two can't have any.
  - A client says where it wants the answer to its request, and the server doesn't check that. In one
    account, an eye could have the answers to its own requests put anywhere, such as on its
    neighbor's subject for observations, and so stop that one, or the whole bus.
  - Across accounts, the centre answers a one-time subject of the server's, and never sees the one
    that the client named. The server passes the answer on into the client's own account.
  - **There, every name starts with `$JS.`**, such as `$JS.eye.cmd.<org>.<eye>`
    (`natsauth.EyeSubject`), because the server refuses a message that wants its answer on such a
    subject. Without that, an eye could still hit its neighbors. The rule is in `isReservedReply`,
    called from `processInboundClientMsg`, in `server/client.go` of nats-server v2.15.4. It isn't
    documented, so another version may not have it. `TestAimedReplies` fails then,
    `TestSameServerEverywhere` makes sure that installations run the version that the tests do, and
    `panoptes doctor` tries it on the server that's running.
  - The server remembers each request until it's answered, or for the time that's set for its kind,
    and passes on one answer to each. So eyes and workers ask for one message at a time.
  - A fetch that's given up right after it was sent can still get a message, which then comes again
    once nobody has acknowledged it. That's why those times are short, and why a worker that stops
    gives its job back with a delay.
- **A guard in `nats-auth` stops floods.** The server has no limit for how much a client sends. An
  identity can have two connections, and with another one, the oldest goes: that's the dead one, if
  an honest eye's network comes and goes. Whoever sends far more than an honest one ever does is cut
  off, and suspended for 15 minutes if it does that again within 5, or for the third time within an
  hour: its JWT is revoked, and it gets no new one until then. A restart of `nats-auth` forgets who was
  cut off before. People get an urgent alert. The numbers are in `Limits`, in `internal/natsauth/keeper/guard.go`.
  - **Who somebody is comes from the subject of the JWT**, whose signature the guard checks itself. The
    `user` in the server's events and in `CONNZ` is whatever the client called itself: see
    `getRawAuthUser` in `server/client.go` of v2.15.4.
  - **A connection belongs to whoever logged in on it first.** A client can log in again on the same one.
    If that fails, the server's `DISCONNECT` event shows the JWT that it refused, next to what was sent
    before.
  - **Another name is enough to be suspended**, the first time already, because no honest one calls itself
    anything or logs in twice. That only goes by `CONNECT` events: the server sends them once it has checked
    the login. `CONNZ` can show a JWT that it's about to refuse, so with somebody else's JWT, but not their
    key, nobody can have them suspended. Whoever logs in as two on one connection has the keys of both, and
    both are suspended.
  - In that event, `sent` is what the client has sent, and `received` what it was given.
  - Connections that ended since the last look count as well. When it looks is random, 2.5 to 7.5 seconds
    after the last time.
  - **Heartbeats have a limit of their own, 200 in a minute**, because nobody sends one again that got
    lost. An honest eye sends 30 at most, and up to one a second if it keeps crashing. The api counts them,
    since it reads them anyway, and suspends whoever sends more: `internal/api/heartbeats.go`.
    - It looks once a second, and only gets to see the newest of each eye. The stream's sequence says how
      many came in, and the consumer's how many were read. The difference was replaced unseen.
    - An eye's own ones all came before its newest. So whoever has at least 90% of what was replaced before
      its newest one, in 10 looks or more, sent it. For any other eye, it's about half.
    - This takes one process that sees all heartbeats. If the role `api` ever runs in several, they share
      them, and a flood can go unnoticed. The Compose files have one.
  - We measured why with `TestMeasureHeartbeats` in `internal/eye/bus`. With up to 100,000 a second, from
    one eye or ten, no honest one was lost, and with 49,000 not even if there's one thread for everything.
    With 490,000 from ten eyes, none of which goes over the guard's limit, 58% were lost, and up to 6 in a
    row. An eye counts as offline after 3. Heartbeats that the server refuses, or takes for repeats, can't
    be counted, but do no harm: with as many of those, none and 5% were lost.
  - Without the guard, everything else goes on. After 5 minutes, the api has people told, because the
    process with the guard may be what's gone. `panoptes doctor` says so too.
- **For a JWT from the endpoint, the template comes to exactly that identity's own subjects**, also
  for a worker with several address spaces: the server repeats a subject for each tag `space`. That
  works for up to 500 spaces. A worker gets 20 at most, because of the stream for results: see below.
- **Whoever takes the keys can write any tag, wildcards too.** Their JWTs are then as wide as this,
  and no wider:

  | Key | Publish | Subscribe |
  |---|---|---|
  | eyes | `obs.*.*.*.<kind>` for the three kinds, `hb.*.*`, fetching and acknowledging sealed configs | `cmd.*.*`, with one answer to each command, and the own inbox |
  | workers | `results.*.*.*`, fetching and acknowledging jobs | the own inbox |

  So they can pretend to be any eye or worker, or all of them at once. They can't create, change,
  empty, delete or read a stream, publish events, jobs, index triggers, configs or commands, or read
  observations or results. `TestMatrix` has two such identities in it. But the guard goes by nkey, and
  they can make up any number of those, so only the limit on connections holds them back. Give that
  kind of identity a new key then: see below.
- An account without a template for a key, and a JWT without permissions, would mean that everything
  is allowed. The account's default permissions deny everything, so that this never happens.
- An installation from when everybody was in one account is split when `nats-auth` first starts. The
  central services stay in that account, with the streams. Eyes and workers get JWTs for their new
  accounts from the endpoint by themselves, but those of an older version use the old names and can't
  be heard. They have to be upgraded together with the centre, and their pages say so. Until then, eyes
  keep what they find. Workers don't: what they find gets lost, and is looked for again later.

**What it rules out.**

- Trusting an inbox. Eyes share an account, so an eye that knows the whole name of another one's inbox
  can have an answer put there. The name has a random part, and no eye gets to see it. At worst, a
  request fails that way, and the client asks again. It can't look as if it was confirmed.
- Rate limits in NATS. It can limit the size of messages, the number of subscriptions and how much
  waits in a stream, not how many messages an identity sends. The guard isn't as fast: it looks every
  few seconds.
- Acknowledgements that go one way only, as a stream between accounts. The server would pass on the
  subject that the client wants the answer on, and the centre would answer there.
- Noticing a flood of what isn't a message. The server doesn't count PINGs, or subscribing and
  unsubscribing. Two connections full of PINGs make others wait about 30 ms for an answer, which is as
  bad as a flood of messages, but nothing piles up, and nobody is cut off. We measured that with v2.15.4.
- A limit for all results of a worker together. A stream only has one for each subject, and the address
  space has to be in there, because that's what keeps a worker to its own ones. So there are 25 for each,
  and a worker can't have more than 20 address spaces, which the api says when somebody assigns more. Alone,
  a worker can then take up half of the stream at most.
- Cutting off a stolen key for one identity. Whoever has the key makes more. Taking it out of the
  list in `issuer/` cuts off everyone who uses it, and the real ones come back by themselves.
