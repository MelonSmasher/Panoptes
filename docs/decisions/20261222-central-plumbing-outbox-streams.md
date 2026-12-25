# The outbox's streams

**Context.** The relay publishes to three groups of subjects. Permissions, the notifier, the
indexer and the workers all refer to the streams by name, and a stream's retention can't
be changed once it exists.

**Decision.**

| Stream | Subjects | Retention |
|---|---|---|
| `EVT` | `evt.<org>.<object>.<what>` | 7 days |
| `ENRICH` | `enrich.<org>.<aspace>.<device>` | Work queue, newest message per subject |
| `IDX` | `idx.<org>.<device>` | Work queue, newest message per subject |
| `KV_eye-config` | `$KV.eye-config.<org>.<eye>` | Key-value bucket, newest config per eye |
| `OBS` | `obs.<org>.<site>.<eye>.<kind>` | Work queue that refuses messages when it's full |
| `RESULTS` | `results.<org>.<aspace>.<worker>` | Work queue that refuses messages when it's full |

- The relay makes all of these, the durable consumers `ingest`, `indexer`, `notifier` and
  `results`, and one on `ENRICH` for the workers of each address space. It checks every minute that
  they're there, and every few seconds for new address spaces. Nobody else is allowed to, so a role that needs a
  stream or a consumer adds it to `internal/relay/streams.go`. Eyes publish on `OBS`, not the relay.
- Messages are bare protobuf. Each pattern of subjects has one type, registered with
  `internal/outbox/wire` by the area that owns it. The `Panoptes-Type` header has its full
  protobuf name.
- A reader terminates a message of a type it doesn't know. So readers are upgraded before
  anything publishes a new type, and the old one stays registered under `Older` until no
  stream can hold it any more.
- Every stream has a size limit. A full `EVT` drops its oldest events, which the notifier has
  long read. A full `ENRICH` or `IDX` refuses new messages: the relay keeps those in the outbox,
  the newest for each subject, until they fit. The event `bus.filling` comes well before that.
- `Nats-Msg-Id` is the outbox row's ID, a ULID made when the message is written. For an
  event, it's also the event's ID.
- Of the messages on one subject of `ENRICH`, `IDX` or `KV_eye-config`, an older one isn't
  published after a newer one. The relay works on one shard of subjects at a time, under a
  lock. The exception is a relay that lost its lock with a message already on the way. For
  eye configs, the eye's heartbeat shows that, and the config is queued again.

**What it rules out.**

- Two consumers with overlapping filters on `ENRICH` or `IDX`: work queues don't allow it. The
  workers of an address space share one consumer, and so do the replicas of the indexer.
- Reading old index triggers or jobs again. Once acknowledged, they're gone.
