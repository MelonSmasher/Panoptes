package relay

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// The streams the relay publishes to. Consumers and permissions refer to them by name.
const (
	StreamEvents = "EVT"    // evt.<org>.<object>.<what>, read by the notifier
	StreamEnrich = "ENRICH" // enrich.<org>.<aspace>.<device>, read by workers
	StreamIndex  = "IDX"    // idx.<org>.<device>, read by the indexer

	// The relay doesn't publish on these: eyes and workers do. But only the relay may create
	// streams.
	StreamObservations = "OBS"                    // obs.<org>.<site>.<eye>.<kind>, read by ingest
	StreamResults      = "RESULTS"                // results.<org>.<aspace>.<worker>, read by results
	StreamHeartbeats   = natsauth.HeartbeatStream // hb.<org>.<eye>, read by the api and the notifier
)

// The durable consumers that the central roles read through. All processes of a role share
// one, and permissions refer to them by name.
const (
	ConsumerIngest   = "ingest"
	ConsumerIndexer  = "indexer"
	ConsumerNotifier = "notifier"
	ConsumerResults  = "results"
)

// DefaultObservationBytes is how much StreamObservations holds while ingest is down.
const DefaultObservationBytes = 3 << 30

const (
	// resultBytes is how much StreamResults holds while the results role is down.
	resultBytes = 1 << 30
	// maxResults is how many of them can wait from one worker in one address space. A worker sends one for
	// each job that it's doing, which are 4 unless somebody changes that, and tries again if there's no
	// room. They're 1 MB at most, and a worker can't have more than permissions.MaxSpaces, so one alone takes
	// up half of the stream. The limit can't be for all of a worker's together: the address space has to be
	// in the subject, because that's what keeps workers to their own ones.
	maxResults = 25
	// maxObservations is how many an eye can have waiting on one subject, obs.<org>.<site>.<eye>.<kind>,
	// so that one eye can't fill the stream and keep ingest from reading the others. An eye that
	// reaches it keeps the rest in its outbox and sends a gap marker if that overflows too.
	maxObservations = 250
	// eventBytes is how much StreamEvents holds: millions of events, for a week.
	eventBytes = 1 << 30
	// jobBytes is how much StreamEnrich holds, and triggerBytes StreamIndex. That's far more than
	// one message for each device of a large network.
	jobBytes     = 512 << 20
	triggerBytes = 256 << 20
	// heartbeatBytes is how much StreamHeartbeats holds, in memory, and heartbeatAge for how long. Eyes
	// send one every 30 seconds.
	heartbeatBytes      = 200 << 20
	heartbeatAge        = time.Minute
	heartbeatDuplicates = 250 * time.Millisecond
	// jobAckWait is how long a worker may go without a sign of life before another one gets its
	// job. Workers send one several times a minute.
	jobAckWait = 2 * time.Minute
	// jobsMaxAge is how long a job stays that nobody takes. It may begin within an hour, so nobody misses it by then. Without that, those of a
	// site that has no worker of its own any more would be there forever.
	jobsMaxAge = 24 * time.Hour
	// jobsInProgress is how many jobs all workers of one address space together may have.
	jobsInProgress = 256
)

const (
	// eventsMaxAge is how long an event waits for a notifier that's down.
	eventsMaxAge = 7 * 24 * time.Hour

	// duplicatesWindow is how long NATS remembers a Nats-Msg-Id. A relay that dies between
	// publishing a message and deleting its row leaves it to be published again, and
	// within this window that has no effect.
	duplicatesWindow = 10 * time.Minute
	// openDuplicatesWindow is the same for the streams that eyes and workers publish on directly, OBS
	// and RESULTS. It's very short, because the server keeps every message ID in memory for the whole
	// window even after the message is gone, so at a high rate with large IDs it would run out: a
	// quarter-second of it, at the rate the guard allows, is bounded even on a fast host that takes in
	// messages quickly. ingest and results both cope with a message delivered twice, so all this saves
	// is a little of their work; it needn't cover the usual resend. A resend after that is stored and
	// charged once more: ingest goes by a message's place in the stream, not by what's in it.
	openDuplicatesWindow = 250 * time.Millisecond
)

// Streams returns the configuration of every stream but the bucket's, with the default sizes.
func Streams(replicas int) []jetstream.StreamConfig {
	return streams(Config{Replicas: replicas}.withDefaults())
}

func streams(cfg Config) []jetstream.StreamConfig {
	replicas := cfg.Replicas
	return []jetstream.StreamConfig{
		// When this one is full, the oldest events go. The notifier has long read those, unless
		// it has been down for days. They're all in the database too.
		{
			Name:        StreamEvents,
			Description: "Device and service events, for the notifier",
			Subjects:    []string{"evt.>"},
			Retention:   jetstream.LimitsPolicy,
			MaxAge:      eventsMaxAge,
			MaxBytes:    cfg.eventBytes,
			Discard:     jetstream.DiscardOld,
			Storage:     jetstream.FileStorage,
			Replicas:    replicas,
			Duplicates:  duplicatesWindow,
		},
		// On these two, a message is a request that waits until it's done: acknowledging it
		// removes it. A newer one for the same device replaces it, even while someone is
		// working on it, and is then delivered in its own right. Work queues take several
		// consumers only if their filters don't overlap, so the workers of one address
		// space share one consumer.
		//
		// When one of them is full, it refuses new messages. The relay then keeps those in the
		// outbox, only the newest for each device, and tries again until they fit. So a device
		// never misses its index trigger.
		{
			Name:              StreamEnrich,
			Description:       "Pending enrichment jobs, at most one per device and address space",
			Subjects:          []string{"enrich.>"},
			Retention:         jetstream.WorkQueuePolicy,
			MaxMsgsPerSubject: 1,
			MaxAge:            jobsMaxAge,
			MaxBytes:          cfg.jobBytes,
			Discard:           jetstream.DiscardNew,
			Storage:           jetstream.FileStorage,
			Replicas:          replicas,
			Duplicates:        duplicatesWindow,
		},
		{
			Name:              StreamIndex,
			Description:       "Devices whose search document is out of date",
			Subjects:          []string{"idx.>"},
			Retention:         jetstream.WorkQueuePolicy,
			MaxMsgsPerSubject: 1,
			MaxBytes:          cfg.triggerBytes,
			Discard:           jetstream.DiscardNew,
			Storage:           jetstream.FileStorage,
			Replicas:          replicas,
			Duplicates:        duplicatesWindow,
		},
		// When this one is full, it refuses new messages instead of dropping old ones. An eye then
		// keeps them in its own outbox, and if that overflows too, it sends a gap marker. So nothing
		// is ever lost without ingest knowing that it was.
		{
			Name:        StreamObservations,
			Description: "What eyes have seen, for ingest",
			Subjects:    []string{"obs.>"},
			Retention:   jetstream.WorkQueuePolicy,
			Discard:     jetstream.DiscardNew,
			MaxBytes:    cfg.ObservationBytes,
			// So that one eye can't take all of the room and keep ingest from reading the others.
			MaxMsgsPerSubject:    maxObservations,
			DiscardNewPerSubject: true,
			Storage:              jetstream.FileStorage,
			Replicas:             replicas,
			Duplicates:           openDuplicatesWindow,
		},
		// This one refuses too when it's full. A worker then keeps its job, and tries again.
		{
			Name:        StreamResults,
			Description: "What workers have found out, for the results role",
			Subjects:    []string{"results.>"},
			Retention:   jetstream.WorkQueuePolicy,
			Discard:     jetstream.DiscardNew,
			MaxBytes:    resultBytes,
			// So that one worker can't take all of the room.
			MaxMsgsPerSubject:    maxResults,
			DiscardNewPerSubject: true,
			Storage:              jetstream.FileStorage,
			Replicas:             replicas,
			Duplicates:           openDuplicatesWindow,
		},
		// Only the newest one of each eye counts. The server drops the others by itself. So whoever reads
		// this now and then never has more to do than there are eyes, however much one of them sends. If
		// they went to the readers directly, an eye could send more than those can take, and the server
		// would drop their connections. When it's full, the oldest go, which have been read long ago: that
		// would take 200 eyes that each send the largest heartbeat there can be within a few seconds.
		{
			Name:              StreamHeartbeats,
			Description:       "How the eyes are doing",
			Subjects:          []string{"hb.*.*"},
			Retention:         jetstream.LimitsPolicy,
			MaxMsgsPerSubject: 1,
			MaxAge:            heartbeatAge,
			MaxBytes:          heartbeatBytes,
			Discard:           jetstream.DiscardOld,
			Storage:           jetstream.MemoryStorage,
			Replicas:          replicas,
			// As short as it can be: the server remembers the ID of each message for that long, and they can
			// be long too. Repeats don't matter here.
			Duplicates: heartbeatDuplicates,
			// This is what keeps an eye from having answers sent to any subject in the central account. On
			// all other subjects that come from outside, the server sees to that. This one isn't a service,
			// so the subject that the eye gives for an answer arrives here as it is. For the same reason,
			// this stream must never allow batches: those are answered in any case.
			NoAck: true,
		},
	}
}

// HeartbeatConsumers returns the consumers of StreamHeartbeats. All processes of a role share one.
// Nothing is acknowledged: the next heartbeat says everything again.
func HeartbeatConsumers() []jetstream.ConsumerConfig {
	var all []jetstream.ConsumerConfig
	for _, role := range []string{"api", ConsumerNotifier} {
		all = append(all, jetstream.ConsumerConfig{
			Durable: role, Description: "Hears how the eyes are doing", AckPolicy: jetstream.AckNonePolicy, MemoryStorage: true,
			// The notifier only wants to know that there was one. They can be large.
			HeadersOnly: role == ConsumerNotifier,
		})
	}
	return all
}

// Consumers returns the durable consumers of the central roles, by the stream that each one is
// on. The roles may only read through them, not make them.
//
// AckWait is how long a message may go without a sign of life before another process gets it.
// None of them gives up on a message: whoever reads it decides that.
func Consumers() map[string]jetstream.ConsumerConfig {
	return map[string]jetstream.ConsumerConfig{
		StreamObservations: {
			Durable: ConsumerIngest, Description: "The ingest role",
			AckPolicy: jetstream.AckExplicitPolicy, AckWait: 2 * time.Minute, MaxDeliver: -1,
			// How many messages all of its processes together may be working on.
			MaxAckPending: 4096,
		},
		StreamIndex: {
			Durable: ConsumerIndexer, Description: "Brings the search index up to date",
			AckPolicy: jetstream.AckExplicitPolicy, AckWait: 3 * time.Minute, MaxDeliver: -1,
		},
		StreamEvents: {
			Durable: ConsumerNotifier, Description: "Alerts people to events",
			AckPolicy: jetstream.AckExplicitPolicy, AckWait: 2 * time.Minute, MaxDeliver: -1,
		},
		StreamResults: {
			Durable: ConsumerResults, Description: "The results role",
			AckPolicy: jetstream.AckExplicitPolicy, AckWait: 2 * time.Minute, MaxDeliver: -1,
		},
	}
}

// JobConsumer returns the consumer that the workers of an address space get their jobs
// through. A worker can only read through the ones of the address spaces that it's assigned to,
// and can't even look up whether they're there.
//
// The lane is an address space, or that at one site: see natsauth.SiteLane. Then only that site's own workers read it, and those without sites
// read the other one. The filters don't overlap.
func JobConsumer(orgID, lane string) jetstream.ConsumerConfig {
	return jetstream.ConsumerConfig{
		Durable:       natsauth.EnrichConsumer(orgID, lane),
		Description:   "The workers of one address space, or of one site there",
		FilterSubject: wire.EnrichSubject(orgID, lane, "*"),
		AckPolicy:     jetstream.AckExplicitPolicy, AckWait: jobAckWait, MaxDeliver: -1, MaxAckPending: jobsInProgress,
	}
}

// EnsureJobConsumers creates the consumers for the jobs of every address space, and of every site that has workers of its own there, or brings
// them up to date. It leaves the ones in `known` alone, and adds the others to it. It carries on
// after one that fails.
func EnsureJobConsumers(ctx context.Context, js jetstream.StreamConsumerManager, pool *pgxpool.Pool, known map[string]bool) error {
	type space struct{ OrgID, ID, Site string }
	rows, _ := pool.Query(ctx, `SELECT org_id, address_space_id, '' FROM address_spaces
		UNION SELECT a.org_id, a.address_space_id, s.site_id FROM worker_sites s JOIN worker_address_spaces a USING (org_id, worker_id) ORDER BY 1, 2, 3`)
	spaces, err := pgx.CollectRows(rows, pgx.RowToStructByPos[space])
	if err != nil {
		return fmt.Errorf("relay: listing the address spaces: %w", err)
	}
	var errs []error
	for _, s := range spaces {
		consumer := JobConsumer(s.OrgID, natsauth.SiteLane(s.ID, s.Site))
		if known[consumer.Durable] {
			continue
		}
		if _, err := js.CreateOrUpdateConsumer(ctx, StreamEnrich, consumer); err != nil {
			errs = append(errs, fmt.Errorf("relay: consumer %s of stream %s: %w", consumer.Durable, StreamEnrich, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		known[consumer.Durable] = true
	}
	return errors.Join(errs...)
}

// EnsureEyeConfigBucket creates the bucket that eyes read their config from, or brings it
// up to date. It keeps one value for each eye.
func EnsureEyeConfigBucket(ctx context.Context, js jetstream.KeyValueManager, replicas int) error {
	_, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:      wire.EyeConfigBucket,
		Description: "The config each eye should run, with its secrets sealed to the eye's key",
		History:     1,
		Storage:     jetstream.FileStorage,
		Replicas:    replicas,
	})
	if err != nil {
		return fmt.Errorf("relay: bucket %s: %w", wire.EyeConfigBucket, err)
	}
	return nil
}

// EnsureStreams creates every stream, the bucket, and the consumers of the central roles, or
// brings them up to date.
func EnsureStreams(ctx context.Context, js jetstream.JetStream, replicas int) error {
	_, err := ensureStreams(ctx, js, Config{Replicas: replicas}.withDefaults())
	return err
}

// ensureStreams also returns how the streams are doing.
func ensureStreams(ctx context.Context, js jetstream.JetStream, cfg Config) ([]*jetstream.StreamInfo, error) {
	var info []*jetstream.StreamInfo
	for _, stream := range streams(cfg) {
		s, err := js.CreateOrUpdateStream(ctx, stream)
		if err != nil {
			return nil, fmt.Errorf("relay: stream %s: %w", stream.Name, err)
		}
		info = append(info, s.CachedInfo())
	}
	if err := EnsureEyeConfigBucket(ctx, js, cfg.Replicas); err != nil {
		return nil, err
	}
	for _, consumer := range HeartbeatConsumers() {
		if _, err := js.CreateOrUpdateConsumer(ctx, StreamHeartbeats, consumer); err != nil {
			return nil, fmt.Errorf("relay: consumer %s of stream %s: %w", consumer.Durable, StreamHeartbeats, err)
		}
	}
	for stream, consumer := range Consumers() {
		if _, err := js.CreateOrUpdateConsumer(ctx, stream, consumer); err != nil {
			return nil, fmt.Errorf("relay: consumer %s of stream %s: %w", consumer.Durable, stream, err)
		}
	}
	return info, nil
}
