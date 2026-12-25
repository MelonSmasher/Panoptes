package outbox

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// EyeConfig is what's published to an eye: the config, its secrets sealed to the eye's
// key. The version is in the open, so that everyone can tell which of two is newer. Its
// type has to be registered for wire.EyeConfigs.
type EyeConfig interface {
	proto.Message
	GetVersion() uint64
}

var (
	// ErrNoEye means there's no such eye.
	ErrNoEye = errors.New("no such eye")
	// ErrNoEyeConfig means the eye has no config yet that could be published again.
	ErrNoEyeConfig = errors.New("the eye has no config yet")
	// ErrOldConfigType means that eyes no longer read the type the newest config was written
	// as. Writing a new version solves it.
	ErrOldConfigType = errors.New("eyes no longer read this type of config")
	// ErrIsolation means the transaction can't see what others commit while it waits.
	ErrIsolation = errors.New("eye configs need a READ COMMITTED transaction")
)

// WriteEyeConfig writes the next version of an eye's config, and the message that
// publishes it, in the caller's transaction. It returns the version.
//
// It locks the eye's row and then calls build, which reads everything the config is made
// from through tx, and puts the version it's given into the config. The lock is what makes
// a higher version newer: two writers take turns, and the second reads what the first one
// committed. So don't use anything in build that was read before.
//
// Whoever changes something that a config is made from calls this in the same transaction.
//
// The version is one above the newest, above whatever the eye last reported, and above
// `above`, which is for a version known from elsewhere, such as an enrollment request.
// Zero if there's none.
func WriteEyeConfig(
	ctx context.Context, tx pgx.Tx, orgID, eyeID string, above uint64,
	build func(ctx context.Context, tx pgx.Tx, version uint64) (EyeConfig, error),
) (uint64, error) {
	if err := lockEye(ctx, tx, orgID, eyeID); err != nil {
		return 0, err
	}
	// A statement of its own, so that it sees what was committed before we got the lock.
	var highest int64
	err := tx.QueryRow(ctx, `
		SELECT greatest(0,
			(SELECT max(version) FROM eye_configs WHERE org_id = $1 AND eye_id = $2),
			(SELECT applied_config_version FROM eye_heartbeats WHERE org_id = $1 AND eye_id = $2))`,
		orgID, eyeID).Scan(&highest)
	if err != nil {
		return 0, fmt.Errorf("outbox: finding the newest config of eye %s: %w", eyeID, err)
	}
	version := max(uint64(highest), above) + 1 //nolint:gosec // greatest(0, …) isn't negative
	if version > math.MaxInt64 || version == 0 {
		return 0, fmt.Errorf("outbox: eye %s reports a config version so high that there's none above it", eyeID)
	}

	config, err := build(ctx, tx, version)
	if err != nil {
		return 0, fmt.Errorf("outbox: building the config of eye %s: %w", eyeID, err)
	}
	if config == nil {
		return 0, fmt.Errorf("outbox: building the config of eye %s returned nothing", eyeID)
	}
	if got := config.GetVersion(); got != version {
		return 0, fmt.Errorf("outbox: the config of eye %s says it's version %d, not %d", eyeID, got, version)
	}
	var b Batch
	b.add(db.NewID(), orgID, wire.EyeConfigSubject(orgID, eyeID), true, config)
	if err := errors.Join(b.errs...); err != nil {
		return 0, err
	}
	// The same bytes in both places: the eye reports their hash.
	_, err = tx.Exec(ctx, `
		INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload) VALUES ($1, $2, $3, $4, $5)`,
		orgID, eyeID, int64(version), b.rows[0].typ, b.rows[0].payload) //nolint:gosec // checked above
	if err != nil {
		return 0, fmt.Errorf("outbox: storing the config of eye %s: %w", eyeID, err)
	}
	return version, b.Write(ctx, tx)
}

// RequeueEyeConfig publishes the newest version of an eye's config again, as it is, and
// returns that version. It's for an eye whose heartbeats show that it's behind.
//
// It's a new message with an ID of its own, so NATS doesn't take it for a repeat of the
// first, and stores it.
func RequeueEyeConfig(ctx context.Context, tx pgx.Tx, orgID, eyeID string) (uint64, error) {
	// Without the lock, a newer version could slip into the outbox ahead of this one.
	if err := lockEye(ctx, tx, orgID, eyeID); err != nil {
		return 0, err
	}
	r := row{id: db.NewID(), orgID: orgID, subject: wire.EyeConfigSubject(orgID, eyeID), latestOnly: true}
	var version int64
	err := tx.QueryRow(ctx, `
		SELECT version, message_type, payload FROM eye_configs
		WHERE org_id = $1 AND eye_id = $2 ORDER BY version DESC LIMIT 1`, orgID, eyeID).Scan(&version, &r.typ, &r.payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("outbox: eye %s: %w", eyeID, ErrNoEyeConfig)
	}
	if err != nil {
		return 0, fmt.Errorf("outbox: reading the config of eye %s: %w", eyeID, err)
	}
	if !wire.Reads(r.subject, r.typ) {
		return 0, fmt.Errorf("outbox: eye %s: %w: %s", eyeID, ErrOldConfigType, r.typ)
	}
	var b Batch
	b.addEncoded(r)
	return uint64(version), b.Write(ctx, tx) //nolint:gosec // the table only has positive ones
}

// EyeConfigsKept is how many versions of each eye's config stay. Only the newest is ever used. The
// others show what changed when something goes wrong.
const EyeConfigsKept = 10

// DeleteOldEyeConfigs deletes all but the newest versions of every eye's config, and returns how
// many that were.
func DeleteOldEyeConfigs(ctx context.Context, q db.Querier) (int64, error) {
	done, err := q.Exec(ctx, `
		DELETE FROM eye_configs c USING (
			SELECT org_id, eye_id, version, row_number() OVER (PARTITION BY org_id, eye_id ORDER BY version DESC) AS place
			FROM eye_configs) p
		WHERE c.org_id = p.org_id AND c.eye_id = p.eye_id AND c.version = p.version AND p.place > $1`, EyeConfigsKept)
	if err != nil {
		return 0, fmt.Errorf("outbox: deleting old configs: %w", err)
	}
	return done.RowsAffected(), nil
}

// lockEye makes everyone who writes or requeues this eye's config take turns until their
// transactions end.
func lockEye(ctx context.Context, tx pgx.Tx, orgID, eyeID string) error {
	// Not a plain FOR UPDATE: inserting a range already share-locks the eye it refers to, so two
	// transactions that each added one would deadlock here.
	var isolation string
	err := tx.QueryRow(ctx, `
		SELECT current_setting('transaction_isolation') FROM eyes
		WHERE org_id = $1 AND eye_id = $2 FOR NO KEY UPDATE`, orgID, eyeID).Scan(&isolation)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("outbox: %w: %s", ErrNoEye, eyeID)
	}
	if err != nil {
		return fmt.Errorf("outbox: locking eye %s: %w", eyeID, err)
	}
	// Under REPEATABLE READ, the transaction would go on seeing the database as it was before
	// it waited, and build the config from that.
	if isolation != "read committed" {
		return fmt.Errorf("outbox: %w, not %s", ErrIsolation, isolation)
	}
	return nil
}
