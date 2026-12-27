package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Reading computer accounts from Active Directory for the searchable computer list.
// Panoptes only reads and changes nothing in the directory.

const (
	maxComputerSources = 10
	computerSyncEvery  = 24 * time.Hour
	computerRetryEvery = time.Hour
	computerLookEvery  = time.Minute
	computerReadLimit  = 15 * time.Minute
	computerSyncTime   = 10 * time.Minute
	// computerChecksLock ensures only one api replica runs scheduled computer reads at a time.
	computerChecksLock int64 = 0x70616e6f_00000209
	// dropMinCount is the minimum missing count before the >20% sudden-drop guard holds back.
	dropMinCount = 10
	// computerMissInterval requires at least 20 hours between counted misses (for both 2-read gone and 3-read drop).
	computerMissInterval = 20 * time.Hour
	// defaultComputerListPage and maxComputerListPage bound paginated list queries.
	defaultComputerListPage = 50
	maxComputerListPage     = 200
)

type directoryComputersService struct{ *Server }

var (
	errNoComputerSource    = refuse(connect.CodeNotFound, "there's no such directory computer source")
	errOtherComputerSource = refuse(connect.CodeAborted, "somebody has changed this directory in the meantime; look at it again")
	errSignInRemoved       = errors.New("the directory from Signing in was removed")
)

// computerSourceConfig is the JSON config stored on directory_computer_sources.
type computerSourceConfig struct {
	Servers  []string `json:"servers,omitempty"`
	StartTLS bool     `json:"start_tls,omitempty"`
	CA       string   `json:"ca,omitempty"`
	BindDN   string   `json:"bind_dn,omitempty"`
	Base     string   `json:"base"`
}

// computerSourceRow is one directory_computer_sources row joined with counts and optional sign-in info.
type computerSourceRow struct {
	orgID, id, name string
	signInID        *string
	signInName      string
	signInRemoved   bool
	signInOff       bool
	reuseLogin      bool
	cfg             computerSourceConfig
	sealed          []byte
	revision        int64
	enabled         bool
	turnedOff       bool
	lastServer      string
	directoryRoot   string
	lastRead        *time.Time
	lastComplete    *time.Time
	lastGood        *time.Time
	lastGoodCount   int
	readRequested   *time.Time
	readingSince    *time.Time
	nextRead        *time.Time
	failingSince    *time.Time
	lastError       string
	lastTruncated   bool
	dropHeldAt      *time.Time
	dropHeldCount   int
	dropHeldTotal   int
	dropHeldReads   int
	enabledCount    int
	disabledCount   int
	unknownCount    int
	goneCount       int
	// domainSID is the domain that its computers are in, and "" if that isn't known.
	domainSID string
}

const computerSourceSelect = `
	SELECT s.org_id, s.source_id, s.name, s.sign_in_id, coalesce(p.name, ''),
		coalesce(s.sign_in_id IS NOT NULL AND p.removed_at IS NOT NULL, false), p.off_since IS NOT NULL,
		s.reuse_login, s.config, s.secret, s.revision, s.enabled, s.turned_off, coalesce(s.last_server, ''),
		s.directory_root,
		s.last_read_at, s.last_complete_at, s.last_good_at, s.last_good_count, s.read_requested_at, s.reading_since, s.next_read_at, s.failing_since, s.last_error, s.last_truncated,
		s.drop_held_at, s.drop_held_count, s.drop_held_total, s.drop_held_reads,
		(SELECT count(*) FROM directory_computers c WHERE c.org_id = s.org_id AND c.source_id = s.source_id AND c.gone_at IS NULL AND NOT c.disabled),
		(SELECT count(*) FROM directory_computers c WHERE c.org_id = s.org_id AND c.source_id = s.source_id AND c.gone_at IS NULL AND c.disabled),
		(SELECT count(*) FROM directory_computers c WHERE c.org_id = s.org_id AND c.source_id = s.source_id AND c.gone_at IS NULL AND c.disabled IS NULL),
		(SELECT count(*) FROM directory_computers c WHERE c.org_id = s.org_id AND c.source_id = s.source_id AND c.gone_at IS NOT NULL), s.domain_sid
	FROM directory_computer_sources s
	LEFT JOIN sign_on_providers p ON p.org_id = s.org_id AND p.provider_id = s.sign_in_id`

func scanComputerSource(row pgx.CollectableRow) (*computerSourceRow, error) {
	r := &computerSourceRow{}
	var raw []byte
	if err := row.Scan(
		&r.orgID, &r.id, &r.name, &r.signInID, &r.signInName, &r.signInRemoved, &r.signInOff,
		&r.reuseLogin, &raw, &r.sealed, &r.revision, &r.enabled, &r.turnedOff, &r.lastServer,
		&r.directoryRoot,
		&r.lastRead, &r.lastComplete, &r.lastGood, &r.lastGoodCount, &r.readRequested, &r.readingSince, &r.nextRead, &r.failingSince, &r.lastError, &r.lastTruncated,
		&r.dropHeldAt, &r.dropHeldCount, &r.dropHeldTotal, &r.dropHeldReads,
		&r.enabledCount, &r.disabledCount, &r.unknownCount, &r.goneCount, &r.domainSID,
	); err != nil {
		return nil, err
	}
	return r, json.Unmarshal(raw, &r.cfg)
}

func (s *Server) describeComputerSource(r *computerSourceRow) *apiv1.DirectoryComputerSource {
	set := &apiv1.DirectoryComputerSourceSettings{
		Name:           r.name,
		ReuseLogin:     r.reuseLogin,
		Servers:        r.cfg.Servers,
		StartTls:       r.cfg.StartTLS,
		Ca:             r.cfg.CA,
		ServiceAccount: r.cfg.BindDN,
		Base:           r.cfg.Base,
	}
	if r.signInID != nil {
		set.SignInDirectoryId = *r.signInID
	}
	secretLost := false
	if !r.reuseLogin && len(r.sealed) > 0 {
		if s.cfg.Secrets == nil {
			secretLost = true
		} else if cantOpen(s.directoryBox(), r.sealed, r.orgID, r.id) {
			secretLost = true
		}
	}
	// A server that ended in the middle of a read has left its mark behind.
	reading := r.enabled && (r.readRequested != nil || r.readingSince != nil && s.now().Sub(*r.readingSince) < computerSyncTime+time.Minute)
	return &apiv1.DirectoryComputerSource{
		SourceId:          r.id,
		Revision:          r.revision,
		Settings:          set,
		On:                r.enabled,
		Reading:           reading,
		LastReadAt:        timestamp(r.lastRead),
		LastCompleteAt:    timestamp(r.lastComplete),
		LastGoodAt:        timestamp(r.lastGood),
		LastGoodCount:     uint32(r.lastGoodCount), //nolint:gosec // count
		FailingSince:      timestamp(r.failingSince),
		LastError:         r.lastError,
		LastTruncated:     r.lastTruncated,
		SecretLost:        secretLost,
		SignInRemoved:     r.reuseLogin && r.signInRemoved,
		EnabledComputers:  uint32(r.enabledCount),  //nolint:gosec // count
		DisabledComputers: uint32(r.disabledCount), //nolint:gosec // count
		UnknownComputers:  uint32(r.unknownCount),  //nolint:gosec // count
		GoneComputers:     uint32(r.goneCount),     //nolint:gosec // count
		DropHeldAt:        timestamp(r.dropHeldAt),
		DropHeldCount:     uint32(r.dropHeldCount), //nolint:gosec // count
		DropHeldTotal:     uint32(r.dropHeldTotal), //nolint:gosec // count
		SignInName:        r.signInName,
		DropHeldReads:     uint32(r.dropHeldReads), //nolint:gosec // count
		TurnedOff:         r.turnedOff,
	}
}

func computerSourceFacts(name string, reuseLogin bool, signInID *string, cfg computerSourceConfig) facts {
	f := facts{
		"name":        name,
		"reuse_login": yesOrNo(reuseLogin),
		"base":        long(cfg.Base),
	}
	if reuseLogin && signInID != nil {
		f["sign_in_directory"] = *signInID
	}
	if !reuseLogin {
		f["servers"] = listOf(cfg.Servers)
		f["start_tls"] = yesOrNo(cfg.StartTLS)
		f["authority"] = long(cfg.CA)
		f["service_account"] = long(cfg.BindDN)
	}
	return f
}

func (s *Server) cleanComputerSource(ctx context.Context, tx pgx.Tx, orgID string, in *apiv1.DirectoryComputerSourceSettings) (name string, signInID *string, reuseLogin bool, cfg computerSourceConfig, err error) {
	if in == nil {
		return "", nil, false, cfg, badSetting("give the directory's settings")
	}
	name = strings.TrimSpace(in.GetName())
	if !printable(name, 40) {
		return "", nil, false, cfg, badSetting("give it a name, up to 40 characters")
	}
	base := strings.TrimSpace(in.GetBase())
	if base != "" {
		if dn, parseErr := ldap.ParseDN(base); parseErr != nil || len(dn.RDNs) == 0 || len(base) > 1000 || !printable(base, 1000) {
			return "", nil, false, cfg, badSetting("the base has to be a distinguished name, such as OU=Workstations,DC=example,DC=com")
		}
	}
	cfg.Base = base
	reuseLogin = in.GetReuseLogin()
	if sid := strings.TrimSpace(in.GetSignInDirectoryId()); sid != "" {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT config FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 AND kind = 'ldap' AND removed_at IS NULL`, orgID, sid).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil, false, cfg, badSetting("that directory from Signing in isn't there any more")
		}
		if err != nil {
			return "", nil, false, cfg, fmt.Errorf("looking up sign-in directory: %w", err)
		}
		var ds directory.Settings
		if err := json.Unmarshal(raw, &ds); err != nil {
			return "", nil, false, cfg, fmt.Errorf("reading sign-in directory: %w", err)
		}
		if ds.Kind != directory.ActiveDirectory {
			return "", nil, false, cfg, badSetting("only Active Directory directories can be read for computers right now")
		}
		signInID = &sid
	} else if reuseLogin {
		return "", nil, false, cfg, badSetting("choose a directory from Signing in to reuse its login")
	}

	if !reuseLogin {
		ds := directory.Settings{
			Kind:     directory.ActiveDirectory,
			Servers:  in.GetServers(),
			StartTLS: in.GetStartTls(),
			CA:       in.GetCa(),
			BindDN:   in.GetServiceAccount(),
			Base:     base,
		}
		clean, cleanErr := ds.CleanForComputers()
		if cleanErr != nil {
			return "", nil, false, cfg, badSetting("%s", cleanErr.Error())
		}
		cfg.Servers = clean.Servers
		cfg.StartTLS = clean.StartTLS
		cfg.CA = clean.CA
		cfg.BindDN = clean.BindDN
	}

	return name, signInID, reuseLogin, cfg, nil
}

func computerSourceConnectionChanged(wasReuse bool, wasSignIn *string, was computerSourceConfig, nowReuse bool, nowSignIn *string, now computerSourceConfig) bool {
	if wasReuse != nowReuse {
		return true
	}
	if nowReuse {
		return (wasSignIn == nil) != (nowSignIn == nil) || wasSignIn != nil && *wasSignIn != *nowSignIn
	}
	return !slices.Equal(was.Servers, now.Servers) || was.StartTLS != now.StartTLS || was.CA != now.CA || was.BindDN != now.BindDN
}

func (s *Server) getComputerSource(ctx context.Context, q db.Querier, orgID, id string) (*computerSourceRow, error) {
	rows, _ := q.Query(ctx, computerSourceSelect+` WHERE s.org_id = $1 AND s.source_id = $2`, orgID, id)
	r, err := pgx.CollectExactlyOneRow(rows, scanComputerSource)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoComputerSource
	}
	if err != nil {
		return nil, fmt.Errorf("looking up directory computer source: %w", err)
	}
	return r, nil
}

// lockComputerSources is for changes to sources. One can point to a directory that people sign in with, and everybody locks
// those before any user: see lockDirectories. This waits for changes to them, but not for a sign-in that writes down which server
// has answered, nor that one for this.
func lockComputerSources(ctx context.Context) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		orgID := caller(ctx).orgID
		if _, err := tx.Exec(ctx, `SELECT FROM sign_on_providers WHERE org_id = $1 ORDER BY provider_id FOR KEY SHARE`, orgID); err != nil {
			return fmt.Errorf("waiting for the directories: %w", err)
		}
		if _, err := tx.Exec(ctx, `SELECT FROM directory_computer_sources WHERE org_id = $1 ORDER BY source_id FOR UPDATE`, orgID); err != nil {
			return fmt.Errorf("locking directory computer sources: %w", err)
		}
		return lockCaller(ctx)(tx)
	}
}

func (s *Server) writeComputerSources(ctx context.Context, fn func(pgx.Tx) error) error {
	return s.writeLocked(ctx, lockComputerSources(ctx), fn)
}

// ListDirectoryComputerSources implements the service.
func (s directoryComputersService) ListDirectoryComputerSources(ctx context.Context, _ *connect.Request[apiv1.ListDirectoryComputerSourcesRequest]) (*connect.Response[apiv1.ListDirectoryComputerSourcesResponse], error) {
	orgID := caller(ctx).orgID
	rows, _ := s.pool.Query(ctx, computerSourceSelect+` WHERE s.org_id = $1 ORDER BY lower(s.name), s.source_id`, orgID)
	all, err := pgx.CollectRows(rows, scanComputerSource)
	if err != nil {
		return nil, fmt.Errorf("listing directory computer sources: %w", err)
	}
	resp := &apiv1.ListDirectoryComputerSourcesResponse{}
	for _, r := range all {
		resp.Sources = append(resp.Sources, s.describeComputerSource(r))
	}
	type signInRow struct {
		id, name string
		raw      []byte
		on       bool
	}
	srows, _ := s.pool.Query(ctx, `SELECT provider_id, name, config, off_since IS NULL FROM sign_on_providers WHERE org_id = $1 AND kind = 'ldap' AND removed_at IS NULL ORDER BY lower(name), provider_id`, orgID)
	signIns, err := pgx.CollectRows(srows, func(row pgx.CollectableRow) (signInRow, error) {
		var x signInRow
		return x, row.Scan(&x.id, &x.name, &x.raw, &x.on)
	})
	if err != nil {
		return nil, fmt.Errorf("listing sign-in directories: %w", err)
	}
	for _, si := range signIns {
		var ds directory.Settings
		if json.Unmarshal(si.raw, &ds) != nil || ds.Kind != directory.ActiveDirectory {
			continue
		}
		resp.SignInDirectories = append(resp.SignInDirectories, &apiv1.SignInDirectoryOption{
			DirectoryId:    si.id,
			Name:           si.name,
			Servers:        ds.Servers,
			StartTls:       ds.StartTLS,
			Ca:             ds.CA,
			ServiceAccount: ds.BindDN,
			On:             si.on,
		})
	}
	return connect.NewResponse(resp), nil
}

// CreateDirectoryComputerSource saves a new source, tests its connection immediately, and
// turns it on (scheduling an immediate read) if the test passes.
func (s directoryComputersService) CreateDirectoryComputerSource(ctx context.Context, req *connect.Request[apiv1.CreateDirectoryComputerSourceRequest]) (*connect.Response[apiv1.CreateDirectoryComputerSourceResponse], error) {
	who := caller(ctx)
	var created *computerSourceRow
	if err := s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM directory_computer_sources WHERE org_id = $1`, who.orgID).Scan(&count); err != nil {
			return fmt.Errorf("counting directory computer sources: %w", err)
		}
		if count >= maxComputerSources {
			return refuse(connect.CodeFailedPrecondition, "there can be up to %d directory computer sources", maxComputerSources)
		}
		name, signInID, reuseLogin, cfg, err := s.cleanComputerSource(ctx, tx, who.orgID, req.Msg.GetSettings())
		if err != nil {
			return err
		}
		if err := takeTest(ctx, tx, who.orgID); err != nil {
			return err
		}
		id := db.NewID()
		var sealed []byte
		if !reuseLogin {
			secret := req.Msg.GetSecret()
			if secret == "" || len(secret) > maxSecret {
				return errNoSecret
			}
			if s.cfg.Secrets == nil {
				return errNoSecretsKey
			}
			if sealed, err = s.directoryBox().Seal([]byte(secret), who.orgID, id); err != nil {
				return fmt.Errorf("sealing directory password: %w", err)
			}
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `
			INSERT INTO directory_computer_sources (org_id, source_id, name, sign_in_id, reuse_login, config, secret, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`,
			who.orgID, id, name, signInID, reuseLogin, raw, sealed, now); err != nil {
			if isDuplicate(err) {
				return refuse(connect.CodeAlreadyExists, "there's a directory called %s already", name)
			}
			return fmt.Errorf("creating directory computer source: %w", err)
		}
		row, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		created = row
		return s.record(ctx, tx, logged{"directory_computers.created", id, name, compare(nil, computerSourceFacts(name, reuseLogin, signInID, cfg))})
	}); err != nil {
		return nil, err
	}

	out, steps, passed, err := s.tryComputerSource(ctx, created)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CreateDirectoryComputerSourceResponse{Source: out, Steps: steps, Passed: passed}), nil
}

// tryComputerSource tests settings that were just saved. If they work, reading is on from then on, unless somebody has turned
// it off, and the first read begins right away. It's on as well if the directory just didn't answer: that says nothing against the
// settings, and an hour later it may.
func (s *Server) tryComputerSource(ctx context.Context, saved *computerSourceRow) (out *apiv1.DirectoryComputerSource, steps []*apiv1.SignInTestStep, passed bool, err error) {
	if _, err := s.pool.Exec(ctx, `UPDATE directory_computer_sources s SET `+withSharedLogin+` WHERE org_id = $1 AND source_id = $2`, saved.orgID, saved.id); err != nil {
		return nil, nil, false, fmt.Errorf("writing down which login is tested: %w", err)
	}
	test, cancel := context.WithTimeout(ctx, maxTestTime)
	defer cancel()
	steps, root, problem, silent := s.probeComputerSource(test, saved)
	passed = problem == ""
	if silent {
		problem += againHourly
	}
	err = s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		leaveOut(ctx) // saving it is in the log already
		now := s.now()
		// It only counts for what was tested.
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computer_sources
			SET enabled = CASE WHEN $4 OR $8 THEN NOT turned_off ELSE enabled END,
				directory_root = CASE WHEN directory_root = '' THEN $5 ELSE directory_root END,
				next_read_at = CASE WHEN $4 THEN $6 WHEN $8 THEN $9 ELSE next_read_at END,
				read_requested_at = CASE WHEN $4 THEN $6 ELSE read_requested_at END,
				failing_since = CASE WHEN $4 THEN NULL WHEN enabled OR $8 THEN coalesce(failing_since, $6) ELSE failing_since END,
				last_error = $7
			WHERE org_id = $1 AND source_id = $2 AND revision = $3`,
			saved.orgID, saved.id, saved.revision, passed, root, now, problem, silent, now.Add(computerRetryEvery)); err != nil {
			return fmt.Errorf("writing down how a test went: %w", err)
		}
		row, err := s.getComputerSource(ctx, tx, saved.orgID, saved.id)
		if err != nil {
			return err
		}
		out = s.describeComputerSource(row)
		return nil
	})
	if err != nil {
		return nil, nil, false, err
	}
	if passed {
		s.kickComputerSync()
	}
	return out, steps, passed, nil
}

// sharedLoginTaken is for a directory that was just turned on: its test has shown that it takes the password. So what was refused before
// that was another one, and sources that couldn't be read with it are read again. Since the test, the password can have changed.
func sharedLoginTaken(ctx context.Context, tx pgx.Tx, orgID, directoryID string, now, tested time.Time) error {
	if _, err := tx.Exec(ctx, `
		UPDATE directory_computer_sources s SET accepted_at = clock_timestamp() - $4::interval, sign_in_revision = `+sharedRevision+`,
			read_requested_at = CASE WHEN enabled AND failing_since IS NOT NULL THEN $3 ELSE read_requested_at END
		WHERE org_id = $1 AND sign_in_id = $2 AND reuse_login`, orgID, directoryID, now, max(now.Sub(tested), 0)); err != nil {
		return fmt.Errorf("telling the sources of computers about another password: %w", err)
	}
	return nil
}

// withSharedLogin writes down in a source s which login under Signing in is about to be tried. It's before anything is sent, so that a
// directory that doesn't answer isn't taken for one whose login somebody has changed since. What another login was worth doesn't count.
const withSharedLogin = `accepted_at = CASE WHEN s.reuse_login AND s.sign_in_revision IS DISTINCT FROM ` + sharedRevision + ` THEN NULL ELSE s.accepted_at END, sign_in_revision = ` + sharedRevision

const sharedRevision = `(SELECT p.revision FROM sign_on_providers p WHERE s.reuse_login AND p.org_id = s.org_id AND p.provider_id = s.sign_in_id)`

// againHourly comes after a problem that may be over by itself.
const againHourly = " Panoptes tries again every hour."

// UpdateDirectoryComputerSource updates a source and tests connection changes immediately.
// An already-enabled source stays on; a newly fixed source that wasn't turned off turns on right away.
func (s directoryComputersService) UpdateDirectoryComputerSource(ctx context.Context, req *connect.Request[apiv1.UpdateDirectoryComputerSourceRequest]) (*connect.Response[apiv1.UpdateDirectoryComputerSourceResponse], error) {
	who, id := caller(ctx), req.Msg.GetSourceId()
	var updatedRow *computerSourceRow
	var shouldTest bool
	if err := s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		was, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		name, signInID, reuseLogin, cfg, err := s.cleanComputerSource(ctx, tx, who.orgID, req.Msg.GetSettings())
		if err != nil {
			return err
		}
		changedConn := computerSourceConnectionChanged(was.reuseLogin, was.signInID, was.cfg, reuseLogin, signInID, cfg)
		newPassword := req.Msg.GetSecret() != ""
		baseChanged := !strings.EqualFold(was.cfg.Base, cfg.Base)
		// Saving is also how somebody has it tried again at once, if something is wrong.
		shouldTest = changedConn || baseChanged || newPassword || was.lastError != "" || (!was.enabled && !was.turnedOff)
		lost := !reuseLogin && (s.cfg.Secrets == nil || cantOpen(s.directoryBox(), was.sealed, who.orgID, id))
		if !changedConn && !newPassword && !lost && name == was.name && cfg.Base == was.cfg.Base {
			leaveOut(ctx) // nothing changes, and at most it's tried again
			updatedRow = was
			if shouldTest {
				return takeTest(ctx, tx, who.orgID)
			}
			return nil
		}
		if req.Msg.GetRevision() != was.revision {
			return errOtherComputerSource
		}
		if shouldTest {
			if err := takeTest(ctx, tx, who.orgID); err != nil {
				return err
			}
		}
		var sealed []byte
		if !reuseLogin {
			secret := req.Msg.GetSecret()
			switch {
			case secret != "":
				if len(secret) > maxSecret {
					return errNoSecret
				}
				if s.cfg.Secrets == nil {
					return errNoSecretsKey
				}
				if sealed, err = s.directoryBox().Seal([]byte(secret), who.orgID, id); err != nil {
					return fmt.Errorf("sealing directory password: %w", err)
				}
			case changedConn || len(was.sealed) == 0:
				return errSecretAgain
			default:
				if s.cfg.Secrets == nil {
					return errNoSecretsKey
				}
				if cantOpen(s.directoryBox(), was.sealed, who.orgID, id) {
					return errSecretLost
				}
				sealed = was.sealed
			}
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computer_sources
			SET name = $3, sign_in_id = $4, reuse_login = $5, config = $6, secret = $7,
				revision = revision + 1, updated_at = $8,
				-- Only for a new password: one that was refused isn't sent again because of another base or name.
				refused_at = CASE WHEN $10 THEN NULL ELSE refused_at END,
				accepted_at = CASE WHEN $9 OR $10 THEN NULL ELSE accepted_at END,
				last_server = CASE WHEN $9 THEN NULL ELSE last_server END,
				base_changed = base_changed OR $11
			WHERE org_id = $1 AND source_id = $2`,
			who.orgID, id, name, signInID, reuseLogin, raw, sealed, now, changedConn, newPassword, baseChanged); err != nil {
			if isDuplicate(err) {
				return refuse(connect.CodeAlreadyExists, "there's a directory called %s already", name)
			}
			return fmt.Errorf("updating directory computer source: %w", err)
		}
		row, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		updatedRow = row
		wasFacts := computerSourceFacts(was.name, was.reuseLogin, was.signInID, was.cfg)
		nowFacts := computerSourceFacts(name, reuseLogin, signInID, cfg)
		if newPassword {
			nowFacts["password"] = "changed"
		}
		return s.record(ctx, tx, logged{"directory_computers.changed", id, was.name, compare(wasFacts, nowFacts)})
	}); err != nil {
		return nil, err
	}

	if !shouldTest {
		return connect.NewResponse(&apiv1.UpdateDirectoryComputerSourceResponse{
			Source: s.describeComputerSource(updatedRow),
			Passed: true,
		}), nil
	}

	out, steps, passed, err := s.tryComputerSource(ctx, updatedRow)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.UpdateDirectoryComputerSourceResponse{Source: out, Steps: steps, Passed: passed}), nil
}

// DeleteDirectoryComputerSource implements the service.
func (s directoryComputersService) DeleteDirectoryComputerSource(ctx context.Context, req *connect.Request[apiv1.DeleteDirectoryComputerSourceRequest]) (*connect.Response[apiv1.DeleteDirectoryComputerSourceResponse], error) {
	who, id := caller(ctx), req.Msg.GetSourceId()
	if err := s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		was, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM directory_computer_sources WHERE org_id = $1 AND source_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting directory computer source: %w", err)
		}
		if err := forgetPlaces(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"directory_computers.deleted", id, was.name,
			compare(computerSourceFacts(was.name, was.reuseLogin, was.signInID, was.cfg), nil)})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.DeleteDirectoryComputerSourceResponse{}), nil
}

// resolvedSource is what it takes to connect to a source's directory.
type resolvedSource struct {
	settings             directory.Settings
	password, lastServer string
	// live is the directory that people sign in with, if the source reuses its login.
	live *liveDirectory
}

func (s *Server) resolveComputerSource(ctx context.Context, r *computerSourceRow) (*resolvedSource, error) {
	if s.cfg.Secrets == nil {
		return nil, errNoSecretsKey
	}
	if r.reuseLogin {
		// It may be off there: then nobody signs in through it, and its login still works.
		rows, _ := s.pool.Query(ctx, `SELECT `+directoryColumns+` FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 AND kind = 'ldap' AND removed_at IS NULL`, r.orgID, r.signInID)
		d, err := pgx.CollectExactlyOneRow(rows, scanDirectory)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errSignInRemoved
		}
		if err != nil {
			return nil, fmt.Errorf("reading shared sign-in directory: %w", err)
		}
		password, err := s.directoryBox().Open(d.sealed, d.orgID, d.id)
		if err != nil {
			return nil, fmt.Errorf("opening shared directory password: %w", err)
		}
		settings := d.config
		settings.Base = r.cfg.Base
		return &resolvedSource{settings: settings, password: string(password), lastServer: d.lastServer, live: d}, nil
	}
	password, err := s.directoryBox().Open(r.sealed, r.orgID, r.id)
	if err != nil {
		return nil, fmt.Errorf("opening directory password: %w", err)
	}
	return &resolvedSource{settings: directory.Settings{
		Kind:     directory.ActiveDirectory,
		Servers:  r.cfg.Servers,
		StartTLS: r.cfg.StartTLS,
		CA:       r.cfg.CA,
		BindDN:   r.cfg.BindDN,
		Base:     r.cfg.Base,
	}, password: string(password), lastServer: r.lastServer}, nil
}

// openComputerSource connects to a source's directory and signs its login in. byItself is for a read that nobody waits for. root is
// the directory's permanent ID, which has to be the one that it was. at says how far it came: signedIn is true if only the rest failed.
//
// Whoever signs in through the same directory waits for the login at most, and never for what's read after it.
func (s *Server) openComputerSource(ctx context.Context, r *computerSourceRow, byItself bool) (session *directory.Session, root string, signedIn bool, err error) {
	if s.cfg.Outbound == nil {
		return nil, "", false, &directory.Error{Why: directory.Blocked}
	}
	res, err := s.resolveComputerSource(ctx, r)
	if err != nil {
		return nil, "", false, err
	}
	if session, err = s.directoryWith(res.settings, res.password).Connect(ctx, res.lastServer); err != nil {
		return nil, "", false, err
	}
	if err := s.computerReaderSignsIn(ctx, r, res, session, byItself); err != nil {
		session.Close()
		return nil, "", false, err
	}
	// Behind a server's name, there can be another directory by now, or there was from the beginning. For a login that's shared, Signing
	// in knows which one it has to be.
	root, err = session.Root(ctx)
	if err == nil && (r.directoryRoot != "" && root != r.directoryRoot || res.live != nil && directoryIssuer+root != res.live.issuer) {
		err = errOtherDirectory
	}
	if err != nil {
		session.Close()
		return nil, "", true, err
	}
	if res.live == nil && session.Server != res.lastServer {
		if _, err := s.pool.Exec(ctx, `UPDATE directory_computer_sources SET last_server = $3 WHERE org_id = $1 AND source_id = $2 AND revision = $4`,
			r.orgID, r.id, session.Server, r.revision); err != nil {
			s.log.WarnContext(ctx, "couldn't write down which directory server answered", "error", err)
		}
	}
	return session, root, true, nil
}

// computerReaderSignsIn signs in the login that a source reads with. If somebody has just saved it, that counts like the test of a
// draft. By itself, it only goes out if nothing speaks against it: see sendByItself.
func (s *Server) computerReaderSignsIn(ctx context.Context, r *computerSourceRow, res *resolvedSource, session *directory.Session, byItself bool) error {
	turn := "computers " + r.id
	if res.live != nil {
		turn = res.live.id // it's the password that people's sign-ins send too
	}
	done, err := s.readers.take(ctx, turn)
	if err != nil {
		return err
	}
	defer done()
	sent, err := s.sendComputers(ctx, r, res, byItself)
	if err != nil {
		return err
	}
	// From here on, nobody who hangs up can keep this from hearing the answer, and from writing it down.
	err = session.SignIn()
	why := directory.WhyOf(err)
	if problem := sent(why); problem != nil {
		s.log.ErrorContext(ctx, "couldn't write down what became of a login's password", "error", problem)
	}
	if why == directory.Refused && res.live != nil {
		s.log.ErrorContext(ctx, "the directory refuses the service account when computers are read, so nobody can sign in through it for a while either; its password may have changed", "directory", res.live.name)
	}
	return err
}

func (s *Server) sendComputers(ctx context.Context, r *computerSourceRow, res *resolvedSource, byItself bool) (func(directory.Why) error, error) {
	most, quiet, spare, err := s.limitsFor(ctx, r.orgID, res.settings)
	if err != nil {
		return nil, err
	}
	if res.live == nil && spare < 1 {
		return nil, errKept // people have one try, and this could be it
	}
	settings := ""
	if res.live != nil {
		settings = res.live.id + " " + strconv.FormatInt(res.live.revision, 10)
	}
	was := func(ctx context.Context, tx pgx.Tx, why directory.Why) error {
		return computerLoginWas(ctx, tx, r, res, why)
	}
	if byItself {
		return s.sendByItself(ctx, unasked{r.orgID, res.settings.BindDN, settings, quiet, func(ctx context.Context, tx pgx.Tx) (*time.Time, error) {
			return stillWanted(ctx, tx, r, res)
		}, was})
	}
	// Whoever saves it once more after a refusal hasn't changed anything about that.
	var waits bool
	if res.live != nil {
		err = s.pool.QueryRow(ctx, `SELECT coalesce(waits_until > clock_timestamp(), false) FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 AND revision = $3 AND removed_at IS NULL`,
			r.orgID, res.live.id, res.live.revision).Scan(&waits)
	} else {
		err = s.pool.QueryRow(ctx, `SELECT coalesce(refused_at > clock_timestamp() - $4::interval, false) FROM directory_computer_sources WHERE org_id = $1 AND source_id = $2 AND revision = $3`,
			r.orgID, r.id, r.revision, quiet).Scan(&waits)
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, errChanged
	case err != nil:
		return nil, fmt.Errorf("looking whether a directory can be asked: %w", err)
	case waits:
		return nil, errWaiting
	case res.live == nil:
		return s.sendDraft(ctx, r.orgID, res.settings, was)
	}
	// It takes no try away from people: it's their password, and a refusal would stop them as well.
	return s.takeServiceTry(ctx, serviceTry{r.orgID, res.settings.BindDN, settings, most, quiet, true, was})
}

// stillWanted makes sure that nobody has changed a source since it was read, turned it off, or deleted the directory whose login it
// reuses. It returns when the directory last took this password.
func stillWanted(ctx context.Context, tx pgx.Tx, r *computerSourceRow, res *resolvedSource) (accepted *time.Time, err error) {
	var id *string
	var revision *int64
	if res.live != nil {
		id, revision = &res.live.id, &res.live.revision
	}
	err = tx.QueryRow(ctx, `
		SELECT CASE WHEN $4::text IS NULL OR s.sign_in_revision = $5 THEN s.accepted_at END FROM directory_computer_sources s
		WHERE s.org_id = $1 AND s.source_id = $2 AND s.revision = $3 AND s.enabled
			AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM sign_on_providers p WHERE p.org_id = $1 AND p.provider_id = $4 AND p.revision = $5 AND p.removed_at IS NULL))`,
		r.orgID, r.id, r.revision, id, revision).Scan(&accepted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errChanged
	}
	if err != nil {
		return nil, fmt.Errorf("looking whether computers are still to be read: %w", err)
	}
	return accepted, nil
}

// computerLoginWas writes down whether the directory took a password, in the transaction that ends the try. It's about that password, so
// it counts too if somebody has renamed the source meanwhile, and not if they've entered another one.
func computerLoginWas(ctx context.Context, tx pgx.Tx, r *computerSourceRow, res *resolvedSource, why directory.Why) error {
	if why != "" && why != directory.Refused {
		return nil // nobody knows
	}
	if res.live != nil {
		_, quiet := res.live.config.Limits()
		if why == directory.Refused {
			if _, err := tx.Exec(ctx, `UPDATE sign_on_providers SET waits_until = clock_timestamp() + $3::interval WHERE org_id = $1 AND provider_id = $2 AND revision = $4`,
				r.orgID, res.live.id, quiet, res.live.revision); err != nil {
				return fmt.Errorf("writing down that a directory refused the service account: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE directory_computer_sources SET accepted_at = CASE WHEN $5 THEN clock_timestamp() END
			WHERE org_id = $1 AND source_id = $2 AND reuse_login AND sign_in_id = $3 AND sign_in_revision = $4`, r.orgID, r.id, res.live.id, res.live.revision, why == ""); err != nil {
			return fmt.Errorf("writing down whether a directory took a password: %w", err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE directory_computer_sources SET accepted_at = CASE WHEN $4 THEN clock_timestamp() END, refused_at = CASE WHEN NOT $4 THEN clock_timestamp() END
		WHERE org_id = $1 AND source_id = $2 AND NOT reuse_login AND secret = $3`, r.orgID, r.id, r.sealed, why == ""); err != nil {
		return fmt.Errorf("writing down whether a directory took a password: %w", err)
	}
	return nil
}

// probeComputerSource tries a source's settings and reads a few computers. problem is what's wrong, or empty if they work. silent says
// that the directory just didn't answer.
func (s *Server) probeComputerSource(ctx context.Context, r *computerSourceRow) (steps []*apiv1.SignInTestStep, root, problem string, silent bool) {
	say := func(name string, outcome apiv1.SignInTestStep_Outcome, text string) {
		steps = append(steps, &apiv1.SignInTestStep{Name: name, Outcome: outcome, Text: text})
	}
	const login, base, read = "Connect and sign in", "Check the base", "Read computers"
	const signedIn = "Connected over TLS and signed in."
	session, root, in, err := s.openComputerSource(ctx, r, false)
	if err != nil {
		problem = s.computerProblem(ctx, r, err)
		if in {
			say(login, apiv1.SignInTestStep_OUTCOME_GOOD, signedIn)
			say(base, apiv1.SignInTestStep_OUTCOME_FAILED, problem)
		} else {
			say(login, apiv1.SignInTestStep_OUTCOME_FAILED, problem)
		}
		return steps, "", problem, noAnswer(err)
	}
	defer session.Close()
	say(login, apiv1.SignInTestStep_OUTCOME_GOOD, signedIn)
	if r.cfg.Base == "" {
		say(base, apiv1.SignInTestStep_OUTCOME_GOOD, "Using the whole domain.")
	} else {
		say(base, apiv1.SignInTestStep_OUTCOME_GOOD, "The base is in this directory.")
	}
	var withOS int
	sample, err := session.ReadComputers(ctx, directory.ComputerOptions{PageSize: 20, Limit: 20, Pause: -1}, func(c directory.Computer) error {
		if c.OS != "" {
			withOS++
		}
		return nil
	})
	switch {
	case err != nil:
		problem = directoryProblem(err, "Nothing could be read below the base.")
		say(read, apiv1.SignInTestStep_OUTCOME_FAILED, problem)
		return steps, "", problem, noAnswer(err)
	case sample.Count == 0 && r.cfg.Base == "":
		say(read, apiv1.SignInTestStep_OUTCOME_WARNING, "No computers were found in the domain.")
	case sample.Count == 0:
		say(read, apiv1.SignInTestStep_OUTCOME_WARNING, "No computers were found below the base. Check whether computers live in another organizational unit.")
	case withOS == 0:
		say(read, apiv1.SignInTestStep_OUTCOME_WARNING, fmt.Sprintf("Read %d computers, but none had an operating system listed.", sample.Count))
	default:
		more := ""
		if sample.Truncated {
			more = " (and more)"
		}
		say(read, apiv1.SignInTestStep_OUTCOME_GOOD, fmt.Sprintf("Read %d computers%s, %d with an operating system.", sample.Count, more, withOS))
	}
	return steps, root, "", false
}

// noAnswer reports whether a directory couldn't be reached, or broke off. An error of ours isn't that.
func noAnswer(err error) bool {
	var e *directory.Error
	return errors.As(err, &e) && (e.Why == directory.NoConnection || e.Why == directory.Broken)
}

// TurnOnDirectoryComputerSource resumes reading for a source that was turned off.
func (s directoryComputersService) TurnOnDirectoryComputerSource(ctx context.Context, req *connect.Request[apiv1.TurnOnDirectoryComputerSourceRequest]) (*connect.Response[apiv1.TurnOnDirectoryComputerSourceResponse], error) {
	who, id := caller(ctx), req.Msg.GetSourceId()
	var out *apiv1.DirectoryComputerSource
	if err := s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		r, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if req.Msg.GetRevision() != r.revision {
			return errOtherComputerSource
		}
		if r.enabled {
			leaveOut(ctx) // it's on, and pressing it again doesn't read it again
			out = s.describeComputerSource(r)
			return nil
		}
		if !r.turnedOff {
			return refuse(connect.CodeFailedPrecondition, "save working settings first")
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computer_sources
			SET enabled = true, turned_off = false, next_read_at = $3, read_requested_at = $3
			WHERE org_id = $1 AND source_id = $2`, who.orgID, id, now); err != nil {
			return fmt.Errorf("turning on directory computer source: %w", err)
		}
		row, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		out = s.describeComputerSource(row)
		return s.record(ctx, tx, logged{"directory_computers.turned_on", id, r.name, compare(nil, nil)})
	}); err != nil {
		return nil, err
	}
	s.kickComputerSync()
	return connect.NewResponse(&apiv1.TurnOnDirectoryComputerSourceResponse{Source: out}), nil
}

// TurnOffDirectoryComputerSource implements the service.
func (s directoryComputersService) TurnOffDirectoryComputerSource(ctx context.Context, req *connect.Request[apiv1.TurnOffDirectoryComputerSourceRequest]) (*connect.Response[apiv1.TurnOffDirectoryComputerSourceResponse], error) {
	who, id := caller(ctx), req.Msg.GetSourceId()
	if err := s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		r, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if !r.enabled && r.turnedOff {
			leaveOut(ctx)
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE directory_computer_sources SET enabled = false, turned_off = true, reading_since = NULL, read_requested_at = NULL WHERE org_id = $1 AND source_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("turning off directory computer source: %w", err)
		}
		return s.record(ctx, tx, logged{"directory_computers.turned_off", id, r.name, compare(nil, nil)})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.TurnOffDirectoryComputerSourceResponse{}), nil
}

func (s *Server) kickComputerSync() {
	if s.computerWake == nil {
		return
	}
	select {
	case s.computerWake <- struct{}{}:
	default:
	}
}

// ReadDirectoryComputersNow marks the source as due so the watcher reads it under its lock.
func (s directoryComputersService) ReadDirectoryComputersNow(ctx context.Context, req *connect.Request[apiv1.ReadDirectoryComputersNowRequest]) (*connect.Response[apiv1.ReadDirectoryComputersNowResponse], error) {
	who, id := caller(ctx), req.Msg.GetSourceId()
	var updated *apiv1.DirectoryComputerSource
	if err := s.writeComputerSources(ctx, func(tx pgx.Tx) error {
		cur, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if !cur.enabled {
			return refuse(connect.CodeFailedPrecondition, "turn it on first")
		}
		now := s.now()
		limit := computerReadLimit
		if cur.failingSince != nil {
			limit = computerLookEvery // whoever has just mended something doesn't have to wait for that long
		}
		if cur.lastRead != nil && now.Sub(*cur.lastRead) < limit {
			return refuse(connect.CodeResourceExhausted, "it was read a moment ago; wait before reading again")
		}
		if cur.readRequested != nil && now.Sub(*cur.readRequested) < limit {
			return refuse(connect.CodeResourceExhausted, "a read was already requested a moment ago; wait before asking again")
		}
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computer_sources
			SET read_requested_at = $3, next_read_at = $3
			WHERE org_id = $1 AND source_id = $2`,
			who.orgID, id, now); err != nil {
			return fmt.Errorf("requesting directory computer read: %w", err)
		}
		row, err := s.getComputerSource(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		updated = s.describeComputerSource(row)
		return s.record(ctx, tx, logged{"directory_computers.read", id, cur.name, compare(nil, nil)})
	}); err != nil {
		return nil, err
	}
	s.kickComputerSync()
	return connect.NewResponse(&apiv1.ReadDirectoryComputersNowResponse{Source: updated}), nil
}

// computerProblem says why a source's directory can't be read, for people.
func (s *Server) computerProblem(ctx context.Context, r *computerSourceRow, err error) string {
	var said *connect.Error
	var e *directory.Error
	var wait *notYetError
	isE := errors.As(err, &e)
	switch {
	case errors.As(err, &wait):
		return "A password was refused for this account, or for one that could be the same, or its answer never came. Panoptes waits before it sends one by itself, so that the account isn't locked. To have it tried at once, press Edit and save."
	case isE && e.Why == directory.Refused:
		if why := directory.Meaning(e.Code); why != "" {
			return "The directory refused the login: " + why + "."
		}
		return "The directory refused the login: the name or the password is wrong, or the account can't sign in."
	case errors.Is(err, errKept):
		text := "People may sign in with this very account, and the last wrong password that it can have is kept for them. So Panoptes didn't try. Tick \"Reuse its login as well\"."
		if !strings.Contains(r.cfg.BindDN, "=") {
			text += " If it's another account than theirs, write it as a distinguished name."
		}
		return text
	case errors.Is(err, errWaiting):
		return "The directory refused this login a moment ago. Panoptes waits a while before it sends the password again, so that the account isn't locked."
	case errors.Is(err, errSignInRemoved):
		return "The directory from Signing in was removed. Press Edit and enter a login of its own."
	case errors.Is(err, errNoSecretsKey):
		return "This server has no key for secrets, so it can't open the saved password."
	case errors.Is(err, secrets.ErrCantOpen):
		return "Its password can't be read any more, because this server has another key for secrets now. Enter it again."
	case errors.Is(err, errOtherDirectory) && r.reuseLogin && r.directoryRoot == "":
		return "This server belongs to another directory than the one under Signing in, so nothing was read. Look whether its servers there are right."
	case errors.Is(err, errOtherDirectory):
		return "This server belongs to another directory than before, so nothing was read. To read that one, delete this entry and add it anew."
	case errors.Is(err, errChanged):
		return "Its settings were changed at this very moment."
	case isE:
		return directoryProblem(err, "The base wasn't found in this directory.")
	case errors.As(err, &said) && said.Code() == connect.CodeResourceExhausted:
		return capitalized(said.Message()) + "."
	}
	// It's nothing that the directory said.
	s.log.ErrorContext(ctx, "couldn't sign in to a directory that computers are read from", "source", r.id, "error", err)
	return "Something went wrong in Panoptes itself. Its log says what."
}

type syncResult struct {
	count     int
	truncated bool
	dropHeld  bool
}

type computerFetch struct {
	// notYet is for how long no password goes out by itself. Then nothing was read, and nothing is wrong with the source either.
	notYet         time.Duration
	began          time.Time
	batch          []directory.Computer
	truncated      bool
	invalidSkipped int
	errMsg         string
	refused        bool
	directoryRoot  string
	// domain is the one that the computers are in, and people what the directory said about those whom Panoptes knows there.
	domain string
	people peopleAnswer
}

// watchDirectoryComputers polls enabled sources once a day and runs requested reads within a minute.
func (s *Server) watchDirectoryComputers(ctx context.Context) {
	t := time.NewTicker(computerLookEvery)
	defer t.Stop()
	for {
		if err := s.checkDirectoryComputers(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "couldn't read computers from directories", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.computerWake:
		}
	}
}

func (s *Server) checkDirectoryComputers(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("a mistake in Panoptes: %T\n%s", p, debug.Stack())
		}
	}()
	return db.Alone(ctx, s.pool, computerChecksLock, func(ctx context.Context) error {
		// Whose name was deleted loses it in the search first, however long the directories take.
		return errors.Join(s.forgetPeople(ctx), s.indexChangedPeople(ctx), s.syncDueComputerSources(ctx), s.askForNewcomers(ctx))
	})
}

func (s *Server) syncDueComputerSources(ctx context.Context) error {
	now := s.now()
	rows, _ := s.pool.Query(ctx, computerSourceSelect+`
		WHERE s.enabled AND (
			s.read_requested_at IS NOT NULL
			OR s.next_read_at IS NULL AND (s.last_read_at IS NULL OR s.last_read_at <= $1)
			OR s.next_read_at <= $2
			-- It couldn't be read, and since then somebody has changed the login that it shares.
			OR s.reuse_login AND s.failing_since IS NOT NULL AND p.removed_at IS NULL AND p.revision IS DISTINCT FROM s.sign_in_revision
		)
		-- Whichever was refused last goes last. A password that's refused each day would keep the right one of the same account waiting for
		-- good otherwise. So if nobody can tell which is right, they take turns.
		ORDER BY CASE WHEN s.reuse_login THEN p.waits_until ELSE s.refused_at END NULLS FIRST, s.read_requested_at NULLS LAST, s.source_id`, now.Add(-computerSyncEvery), now)
	due, err := pgx.CollectRows(rows, scanComputerSource)
	if err != nil {
		return fmt.Errorf("listing due directory computer sources: %w", err)
	}
	for _, r := range due {
		if _, err := s.syncComputerSource(ctx, r, directory.ComputerOptions{}); err != nil {
			if ctx.Err() != nil {
				return err
			}
			s.log.ErrorContext(ctx, "couldn't sync computers from directory", "source", r.id, "error", err)
		}
	}
	return nil
}

// fetchComputerSource performs the TLS LDAP read without mutating Postgres computer rows.
// The bind turn (readers.take) is acquired and released inside openComputerSource so user
// sign-ins through a shared Signing-in directory are never blocked during paged computer reads.
func (s *Server) fetchComputerSource(ctx context.Context, r *computerSourceRow, opts directory.ComputerOptions) computerFetch {
	out := computerFetch{began: s.now()}
	syncCtx, cancel := context.WithTimeout(ctx, computerSyncTime)
	defer cancel()

	session, root, _, err := s.openComputerSource(syncCtx, r, true)
	if err != nil {
		var wait *notYetError
		if errors.As(err, &wait) {
			out.notYet = wait.wait
		}
		out.errMsg = s.computerProblem(ctx, r, err)
		out.refused = directory.WhyOf(err) == directory.Refused
		return out
	}
	defer session.Close()
	out.directoryRoot = root
	read, err := session.ReadComputers(syncCtx, opts, func(c directory.Computer) error {
		out.batch = append(out.batch, c)
		return nil
	})
	if err != nil {
		out.errMsg = directoryProblem(err, "")
		return out
	}
	out.truncated = read.Truncated
	out.invalidSkipped = read.InvalidSkipped
	if out.domain = directory.DomainOf(out.batch); out.domain != "" {
		out.people = s.askForPeople(syncCtx, session, r, out.domain, false)
	}
	return out
}

// syncComputerSource performs one full paged read of a source and reconciles directory_computers.
//
// It claims the source first, as it was when it was found due: another server may have read it since. When it has ended, only the one that
// still holds it writes anything. Turning it off, or a server that took over, ends that. And because the next try is written down before
// connecting, something that fails can't repeat itself every minute.
func (s *Server) syncComputerSource(ctx context.Context, r *computerSourceRow, opts directory.ComputerOptions) (syncResult, error) {
	if err := ctx.Err(); err != nil {
		return syncResult{}, err
	}
	attempt := s.now().Truncate(time.Microsecond) // as the database has it
	claimed, err := s.pool.Exec(ctx, `
		UPDATE directory_computer_sources s SET read_requested_at = NULL, reading_since = $3, next_read_at = $4, `+withSharedLogin+`
		WHERE org_id = $1 AND source_id = $2 AND revision = $5 AND enabled AND next_read_at IS NOT DISTINCT FROM $6 AND read_requested_at IS NOT DISTINCT FROM $7`,
		r.orgID, r.id, attempt, attempt.Add(computerRetryEvery), r.revision, r.nextRead, r.readRequested)
	if err != nil {
		if ctx.Err() != nil {
			return syncResult{}, ctx.Err()
		}
		return syncResult{}, fmt.Errorf("recording directory computer attempt: %w", err)
	}
	if claimed.RowsAffected() == 0 {
		return syncResult{}, nil
	}
	fetched := s.fetchComputerSource(ctx, r, opts)
	if err := ctx.Err(); err != nil {
		return syncResult{}, err
	}
	var out syncResult
	// The devices of computers that are new and those of computers that have changed go into the queue one after the other, because each has a
	// trigger of its own. A merge can hold one of them and want another one meanwhile. Then all of it is written again, and if that's in vain as
	// well, the next read does it.
	for try := 1; ; try++ {
		err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			var err error
			out, err = s.applyComputerSourceFetch(ctx, tx, r, attempt, fetched)
			return err
		})
		if try == manyTries || !retryChange(err) {
			break
		}
	}
	if errors.Is(err, errChanged) {
		// What it read was for other settings. The next round reads with these.
		if _, err := s.pool.Exec(ctx, `UPDATE directory_computer_sources SET reading_since = NULL, next_read_at = $3 WHERE org_id = $1 AND source_id = $2 AND reading_since = $4`, r.orgID, r.id, s.now(), attempt); err != nil {
			return out, fmt.Errorf("reading computers again after a change: %w", err)
		}
		return out, nil
	}
	if err != nil {
		return out, err
	}
	return out, s.storePeople(ctx, r, attempt, fetched.people)
}

// behind says whether what was read, EXCLUDED, is older than what's there, d. Then it's from a domain controller that lags, and its
// system isn't a change. A time that's missing is older than any, but without both, nobody can tell. Neither is it a change if a system
// can't be read any more, or only its version.
const behind = `(EXCLUDED.os = '' AND d.os <> '' OR EXCLUDED.os = d.os AND EXCLUDED.os_version = '' AND d.os_version <> ''
	OR num_nonnulls(EXCLUDED.pwd_last_set_at, EXCLUDED.last_logon_at) > 0
		AND coalesce(EXCLUDED.pwd_last_set_at, '-infinity') <= coalesce(d.pwd_last_set_at, '-infinity') AND coalesce(EXCLUDED.last_logon_at, '-infinity') <= coalesce(d.last_logon_at, '-infinity')
		AND (coalesce(EXCLUDED.pwd_last_set_at, '-infinity') < coalesce(d.pwd_last_set_at, '-infinity') OR coalesce(EXCLUDED.last_logon_at, '-infinity') < coalesce(d.last_logon_at, '-infinity')))`

// applyComputerSourceFetch writes the result of one paged read inside tx.
// Incomplete runs never mark unseen computers missed or gone.
func (s *Server) applyComputerSourceFetch(ctx context.Context, tx pgx.Tx, r *computerSourceRow, attempt time.Time, f computerFetch) (syncResult, error) {
	var out syncResult
	var currentRev int64
	var held heldDrop
	var storedRoot string
	var baseChanged bool
	if err := tx.QueryRow(ctx, `
		UPDATE directory_computer_sources SET reading_since = NULL WHERE org_id = $1 AND source_id = $2 AND enabled AND reading_since = $3
		RETURNING revision, drop_held_at, drop_held_reads, drop_held_counted_at, drop_held_count, drop_held_total, directory_root, base_changed`,
		r.orgID, r.id, attempt).Scan(&currentRev, &held.at, &held.reads, &held.counted, &held.count, &held.total, &storedRoot, &baseChanged); errors.Is(err, pgx.ErrNoRows) {
		return out, errChanged // it was turned off or deleted meanwhile, or another server has it
	} else if err != nil {
		return out, err
	}
	if currentRev != r.revision {
		return out, errChanged
	}
	if f.notYet > 0 {
		// If it was refused itself, what's there says so already.
		_, err := tx.Exec(ctx, `UPDATE directory_computer_sources SET next_read_at = $3, last_error = CASE WHEN failing_since IS NULL THEN $4 ELSE last_error END WHERE org_id = $1 AND source_id = $2`,
			r.orgID, r.id, f.began.Add(f.notYet), f.errMsg)
		return out, err
	}
	if f.errMsg == "" && storedRoot != "" && storedRoot != f.directoryRoot {
		f.errMsg = s.computerProblem(ctx, r, errOtherDirectory)
	}
	// A directory says nothing about what a login may not see, and leaves it out. So a read without any computers never counts,
	// however often it happens.
	if f.errMsg == "" && len(f.batch) == 0 {
		f.errMsg = "The directory returned no computers: there are none where Panoptes looks, or this login may not read them. The list stays as it was."
	}
	if f.errMsg != "" {
		nextAt, again := f.began.Add(computerRetryEvery), againHourly
		if f.refused {
			// It isn't right an hour later either. See sendByItself, which wouldn't let it go.
			nextAt, again = f.began.Add(refusalKeeps), " Press Edit and enter the right password. Until then, Panoptes tries it once a day, so that the account isn't locked."
			switch {
			case r.reuseLogin && r.signInOff:
				// Changing it there would mean turning it on for people again.
				again = " Press Edit, untick \"Reuse its login as well\", and enter the login with the right password. Until then, Panoptes tries once a day, so that the account isn't locked."
			case r.reuseLogin:
				again = " Once the right password is under Signing in, Panoptes reads again by itself. Until then, it tries once a day, so that the account isn't locked."
			}
		}
		s.log.WarnContext(ctx, "reading computers from directory failed", "source", r.id, "refused", f.refused, "error", f.errMsg)
		_, err := tx.Exec(ctx, `
			UPDATE directory_computer_sources
			SET last_read_at = $3, read_requested_at = NULL, next_read_at = $5,
				failing_since = coalesce(failing_since, $3), last_error = $4, last_truncated = false
			WHERE org_id = $1 AND source_id = $2`,
			r.orgID, r.id, f.began, f.errMsg+again, nextAt)
		return out, err
	}
	out.count = len(f.batch)
	out.truncated = f.truncated
	if err := stageComputers(ctx, tx, f.batch); err != nil {
		return out, err
	}

	complete := !f.truncated && f.invalidSkipped == 0
	var activeBefore, missingNow int
	if complete {
		if baseChanged {
			if err := leaveOutside(ctx, tx, r); err != nil {
				return out, err
			}
			held = heldDrop{}
		}
		// Before anything is stored, so that new entries don't dilute how many are missing.
		if err := tx.QueryRow(ctx, `
			SELECT count(*), count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM _dc_stage s WHERE s.object_id = d.object_id))
			FROM directory_computers d
			WHERE d.org_id = $1 AND d.source_id = $2 AND d.gone_at IS NULL`,
			r.orgID, r.id).Scan(&activeBefore, &missingNow); err != nil {
			return out, fmt.Errorf("checking missing directory computers: %w", err)
		}
	}
	if err := storeStaged(ctx, tx, r, f.began); err != nil {
		return out, err
	}
	note := ""
	if f.invalidSkipped > 0 {
		// What was read counts, and only what's missing doesn't.
		note = fmt.Sprintf("This login may not read the permanent ID of everything there. %d entries aren't in the list because of that, and nothing is marked gone.", f.invalidSkipped)
	}
	if complete {
		var err error
		if held, err = s.missComputers(ctx, tx, r, f.began, held, activeBefore, missingNow); err != nil {
			return out, err
		}
		out.dropHeld = held.at != nil
	}
	_, err := tx.Exec(ctx, `
		UPDATE directory_computer_sources
		SET last_read_at = $3, last_good_at = $3, last_good_count = $4, last_complete_at = CASE WHEN $5 THEN $3 ELSE last_complete_at END,
			read_requested_at = NULL, next_read_at = $6, directory_root = $7, base_changed = base_changed AND NOT $5,
			failing_since = NULL, last_error = $8, last_truncated = $9,
			drop_held_at = $10, drop_held_counted_at = $11, drop_held_reads = $12, drop_held_count = $13, drop_held_total = $14,
			domain_sid = CASE WHEN $15 = '' THEN domain_sid ELSE $15 END, people_next_at = NULL
		WHERE org_id = $1 AND source_id = $2`,
		r.orgID, r.id, f.began, len(f.batch), complete, f.began.Add(computerSyncEvery), f.directoryRoot, note, f.truncated,
		held.at, held.counted, held.reads, held.count, held.total, f.domain)
	return out, err
}

// heldDrop is that many computers were missing at once, so that none of them is marked gone yet.
type heldDrop struct {
	// at is when that began, and counted when a read last counted for it.
	at, counted         *time.Time
	reads, count, total int
}

func stageComputers(ctx context.Context, tx pgx.Tx, batch []directory.Computer) error {
	if _, err := tx.Exec(ctx, `
		CREATE TEMP TABLE _dc_stage (
			object_id        text        PRIMARY KEY,
			object_sid       text        NOT NULL,
			dn               text        NOT NULL,
			dns_host_name    text        NOT NULL,
			cn               text        NOT NULL,
			account_name     text        NOT NULL,
			os               text        NOT NULL,
			os_version       text        NOT NULL,
			release          text        NOT NULL,
			is_windows       boolean     NOT NULL,
			last_logon_at    timestamptz,
			pwd_last_set_at  timestamptz,
			created_there_at timestamptz,
			-- NULL: the directory doesn't say.
			disabled         boolean
		) ON COMMIT DROP`); err != nil {
		return fmt.Errorf("creating computer staging table: %w", err)
	}
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"_dc_stage"}, []string{
		"object_id", "object_sid", "dn", "dns_host_name", "cn", "account_name",
		"os", "os_version", "release", "is_windows",
		"last_logon_at", "pwd_last_set_at", "created_there_at", "disabled",
	}, pgx.CopyFromSlice(len(batch), func(i int) ([]any, error) {
		c := batch[i]
		release, isWin := directory.ParseADWindowsRelease(c.OS, c.OSVersion)
		var disabled *bool
		if !c.StateUnknown {
			disabled = &c.Disabled
		}
		return []any{
			c.ID, c.SID, c.DN, c.HostName, c.CN, c.Account,
			c.OS, c.OSVersion, release, isWin,
			at(c.LastLogon), at(c.PwdLastSet), at(c.Created), disabled,
		}, nil
	})); err != nil {
		return fmt.Errorf("staging directory computers: %w", err)
	}
	return nil
}

func storeStaged(ctx context.Context, tx pgx.Tx, r *computerSourceRow, began time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO directory_computers AS d (
			org_id, source_id, object_id, object_sid, dn, dns_host_name, cn, account_name,
			os, os_version, release, is_windows, os_changed_at,
			last_logon_at, pwd_last_set_at, created_there_at, disabled,
			first_read_at, last_read_at, missed_reads, gone_at
		)
		SELECT $1, $2, n.object_id, n.object_sid, n.dn, n.dns_host_name, n.cn, n.account_name,
			n.os, n.os_version, n.release, n.is_windows, NULL,
			n.last_logon_at, n.pwd_last_set_at, n.created_there_at, coalesce(n.disabled, was.disabled),
			$3, $3, 0, NULL
		FROM _dc_stage n LEFT JOIN directory_computers was ON was.org_id = $1 AND was.source_id = $2 AND was.object_id = n.object_id
		ON CONFLICT (org_id, source_id, object_id) DO UPDATE SET
			object_sid = EXCLUDED.object_sid,
			dn = EXCLUDED.dn,
			dns_host_name = EXCLUDED.dns_host_name,
			cn = EXCLUDED.cn,
			account_name = EXCLUDED.account_name,
			os_changed_at = CASE
				WHEN `+behind+` THEN d.os_changed_at
				WHEN (d.os, d.os_version) IS DISTINCT FROM (EXCLUDED.os, EXCLUDED.os_version) THEN $3
				ELSE d.os_changed_at END,
			os = CASE WHEN `+behind+` THEN d.os ELSE EXCLUDED.os END,
			os_version = CASE WHEN `+behind+` THEN d.os_version ELSE EXCLUDED.os_version END,
			release = CASE WHEN `+behind+` THEN d.release ELSE EXCLUDED.release END,
			is_windows = CASE WHEN `+behind+` THEN d.is_windows ELSE EXCLUDED.is_windows END,
			last_logon_at = greatest(d.last_logon_at, EXCLUDED.last_logon_at),
			pwd_last_set_at = greatest(d.pwd_last_set_at, EXCLUDED.pwd_last_set_at),
			created_there_at = coalesce(EXCLUDED.created_there_at, d.created_there_at),
			disabled = EXCLUDED.disabled,
			last_read_at = $3,
			missed_reads = 0,
			last_miss_at = NULL,
			gone_at = NULL`,
		r.orgID, r.id, began); err != nil {
		return fmt.Errorf("storing directory computers: %w", err)
	}
	return nil
}

// leaveOutside deletes the computers that a new base doesn't include. That goes by where they were, and not by what's missing: whatever
// is below the base and wasn't read is missed like any other day. Those that are gone already stay, as they'd do without a new base.
func leaveOutside(ctx context.Context, tx pgx.Tx, r *computerSourceRow) error {
	if r.cfg.Base == "" {
		return nil // nothing is outside of the whole domain
	}
	base, err := ldap.ParseDN(r.cfg.Base)
	if err != nil {
		return nil //nolint:nilerr // nobody can tell, so nothing is outside
	}
	rows, _ := tx.Query(ctx, `SELECT object_id, dn FROM directory_computers d WHERE org_id = $1 AND source_id = $2 AND gone_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM _dc_stage s WHERE s.object_id = d.object_id)`, r.orgID, r.id)
	var outside []string
	var id, dn string
	if _, err := pgx.ForEachRow(rows, []any{&id, &dn}, func() error {
		if at, err := ldap.ParseDN(dn); err == nil && !base.EqualFold(at) && !base.AncestorOfFold(at) {
			outside = append(outside, id)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("looking for computers outside of the new base: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM directory_computers WHERE org_id = $1 AND source_id = $2 AND object_id = ANY ($3)`, r.orgID, r.id, outside); err != nil {
		return fmt.Errorf("removing computers outside of the new base: %w", err)
	}
	return nil
}

// missComputers counts what a complete read didn't find. A computer is gone after two of them, at least 20 hours apart. If more than
// 20% are missing at once, and at least 10, it takes three daily ones.
func (s *Server) missComputers(ctx context.Context, tx pgx.Tx, r *computerSourceRow, began time.Time, held heldDrop, activeBefore, missingNow int) (heldDrop, error) {
	if missingNow >= dropMinCount && missingNow*5 > activeBefore {
		if held.counted == nil || !began.Before(held.counted.Add(computerMissInterval)) {
			held.reads++
			held.counted = &began
		}
		if held.at == nil {
			held.at = &began
		}
		if held.count, held.total = missingNow, activeBefore; held.reads < 3 {
			return held, nil
		}
		// Those that have been missing since it began are gone. For any other, it's an ordinary miss.
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computers d
			SET missed_reads = CASE WHEN d.last_read_at < $4 THEN d.missed_reads + 3
				WHEN d.last_miss_at IS NULL OR d.last_miss_at <= $5 THEN d.missed_reads + 1
				ELSE d.missed_reads END,
				last_miss_at = CASE WHEN d.last_read_at < $4 OR d.last_miss_at IS NULL OR d.last_miss_at <= $5 THEN $3 ELSE d.last_miss_at END,
				gone_at = CASE WHEN d.last_read_at < $4 OR ((d.last_miss_at IS NULL OR d.last_miss_at <= $5) AND d.missed_reads + 1 >= 2) THEN $3 ELSE d.gone_at END
			WHERE d.org_id = $1 AND d.source_id = $2 AND d.gone_at IS NULL
				AND NOT EXISTS (SELECT 1 FROM _dc_stage s WHERE s.object_id = d.object_id)`,
			r.orgID, r.id, began, *held.at, began.Add(-computerMissInterval)); err != nil {
			return held, fmt.Errorf("marking missing directory computers gone after three reads: %w", err)
		}
	} else if missingNow > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computers d
			SET missed_reads = d.missed_reads + 1,
				last_miss_at = $3,
				gone_at = CASE WHEN d.missed_reads + 1 >= 2 THEN $3 ELSE d.gone_at END
			WHERE d.org_id = $1 AND d.source_id = $2 AND d.gone_at IS NULL
				AND (d.last_miss_at IS NULL OR d.last_miss_at <= $4)
				AND NOT EXISTS (SELECT 1 FROM _dc_stage s WHERE s.object_id = d.object_id)`,
			r.orgID, r.id, began, began.Add(-computerMissInterval)); err != nil {
			return held, fmt.Errorf("marking missed directory computers: %w", err)
		}
	}
	// Virtual desktops that are made anew each day would make the list grow forever.
	trusted, err := inventory.Trusted(ctx, tx, began)
	if err != nil {
		return held, err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM directory_computers
		WHERE org_id = $1 AND source_id = $2 AND gone_at < $3`,
		r.orgID, r.id, trusted.AddDate(-1, 0, 0)); err != nil {
		return held, fmt.Errorf("pruning long-gone directory computers: %w", err)
	}
	return heldDrop{}, nil
}

// itsDevice is the device of a computer c: the one from which it has signed in to the network last, with its own account, at whichever
// server. A wrong one is worse than none, and so is an older one. So there's none if nobody can tell about the last one: another computer was there
// since it first came, as at a dock, or within two weeks, or the MAC address isn't one device's, or it was at two of them at once. $8 is now.
const itsDevice = `coalesce((SELECT ` + devices.TheOne + ` FROM (SELECT (` + devices.TheDeviceAt + `
		AND NOT EXISTS (SELECT 1 FROM signin_seen o WHERE o.org_id = c.org_id AND o.mac = x.mac AND o.kind = 'computer' AND o.identity_key <> c.object_sid
			AND (o.last_at >= x.first_at OR o.last_at > $8::timestamptz - interval '14 days'))) AS device
	FROM (SELECT s.mac, min(s.first_at) AS first_at, max(s.last_at) AS last_at, max(max(s.last_at)) OVER () AS newest FROM signin_seen s WHERE s.org_id = c.org_id AND s.kind = 'computer' AND s.identity_key = c.object_sid AND c.object_sid <> ''
		GROUP BY s.mac) x WHERE x.last_at = x.newest) y), '')`

// computerColumns are what scanDirectoryComputer reads, with where they come from. $8 is now.
const computerColumns = `c.source_id, s.name, c.object_id, c.dns_host_name, c.cn, c.account_name,
			c.os, c.os_version, c.release, c.is_windows,
			c.last_logon_at, c.pwd_last_set_at, c.os_changed_at, c.created_there_at,
			c.disabled, c.first_read_at, c.last_read_at, c.gone_at, ` + itsDevice + `, ` + devices.ProbablyItsDevice + `,
			coalesce(host(c.dns_ips[1]), ''), ` + deviceThere + `
		FROM directory_computers c
		JOIN directory_computer_sources s USING (org_id, source_id)`

func scanDirectoryComputer(row pgx.CollectableRow) (*apiv1.DirectoryComputer, error) {
	c := &apiv1.DirectoryComputer{}
	var logon, pwdSet, osChanged, created, firstRead, lastRead, gone *time.Time
	var probably string
	var disabled *bool
	if err := row.Scan(
		&c.SourceId, &c.SourceName, &c.ObjectId, &c.DnsHostName, &c.Cn, &c.AccountName,
		&c.Os, &c.OsVersion, &c.Release, &c.IsWindows,
		&logon, &pwdSet, &osChanged, &created,
		&disabled, &firstRead, &lastRead, &gone, &c.DeviceId, &probably, &c.DnsIp, &c.DnsDeviceId,
	); err != nil {
		return nil, err
	}
	c.Disabled, c.StateUnknown = disabled != nil && *disabled, disabled == nil
	c.LastLogonAt = timestamp(logon)
	c.PwdLastSetAt = timestamp(pwdSet)
	c.OsChangedAt = timestamp(osChanged)
	c.CreatedThereAt = timestamp(created)
	c.FirstReadAt = timestamp(firstRead)
	c.LastReadAt = timestamp(lastRead)
	c.GoneAt = timestamp(gone)
	if c.DeviceId == "" && probably != "" {
		c.DeviceId, c.DeviceProbably = probably, true
	}
	if c.DeviceId != "" || gone != nil || c.Disabled {
		c.DnsIp, c.DnsDeviceId = "", ""
	}
	return c, nil
}

// GetComputerOfDevice implements the service. What the directory says about the system stays here, unless the device has said the full name and
// the same build itself, or has signed in to the network with the computer's own account: see inDirectory and bySignIn in package devices. So a name that somebody has made up can't give a device a version, a tag or a date
// until when it's supported.
func (s directoryComputersService) GetComputerOfDevice(ctx context.Context, req *connect.Request[apiv1.GetComputerOfDeviceRequest]) (*connect.Response[apiv1.GetComputerOfDeviceResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	// First those that have ever been at one of its MAC addresses. Then the same rules as in the list say whether that's still so.
	rows, _ := s.pool.Query(ctx, `SELECT `+strings.ReplaceAll(computerColumns, "$8", "$3")+`
		WHERE c.org_id = $1 AND c.gone_at IS NULL AND `+devices.OnlyOnce+` AND (
			c.object_sid <> '' AND c.object_sid IN (SELECT x.identity_key FROM signin_seen x JOIN device_macs m ON m.org_id = x.org_id AND m.mac = x.mac
				WHERE x.org_id = $1 AND x.kind = 'computer' AND m.device_id = $2)
			OR c.object_id IN (SELECT x.object_id FROM directory_computer_places x JOIN device_macs m ON m.org_id = x.org_id AND m.mac = x.mac
				WHERE x.org_id = $1 AND x.ended_at IS NULL AND m.device_id = $2))
		ORDER BY c.object_id`, orgID, id, s.now())
	all, err := pgx.CollectRows(rows, scanDirectoryComputer)
	if err != nil {
		return nil, fmt.Errorf("looking up a device's computer in a directory: %w", err)
	}
	resp := &apiv1.GetComputerOfDeviceResponse{}
	for _, c := range all {
		// One that has signed in knows better than a name.
		if c.GetDeviceId() == id && (resp.Computer == nil || resp.Computer.GetDeviceProbably() && !c.GetDeviceProbably()) {
			resp.Computer = c
		}
	}
	return connect.NewResponse(resp), nil
}

// ListDirectoryComputers implements the service.
func (s directoryComputersService) ListDirectoryComputers(ctx context.Context, req *connect.Request[apiv1.ListDirectoryComputersRequest]) (*connect.Response[apiv1.ListDirectoryComputersResponse], error) {
	orgID := caller(ctx).orgID
	sourceID := strings.TrimSpace(req.Msg.GetSourceId())
	search := cutTo(strings.TrimSpace(req.Msg.GetSearch()), 200)
	pat := ""
	if search != "" {
		pat = "%" + escapeLike(search) + "%"
	}
	pageSize := int(req.Msg.GetPageSize())
	if pageSize <= 0 {
		pageSize = defaultComputerListPage
	}
	if pageSize > maxComputerListPage {
		pageSize = maxComputerListPage
	}
	offset := int(req.Msg.GetOffset())

	state := ""
	switch req.Msg.GetState() {
	case apiv1.DirectoryComputerStateFilter_DIRECTORY_COMPUTER_STATE_FILTER_ACTIVE:
		state = "active"
	case apiv1.DirectoryComputerStateFilter_DIRECTORY_COMPUTER_STATE_FILTER_DISABLED:
		state = "disabled"
	case apiv1.DirectoryComputerStateFilter_DIRECTORY_COMPUTER_STATE_FILTER_GONE:
		state = "gone"
	}
	system := ""
	switch req.Msg.GetSystem() {
	case apiv1.DirectoryComputerSystemFilter_DIRECTORY_COMPUTER_SYSTEM_FILTER_WINDOWS:
		system = "windows"
	case apiv1.DirectoryComputerSystemFilter_DIRECTORY_COMPUTER_SYSTEM_FILTER_OTHER:
		system = "other"
	}

	resp := &apiv1.ListDirectoryComputersResponse{}
	var enabledTotal, disabledTotal, goneTotal, winTotal, otherTotal, total int
	if err := s.pool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (WHERE c.gone_at IS NULL AND NOT c.disabled),
			count(*) FILTER (WHERE c.gone_at IS NULL AND c.disabled),
			count(*) FILTER (WHERE c.gone_at IS NOT NULL),
			count(*) FILTER (WHERE c.gone_at IS NULL AND c.is_windows),
			count(*) FILTER (WHERE c.gone_at IS NULL AND NOT c.is_windows),
			count(*) FILTER (WHERE
				($4 = '' OR ($4 = 'active' AND c.gone_at IS NULL AND NOT c.disabled)
					OR ($4 = 'disabled' AND c.gone_at IS NULL AND c.disabled)
					OR ($4 = 'gone' AND c.gone_at IS NOT NULL))
				AND ($5 = '' OR ($5 = 'windows' AND c.is_windows) OR ($5 = 'other' AND NOT c.is_windows))),
			-- A few that nobody has switched on for a while say nothing.
			count(c.dns_asked_at) >= 10 AND count(*) FILTER (WHERE c.dns_ips <> '{}') = 0
		FROM directory_computers c
		WHERE c.org_id = $1
			AND ($2 <> '' AND c.source_id = $2 OR $2 = '' AND `+devices.OnlyOnce+`)
			AND ($3 = '' OR c.dns_host_name ILIKE $3 ESCAPE '\' OR c.cn ILIKE $3 ESCAPE '\' OR c.account_name ILIKE $3 ESCAPE '\' OR c.os ILIKE $3 ESCAPE '\' OR c.os_version ILIKE $3 ESCAPE '\' OR c.release ILIKE $3 ESCAPE '\')`,
		orgID, sourceID, pat, state, system).Scan(
		&enabledTotal, &disabledTotal, &goneTotal, &winTotal, &otherTotal, &total, &resp.DnsKnowsNone); err != nil {
		return nil, fmt.Errorf("counting directory computers: %w", err)
	}
	resp.EnabledTotal = uint32(enabledTotal)   //nolint:gosec // count
	resp.DisabledTotal = uint32(disabledTotal) //nolint:gosec // count
	resp.GoneTotal = uint32(goneTotal)         //nolint:gosec // count
	resp.WindowsTotal = uint32(winTotal)       //nolint:gosec // count
	resp.OtherTotal = uint32(otherTotal)       //nolint:gosec // count
	resp.Total = uint32(total)                 //nolint:gosec // count

	rows, _ := s.pool.Query(ctx, `SELECT `+computerColumns+`
		WHERE c.org_id = $1
			AND ($2 <> '' AND c.source_id = $2 OR $2 = '' AND `+devices.OnlyOnce+`)
			AND ($3 = '' OR c.dns_host_name ILIKE $3 ESCAPE '\' OR c.cn ILIKE $3 ESCAPE '\' OR c.account_name ILIKE $3 ESCAPE '\' OR c.os ILIKE $3 ESCAPE '\' OR c.os_version ILIKE $3 ESCAPE '\' OR c.release ILIKE $3 ESCAPE '\')
			AND ($4 = '' OR ($4 = 'active' AND c.gone_at IS NULL AND NOT c.disabled)
				OR ($4 = 'disabled' AND c.gone_at IS NULL AND c.disabled)
				OR ($4 = 'gone' AND c.gone_at IS NOT NULL))
			AND ($5 = '' OR ($5 = 'windows' AND c.is_windows) OR ($5 = 'other' AND NOT c.is_windows))
		ORDER BY c.gone_at NULLS FIRST, c.disabled, lower(coalesce(nullif(c.dns_host_name, ''), nullif(c.cn, ''), c.account_name)), c.object_id
		LIMIT $6 OFFSET $7`, orgID, sourceID, pat, state, system, pageSize, offset, s.now())
	list, err := pgx.CollectRows(rows, scanDirectoryComputer)
	if err != nil {
		return nil, fmt.Errorf("listing directory computers: %w", err)
	}
	resp.Computers = list
	return connect.NewResponse(resp), nil
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
