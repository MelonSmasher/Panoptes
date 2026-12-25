package vulns

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

// The reasons to suppress a vulnerability.
const (
	Accepted      = "accepted"       // it's there, and that's all right
	FalsePositive = "false_positive" // it isn't there, whatever the version says
)

// Suppression is what somebody has decided about a vulnerability of a device.
type Suppression struct {
	OrgID, DeviceID, CVE string
	Port                 int // 0: every port
	Reason, Note         string
	// Expires is when it stops counting by itself. Zero: never.
	Expires time.Time
	// By is the user who decides.
	By string
}

// MaxNote is how long a note can be, in characters.
const MaxNote = 1000

var (
	// ErrSuppressed means that there's a suppression for the same thing already.
	ErrSuppressed = errors.New("it's suppressed already")
	// ErrNotFound means that there's no such device, CVE or suppression.
	ErrNotFound = errors.New("there's no such thing")
)

// InvalidError says what's wrong with a suppression, for the person who made it.
type InvalidError struct{ Problem string }

func (e *InvalidError) Error() string { return e.Problem }

func (s *Suppression) check(now time.Time) error {
	bad := func(problem string) error { return &InvalidError{problem} }
	switch {
	case s.Reason != Accepted && s.Reason != FalsePositive:
		return bad("the reason has to be accepted or false_positive")
	case s.Port < 0 || s.Port > 65535:
		return bad("there's no such port")
	case !utf8.ValidString(s.Note) || utf8.RuneCountInString(s.Note) > MaxNote ||
		strings.ContainsFunc(s.Note, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }):
		return bad(fmt.Sprintf("the note can't have control characters, or more than %d letters", MaxNote))
	case !s.Expires.IsZero() && !s.Expires.After(now):
		return bad("it would have expired already")
	}
	return nil
}

// Suppress keeps a vulnerability of a device out of searches and alerts, from this moment on. It's
// part of the caller's transaction, and returns the suppression's ID.
func Suppress(ctx context.Context, tx pgx.Tx, s Suppression, now time.Time) (string, error) {
	if err := s.check(now); err != nil {
		return "", err
	}
	// The one that it's part of by now, if it was merged. Locking it makes two of these take turns.
	var device string
	err := tx.QueryRow(ctx, `
		SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.status IN ('active', 'stale')
			AND d.device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2), $2)
			AND EXISTS (SELECT 1 FROM vuln_cves WHERE cve_id = $3) FOR UPDATE`, s.OrgID, s.DeviceID, s.CVE).Scan(&device)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("vulns: %w", err)
	}
	// A suppression that has run out makes room for another, even if nobody has noticed yet.
	if _, err := tx.Exec(ctx, `UPDATE vuln_suppressions SET ended_at = expires_at WHERE org_id = $1 AND device_id = $2 AND cve_id = $3 AND ended_at IS NULL AND expires_at <= $4`,
		s.OrgID, device, s.CVE, now); err != nil {
		return "", fmt.Errorf("vulns: %w", err)
	}
	var port *int
	if s.Port != 0 {
		port = &s.Port
	}
	var expires *time.Time
	if !s.Expires.IsZero() {
		expires = &s.Expires
	}
	id := db.NewID()
	done, err := tx.Exec(ctx, `
		INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, port, reason, note, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING`,
		s.OrgID, id, device, s.CVE, port, s.Reason, strings.TrimSpace(s.Note), s.By, now, expires)
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && pe.Code == "23503":
		return "", ErrNotFound // the user
	case err != nil:
		return "", fmt.Errorf("vulns: suppressing %s: %w", s.CVE, err)
	case done.RowsAffected() == 0:
		return "", ErrSuppressed
	}
	return id, show(ctx, tx, s.OrgID, []string{device}, []string{s.CVE})
}

// Unsuppress takes a suppression back.
func Unsuppress(ctx context.Context, tx pgx.Tx, orgID, id string, now time.Time) error {
	var device, cve string
	err := tx.QueryRow(ctx, `UPDATE vuln_suppressions SET ended_at = $3 WHERE org_id = $1 AND suppression_id = $2 AND ended_at IS NULL RETURNING device_id, cve_id`,
		orgID, id, now).Scan(&device, &cve)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("vulns: taking back a suppression: %w", err)
	}
	return show(ctx, tx, orgID, []string{device}, []string{cve})
}

// show has devices shown again, because a suppression of a CVE has changed for each.
func show(ctx context.Context, tx pgx.Tx, orgID string, devices, cves []string) error {
	if err := catalog.Announce(ctx, tx, slices.Repeat([]string{orgID}, len(devices)), devices, cves); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO vuln_queue AS q (org_id, device_id, rematch, reindex, baseline)
		SELECT DISTINCT $1::text, coalesce(a.new_device_id, n.id), false, true, false FROM unnest($2::text[]) AS n (id)
		LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = n.id ORDER BY 2
		`+again, orgID, devices); err != nil {
		return fmt.Errorf("vulns: putting devices in the queue: %w", err)
	}
	return nil
}

// onPort is a CVE on a port, or on every port if that's 0.
type onPort struct {
	cve  string
	port int
}

// suppressedOn returns what's suppressed on a device. Suppressed is the same for one CVE and port.
func suppressedOn(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID, now time.Time) (map[onPort]bool, error) {
	rows, _ := q.Query(ctx, `
		SELECT x.cve_id, coalesce(x.port, 0) FROM vuln_suppressions x WHERE x.org_id = $1 AND x.ended_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > $3)
			AND (x.device_id = $2 OR x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = $2))`, org, device, now)
	hidden := map[onPort]bool{}
	var one onPort
	if _, err := pgx.ForEachRow(rows, []any{&one.cve, &one.port}, func() error { hidden[one] = true; return nil }); err != nil {
		return nil, fmt.Errorf("reading what's suppressed: %w", err)
	}
	return hidden, nil
}

// Expire ends the suppressions that have run out, and returns how many. It also forgets how much work devices
// were, once that doesn't count any more. If the clock jumps ahead, nothing has run out: nobody would suppress all of them again.
func (e *Engine) Expire(ctx context.Context) (int, error) {
	n := 0
	now, err := e.cfg.trusted(ctx, e.pool, e.cfg.Now())
	if err != nil {
		return 0, err
	}
	err = pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
		n = 0
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_spent WHERE until < $1`, now); err != nil {
			return fmt.Errorf("vulns: forgetting how much work devices were: %w", err)
		}
		rows, _ := tx.Query(ctx, `UPDATE vuln_suppressions SET ended_at = expires_at WHERE ended_at IS NULL AND expires_at <= $1 RETURNING org_id, device_id, cve_id`, now)
		devices, cves := map[string][]string{}, map[string][]string{}
		var org, device, cve string
		if _, err := pgx.ForEachRow(rows, []any{&org, &device, &cve}, func() error {
			devices[org], cves[org] = append(devices[org], device), append(cves[org], cve)
			n++
			return nil
		}); err != nil {
			return fmt.Errorf("vulns: ending suppressions: %w", err)
		}
		for org, list := range devices {
			if err := show(ctx, tx, org, list, cves[org]); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}
