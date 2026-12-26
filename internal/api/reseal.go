package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/secrets"
)

// reseal seals everything of ours again that was sealed with a key that's on its way out. Whoever keeps something new with
// secrets.Keyring adds it here, or it can't be opened any more once that key is gone: TestIntegrationEverySealedColumn looks after it.
func (s *Server) reseal(ctx context.Context) {
	switch done, lost, err := s.access.Reseal(ctx, s.pool); {
	case err != nil && ctx.Err() == nil:
		s.log.WarnContext(ctx, "couldn't encrypt the SNMP credentials with the newest key", "error", err)
	case lost > 0:
		s.log.ErrorContext(ctx, "some SNMP credentials can't be opened with PANOPTES_SECRETS_KEY; somebody has to enter them again", "lost", lost, "encrypted_again", done)
	case done > 0:
		s.log.InfoContext(ctx, "encrypted the SNMP credentials with the newest key", "secrets", done)
	}
	switch done, lost, err := s.singleAccess.Reseal(ctx, s.pool); {
	case err != nil && ctx.Err() == nil:
		s.log.WarnContext(ctx, "couldn't encrypt the single-device SNMP logins with the newest key", "error", err)
	case lost > 0:
		s.log.ErrorContext(ctx, "some single-device SNMP logins can't be opened with PANOPTES_SECRETS_KEY; somebody has to enter them again", "lost", lost, "encrypted_again", done)
	case done > 0:
		s.log.InfoContext(ctx, "encrypted the single-device SNMP logins with the newest key", "secrets", done)
	}
	switch done, lost, err := s.resealSignOns(ctx); {
	case err != nil && ctx.Err() == nil:
		s.log.WarnContext(ctx, "couldn't encrypt the secrets for signing in with the newest key", "error", err)
	case len(lost) > 0:
		s.log.ErrorContext(ctx, "some secrets for signing in can't be opened with PANOPTES_SECRETS_KEY, so nobody can sign in through these; somebody has to enter them again under Settings, Signing in", "of", lost, "encrypted_again", done)
	case done > 0:
		s.log.InfoContext(ctx, "encrypted the secrets for signing in with the newest key", "secrets", done)
	}
}

// resealSignOns does that for directories, providers and their drafts. It returns how many it has sealed again, and the names of those
// that no key opens. These stay as they are: the key can still come back.
func (s *Server) resealSignOns(ctx context.Context) (done int, lost []string, err error) {
	for _, kind := range []struct {
		table, id string
		box       *secrets.Box
	}{
		{"sign_on_providers", "provider_id", s.directoryBox()},
		{"directory_computer_sources", "source_id", s.directoryBox()},
		{ldapDrafts, "draft_id", s.draftBox()},
		{ssoDrafts, "draft_id", s.draftBox()},
	} {
		head := kind.box.Header()
		if head == nil {
			return 0, nil, nil // there's no key to do it with
		}
		type row struct {
			Org, ID, Name string
			Sealed        []byte
		}
		// One without any had a secret that nobody could open, and waits for another one. Or it's gone.
		rows, _ := s.pool.Query(ctx, `SELECT org_id, `+kind.id+`, name, secret FROM `+kind.table+` WHERE octet_length(secret) > 0 AND substr(secret, 1, $1) <> $2 ORDER BY 1, 2`, len(head), head)
		stale, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
		if err != nil {
			return done, lost, fmt.Errorf("listing secrets for signing in: %w", err)
		}
		for _, r := range stale {
			plain, err := kind.box.Open(r.Sealed, r.Org, r.ID)
			if errors.Is(err, secrets.ErrCantOpen) {
				lost = append(lost, r.Name)
				continue
			}
			if err != nil {
				return done, lost, err
			}
			again, err := kind.box.Seal(plain, r.Org, r.ID)
			if err != nil {
				return done, lost, err
			}
			// Somebody can have entered another one meanwhile.
			tag, err := s.pool.Exec(ctx, `UPDATE `+kind.table+` SET secret = $4 WHERE org_id = $1 AND `+kind.id+` = $2 AND secret = $3`, r.Org, r.ID, r.Sealed, again)
			if err != nil {
				return done, lost, fmt.Errorf("storing a secret for signing in: %w", err)
			}
			done += int(tag.RowsAffected())
		}
	}
	return done, lost, nil
}

// cantOpen reports whether a secret has to be entered again. Without a key at all, nobody could enter one.
func cantOpen(box *secrets.Box, sealed []byte, place ...string) bool {
	_, err := box.Open(sealed, place...)
	return errors.Is(err, secrets.ErrCantOpen)
}
