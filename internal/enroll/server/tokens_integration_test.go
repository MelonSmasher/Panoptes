//go:build integration

package server_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// An old token or one for a new eye must never authorize a replacement key.
func TestIntegrationWhichTokenLetsAKeyIn(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	east, ctx := r.east.GetEyeId(), t.Context()
	// The real eye has come back with a token that was made for it. That stays in the table.
	if _, err := enrollWith(t, dial(t, r.Installation), newKeys(t).request(t, r.Token(t, server.TokenRequest{EyeID: east}), "")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what  string
		token *server.TokenRequest // marked as used for the new key, if any
	}{
		{"keys from after its token was used", nil},
		{"a token for a new eye, though this one had keys", &server.TokenRequest{SiteID: "hq"}},
	} {
		if c.token != nil {
			r.Token(t, *c.token)
		}
		k := newKeys(t)
		if err := pgx.BeginFunc(ctx, r.DB.App, func(tx pgx.Tx) error {
			var at time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET used_at = $1, used_by_eye_id = $2 WHERE used_at IS NULL AND $3`, at, east, c.token != nil); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE eye_keys SET revoked_at = now() WHERE eye_id = $1 AND revoked_at IS NULL`, east); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', $1, $2, $3, $4)`, east, k.nkey, k.curvePublic, at); err != nil {
				return err
			}
			_, err := r.Configs.Write(ctx, tx, "acme", east, 0)
			return err
		}); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		devices, err := r.polled(t, east, k)
		if err != nil || len(devices) != 2 {
			t.Fatalf("%s: the config has %v, with the error %v", c.what, devices, err)
		}
		for _, d := range devices {
			if d.GetCredentials() != nil || !d.GetCredentialsWithheld() {
				t.Errorf("%s: the keys get the login of %s", c.what, d.GetInfrastructureDeviceId())
			}
		}
	}
}
