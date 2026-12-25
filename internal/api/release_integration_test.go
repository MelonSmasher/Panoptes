//go:build integration

package api

import (
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Which version it is helps somebody who's looking for a way in, so strangers aren't told. The commit is for
// those who can do something about it.
func TestWhoIsToldTheVersion(t *testing.T) {
	f := newFixture(t, func(cfg *Config) { cfg.Version, cfg.Revision = "v1.4.0", "4f1c2d" })
	f.organizations()
	resp, err := f.browser().session().GetSession(t.Context(), connect.NewRequest(&apiv1.GetSessionRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if s := resp.Msg.String(); resp.Msg.GetSession() != nil || len(s) > 0 && s != "{}" {
		t.Errorf("a stranger is told %s", s)
	}
	for name, revision := range map[string]string{"acme-member": "", "acme-admin": "4f1c2d"} {
		s, err := f.browser().signIn(name, password)
		if err != nil {
			t.Fatal(err)
		}
		if r := s.GetRelease(); r.GetVersion() != "v1.4.0" || r.GetRevision() != revision {
			t.Errorf("%s is told %v, want version v1.4.0 and the commit %q", name, r, revision)
		}
	}
}
