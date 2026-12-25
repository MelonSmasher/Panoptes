package natsauth_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

func TestLocalNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		natsauth.EyeSubject("obs.API.hq.east.gap"), natsauth.EyeSubject("hb.API.east"), natsauth.EyeSubject("cmd.API.east"), natsauth.WorkerSubject("results.API.home.w1"),
	} {
		// The server refuses anything that starts like this as the subject for an answer.
		tokens := strings.Split(name, ".")
		if tokens[0] != "$JS" {
			t.Errorf("answers can be aimed at %s", name)
		}
		// But it mustn't be one of JetStream's own, which say so in the second place, or in the third.
		for _, token := range tokens[1:3] {
			if slices.Contains([]string{"API", "ACK", "FC", "SNAPSHOT", "EVENT"}, token) {
				t.Errorf("%s is one of JetStream's own subjects", name)
			}
		}
	}
	if natsauth.EyeSubject("x") == natsauth.WorkerSubject("x") {
		t.Error("eyes and workers have the same names")
	}
}

func TestParseAccount(t *testing.T) {
	t.Parallel()
	_, eyes := newAccountKey(t)
	seed, workers := newAccountKey(t)
	text := natsauth.Accounts{Central: "secret", Eyes: eyes, Workers: workers}.Text()
	if strings.Contains(text, "secret") {
		t.Error("the enrollment endpoint gets to know the central account")
	}
	for kind, want := range map[natsauth.Kind]string{natsauth.Eyes: eyes, natsauth.Workers: workers} {
		if got, err := natsauth.ParseAccount(text, kind); err != nil || got != want {
			t.Errorf("the account for %ss is %s, with the error %v, want %s", kind, got, err, want)
		}
	}
	for _, bad := range []string{"", eyes, "eye", "eye ", "eye " + seed, "worker " + eyes, "eye " + eyes + " x"} {
		if got, err := natsauth.ParseAccount(bad, natsauth.Eyes); err == nil {
			t.Errorf("%q was taken for the account %s", bad, got)
		} else if strings.Contains(err.Error(), seed) {
			t.Errorf("the error quotes a seed: %v", err)
		}
	}
}
