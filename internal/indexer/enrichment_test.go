package indexer

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestDatesOfACertificate(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 2, 1, 8, 0, 0, 0, time.UTC)
	text := func(c *enrichv1.Certificate) string {
		b, err := json.Marshal(secured(&enrichv1.Ssl{Cert: c}, false, false).Cert)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := text(&enrichv1.Certificate{SubjectCn: "nas.example"}); strings.Contains(got, "issued") || strings.Contains(got, "expires") {
		t.Errorf("without any: %s", got)
	}
	if got := text(&enrichv1.Certificate{NotAfter: timestamppb.New(at)}); strings.Contains(got, "issued") || !strings.Contains(got, `"expires":"2027-02-01T08:00:00Z"`) {
		t.Errorf("with one: %s", got)
	}
}
