package natsauth_test

import (
	"os"
	"regexp"
	"testing"

	"github.com/nats-io/nats-server/v2/server"
)

// What keeps eyes and workers apart depends on how the NATS server treats some subjects, and all tests of
// that run with the server that's in go.mod. So an installation has to run that very version.
func TestSameServerEverywhere(t *testing.T) {
	t.Parallel()
	const file = "../../deploy/compose/nats.yaml"
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	images := regexp.MustCompile(`nats:([0-9.]+)[^@\s]*@sha256:`).FindAllStringSubmatch(string(b), -1)
	if len(images) == 0 {
		t.Fatalf("there's no image in %s", file)
	}
	for _, image := range images {
		if image[1] != server.VERSION {
			t.Errorf("%s has version %s, and the tests run with %s", file, image[1], server.VERSION)
		}
	}
}
