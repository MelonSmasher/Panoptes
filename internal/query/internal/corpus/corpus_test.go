package corpus

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParse(t *testing.T) {
	t.Parallel()
	got, err := parse("# One\n\n\na b\n@phase 5\n@window 30\nc\n# Two\nd\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []Query{
		{Heading: "# One", Phase: 3},
		{Phase: 3, Text: "a b"},
		{Phase: 5, Window: 30, Text: "c"},
		{Heading: "# Two", Phase: 5, Window: 30, Text: "d"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Error(diff)
	}
	for _, bad := range []string{"@phase", "@phase x", "@other 1"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
