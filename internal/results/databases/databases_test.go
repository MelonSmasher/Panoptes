package databases

import "testing"

func TestKind(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ protocol, product, want string }{
		{"redis", "Redis", "redis"},
		{"mongodb", "", "mongodb"},
		{"http", "Elastic", "elasticsearch"},
		{"http", "nginx", ""},
		{"http", "", ""},
		{"ssh", "Elastic", ""},
		{"", "", ""},
	} {
		if got := Kind(tt.protocol, tt.product); got != tt.want {
			t.Errorf("%s of %q is %q, want %q", tt.protocol, tt.product, got, tt.want)
		}
	}
}

// Whoever looks for databases in Postgres finds the same ones.
func TestWhatToLookFor(t *testing.T) {
	t.Parallel()
	for _, p := range Protocols() {
		if Kind(p, "") == "" {
			t.Errorf("the protocol %s isn't a database's", p)
		}
	}
	for _, p := range Products() {
		if Kind("http", p) == "" || Kind("ssh", p) != "" {
			t.Errorf("%s is %q over HTTP, and %q over SSH", p, Kind("http", p), Kind("ssh", p))
		}
	}
	if len(Protocols()) < 6 || len(Products()) < 4 || Kind("http", "nginx") != "" {
		t.Errorf("there are %v and %v", Protocols(), Products())
	}
}
