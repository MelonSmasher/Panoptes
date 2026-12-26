package query

import "testing"

func TestNarrow(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ text, term, want string }{
		{"", "port:22", "port:22"},
		{"vendor:acme", "port:22", "vendor:acme port:22"},
		{"product:nginx", "port:80", "product:nginx port:80"},
		// The list and nginx are about one service, and so is the port that's picked.
		{"port:80,443 product:nginx", "port:80", "port:80 product:nginx"},
		{"product:nginx tag:lab port:80,443 vendor:acme", "port:443", "product:nginx tag:lab port:443 vendor:acme"},
		{"port:80,443 protocol:http,ssl", "protocol:ssl", "port:80,443 protocol:ssl"},
		// It has to be that one already.
		{"port:22", "port:22", "port:22"},
		{"port:22 protocol:SSH", "protocol:ssh", "port:22 protocol:SSH"},
		{"port:22 port:23", "port:22", "port:22 port:23"},
		{"port:22 protocol:ssh OR port:22", "port:22", "port:22 protocol:ssh OR port:22"},
		// A value that says more than what's asked for takes its place, and one that says less is there already.
		{"port:443 product:nginx", `product:"nginx plus"`, `port:443 product:"nginx plus"`},
		{`port:443 product:"nginx plus"`, "product:nginx", `port:443 product:"nginx plus"`},
		{"port:22 version:9", `version:"9.6"`, `port:22 version:"9.6"`},
		{"port:22 version:9,10", `version:"9.6"`, `port:22 version:"9.6"`},
		// It's about another service, or about nothing that's there.
		{"port:22,23", "port:80", "port:22,23 port:80"},
		{"-port:22,23", "port:22", "-(port:22,23) port:22"},
		{"-product:nginx", "port:80", "-(product:nginx) port:80"},
		{"-product:nginx", "tag:a", "-product:nginx tag:a"},
		{"port:443 -product:nginx", "transport:tcp", "port:443 -product:nginx transport:tcp"},
		{"-product:nginx OR port:22", "port:80", "-(product:nginx) OR port:22 port:80"},
		{"port:>=80,<500 product:nginx", "port:80", "port:>=80,<500 product:nginx port:80"},
		{"status:active", "status:active", "status:active status:active"},
		{"tag:a,b", "tag:a", "tag:a,b tag:a"},
		// Two services can both be the one, and so can those of different alternatives.
		{"port:80,443 product:nginx port:80,8080 product:apache", "port:80",
			"(port:80 product:nginx port:80,8080 product:apache) OR (port:80,443 product:nginx port:80 product:apache)"},
		{"vendor:acme (port:80,443 OR product:nginx)", "port:80", "(vendor:acme port:80) OR (vendor:acme product:nginx port:80)"},
		{"(port:80,443 product:nginx) OR (port:22 protocol:ssh)", "port:80", "(port:80 product:nginx) OR (port:22 protocol:ssh port:80)"},
	} {
		q := Parse(tt.text, Options{Phase: 5})
		if q.Err() != nil {
			t.Fatalf("%s: %v", tt.text, q.Err())
		}
		got := q.Narrow(tt.term)
		a, b := Parse(got, Options{Phase: 5}), Parse(tt.want, Options{Phase: 5})
		if a.Err() != nil || b.Err() != nil || a.Normalized != b.Normalized {
			t.Errorf("%s by %s: %s (%v), want %s (%v)", tt.text, tt.term, got, a.Err(), tt.want, b.Err())
		}
	}
}
