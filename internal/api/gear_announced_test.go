package api

import "testing"

func TestCanHaveAnnounced(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		announced, has string
		want           bool
	}{
		"the same":                                     {"02:00:00:00:00:01", "02:00:00:00:00:01", true},
		"a chassis and its management interface":       {"00:04:96:00:53:10", "00:04:96:51:53:20", true},
		"the same, from two blocks of its maker":       {"00:04:96:00:53:10", "00:e0:2b:00:53:20", true},
		"another maker":                                {"00:04:96:00:53:10", "00:00:0c:00:53:10", false},
		"a maker of phones too, and one block":         {"00:00:0c:00:53:10", "00:00:0c:00:53:41", true},
		"a maker of phones too, and numbers far apart": {"00:00:0c:00:53:10", "00:00:0c:71:53:10", false},
		"a laptop":                                 {"00:04:96:00:53:10", "00:03:93:00:53:01", false},
		"one that's made up":                       {"00:00:0c:00:53:10", "02:00:0c:00:53:10", false},
		"a stack, and one of its members":          {"00:04:96:00:53:10", "02:04:96:00:53:20", true},
		"nobody has said which, and it's gear":     {"", "00:04:96:00:53:10", true},
		"nobody has said which, and it's a laptop": {"", "00:03:93:00:53:01", false},
	} {
		if got := canHaveAnnounced(tt.announced, tt.has); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}
