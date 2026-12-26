package api

import (
	"fmt"
	"testing"
)

// The first thing that a guard's configuration says about a worker is where it always has to get to.
func TestGuardAddresses(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		enroll string
		nats   []string
		want   string
	}{
		{"https://192.0.2.10:8444", []string{"tls://192.0.2.10:4222"}, "192.0.2.10:8444 [192.0.2.10:4222]"},
		{"https://panoptes.example", []string{"tls://bus.example:443", "tls://bus2.example"}, "panoptes.example:443 [bus.example:443 bus2.example:4222]"},
		{"https://[2001:db8::1]:8444", []string{"tls://[2001:db8::1]:4222"}, "[2001:db8::1]:8444 [[2001:db8::1]:4222]"},
		{"https://192.0.2.10:443", nil, " []"},
		{"https://192.0.2.10:8444", []string{"nonsense"}, " []"},
		{"", []string{"tls://192.0.2.10:4222"}, " []"},
	} {
		got := guardAddresses(tt.enroll, tt.nats)
		if text := fmt.Sprintf("%s %v", got.GetAgent(), got.GetNats()); text != tt.want {
			t.Errorf("%s and %q: got %q, want %q", tt.enroll, tt.nats, text, tt.want)
		}
	}
}
