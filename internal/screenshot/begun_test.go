package screenshot

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Whoever connects has begun, and nobody else has: whatever becomes of the look, and even if everything crashes.
func TestWhatHasBegun(t *testing.T) {
	t.Parallel()
	upload := &enrichv1.Upload{UploadId: "u1", MaxBytes: 1 << 20}
	job := &enrichv1.Job{
		JobId:   "j",
		Screens: []*enrichv1.Screen{{Port: 5900, Upload: upload}, {Port: 5901, Upload: upload}},
		Cameras: []*enrichv1.Camera{{Port: 554, Upload: upload}, {Port: 8554, Upload: upload}},
	}
	ip := netip.MustParseAddr("192.0.2.7")
	services := []*enrichv1.Service{
		{Port: 5900, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "vnc"}, {Port: 5902, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "vnc"},
		{Port: 554, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "rtsp"},
	}
	both := &enrichv1.Looks{Screens: []uint32{5900}, Cameras: []uint32{554}}
	for name, tt := range map[string]struct {
		crash, over bool
		want        *enrichv1.Looks
	}{
		"nobody answers":  {want: both},
		"it crashes":      {crash: true, want: both},
		"there's no time": {over: true, want: &enrichv1.Looks{}},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		if tt.over {
			cancel()
		}
		c := (&Studio{log: slog.New(slog.DiscardHandler)}).For(job, dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) {
			if tt.crash {
				panic("crash")
			}
			return nil, errors.New("nobody")
		}), nil)
		guarded := func(f func()) {
			defer func() { _ = recover() }()
			f()
		}
		guarded(func() { c.Look(ctx, ip, services) })
		guarded(func() { c.Watch(ctx, ip, services) })
		if got := c.Begun(); !proto.Equal(got, tt.want) {
			t.Errorf("%s: got %v, want %v", name, got, tt.want)
		}
		cancel()
	}
}
