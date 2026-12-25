package probe

import (
	"context"
	"net/textproto"
	"regexp"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

var rtspServer = regexp.MustCompile(`(?im)^Server:[ \t]*([^\r\n]+)`)

// askRTSP asks a media server what it can do.
func askRTSP(ctx context.Context, s *session) *enrichv1.Service {
	heard := string(s.exchange(ctx, []byte("OPTIONS rtsp://"+s.to.String()+"/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Panoptes\r\n\r\n")))
	if !strings.HasPrefix(heard, "RTSP/1.") {
		return nil
	}
	head, _, _ := strings.Cut(heard, "\r\n\r\n")
	out := &enrichv1.Service{Protocol: "rtsp", Data: banner([]byte(head))}
	if m := rtspServer.FindStringSubmatch(head); m != nil {
		out.Product = textproto.TrimString(m[1])
	}
	return out
}
