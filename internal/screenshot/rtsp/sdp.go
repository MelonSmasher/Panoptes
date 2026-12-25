package rtsp

import (
	"encoding/base64"
	"strings"
)

// track is a stream of pictures.
type track struct {
	codec Codec
	// address is the track's own, and aggregate that of all of them together.
	address, aggregate string
	kind               byte     // the payload type of its packets
	sets               [][]byte // the parameter sets that a decoder needs, as far as they're known by now
}

// findVideo looks for the first video track in a known format. own is the address that was asked for, and base the one
// that the camera says its names are relative to.
func findVideo(sdp []byte, own, base string) (*track, error) {
	type media struct {
		video                        bool
		kinds                        []string
		control, encoding, parameter map[string]string
	}
	session, list := "", []*media{}
	var m *media
	for line := range strings.Lines(string(sdp)) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "m="); ok {
			f := strings.Fields(v)
			m = &media{control: map[string]string{}, encoding: map[string]string{}, parameter: map[string]string{}}
			if len(f) > 3 {
				m.video, m.kinds = strings.EqualFold(f[0], "video"), f[3:]
			}
			if list = append(list, m); len(list) > 32 {
				break
			}
			continue
		}
		v, ok := strings.CutPrefix(line, "a=")
		if !ok {
			continue
		}
		name, value, _ := strings.Cut(v, ":")
		switch {
		case strings.EqualFold(name, "control") && m == nil:
			session = value
		case m == nil:
		case strings.EqualFold(name, "control"):
			m.control[""] = value
		case strings.EqualFold(name, "rtpmap"):
			if kind, encoding, ok := strings.Cut(value, " "); ok {
				encoding, _, _ = strings.Cut(strings.TrimSpace(encoding), "/")
				m.encoding[kind] = strings.ToUpper(encoding)
			}
		case strings.EqualFold(name, "fmtp"):
			if kind, parameters, ok := strings.Cut(value, " "); ok {
				m.parameter[kind] = parameters
			}
		}
	}
	for _, m := range list {
		if !m.video {
			continue
		}
		for _, kind := range m.kinds {
			codec := map[string]Codec{"JPEG": JPEG, "H264": H264, "H265": H265, "HEVC": H265}[m.encoding[kind]]
			if kind == "26" && codec == 0 {
				codec = JPEG // it always is
			}
			n := 0
			for _, r := range kind {
				if r < '0' || r > '9' || n > 127 {
					codec = 0
					break
				}
				n = 10*n + int(r-'0')
			}
			if codec == 0 || n > 127 {
				continue
			}
			t := &track{codec: codec, kind: byte(n), sets: setsIn(codec, m.parameter[kind])} //nolint:gosec // checked above
			var err error
			if t.address, err = inside(own, base, m.control[""]); err != nil {
				return nil, err
			}
			if t.aggregate, err = inside(own, base, session); err != nil {
				return nil, err
			}
			return t, nil
		}
	}
	return nil, ErrNoVideo
}

// setsIn returns the parameter sets that a description has.
func setsIn(codec Codec, parameters string) (out [][]byte) {
	for part := range strings.SplitSeq(parameters, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch strings.ToLower(name) {
		case "sprop-parameter-sets":
			if codec != H264 {
				continue
			}
		case "sprop-vps", "sprop-sps", "sprop-pps":
			if codec != H265 {
				continue
			}
		default:
			continue
		}
		for one := range strings.SplitSeq(value, ",") {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(one))
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(one))
			}
			if err == nil && len(b) > 2 && len(b) < 4096 && len(out) < 16 {
				out = append(out, b)
			}
		}
	}
	return out
}
