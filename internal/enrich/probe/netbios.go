package probe

import (
	"context"
	"io"
	"net"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// On port 139, SMB takes a session of NetBIOS first (RFC 1002, 4.3). After that, it's the same as on port 445.

const (
	// sessionPort is the only port where any of this is asked, or recognized.
	sessionPort = 139
	netbiosSSN  = "netbios-ssn"

	sessionRequested = 0x81
	sessionGranted   = 0x82
	sessionRefused   = 0x83
	sessionElsewhere = 0x84
)

// noReason is what a server says that doesn't want to say why.
const noReason = 0x8f

// refusals are the reasons that a server can have.
var refusals = map[byte]string{
	0x80:     "nothing is listening for the name that it was asked for",
	0x81:     "it takes no sessions from whoever asked",
	0x82:     "it doesn't go by the name that it was asked for",
	0x83:     "it has no room for another session",
	noReason: "it gave no reason",
}

// sessionRequest asks for a session with the file server, by the name that each of them answers to. The other name is of nobody.
var sessionRequest = func() []byte {
	name := func(s string, suffix byte) []byte {
		out := []byte{32}
		for i := range 16 {
			c := byte(' ')
			switch {
			case i == 15:
				c = suffix
			case i < len(s):
				c = s[i]
			}
			out = append(out, 'A'+c>>4, 'A'+c&15)
		}
		return append(out, 0)
	}
	names := append(name("*SMBSERVER", 0x20), name("CLIENT", 0)...)
	return append([]byte{sessionRequested, 0, 0, byte(len(names))}, names...) //nolint:gosec // it's 68
}()

// beginSession asks for a session on a connection that nothing has been sent on. If it isn't granted, the answer says so as a service,
// or it's nil if that isn't NetBIOS.
func beginSession(conn net.Conn) (granted bool, answer *enrichv1.Service) {
	give(conn, answerWait) // for all of it, in however many pieces it comes
	if _, err := conn.Write(sessionRequest); err != nil {
		return false, nil
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(conn, head[:4]); err != nil {
		return false, nil
	}
	switch {
	case head[0] == sessionGranted && head[1]|head[2]|head[3] == 0:
		return true, nil
	case head[0] == sessionRefused && head[1]|head[2] == 0 && head[3] == 1:
		if _, err := io.ReadFull(conn, head[4:]); err != nil {
			head[4] = noReason
		}
		return false, refusedSession(head[4])
	case head[0] == sessionElsewhere && head[1]|head[2] == 0 && head[3] == 6:
		// It names another address, which nobody goes to: where to connect is never up to a device.
		return false, netbiosSession("refused: it leads to another address")
	}
	return false, nil
}

func netbiosSession(says string) *enrichv1.Service {
	return &enrichv1.Service{Protocol: netbiosSSN, Data: "SMB over NetBIOS\n" + says}
}

func refusedSession(reason byte) *enrichv1.Service {
	why, ok := refusals[reason]
	if !ok {
		why = refusals[noReason]
	}
	return netbiosSession("refused: " + why)
}

// askSMBOverNetBIOS asks what askSMB does. Each connection takes a session of its own.
func askSMBOverNetBIOS(ctx context.Context, s *session) *enrichv1.Service {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil
	}
	granted, answer := beginSession(conn)
	if !granted {
		_ = conn.Close()
		return answer
	}
	s.conn = conn // nothing of SMB has been sent on it
	s.first = func(conn net.Conn) bool {
		granted, _ := beginSession(conn)
		return granted
	}
	defer func() {
		s.first = nil
		s.hangUp()
	}()
	if out := askSMB(ctx, s); out != nil {
		return out
	}
	return netbiosSession("it grants a session, but doesn't speak SMB")
}

// saysNoSession recognizes a refusal in what the port has said to another question, such as one for a web page.
func (s *session) saysNoSession(service *enrichv1.Service) *enrichv1.Service {
	if s.to.Port() != sessionPort || service.GetProtocol() != "" {
		return nil
	}
	reason, ok := strings.CutPrefix(service.GetData(), printable([]byte{sessionRefused, 0, 0, 1}))
	if !ok {
		return nil
	}
	for code := range refusals {
		if reason == printable([]byte{code}) {
			return refusedSession(code)
		}
	}
	return nil
}
