package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// smb2Header returns the header of a request.
func smb2Header(command, id byte) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB\x40\x00")
	h[6] = 1 // credit charge
	h[12] = command
	h[14] = 1 // credits
	h[24] = id
	return h
}

// smbMessage puts the length in front.
func smbMessage(parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...) //nolint:gosec // it's short
}

const (
	smbNegotiate = 0
	smbSession   = 1
)

// ntlmHello asks for a challenge, with the server's names and version in it. It says nothing
// about who's asking.
var ntlmHello = []byte("NTLMSSP\x00\x01\x00\x00\x00" + "\x05\x02\x88\xa2" + strings.Repeat("\x00", 23) + "\x0f")

// spnego wraps it up the way that SMB wants it.
var spnego = func() []byte {
	wrap := func(tag byte, body []byte) []byte { return append([]byte{tag, byte(len(body))}, body...) } //nolint:gosec // it's short
	spnegoID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	ntlmID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechanisms := wrap(0xa0, wrap(0x30, ntlmID))
	token := wrap(0xa2, wrap(0x04, ntlmHello))
	return wrap(0x60, append(spnegoID, wrap(0xa0, wrap(0x30, append(mechanisms, token...)))...))
}()

// askSMB asks which versions of SMB a server speaks, and for its name and version. Old devices only know SMB 1, and
// one that knows more can still have it on. So that's a question of its own.
func askSMB(ctx context.Context, s *session) *enrichv1.Service {
	out, foreign := askSMB2(ctx, s)
	if foreign {
		return nil // it has said something that nobody knows, so it gets nothing more
	}
	old := askSMB1(ctx, s)
	switch {
	case old == nil:
		return out
	case out == nil:
		data := []string{"SMB 1", "signing: " + signingNames[old.signing]}
		if old.computer != "" {
			data = append(data, "computer: "+old.computer)
		}
		if old.domain != "" {
			data = append(data, "domain: "+old.domain)
		}
		return &enrichv1.Service{Protocol: "smb", Data: strings.Join(data, "\n"), Smb: &enrichv1.Smb{Versions: []string{"1"}, Signing: old.signing}}
	}
	out.Data += "\nSMB 1: on"
	out.Smb.Versions = append([]string{"1"}, out.Smb.Versions...)
	out.Smb.Signing = min(out.GetSmb().GetSigning(), old.signing)
	return out
}

var signingNames = map[enrichv1.SmbSigning]string{
	enrichv1.SmbSigning_SMB_SIGNING_OFF: "off", enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL: "optional", enrichv1.SmbSigning_SMB_SIGNING_REQUIRED: "required",
}

// smb1 is what a server says that takes SMB 1.
type smb1 struct {
	signing          enrichv1.SmbSigning
	computer, domain string
}

// smb1Hello offers SMB 1, and nothing newer. It says that its sender is too old for the kind of login that hides the
// server's names, so they come with the answer, and no login is begun.
var smb1Hello = func() []byte {
	const dialect = "\x02NT LM 0.12\x00"
	h := make([]byte, 32)
	copy(h, "\xffSMB\x72")
	h[9] = 0x18                                   // names in any case
	binary.LittleEndian.PutUint16(h[10:], 0xc001) // Unicode, errors of 32 bits, long names
	return smbMessage(h, []byte{0, byte(len(dialect)), 0}, []byte(dialect))
}()

// askSMB1 returns nil if the server doesn't take SMB 1.
func askSMB1(ctx context.Context, s *session) *smb1 { return smb1Answer(s.exchange(ctx, smb1Hello)) }

func smb1Answer(b []byte) *smb1 {
	const header, words = 4 + 32, 17
	if len(b) < header+1+2*words+2 || !bytes.HasPrefix(b[4:], []byte("\xffSMB\x72")) || b[header] != words {
		return nil
	}
	w := b[header+1:]
	if binary.LittleEndian.Uint32(b[9:]) != 0 || binary.LittleEndian.Uint16(w) != 0 {
		return nil // an error, or none of the versions that it was offered
	}
	out := &smb1{signing: enrichv1.SmbSigning_SMB_SIGNING_OFF}
	switch mode := w[2]; {
	case mode&8 != 0:
		out.signing = enrichv1.SmbSigning_SMB_SIGNING_REQUIRED
	case mode&4 != 0:
		out.signing = enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL
	}
	const newLogin = 1 << 31 // then there are no names here
	if capabilities, unicode := binary.LittleEndian.Uint32(w[19:]), binary.LittleEndian.Uint16(b[4+10:])&0x8000 != 0; capabilities&newLogin != 0 || !unicode {
		return out
	}
	rest := w[2*words:]
	size := int(binary.LittleEndian.Uint16(rest))
	rest = rest[2:]
	rest = rest[:min(size, len(rest))]
	rest = rest[min(int(w[33]), len(rest)):] // the challenge
	names := strings.SplitN(utf16le(rest), "\x00", 3)
	out.domain = names[0]
	if len(names) > 1 {
		out.computer = names[1]
	}
	return out
}

// askSMB2 asks for SMB 2 and 3, and for the challenge that the server would start a login with, because that has its
// name and version. It leaves it at that. foreign says that the answer isn't SMB of any kind.
func askSMB2(ctx context.Context, s *session) (out *enrichv1.Service, foreign bool) {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil, false
	}
	defer func() { _ = conn.Close() }()
	negotiate := make([]byte, 36)
	negotiate[0], negotiate[2], negotiate[4] = 36, 4, 1 // 4 dialects, and signing is possible
	copy(negotiate[12:], "Panoptes scanner")            // the client's GUID
	dialects := []byte{0x02, 0x02, 0x10, 0x02, 0x00, 0x03, 0x02, 0x03}
	heard := ask1(conn, smbMessage(smb2Header(smbNegotiate, 0), negotiate, dialects))
	body := smb2Body(heard, smbNegotiate)
	if len(body) < 6 || binary.LittleEndian.Uint32(heard[4+8:]) != 0 || binary.LittleEndian.Uint16(body) != 65 { // or it's an error
		return nil, len(heard) > 0 && (len(heard) < 8 || string(heard[5:8]) != "SMB")
	}
	signing := enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL
	if body[2]&2 != 0 {
		signing = enrichv1.SmbSigning_SMB_SIGNING_REQUIRED
	}
	dialect := binary.LittleEndian.Uint16(body[4:])
	version := fmt.Sprintf("%d.%d.%d", dialect>>8, dialect>>4&15, dialect&15)
	out = &enrichv1.Service{Protocol: "smb", Smb: &enrichv1.Smb{Versions: []string{version}, Signing: signing}}
	data := []string{"SMB " + version, "signing: " + signingNames[signing]}

	setup := make([]byte, 24)
	setup[0], setup[3] = 25, 1 // signing is possible
	setup[12] = 64 + 24
	setup[14] = byte(len(spnego)) //nolint:gosec // it's short
	heard = ask1(conn, smbMessage(smb2Header(smbSession, 1), setup, spnego))
	if c := ntlmChallenge(smb2Body(heard, smbSession)); c != nil {
		data = append(data, c.lines()...)
		// Samba says 6.1.0, which no Windows ever was.
		if c.version == "6.1.0" {
			out.Product = "Samba smbd"
			out.Cpes = []string{cpe("a", "samba", "samba", "")}
		} else if c.version != "" {
			out.Product, out.Os = "Microsoft Windows SMB", "Windows "+c.version
		}
	}
	out.Data = strings.Join(data, "\n")
	return out, false
}

// smb2Body returns what comes after the header of an answer to a command.
func smb2Body(b []byte, command uint16) []byte {
	if len(b) < 4+64 || !bytes.HasPrefix(b[4:], []byte("\xfeSMB")) || binary.LittleEndian.Uint16(b[4+12:]) != command {
		return nil
	}
	return b[4+64:]
}

// challenge is what a server says about itself before a login.
type challenge struct{ computer, domain, dnsName, dnsDomain, version string }

// lines are what of it goes into the banner.
func (c *challenge) lines() []string {
	var out []string
	for _, l := range []struct{ name, value string }{
		{"computer", c.computer}, {"domain", c.domain}, {"dns name", c.dnsName}, {"dns domain", c.dnsDomain}, {"version", c.version},
	} {
		if l.value != "" {
			out = append(out, l.name+": "+l.value)
		}
	}
	return out
}

// ntlmChallenge finds the challenge in an answer.
func ntlmChallenge(b []byte) *challenge {
	i := bytes.Index(b, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if i < 0 {
		return nil
	}
	b = b[i:]
	c := &challenge{}
	if len(b) < 48 {
		return c
	}
	const hasVersion = 0x02000000
	if binary.LittleEndian.Uint32(b[20:])&hasVersion != 0 && len(b) >= 56 {
		c.version = fmt.Sprintf("%d.%d.%d", b[48], b[49], binary.LittleEndian.Uint16(b[50:]))
	}
	size, at := uint64(binary.LittleEndian.Uint16(b[40:])), uint64(binary.LittleEndian.Uint32(b[44:]))
	if at+size > uint64(len(b)) {
		return c
	}
	info := b[at : at+size]
	for len(info) >= 4 {
		id, n := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if id == 0 || len(info) < 4+n {
			break
		}
		value := utf16le(info[4 : 4+n])
		switch id {
		case 1:
			c.computer = value
		case 2:
			c.domain = value
		case 3:
			c.dnsName = value
		case 4:
			c.dnsDomain = value
		}
		info = info[4+n:]
	}
	return c
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// credSSP asks for the same challenge the way that RDP wants it.
var credSSP = func() []byte {
	wrap := func(tag byte, body ...[]byte) []byte { // everything in it is short
		all := bytes.Join(body, nil)
		return append([]byte{tag, byte(len(all))}, all...) //nolint:gosec // see above
	}
	version := wrap(0xa0, []byte{2, 1, 6})
	return wrap(0x30, version, wrap(0xa1, wrap(0x30, wrap(0x30, wrap(0xa0, wrap(0x04, ntlmHello))))))
}()

// reallyWindows reports whether the version in a challenge over RDP is that of a Windows. FreeRDP's library answers for
// GNOME's remote desktop, among others, and says that it's 10.0.22631 or 6.1.7601 on every Linux. It has the
// computer's own name for the domain, as a Windows has that's in none. But a Windows makes its own certificate for six
// months, and that library's tool for years.
func reallyWindows(c *challenge, cert *enrichv1.Certificate) bool {
	if c.domain != "" && c.computer != "" && !strings.EqualFold(c.domain, c.computer) {
		return true
	}
	from, until := cert.GetNotBefore(), cert.GetNotAfter()
	const halfAYear = 190 * 24 * time.Hour
	return cert.GetSelfSigned() && from != nil && until != nil && until.AsTime().Sub(from.AsTime()) <= halfAYear
}

// askRDP asks for a connection with TLS, and gets the certificate. That usually has the name of
// the computer. If a login comes before anything else, it asks for the challenge that it would start with, as with
// SMB: that has the names and the version. It leaves it at that.
func askRDP(ctx context.Context, s *session) *enrichv1.Service {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	heard := ask1(conn, []byte{
		3, 0, 0, 19, // TPKT
		14, 0xe0, 0, 0, 0, 0, 0, // X.224 connection request
		1, 0, 8, 0, 3, 0, 0, 0, // TLS, or TLS with a login first
	})
	if len(heard) < 11 || heard[0] != 3 || heard[1] != 0 || heard[5] != 0xd0 {
		return nil
	}
	// Whatever is built on X.224 confirms a connection like that, such as a Siemens controller. Only RDP says next which
	// security there is, or why not. Servers from before there was a choice leave that out, so it takes RDP's own port to
	// believe them.
	if s.to.Port() != 3389 && (len(heard) < 19 || heard[11] != 2 && heard[11] != 3 || heard[13] != 8 || heard[14] != 0) {
		return nil
	}
	out := &enrichv1.Service{Protocol: "rdp", Product: "Remote Desktop Protocol", Data: "Remote Desktop Protocol"}
	if len(heard) < 19 || heard[11] != 2 || binary.LittleEndian.Uint32(heard[15:]) == 0 {
		out.Data += "\nsecurity: RDP"
		return out
	}
	login := binary.LittleEndian.Uint32(heard[15:]) == 2
	if login {
		out.Data += "\nsecurity: NLA"
	} else {
		out.Data += "\nsecurity: TLS"
	}
	var secure *secured
	out.Ssl, secure = goOnWithTLS(ctx, s, conn)
	if cn := out.GetSsl().GetCert().GetSubjectCn(); cn != "" {
		out.Data += "\ncertificate: " + cn
	}
	if secure == nil {
		return out
	}
	defer func() { _ = secure.Close() }()
	if !login {
		return out
	}
	if c := ntlmChallenge(ask1(secure, credSSP)); c != nil {
		out.Data = strings.Join(append([]string{out.GetData()}, c.lines()...), "\n")
		if c.version != "" && reallyWindows(c, out.GetSsl().GetCert()) {
			out.Os = "Windows " + c.version
		}
	}
	return out
}
