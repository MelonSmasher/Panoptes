package probe

import (
	"bytes"
	"cmp"
	"context"
	"crypto/md5"  //nolint:gosec // fingerprints are defined with it
	"crypto/sha1" //nolint:gosec // likewise
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// The types of TLS records.
const (
	recordAlert     = 21
	recordHandshake = 22
)

var tlsVersions = []struct {
	id   uint16
	name string
}{{tls.VersionTLS10, "tlsv1"}, {tls.VersionTLS11, "tlsv1.1"}, {tls.VersionTLS12, "tlsv1.2"}, {tls.VersionTLS13, "tlsv1.3"}}

func versionName(id uint16) string {
	for _, v := range tlsVersions {
		if v.id == id {
			return v.name
		}
	}
	return ""
}

// allCiphers has the old ones too: a device that only knows those is worth knowing about.
var allCiphers = func() []uint16 {
	var list []uint16
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		list = append(list, c.ID)
	}
	return list
}()

// secured is a TLS connection, or what became of it.
type secured struct {
	*tls.Conn
	// hello is what the server answered to the first message. It's there even if the handshake
	// failed later on.
	hello *serverHello
	// alert means that it answered in TLS, but only to say no.
	alert bool
	// hungUp means that it closed the connection without a word.
	hungUp bool
	err    error
}

// handshake starts TLS on a connection, and closes it if that fails. Nobody checks the
// certificate: it's what we came to look at, and nothing secret gets sent.
func handshake(ctx context.Context, conn net.Conn, name string, first, last uint16, protocols ...string) *secured {
	give(conn, 2*answerWait)
	r := &recorded{Conn: conn, limit: 16 << 10}
	s := &secured{Conn: tls.Client(r, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // see above
		ServerName:         name,
		MinVersion:         first,
		MaxVersion:         last,
		CipherSuites:       allCiphers,
		NextProtos:         protocols,
	})}
	s.err = s.HandshakeContext(ctx)
	s.hello = parseServerHello(r.start)
	s.alert = len(r.start) > 1 && r.start[0] == recordAlert && r.start[1] == 3
	s.hungUp = len(r.start) == 0 && (errors.Is(s.err, io.EOF) || errors.Is(s.err, io.ErrUnexpectedEOF) || errors.Is(s.err, syscall.ECONNRESET))
	if s.err != nil {
		_ = conn.Close()
	}
	r.limit = len(r.start) // that's all that's needed
	return s
}

// secure connects and starts TLS, any way that the server takes it.
func (s *session) secure(ctx context.Context, name string, protocols ...string) *secured {
	var last *secured
	for _, offer := range [][]string{protocols, nil} { // some hang up on protocols that they don't know
		conn, err := s.named(ctx, name)
		if err != nil {
			return &secured{err: err}
		}
		sni := name
		if sni == "" {
			sni = s.to.Addr().String() // which isn't sent, because it's not a name
		}
		last = handshake(ctx, conn, sni, tls.VersionTLS10, tls.VersionTLS13, offer...)
		if last.err == nil || len(offer) == 0 || errors.Is(last.err, os.ErrDeadlineExceeded) || s.as != "" && last.hello == nil {
			break // it works, or it won't get any better: a name that it doesn't know costs one connection
		}
	}
	return last
}

// askTLS is for everything behind TLS.
func askTLS(ctx context.Context, s *session) *enrichv1.Service {
	secure := s.secure(ctx, s.as, "h2", "http/1.1")
	if secure.hello == nil && !secure.alert {
		s.hungUp = secure.hungUp
		return nil
	}
	ssl := &enrichv1.Ssl{}
	out := &enrichv1.Service{Ssl: ssl, Protocol: "ssl"}
	speaks := map[uint16]bool{}
	if secure.hello != nil {
		ssl.Ja3S = proto.String(secure.hello.ja3s())
		speaks[secure.hello.version] = true
	}
	if secure.err != nil {
		if s.as != "" {
			return out // it doesn't know the name either
		}
		// It speaks TLS, but not in a way that this program understands all of.
		s.versions(ctx, ssl, speaks)
		return out
	}
	state := secure.ConnectionState()
	describeTLS(ssl, &state)
	if state.NegotiatedProtocol == "h2" {
		_ = secure.Close()
		out.Protocol = "http"
		secure = s.secure(ctx, s.as, "http/1.1")
	}
	if secure.err == nil {
		s.inside(ctx, secure, out)
	}
	if s.as != "" && contract.WantsName(out) {
		return out // it has nothing for this name, so nobody wants to know more
	}
	s.versions(ctx, ssl, speaks)
	return out
}

// mailPorts are for services that speak first, inside TLS.
var mailPorts = map[uint16]bool{465: true, 563: true, 990: true, 992: true, 993: true, 994: true, 995: true, 6697: true}

// inside finds out what there is behind TLS.
func (s *session) inside(ctx context.Context, conn *secured, out *enrichv1.Service) {
	defer func() { _ = conn.Close() }()
	wait := quickWait
	if mailPorts[s.to.Port()] {
		wait = greetingWait
	}
	if heard, _ := listen(conn, wait, maxGreeting); len(heard) > 0 {
		if service := byGreeting(s.to.Port(), heard); service != nil {
			merge(out, service)
			return
		}
		out.Data = printable(heard) // nobody knows what it is, so it gets no request
		return
	}
	web := &site{scheme: "https", to: s.to, as: s.as, open: func(ctx context.Context, name string) (net.Conn, error) {
		c := s.secure(ctx, name, "http/1.1")
		return c.Conn, c.err
	}}
	service, err := web.browse(ctx, conn)
	if err == nil {
		merge(out, service)
		return
	}
	if other, ok := errors.AsType[*errNotHTTP](err); ok {
		if service := byGreeting(s.to.Port(), other.said); service != nil {
			merge(out, service)
			return
		}
		out.Data = printable(other.said)
	}
}

// merge puts what was found inside TLS together with what TLS itself says.
func merge(out, service *enrichv1.Service) {
	ssl := out.GetSsl()
	proto.Reset(out)
	proto.Merge(out, service)
	out.Ssl = ssl
}

// versions tries every version of TLS that isn't known to work yet.
func (s *session) versions(ctx context.Context, ssl *enrichv1.Ssl, speaks map[uint16]bool) {
	for _, v := range tlsVersions {
		if speaks[v.id] || ctx.Err() != nil {
			continue
		}
		conn, err := s.connect(ctx)
		if err != nil {
			continue
		}
		c := handshake(ctx, conn, cmp.Or(s.as, s.to.Addr().String()), v.id, v.id)
		if c.err == nil {
			_ = c.Close()
		}
		speaks[v.id] = c.hello != nil && c.hello.version == v.id
	}
	for _, v := range tlsVersions {
		if speaks[v.id] {
			ssl.Versions = append(ssl.Versions, v.name)
		}
	}
}

func describeTLS(ssl *enrichv1.Ssl, state *tls.ConnectionState) {
	suite := tls.CipherSuiteName(state.CipherSuite)
	ssl.Cipher = &enrichv1.Cipher{Name: suite, Bits: cipherBits(suite), Version: versionName(state.Version)}
	if state.NegotiatedProtocol != "" {
		ssl.Alpn = []string{state.NegotiatedProtocol}
	}
	ssl.ChainCount = uint32(len(state.PeerCertificates)) //nolint:gosec // a handful
	if len(state.PeerCertificates) > 0 {
		ssl.Cert = certificate(state.PeerCertificates[0])
	}
}

func cipherBits(suite string) uint32 {
	switch {
	case strings.Contains(suite, "AES_256"), strings.Contains(suite, "CHACHA20"):
		return 256
	case strings.Contains(suite, "AES_128"), strings.Contains(suite, "RC4_128"):
		return 128
	case strings.Contains(suite, "3DES"):
		return 112
	}
	return 0
}

// signatures has the names that OpenSSL has for signature algorithms.
var signatures = map[x509.SignatureAlgorithm]string{
	x509.MD5WithRSA: "md5WithRSAEncryption", x509.SHA1WithRSA: "sha1WithRSAEncryption",
	x509.SHA256WithRSA: "sha256WithRSAEncryption", x509.SHA384WithRSA: "sha384WithRSAEncryption", x509.SHA512WithRSA: "sha512WithRSAEncryption",
	x509.SHA256WithRSAPSS: "rsassaPss", x509.SHA384WithRSAPSS: "rsassaPss", x509.SHA512WithRSAPSS: "rsassaPss",
	x509.DSAWithSHA1: "dsaWithSHA1", x509.DSAWithSHA256: "dsa_with_SHA256",
	x509.ECDSAWithSHA1: "ecdsa-with-SHA1", x509.ECDSAWithSHA256: "ecdsa-with-SHA256",
	x509.ECDSAWithSHA384: "ecdsa-with-SHA384", x509.ECDSAWithSHA512: "ecdsa-with-SHA512",
	x509.PureEd25519: "ED25519",
}

// extensions has the names that OpenSSL has for certificate extensions.
var extensions = map[string]string{
	"2.5.29.14": "subjectKeyIdentifier", "2.5.29.15": "keyUsage", "2.5.29.17": "subjectAltName", "2.5.29.18": "issuerAltName",
	"2.5.29.19": "basicConstraints", "2.5.29.30": "nameConstraints", "2.5.29.31": "crlDistributionPoints", "2.5.29.32": "certificatePolicies",
	"2.5.29.35": "authorityKeyIdentifier", "2.5.29.37": "extendedKeyUsage",
	"1.3.6.1.5.5.7.1.1": "authorityInfoAccess", "1.3.6.1.5.5.7.1.24": "tlsfeature", "1.3.6.1.4.1.11129.2.4.2": "ct_precert_scts",
	"2.16.840.1.113730.1.1": "nsCertType", "2.16.840.1.113730.1.13": "nsComment",
}

func certificate(c *x509.Certificate) *enrichv1.Certificate {
	s1, s256 := sha1.Sum(c.Raw), sha256.Sum256(c.Raw) //nolint:gosec // it's a fingerprint
	out := &enrichv1.Certificate{
		SubjectCn: c.Subject.CommonName, Subject: c.Subject.String(), IssuerCn: c.Issuer.CommonName, Issuer: c.Issuer.String(),
		NotBefore: date(c.NotBefore), NotAfter: date(c.NotAfter),
		Sha1: s1[:], Sha256: s256[:], Serial: c.SerialNumber.String(), Alg: signatures[c.SignatureAlgorithm],
		SelfSigned: selfSigned(c),
	}
	for _, n := range c.DNSNames {
		if n != c.Subject.CommonName {
			out.SubjectAltNames = append(out.GetSubjectAltNames(), n)
		}
	}
	for _, ip := range c.IPAddresses {
		out.SubjectAltNames = append(out.GetSubjectAltNames(), ip.String())
	}
	out.PubkeyType, out.PubkeyBits = keyType(c)
	for _, e := range c.Extensions {
		n := extensions[e.Id.String()]
		if n == "" {
			n = e.Id.String()
		}
		out.Extensions = append(out.GetExtensions(), n)
	}
	return out
}

// date returns a date of a certificate, or nil if it can't be written down. Some devices have made
// their own with the year 0.
func date(t time.Time) *timestamppb.Timestamp {
	if at := timestamppb.New(t); at.CheckValid() == nil {
		return at
	}
	return nil
}

// selfSigned reports whether a certificate vouches for itself.
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	var insecure x509.InsecureAlgorithmError
	if errors.As(err, &insecure) || errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		// Go doesn't check signatures that are this old. The key's ID tells, if there is one.
		return len(c.AuthorityKeyId) == 0 || bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId)
	}
	return err == nil
}

// serverHello is the first message of a TLS server.
type serverHello struct {
	version    uint16 // the one that it chose
	legacy     uint16 // the one that it says for old middleboxes, and that JA3S has
	cipher     uint16
	extensions []uint16
}

// parseServerHello reads it from the start of what a server sent. It returns nil if that isn't
// one.
func parseServerHello(b []byte) *serverHello {
	// The message can be spread over several records.
	var message []byte
	records := cryptobyte.String(b)
	for {
		var kind uint8
		var version uint16
		var body cryptobyte.String
		if !records.ReadUint8(&kind) || kind != recordHandshake || !records.ReadUint16(&version) || version>>8 != 3 ||
			!records.ReadUint16LengthPrefixed(&body) {
			break
		}
		message = append(message, body...)
	}
	in := cryptobyte.String(message)
	var kind, compression uint8
	var hello, session, list cryptobyte.String
	h := &serverHello{}
	if !in.ReadUint8(&kind) || kind != 2 || !in.ReadUint24LengthPrefixed(&hello) || !hello.ReadUint16(&h.legacy) || !hello.Skip(32) ||
		!hello.ReadUint8LengthPrefixed(&session) || !hello.ReadUint16(&h.cipher) || !hello.ReadUint8(&compression) {
		return nil
	}
	h.version = h.legacy
	if hello.Empty() {
		return h
	}
	if !hello.ReadUint16LengthPrefixed(&list) {
		return nil
	}
	for !list.Empty() {
		var id uint16
		var body cryptobyte.String
		if !list.ReadUint16(&id) || !list.ReadUint16LengthPrefixed(&body) {
			return nil
		}
		h.extensions = append(h.extensions, id)
		if id == 43 && !body.ReadUint16(&h.version) { // supported_versions
			return nil
		}
	}
	return h
}

// ja3s returns the server's JA3S fingerprint.
func (h *serverHello) ja3s() string {
	ids := make([]string, len(h.extensions))
	for i, e := range h.extensions {
		ids[i] = strconv.Itoa(int(e))
	}
	sum := md5.Sum(fmt.Appendf(nil, "%d,%d,%s", h.legacy, h.cipher, strings.Join(ids, "-"))) //nolint:gosec // that's how it's defined
	return hex.EncodeToString(sum[:])
}
