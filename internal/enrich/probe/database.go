package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"regexp"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// These questions only read, and none of them comes with a user or a password.

var (
	redisAnswer = regexp.MustCompile(`\A(\$\d+\r\n# Server|-(NOAUTH|NOPERM|DENIED|ERR|MISCONF|LOADING) )`)
	// redisError are the errors that nobody else words like this: it wants a login, or it has too many clients.
	redisError  = regexp.MustCompile(`\A-ERR (operation not permitted|max number of clients reached)`)
	redisLines  = regexp.MustCompile(`(?m)^(redis_version|valkey_version|server_name|redis_mode|os|arch_bits):[^\r\n]*`)
	redisNumber = regexp.MustCompile(`(?m)^(redis|valkey)_version:([0-9][0-9.]*)`)
)

func askRedis(ctx context.Context, s *session) *enrichv1.Service {
	heard := s.exchange(ctx, []byte("INFO server\r\n"))
	if !redisAnswer.Match(heard) {
		return nil
	}
	if bytes.HasPrefix(heard, []byte("-ERR")) && !redisError.Match(heard) && !slices.Contains(redisPorts, s.to.Port()) {
		return nil // others say that too when they don't know a command
	}
	out := &enrichv1.Service{Protocol: "redis", Product: "Redis", Access: enrichv1.Access_ACCESS_LOGIN}
	if heard[0] == '-' {
		out.Data = strings.TrimSpace(printable(heard))
		if bytes.HasPrefix(heard, []byte("-ERR")) {
			out.Access = enrichv1.Access_ACCESS_UNSPECIFIED
		}
		return out
	}
	out.Access = enrichv1.Access_ACCESS_OPEN
	// The other lines have counters and clocks in them.
	out.Data = "# Server\n" + strings.Join(redisLines.FindAllString(string(heard), -1), "\n")
	for _, m := range redisNumber.FindAllStringSubmatch(string(heard), -1) {
		if out.Version = m[2]; m[1] == "valkey" {
			out.Product = "Valkey"
			break // it also has a redis_version, for clients that look for that
		}
	}
	vendor := map[string]string{"Redis": "redis", "Valkey": "lfprojects"}[out.GetProduct()]
	out.Cpes = []string{cpe("a", vendor, strings.ToLower(out.GetProduct()), out.GetVersion())}
	out.Os = osIn(out.GetData())
	return out
}

func askMemcached(ctx context.Context, s *session) *enrichv1.Service {
	heard := s.exchange(ctx, []byte("version\r\n"))
	version, ok := strings.CutPrefix(strings.TrimSpace(printable(heard)), "VERSION ")
	if !ok {
		return nil
	}
	return &enrichv1.Service{
		Protocol: "memcached", Product: "Memcached", Version: version, Data: "VERSION " + version,
		Cpes: []string{cpe("a", "memcached", "memcached", version)}, Access: enrichv1.Access_ACCESS_OPEN,
	}
}

// askPostgres asks whether the server speaks TLS. Anything more would need the name of a user. It answers with a
// single letter, and waits. Other services begin a sentence with the same one, such as "Syntax error".
func askPostgres(ctx context.Context, s *session) *enrichv1.Service {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	give(conn, answerWait)
	if _, err := conn.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		return nil
	}
	said, open := listen(conn, answerWait, maxGreeting)
	answer := string(said)
	if answer != "S" && answer != "N" || !open { // after either, it waits for the client to go on
		return nil
	}
	// A pooler in front of it answers the same, such as PgBouncer. So the software is only named on PostgreSQL's own ports.
	out := &enrichv1.Service{Protocol: "postgresql"}
	if slices.Contains([]uint16{5432, 5433}, s.to.Port()) {
		out.Product, out.Cpes = "PostgreSQL", []string{cpe("a", "postgresql", "postgresql", "")}
	}
	if answer == "N" {
		out.Data = "PostgreSQL\nSSL: no"
		return out
	}
	out.Data = "PostgreSQL\nSSL: yes"
	if out.Ssl = startTLS(ctx, s, conn); out.GetSsl() == nil {
		return nil // it isn't ready for TLS, so it meant something else
	}
	return out
}

// startTLS starts TLS on a connection where the server is ready for it, and returns what that
// says.
func startTLS(ctx context.Context, s *session, conn net.Conn) *enrichv1.Ssl {
	ssl, secure := goOnWithTLS(ctx, s, conn)
	if secure != nil {
		_ = secure.Close()
	}
	return ssl
}

// goOnWithTLS is startTLS, with the connection for what comes next. That's nil if TLS didn't come about.
func goOnWithTLS(ctx context.Context, s *session, conn net.Conn) (*enrichv1.Ssl, *secured) {
	secure := handshake(ctx, conn, s.to.Addr().String(), tls.VersionTLS10, tls.VersionTLS13)
	if secure.hello == nil {
		return nil, nil
	}
	ssl := &enrichv1.Ssl{Ja3S: proto.String(secure.hello.ja3s()), Versions: []string{versionName(secure.hello.version)}, OnlyAgreed: true}
	if secure.err != nil {
		return ssl, nil
	}
	state := secure.ConnectionState()
	describeTLS(ssl, &state)
	return ssl, secure
}

// ---------------------------------------------------------------- MongoDB

// bsonDoc puts a document together from its elements.
func bsonDoc(elements ...[]byte) []byte {
	body := append(bytes.Join(elements, nil), 0)
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(body)+4)), body...) //nolint:gosec // it's short
}

func bsonInt(name string, v uint32) []byte {
	return binary.LittleEndian.AppendUint32(append([]byte("\x10"+name), 0), v)
}

func bsonString(name, v string) []byte {
	b := binary.LittleEndian.AppendUint32(append([]byte("\x02"+name), 0), uint32(len(v)+1)) //nolint:gosec // it's short
	return append(append(b, v...), 0)
}

func bsonInside(name string, doc []byte) []byte {
	return append(append([]byte("\x03"+name), 0), doc...)
}

// bsonFields reads the numbers and strings at the top of a document.
func bsonFields(b []byte) map[string]any {
	if len(b) < 5 {
		return nil
	}
	size := binary.LittleEndian.Uint32(b)
	if size < 5 || uint64(size) > uint64(len(b)) {
		return nil
	}
	b = b[4:size]
	fields := map[string]any{}
	for len(b) > 1 && b[0] != 0 {
		kind := b[0]
		name, rest, ok := bytes.Cut(b[1:], []byte{0})
		if !ok {
			return nil
		}
		b = rest
		n := 0 // how long the value is
		switch kind {
		case 0x01, 0x09, 0x11, 0x12: // double, date, timestamp, int64
			n = 8
		case 0x10: // int32
			n = 4
		case 0x08: // bool
			n = 1
		case 0x07: // object ID
			n = 12
		case 0x0a: // null
		case 0x02, 0x03, 0x04, 0x05: // string, document, array, binary
			if len(b) < 4 {
				return nil
			}
			l := binary.LittleEndian.Uint32(b)
			if l > maxGreeting {
				return nil
			}
			n = int(l)
			if kind == 0x02 {
				n += 4
			}
			if kind == 0x05 {
				n += 5
			}
			if n < 4 {
				return nil
			}
		default:
			return fields // there's no telling where the next one starts
		}
		if len(b) < n {
			return nil
		}
		switch kind {
		case 0x01:
			fields[string(name)] = math.Float64frombits(binary.LittleEndian.Uint64(b))
		case 0x10:
			fields[string(name)] = float64(int32(binary.LittleEndian.Uint32(b))) //nolint:gosec // that's what it is
		case 0x02:
			fields[string(name)] = strings.TrimRight(string(b[4:n]), "\x00")
		}
		b = b[n:]
	}
	return fields
}

// mongoCommand returns a message with a command for the admin database.
func mongoCommand(elements ...[]byte) []byte {
	doc := bsonDoc(append(elements, bsonString("$db", "admin"))...)
	b := binary.LittleEndian.AppendUint32(nil, uint32(16+4+1+len(doc))) //nolint:gosec // it's short
	b = append(b, 1, 0, 0, 0, 0, 0, 0, 0)                               // the request's ID, and what it answers
	b = binary.LittleEndian.AppendUint32(b, 2013)                       // OP_MSG
	b = append(b, 0, 0, 0, 0, 0)                                        // flags, and the kind of section
	return append(b, doc...)
}

// mongoAnswer returns the document in an answer.
func mongoAnswer(b []byte) map[string]any {
	if len(b) < 21 || binary.LittleEndian.Uint32(b[12:]) != 2013 || b[20] != 0 {
		return nil
	}
	return bsonFields(b[21:])
}

func askMongo(ctx context.Context, s *session) *enrichv1.Service {
	hello := mongoAnswer(s.exchange(ctx, mongoCommand(bsonInt("hello", 1))))
	if _, ok := hello["ok"]; !ok {
		return nil
	}
	out := &enrichv1.Service{Protocol: "mongodb", Product: "MongoDB", Data: "MongoDB"}
	if wire, ok := hello["maxWireVersion"].(float64); ok {
		out.Data += fmt.Sprintf("\nmaxWireVersion: %.0f", wire)
	}
	build := mongoAnswer(s.exchange(ctx, mongoCommand(bsonInt("buildInfo", 1))))
	if version, ok := build["version"].(string); ok {
		out.Version = version
		out.Data += "\nversion: " + version
	}
	// Whether it would name its databases. This asks for one that can't exist, so that it
	// doesn't.
	list := mongoAnswer(s.exchange(ctx, mongoCommand(bsonInt("listDatabases", 1), bsonInside("filter", bsonDoc(bsonString("name", ""))))))
	switch {
	case list["ok"] == 1.0:
		out.Access = enrichv1.Access_ACCESS_OPEN
		out.Data += "\nauthentication: not required"
	case list["code"] == 13.0: // Unauthorized
		out.Access = enrichv1.Access_ACCESS_LOGIN
		out.Data += "\nauthentication: required"
	}
	out.Cpes = []string{cpe("a", "mongodb", "mongodb", out.GetVersion())}
	return out
}

// ---------------------------------------------------------------- SQL Server

// askMSSQL sends the message that comes before a login, which the server answers with its
// version.
func askMSSQL(ctx context.Context, s *session) *enrichv1.Service {
	heard := s.exchange(ctx, []byte{
		0x12, 1, 0, 26, 0, 0, 1, 0, // PRELOGIN, 26 bytes
		0, 0, 11, 0, 6, // VERSION: 6 bytes at 11
		1, 0, 17, 0, 1, // ENCRYPTION: 1 byte at 17
		0xff,
		0, 0, 0, 0, 0, 0,
		2, // not supported
	})
	v := mssqlVersion(heard)
	if v == "" {
		return nil
	}
	return &enrichv1.Service{
		Protocol: "mssql", Product: "Microsoft SQL Server", Version: v, Data: "Microsoft SQL Server\nversion: " + v,
		Cpes: []string{cpe("a", "microsoft", "sql_server", v)},
	}
}

func mssqlVersion(b []byte) string {
	if len(b) < 14 || b[0] != 4 || b[8] != 0 { // the first option is always the version
		return ""
	}
	at := 8 + int(binary.BigEndian.Uint16(b[9:]))
	if size := binary.BigEndian.Uint16(b[11:]); size != 6 || at+4 > len(b) {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", b[at], b[at+1], binary.BigEndian.Uint16(b[at+2:]))
}
