//go:build deps

// Package deps pins the dependencies that phases 1 and 2 are expected to need, so
// that go.mod and go.sum change rarely while many lanes work at once. The build tag
// keeps it out of every build; `go mod tidy` still sees it, because tidy considers
// all build tags. Remove an entry once real code imports it.
package deps

import (
	_ "connectrpc.com/connect"
	_ "github.com/google/go-cmp/cmp"
	_ "github.com/google/nftables"
	_ "github.com/gopacket/gopacket/layers"
	_ "github.com/gosnmp/gosnmp"
	_ "github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/mdlayher/arp"
	_ "github.com/mdlayher/ndp"
	_ "github.com/mdlayher/packet"
	_ "github.com/miekg/dns"
	_ "github.com/nats-io/jwt/v2"
	_ "github.com/nats-io/nats-server/v2/server"
	_ "github.com/nats-io/nats.go/jetstream"
	_ "github.com/nats-io/nkeys"
	_ "github.com/oklog/ulid/v2"
	_ "github.com/opensearch-project/opensearch-go/v4/opensearchapi"
	_ "github.com/pressly/goose/v3"
	_ "github.com/vishvananda/netlink"
	_ "golang.org/x/net/ipv4"
	_ "golang.org/x/sync/errgroup"
	_ "golang.org/x/sys/unix"
	_ "google.golang.org/protobuf/proto"
)
