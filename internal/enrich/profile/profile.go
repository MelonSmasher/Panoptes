// Package profile has the profiles that enrichment jobs are made with.
package profile

import (
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// high are the ports above 1024 that services on private networks are usually on. The list is
// our own: it goes by what the software listens on when nobody changes it.
var high = []uint16{
	1080,       // SOCKS
	1194,       // OpenVPN
	1400,       // Sonos
	1433, 1521, // SQL Server, Oracle
	1723,       // PPTP
	1880,       // Node-RED
	1883, 8883, // MQTT
	1935,       // RTMP
	2049,       // NFS
	2082, 2083, // cPanel
	2181,                   // ZooKeeper
	2222,                   // SSH, moved
	2375, 2376, 2377, 4243, // Docker
	2379, 2380, // etcd
	2483, 2484, // Oracle
	3000, 3001, // Grafana, Gitea, Uptime Kuma and many development servers
	3128,       // Squid
	3260,       // iSCSI
	3268, 3269, // Active Directory's global catalog
	3306, 33060, // MySQL
	3310,       // ClamAV
	3389,       // RDP
	3478,       // STUN
	3493,       // UPS monitoring
	3689,       // DAAP
	4000,       // development servers
	4040,       // Subsonic, Spark
	4369,       // Erlang's port mapper
	4443, 4444, // HTTPS, moved
	4533,             // Navidrome
	4646, 8500, 8200, // Nomad, Consul, Vault
	4786,       // Cisco Smart Install
	4840,       // OPC UA
	4848,       // GlassFish
	4899,       // Radmin
	5000, 5001, // Synology DSM, container registries, Flask
	5038,       // Asterisk
	5044,       // Logstash
	5060, 5061, // SIP
	5080, 5081, // HTTP, moved
	5222, 5269, 5280, // XMPP
	5353,       // mDNS over TCP
	5357, 5358, // Windows' web services for devices
	5432, 5433, 6432, // PostgreSQL and PgBouncer
	5555,                     // ADB
	5601,                     // Kibana
	5671, 5672, 15672, 25672, // RabbitMQ
	5683,                               // CoAP
	5800, 5801, 5900, 5901, 5902, 5903, // VNC
	5938,             // TeamViewer
	5984, 5985, 5986, // CouchDB, WinRM
	6000, 6001, // X11
	6052,              // ESPHome
	6379, 6380, 26379, // Redis
	6443,       // Kubernetes
	6514,       // syslog over TLS
	6600,       // MPD
	6667, 6697, // IRC
	6767, 6789, 7878, 8686, 8787, 8989, 9117, 9696, // media managers
	6881,             // BitTorrent
	7000, 7001, 7002, // AirPlay, WebLogic
	7070, 7071, // RealServer, HTTP
	7443, 7547, // HTTPS, TR-069
	7474, 7687, // Neo4j
	7680,                                                             // Windows Update
	7777,                                                             // game servers
	8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010, // HTTP, Proxmox, Chromecast
	8020, 8042, 8060, 8069, // Hadoop, Roku, Odoo
	8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099, 8100, // HTTP, InfluxDB, Jellyfin
	8112, 8118, 8123, // Deluge, Privoxy, Home Assistant
	8139, 8140, // Puppet
	8161,       // ActiveMQ
	8181, 8182, // HTTP
	8222,             // NATS's monitoring
	8291, 8728, 8729, // MikroTik
	8333, 8334, // Bitcoin
	8384,                   // Syncthing
	8443, 8444, 8445, 8448, // HTTPS, UniFi, Matrix
	8530, 8531, // WSUS
	8554, 10554, // RTSP
	8581,                                     // Homebridge
	8600,                                     // Consul's DNS
	8649,                                     // Ganglia
	8765,                                     // motionEye
	8800, 8834, 8843, 8880, 8888, 8889, 8899, // HTTP, Nessus, UniFi
	8971,                               // Frigate
	8983,                               // Solr
	9000, 9001, 9002, 9003, 9005, 9009, // Portainer, MinIO, SonarQube, PHP-FPM
	9042,       // Cassandra
	9080, 9081, // HTTP
	9090, 9091, 9092, 9093, 9094, 9095, 9096, // Prometheus, Cockpit, Transmission, Kafka
	9100, 9101, 9102, 9103, // raw printing, which is only listened to, and exporters
	9115, 9116, // Prometheus exporters
	9160,       // Cassandra
	9200, 9300, // Elasticsearch and OpenSearch
	9418,       // Git
	9443, 9444, // HTTPS, Portainer
	9600,               // Logstash
	9999, 10000, 10001, // Webmin and others
	10050, 10051, // Zabbix
	10080, 10243, 10250, 10255, 10256, 10257, 10259, // Kubernetes
	10443, // HTTPS, moved
	11211, // memcached
	11434, // Ollama
	12345, 12443,
	13579, 16010, 16992, 16993, // Intel AMT
	17500, 18080, 18081, 18083, 19999, // Dropbox, HTTP, EMQX, Netdata
	20000, 20443, // DNP3, HTTPS
	21025, 22000, // Syncthing
	25565,                             // Minecraft
	27015, 27017, 27018, 27019, 28017, // Steam, MongoDB
	30000,        // Kubernetes node ports start here
	32400, 32469, // Plex
	34567, 37777, // video recorders
	44818, 47808, // EtherNet/IP, BACnet
	47989, 47990, // Sunshine
	49152, 49153, 49154, 49155, 49156, 49157, // UPnP descriptions, Windows RPC
	50000, 50070, 51413, 51820, 55443, 60000, 61208, 62078, 64738, // Jenkins agents, Transmission, WireGuard, Glances, iPhones, Mumble
}

// first are the ports that most devices have open which have any open at all: computers, servers, phones, printers,
// cameras, players, and what's on a home network. They're about 100, so that they're tried in a few seconds.
var first = []uint16{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 515, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995,
	1080, 1433, 1521, 1723, 1883, 1935, 2049, 2222, 2375, 3000, 3001, 3128, 3260, 3306, 3389, 3689, 4443, 5000, 5001, 5060, 5222, 5353, 5357,
	5432, 5555, 5601, 5672, 5900, 5901, 5984, 5985, 6052, 6379, 6443, 6881, 7000, 7001, 7070, 7443, 7680, 8000, 8001, 8006, 8008, 8009, 8060, 8080,
	8081, 8086, 8088, 8090, 8096, 8123, 8181, 8291, 8443, 8554, 8728, 8883, 8888, 9000, 9001, 9090, 9091, 9100, 9200, 9443, 9999, 10000, 11434, 27017, 32400, 49152, 62078,
}

// First returns the TCP ports that are tried before all others when somebody waits for the result.
func First() []uint16 { return slices.Clone(first) }

// Default is the profile that every device gets, unless someone chose another one for it: all
// the well-known TCP ports, the ones above them that are worth a try, and one question for
// each of the UDP services. The ports of machines and medical devices are among them. The worker only listens there, and
// has to know of them before it asks a device any further question.
func Default() *enrichv1.Profile {
	ports := &contract.PortSet{}
	for p := range uint16(1024) {
		ports.Add(p + 1)
	}
	for _, p := range slices.Concat(high, dial.Machines()) {
		ports.Add(p)
	}
	return &enrichv1.Profile{
		Name:      "default",
		TcpPorts:  ports.Ranges(),
		UdpProbes: contract.UDPProbes(),
		Identify:  true,
		// Slow enough for a small device: the whole scan takes most of a minute.
		Rate: 50, Concurrency: 20,
		ConnectTimeout: durationpb.New(2 * time.Second),
		TimeLimit:      durationpb.New(30 * time.Minute),
	}
}

// BlockCount is how many fixed contiguous TCP port blocks partition 1..65535 (one seventh per day).
const BlockCount = 7

// BlockBounds returns the inclusive TCP port bounds [first, last] of block n (0 <= n < BlockCount).
func BlockBounds(n int) (first, last uint16) {
	if n < 0 {
		n = 0
	}
	if n >= BlockCount {
		n = BlockCount - 1
	}
	first = uint16(n*65535/BlockCount) + 1 //nolint:gosec // 1..65535
	last = uint16((n + 1) * 65535 / BlockCount)
	return first, last
}

// DefaultWithReadOnly is Default plus all listen-only controller, medical, serial-adapter, and
// raw-printer ports. Where whole blocks are on, phase 1 tries all of them (listen-only) so
// controllers and medical devices are recognized before any block runs in their range.
func DefaultWithReadOnly() *enrichv1.Profile {
	p := Default()
	ports, _ := contract.PortsIn(p.GetTcpPorts())
	for _, port := range dial.AllReadOnly() {
		ports.Add(port)
	}
	p.TcpPorts = ports.Ranges()
	return p
}

// usualTCP is the cached set of TCP ports in Default().
var usualTCP = func() *contract.PortSet {
	ports, _ := contract.PortsIn(Default().GetTcpPorts())
	return ports
}()

// IsUsualTCP reports whether port is in the default scan's TCP port list.
func IsUsualTCP(port uint16) bool { return usualTCP.Has(port) }

// Block builds a whole-block spec for block number n (0..6), starting at start (0 means block start).
// quarter selects quarter pace (12/s, concurrency 5) after a suspected harm stop; otherwise full pace (50/s, 20).
func Block(n int, start uint16, quarter, listenOnly, only, eyeSaw bool) *enrichv1.Block {
	first, last := BlockBounds(n)
	if start < first || start > last {
		start = first
	}
	rate, conc := uint32(50), uint32(20)
	if quarter {
		rate, conc = 12, 5
	}
	b := &enrichv1.Block{
		Number:      uint32(n), //nolint:gosec // 0..6
		StartPort:   uint32(start),
		EndPort:     uint32(last),
		Rate:        rate,
		Concurrency: conc,
		ListenOnly:  listenOnly,
		Only:        only,
		EyeSaw:      eyeSaw,
	}
	AllowBlock(b, 2*time.Second)
	return b
}

// AllowBlock gives a block enough time for its remaining ports (including behind a router or at quarter pace),
// capped at contract.MaxTimeLimit.
func AllowBlock(b *enrichv1.Block, connectTimeout time.Duration) {
	if b == nil || b.GetEndPort() < b.GetStartPort() {
		return
	}
	if connectTimeout <= 0 {
		connectTimeout = 2 * time.Second
	}
	n := time.Duration(b.GetEndPort() - b.GetStartPort() + 1)
	r := max(1, min(int(b.GetRate()), throughRouters))
	c := max(1, int(b.GetConcurrency()))
	need := n*time.Second/time.Duration(r) + n*connectTimeout/time.Duration(c)
	// Add headroom for sign-of-life checks and identifying open ports.
	need = need*5/4 + 10*time.Minute
	b.TimeLimit = durationpb.New(min(max(30*time.Minute, need), contract.MaxTimeLimit))
}

// Full is for whoever asks for it: every TCP port there is.
func Full() *enrichv1.Profile {
	p := Default()
	p.Name = "full"
	p.TcpPorts = []*enrichv1.PortRange{{First: 1, Last: 65535}}
	p.Rate, p.Concurrency = 200, 100
	p.TimeLimit = durationpb.New(2 * time.Hour)
	return p
}

// throughRouters is the pace that a job gets at least if its device is behind a router: half of what all of them share.
const throughRouters = 15

// Allow gives a job with this profile enough time for all of a device's addresses, which share its
// rate and its connections. What takes the longest is an address where nothing answers, and one behind a router.
func Allow(p *enrichv1.Profile, targets int) {
	ports, err := contract.PortsIn(p.GetTcpPorts())
	if err != nil {
		return // CheckJob will say so
	}
	n := time.Duration(len(ports.List()))
	each := n*time.Second/time.Duration(max(1, min(p.GetRate(), throughRouters))) + n*p.GetConnectTimeout().AsDuration()/time.Duration(max(1, p.GetConcurrency()))
	// Some more, for finding out what's behind the ports that are open.
	need := time.Duration(targets) * each * 5 / 4
	p.TimeLimit = durationpb.New(min(max(p.GetTimeLimit().AsDuration(), need), contract.MaxTimeLimit))
}
