// Command lab plays the hosts of a small network, for the end-to-end tests.
//
// Each of its containers is one host. They're connected by a Docker network, which only stands
// in for the cable: on it, every host makes a VLAN interface of its own, with a MAC address and
// an IP address that Docker knows nothing about.
//
//	lab host --mac 00:00:5e:00:53:01 --ip 192.0.2.10/24 [--dhcp-server | --dhcp-client]
//	         [--name NAME] [--mdns TYPE:PORT:LABEL] [--ssdp TYPE:PORT:SERVER]
//	         [--web TITLE] [--guard-status DIRECTORY [--guard-lets NETWORK]] [--more N] [--off] [--switches]
//	         [--router-agent [--annex ADDRESS]] [--route NETWORK,ROUTER]
//	lab uplink --interface mgmt0
//
// With --more, it plays N more hosts, with the next MAC and IP addresses. With --off, it starts
// off the network.
//
// With --router-agent, the host answers over SNMP as a router. router.go says what it's like, and
// what's behind it. POST /snmp?answer=no has the agent stop, and yes has it go on. POST
// /arp?ip=198.51.100.77&mac=00:00:5e:00:53:77 has the router know somebody there. With --route, a
// host reaches a network through a router.
//
// With --switches, it plays two
// switches, whose addresses are those of the host and of the next one. switch.go says which
// hosts are on which ports. POST /move?host=speaker&to=core-1/1/0/9 plugs one into another port.
//
// lab uplink isn't on that network at all. It's for cutting an eye off from the central
// services, whose network the interface is on, and it takes the orders /down and /up for that.
//
// The tests tell a host what to do over HTTP, on another network: POST /down and /up take it
// off the cable and back, POST /address?add=192.0.2.11/24 gives it another address, and POST
// /dhcp has it ask for one like a host that has just started. POST /open?port=6379&as=redis has it listen
// on one more port; serve.go says what can be there. GET /contacts?from=192.0.2.3 returns
// how many TCP and UDP packets it has had from an address.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	if err := run(ctx, os.Args[1:]); err != nil {
		slog.Error("lab failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: lab host|uplink|healthcheck [flags]")
	}
	switch args[0] {
	case "host":
		h, err := parseHost(args[1:])
		if err != nil {
			return err
		}
		return h.run(ctx)
	case "uplink":
		h := &host{}
		flags := flag.NewFlagSet("lab uplink", flag.ContinueOnError)
		flags.StringVar(&h.iface, "interface", "mgmt0", "the interface to turn off and on")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		return h.serveControl(ctx)
	case "supervisor":
		return runSupervisor(ctx, args[1:])
	case "healthcheck":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1"+controlPort+"/healthz", nil)
		if err != nil {
			return err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("the host isn't ready: %s", resp.Status)
		}
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// controlPort is where the tests reach a host.
const controlPort = ":8099"

// host is one of the network's hosts.
type host struct {
	cable, iface string
	vlan         int
	mac          net.HardwareAddr
	ip           netip.Prefix // invalid until DHCP has given it one
	name         string
	mdns, ssdp   service
	web          string // the title of its web page
	contacts     contacts
	guard        string       // where to write a status like hostguard's
	lets         netip.Prefix // the only network that this guard lets a worker into, if it's set
	server       bool         // answers DHCP requests
	client       bool         // asks for its address
	more         int          // how many other hosts it plays as well
	off          bool         // starts off the network
	router       *router
	routeTo      netip.Prefix // a network that it reaches through routeVia
	routeVia     netip.Addr
	switches     *network
	single       *singleAgent
}

// service is what a host announces.
type service struct {
	kind  string // such as _ipp._tcp, or urn:schemas-upnp-org:device:MediaRenderer:1
	port  uint16
	label string
}

func parseService(s string) (service, error) {
	if s == "" {
		return service{}, nil
	}
	// The type can have colons in it, and the label can't.
	rest, label, ok := cutLast(s, ":")
	kind, port, ok2 := cutLast(rest, ":")
	var n uint16
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil || !ok || !ok2 || kind == "" || n == 0 {
		return service{}, fmt.Errorf("%q isn't TYPE:PORT:LABEL", s)
	}
	return service{kind, n, label}, nil
}

func cutLast(s, sep string) (before, after string, ok bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

func parseHost(args []string) (*host, error) {
	h := &host{}
	var mac, ip, mdns, ssdp string
	flags := flag.NewFlagSet("lab host", flag.ContinueOnError)
	flags.StringVar(&h.cable, "cable", "cable0", "the interface that the VLAN is on")
	flags.IntVar(&h.vlan, "vlan", 30, "the VLAN's number; the interface is called vlan<number>")
	flags.StringVar(&mac, "mac", "", "the host's MAC address")
	flags.StringVar(&ip, "ip", "", "its address, with the prefix length")
	flags.StringVar(&h.name, "name", "", "its name")
	flags.StringVar(&mdns, "mdns", "", "a service to announce with mDNS")
	flags.StringVar(&ssdp, "ssdp", "", "a device to announce with SSDP")
	flags.BoolVar(&h.server, "dhcp-server", false, "answer DHCP requests, with the address 50 of the network")
	flags.BoolVar(&h.client, "dhcp-client", false, "get the address from a DHCP server")
	flags.StringVar(&h.web, "web", "", "serve a web page with this title")
	flags.StringVar(&h.guard, "guard-status", "", "a directory to write a good guard status to, for an eye")
	flags.IntVar(&h.more, "more", 0, "how many more hosts to play, with the next addresses")
	flags.BoolVar(&h.off, "off", false, "start off the network")
	lets := flags.String("guard-lets", "", "the only network that the guard lets a worker into")
	isRouter := flags.Bool("router-agent", false, "answer over SNMP as a router")
	annex := flags.String("annex", "", "the router's address in the network behind it")
	route := flags.String("route", "", "a network and the router that leads there, such as 198.51.100.0/24,192.0.2.1")
	switches := flags.Bool("switches", false, "play two switches")
	singleKind := flags.String("single-agent", "", "answer over SNMP as a single device (printer, ups, storage, or newcomer)")
	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	h.iface = fmt.Sprintf("vlan%d", h.vlan)
	var err error
	if h.mac, err = net.ParseMAC(mac); err != nil {
		return nil, err
	}
	if !h.client {
		if h.ip, err = netip.ParsePrefix(ip); err != nil {
			return nil, err
		}
	}
	if last := int(h.mac[len(h.mac)-1]) + h.more; h.more < 0 || last > 0xff || h.more > 0 && !h.ip.Addr().Is4() {
		return nil, fmt.Errorf("there's no room for %d more hosts after %s", h.more, h.mac)
	}
	if *lets != "" {
		if h.lets, err = netip.ParsePrefix(*lets); err != nil {
			return nil, err
		}
	}
	if *switches {
		if h.more != 1 {
			return nil, errors.New("the switches are two hosts, so it takes --more 1")
		}
		h.switches = newNetwork(h)
	}
	if *singleKind != "" {
		if h.single, err = newSingleAgent(*singleKind); err != nil {
			return nil, err
		}
	}
	if *isRouter {
		behind := netip.Prefix{}
		if *annex != "" {
			if behind, err = netip.ParsePrefix(*annex); err != nil {
				return nil, err
			}
		}
		h.router = newRouter(h, behind)
	}
	if *route != "" {
		to, via, _ := strings.Cut(*route, ",")
		if h.routeTo, err = netip.ParsePrefix(to); err != nil {
			return nil, err
		}
		if h.routeVia, err = netip.ParseAddr(via); err != nil {
			return nil, err
		}
	}
	if h.mdns, err = parseService(mdns); err != nil {
		return nil, err
	}
	if h.ssdp, err = parseService(ssdp); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *host) run(ctx context.Context) error {
	if err := h.plugIn(); err != nil {
		return fmt.Errorf("setting up %s: %w", h.iface, err)
	}
	if h.client {
		if err := h.getAddress(ctx); err != nil {
			return fmt.Errorf("getting an address: %w", err)
		}
	}
	if h.routeTo.IsValid() {
		if err := h.addRoute(h.routeTo, h.routeVia); err != nil {
			return fmt.Errorf("adding a route: %w", err)
		}
	}
	slog.Info("on the network", "interface", h.iface, "mac", h.mac.String(), "ip", h.ip.String(), "name", h.name)

	failed := make(chan error, 10)
	start := func(what string, f func(context.Context) error) {
		go func() {
			if err := f(ctx); err != nil && ctx.Err() == nil {
				failed <- fmt.Errorf("%s: %w", what, err)
			}
		}()
	}
	if h.server {
		start("DHCP", h.serveDHCP)
	}
	if h.mdns.kind != "" {
		start("mDNS", h.serveMDNS)
	}
	if h.ssdp.kind != "" {
		start("SSDP", h.serveSSDP)
	}
	if h.web != "" {
		start("the web page", h.serveWeb)
	}
	start("counting TCP", h.contacts.listen("tcp"))
	start("counting UDP", h.contacts.listen("udp"))
	if h.guard != "" {
		start("the guard's status", h.keepGuardStatus)
	}
	if h.router != nil {
		start("the router's SNMP agent", h.router.run)
	}
	if h.switches != nil {
		start("the switches", func(ctx context.Context) error { return h.switches.run(ctx, h) })
	}
	if h.single != nil {
		start("the single-device SNMP agent", func(ctx context.Context) error { return h.single.run(ctx, h.ip.Addr()) })
	}
	start("control", h.serveControl)
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

// keepGuardStatus says that the host's guard is in place, the way hostguard does.
func (h *host) keepGuardStatus(ctx context.Context) error {
	for {
		now, err := status.Now()
		if err != nil {
			return err
		}
		s := status.Status{State: status.OK, RuleSet: "none, this is a test", VLANs: []string{h.iface}, Host: "lab", Checked: now}
		if h.lets.IsValid() {
			s.Reach = &status.Reach{Only: true, Open: []status.Network{{Network: h.lets, Interface: h.iface}}}
		}
		if err := status.Write(h.guard, s); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(status.Interval):
		}
	}
}

func (h *host) serveControl(ctx context.Context) error {
	mux := http.NewServeMux()
	do := func(what string, f func(*http.Request) error) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			if err := f(r); err != nil {
				slog.Error(what, "error", err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			slog.Info(what, "query", r.URL.RawQuery)
			w.WriteHeader(http.StatusNoContent)
		}
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /link", func(w http.ResponseWriter, _ *http.Request) {
		macs, err := h.link()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(macs)
	})
	mux.HandleFunc("POST /move", do("plugged a host into another port", func(r *http.Request) error {
		if h.switches == nil {
			return errors.New("this host isn't a switch")
		}
		return h.switches.move(r.URL.Query().Get("host"), r.URL.Query().Get("to"))
	}))
	mux.HandleFunc("POST /snmp", do("turned SNMP on or off", func(r *http.Request) error {
		on := r.URL.Query().Get("answer")
		switch {
		case h.router == nil:
			return errNoRouter
		case on != "yes" && on != "no":
			return fmt.Errorf("answer is yes or no, and not %q", on)
		}
		return h.router.answer(on == "yes")
	}))
	mux.HandleFunc("POST /arp", do("met somebody", func(r *http.Request) error {
		if h.router == nil {
			return errNoRouter
		}
		return h.router.meet(r.URL.Query().Get("ip"), r.URL.Query().Get("mac"))
	}))
	mux.HandleFunc("POST /down", do("off the network", func(*http.Request) error { return h.setUp(false) }))
	mux.HandleFunc("POST /up", do("back on the network", func(*http.Request) error { return h.setUp(true) }))
	mux.HandleFunc("POST /address", do("another address", func(r *http.Request) error {
		p, err := netip.ParsePrefix(r.URL.Query().Get("add"))
		if err != nil {
			return err
		}
		return h.addAddress(p)
	}))
	mux.HandleFunc("POST /readdress", do("moved to another address", func(r *http.Request) error {
		oldP, err := netip.ParsePrefix(r.URL.Query().Get("old"))
		if err != nil {
			return err
		}
		newP, err := netip.ParsePrefix(r.URL.Query().Get("new"))
		if err != nil {
			return err
		}
		if h.single != nil {
			h.single.close()
		}
		if err := h.removeAddress(oldP); err != nil {
			return err
		}
		if err := h.addAddress(newP); err != nil {
			return err
		}
		h.ip = newP
		if h.single != nil {
			return h.single.listen(newP.Addr())
		}
		return nil
	}))
	mux.HandleFunc("POST /single", do("changed single-device SNMP state", func(r *http.Request) error {
		if h.single == nil {
			return errors.New("this host has no single-device SNMP agent")
		}
		return h.single.setMode(r.URL.Query().Get("mode"))
	}))
	mux.HandleFunc("GET /snmp-hits", func(w http.ResponseWriter, _ *http.Request) {
		if h.single == nil {
			http.Error(w, "this host has no single-device SNMP agent", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, h.single.hits.Load())
	})
	mux.HandleFunc("POST /dhcp", do("asked for an address", func(r *http.Request) error { return h.getAddress(r.Context()) }))
	mux.HandleFunc("POST /open", do("opened a port", func(r *http.Request) error {
		return h.open(ctx, r.URL.Query().Get("port"), r.URL.Query().Get("as")) // for longer than the request
	}))
	mux.HandleFunc("GET /contacts", func(w http.ResponseWriter, r *http.Request) {
		from, err := netip.ParseAddr(r.URL.Query().Get("from"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, h.contacts.count(from))
	})
	srv := &http.Server{Addr: controlPort, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	return srv.ListenAndServe()
}
