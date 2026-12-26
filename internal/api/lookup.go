package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	reverse "github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

const (
	// lookupSchema goes up when a program that reads the answers would misread a new one. New
	// fields don't count.
	lookupSchema = 1

	maxLookups       = 1000 // addresses in one request
	maxLookupRequest = 256 << 10
	maxLookupAnswer  = 16 << 20
	// maxListed is how many names, MAC addresses and vendors of a device an answer has. A
	// device can make up any number of names.
	maxListed = 20
	// maxOpenPorts is how many open ports of an address an answer has. Some hosts accept a
	// connection on every port.
	maxOpenPorts = 1000

	allSpaces = "all"
)

// answer is what the lookup API says about one address.
type answer struct {
	IP      string   `json:"ip" doc:"The address"`
	Results []result `json:"results" doc:"Who has it, one for each address space. Empty if nobody does"`
	// Waiting says where somebody answers at the address, and nobody can tell yet who it is. If
	// there's a result for the same address space, that's who had it before. It isn't there if
	// nobody waits, so an answer looks like it always did.
	Waiting []waitingLookup `json:"waiting,omitempty" doc:"Where somebody answers at it, and nobody can tell yet who that is"`
}

// waitingLookup is an address behind a router that can't be read.
type waitingLookup struct {
	Space        indexer.Ref `json:"aspace" doc:"The address space"`
	Since        time.Time   `json:"since" doc:"Since when somebody answers there, in UTC"`
	LastAnswered time.Time   `json:"last_answered" doc:"When they last did, in UTC"`
	// Until is when it becomes a device without a MAC address, if the router hasn't said who it is.
	Until time.Time `json:"until" doc:"When it becomes a device without a MAC address, in UTC"`
	// Routers are those that would know, by their IDs as devices. One that's in an address space that
	// the key isn't for is left out.
	Routers []indexer.Ref `json:"routers" doc:"The routers that would know"`
}

// result is the device behind an address in one address space. Names, and anything else that
// was heard on the network, can be any text at all.
//
// The device can be in other address spaces as well. A key only learns what's known of it in its
// own ones, plus what has no address space, such as its tags.
type result struct {
	Space indexer.Ref `json:"aspace" doc:"The address space"`
	// Stale means that nobody has the address now, and this is who had it last.
	Stale bool `json:"stale" doc:"Nobody has the address now, and this is who had it last"`
	// Contested means that another host uses the address too.
	Contested bool `json:"contested" doc:"Another device uses the address too"`
	// AddressLastSeen is when the device was last seen with this address.
	AddressLastSeen time.Time `json:"address_last_seen" doc:"When it was last seen with this address, in UTC"`

	// These are only there if the request was about some time, which can be long ago. Then Stale only says
	// that it's over, and somebody else can have the address now. Everything else is about the device as
	// it's known now, except that nobody can say which ports were open then. A device that isn't in the
	// inventory any more has the status "retired", and hardly anything else.
	//
	// HeldTo is missing if the device still has the address. Certain is true if it was seen with it around
	// that time, an eye was looking, and nobody else used the address. If that was too long ago to know, it's enough
	// that it had it before and afterwards.
	HeldFrom *time.Time `json:"held_from,omitempty" doc:"Since when it had the address, if the question was about some time, in UTC"`
	HeldTo   *time.Time `json:"held_to,omitempty" doc:"Until when, if it hasn't got it any more, in UTC"`
	Certain  *bool      `json:"certain,omitempty" doc:"It was seen with the address around that time, and nobody else was"`

	DeviceID   string       `json:"device_id" doc:"The ID of the device"`
	Status     string       `json:"status" doc:"active, stale or retired"`
	Hostnames  []string     `json:"hostnames" doc:"Its names, 20 at most"`
	MACs       []string     `json:"macs" doc:"Its MAC addresses, 20 at most"`
	Vendors    []string     `json:"vendors" doc:"Who made it, going by those"`
	Randomized bool         `json:"randomized" doc:"Its MAC address is made up, as phones do it"`
	Site       *indexer.Ref `json:"site" doc:"Where it is"`
	Tags       []string     `json:"tags" doc:"The tags that people gave it"`
	// RuleTags are the ones that Panoptes gave it, and not a user. They're made from its services, so
	// there are none in here for a key that doesn't get to see those.
	RuleTags  []string  `json:"rule_tags" doc:"The tags that it has by itself, if the key sees open ports"`
	Known     bool      `json:"known" doc:"Somebody has marked it as known"`
	FirstSeen time.Time `json:"first_seen" doc:"When it was first seen, in UTC"`
	LastSeen  time.Time `json:"last_seen" doc:"When it was last seen, in UTC"`
	// Locations are the switch ports that it's plugged into, or was when it was last seen.
	Locations []lookupLocation `json:"locations" doc:"The switch ports that it's on, or was last"`

	// Services has the open ports at the address, by number. Nil: the key doesn't get to see them.
	Services *[]openPort `json:"services,omitempty" doc:"The open ports at the address, if the key sees them"`
	// Vulns has the vulnerabilities of the services at the address. Nil: the key doesn't get to see
	// them.
	Vulns *[]foundVuln `json:"vulns,omitempty" doc:"The known vulnerabilities at the address, if the key sees them"`
}

// lookupLocation is a switch port, in one VLAN.
type lookupLocation struct {
	// Switch has the switch's ID as a device.
	Switch indexer.Ref `json:"switch" doc:"The switch"`
	Port   string      `json:"port" doc:"The switch's own name for the port"`
	// VLAN is null if it isn't known.
	VLAN *int `json:"vlan" doc:"The VLAN that it's in there"`
}

// openPort is a port that a worker has connected to, and what's behind it.
type openPort struct {
	Port      int    `json:"port" doc:"The port"`
	Transport string `json:"transport" doc:"tcp or udp"`
	// Protocol is empty if nobody could tell.
	Protocol string   `json:"protocol" doc:"What it speaks, such as http. Empty if nobody could tell"`
	CPEs     []string `json:"cpes" doc:"What software it is, as CPEs"`
	PassedOn bool     `json:"passed_on,omitempty" doc:"A reverse proxy passed on the answer of another machine"`
}

// lookupError is a refusal with an HTTP status.
type lookupError struct {
	status int
	text   string
	wait   time.Duration
}

func (e *lookupError) Error() string { return e.text }

func reject(status int, format string, args ...any) error {
	return &lookupError{status: status, text: fmt.Sprintf(format, args...)}
}

// lookupOne answers GET /api/v1/lookup/{ip}.
func (s *Server) lookupOne(w http.ResponseWriter, r *http.Request) {
	s.lookup(w, r, func() (lookupRequest, error) {
		q := r.URL.Query()
		return lookupRequest{[]string{r.PathValue("ip")}, q.Get("aspace"), q.Get("at")}, nil
	}, func(answers []answer, tag string) {
		if tag == "" {
			// There are vulnerabilities in it, which nobody is to keep.
			status := http.StatusNotFound
			if len(answers[0].Results) > 0 {
				status = http.StatusOK
			}
			writeLookup(w, status, "no-store", oneLookup{lookupSchema, answers[0]})
			return
		}
		status := http.StatusNotFound
		if len(answers[0].Results) > 0 {
			status = http.StatusOK
			// Clients have to ask every time, because a cached answer could name the device that
			// had the address before. If nothing has changed, that's all it takes.
			h := w.Header()
			h.Set("ETag", tag)
			if matches(r.Header.Values("If-None-Match"), tag) {
				lookupHeaders(h, "private, no-cache")
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		writeLookup(w, status, "private, no-cache", oneLookup{lookupSchema, answers[0]})
	})
}

type oneLookup struct {
	Schema int `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
	answer
}

type manyLookups struct {
	Schema  int      `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
	Lookups []answer `json:"lookups" doc:"An answer for each address, in the same order"`
}

type lookupRefusal struct {
	Error  string `json:"error" doc:"What went wrong"`
	Schema int    `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
}

// lookupMany answers POST /api/v1/lookup.
func (s *Server) lookupMany(w http.ResponseWriter, r *http.Request) {
	s.lookup(w, r, func() (lookupRequest, error) {
		var body lookupRequest
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLookupRequest))
		d.DisallowUnknownFields()
		err := d.Decode(&body)
		if err == nil {
			if _, more := d.Token(); !errors.Is(more, io.EOF) {
				err = errors.New("there's more after the JSON object")
			}
		}
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			return body, reject(http.StatusRequestEntityTooLarge, "the request is over %d bytes", maxLookupRequest)
		case err != nil:
			return body, reject(http.StatusBadRequest, `the body has to be like {"ips": ["192.0.2.1"], "aspace": "all"}: %v`, err)
		case len(body.IPs) == 0 || len(body.IPs) > maxLookups:
			return body, reject(http.StatusBadRequest, "a request is for 1 to %d addresses", maxLookups)
		}
		return body, nil
	}, func(answers []answer, tag string) {
		cache := "private, no-cache"
		if tag == "" {
			cache = "no-store"
		}
		writeLookup(w, http.StatusOK, cache, manyLookups{lookupSchema, answers})
	})
}

// lookupRequest is what a lookup is about.
type lookupRequest struct {
	IPs []string `json:"ips" doc:"1 to 1,000 addresses"`
	// Space is an address space, or "all". Without one, it's the key's first.
	Space string `json:"aspace,omitempty" doc:"An address space, or all. Without one, it's the first that the key looks in"`
	// At asks who had the addresses at some time. Empty is for who has them now.
	At string `json:"at,omitempty" doc:"Who had them at this time, such as 2026-03-01T14:05:00Z. Without it, who has them now"`
}

// lookup does what both kinds of request have in common. read returns what the request asks for.
func (s *Server) lookup(w http.ResponseWriter, r *http.Request, read func() (lookupRequest, error), write func([]answer, string)) {
	ctx, cancel := context.WithTimeout(r.Context(), maxTime)
	defer cancel()
	answers, tag, err := s.lookUp(ctx, r, read)
	if err == nil {
		write(answers, tag)
		return
	}
	if trying(ctx).isRefused() {
		return
	}
	refused := &lookupError{status: http.StatusInternalServerError, text: "something went wrong; the server's log says what"}
	switch {
	case errors.As(err, &refused):
	case errors.Is(err, errNoKey):
		w.Header().Set("WWW-Authenticate", `Bearer realm="panoptes lookup"`)
		refused = &lookupError{status: http.StatusUnauthorized, text: err.Error()}
	case errors.Is(err, context.Canceled):
		return // nobody is waiting any more
	case errors.Is(err, context.DeadlineExceeded):
		refused = &lookupError{status: http.StatusServiceUnavailable, text: "this took too long"}
	default:
		s.log.ErrorContext(ctx, "a lookup failed", "error", err)
	}
	if refused.wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(refused.wait.Seconds()))))
	}
	writeLookup(w, refused.status, "no-store", lookupRefusal{refused.text, lookupSchema})
}

// lookUp answers a request. The tag changes with the answer. It's empty for a key that gets to see
// vulnerabilities, because those change without the device.
func (s *Server) lookUp(ctx context.Context, r *http.Request, read func() (lookupRequest, error)) ([]answer, string, error) {
	key, err := s.lookupKeyOf(ctx, r)
	if err != nil {
		return nil, "", err
	}
	about, err := read()
	if err != nil {
		return nil, "", err
	}
	at, err := s.aboutTime(about.At)
	if err != nil {
		return nil, "", reject(http.StatusBadRequest, "%v", err)
	}
	ips := make([]netip.Addr, len(about.IPs))
	for i, text := range about.IPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(text))
		if err != nil || ip.Zone() != "" {
			return nil, "", reject(http.StatusBadRequest, "%q isn't an IP address", brief(text))
		}
		ips[i] = ip.Unmap()
	}
	spaces, err := key.choose(about.Space)
	if err != nil {
		return nil, "", err
	}
	if len(ips) > key.perMinute {
		return nil, "", reject(http.StatusBadRequest, "this key can look up %d addresses in a minute", key.perMinute)
	}
	wait, ok := s.lookups.takeFrom(key.orgID+" "+key.id, float64(len(ips)), float64(key.perMinute), time.Minute/time.Duration(key.perMinute))
	if !ok {
		return nil, "", &lookupError{http.StatusTooManyRequests, fmt.Sprintf("this key can look up %d addresses in a minute", key.perMinute), wait}
	}

	// In this order: an address that gets a device in between is in both then, and in neither
	// otherwise.
	var waiting []waitingFor
	var holders []holder
	if at != nil {
		// Which ports were open then, and what was wrong with them, isn't known.
		key.services, key.vulns = false, false
		holders, err = s.holdersThen(ctx, key.orgID, spaces, ips, *at)
	} else {
		if waiting, err = s.waitingAt(ctx, key, spaces, ips); err != nil {
			return nil, "", err
		}
		holders, err = s.holders(ctx, key.orgID, spaces, ips)
	}
	if err != nil {
		return nil, "", err
	}
	docs, err := s.documents(ctx, key, holders)
	if err != nil {
		return nil, "", err
	}
	if key.services { // without them, a key gets none of these tags anyway
		shown := make([]*indexer.Document, 0, len(docs))
		for _, d := range docs {
			shown = append(shown, &d)
		}
		if err := s.hideTags(ctx, key.orgID, query.ForKey(key.vulns, false), shown...); err != nil {
			return nil, "", err
		}
		for _, d := range shown {
			docs[d.DeviceID] = *d
		}
	}
	answers := make([]answer, len(ips))
	for i, ip := range ips {
		answers[i] = answer{IP: ip.String(), Results: []result{}}
	}
	var vulnerabilities [][]foundVuln
	if key.vulns {
		addresses := make([]string, len(ips))
		for i, ip := range ips {
			addresses[i] = ip.String()
		}
		if vulnerabilities, err = s.addressVulns(ctx, key.orgID, holders, addresses); err != nil {
			return nil, "", err
		}
	}
	var services [][]openPort
	if key.services {
		if services, err = s.openPorts(ctx, key.orgID, holders, ips); err != nil {
			return nil, "", err
		}
	}
	tag := sha256.New()
	found := 0
	for i, h := range holders {
		doc, ok := docs[h.deviceID]
		switch {
		case ok:
		case h.then != nil:
			doc = h.retired()
		default:
			continue // it was retired a moment ago
		}
		r := h.result(doc)
		if !key.services {
			r.RuleTags = []string{}
		}
		version := strconv.FormatInt(h.version, 10)
		if key.limited {
			// The version also goes up with what's new in other address spaces. So it's what the
			// answer says that counts, without the times, which change all the time.
			shown := r
			shown.AddressLastSeen, shown.LastSeen = time.Time{}, time.Time{}
			text, err := json.Marshal(shown)
			if err != nil {
				return nil, "", fmt.Errorf("telling answers apart: %w", err)
			}
			version = string(text)
		}
		if key.services {
			r.Services = &services[i]
			_, _ = fmt.Fprintf(tag, "%+v %q\n", services[i], r.RuleTags)
		}
		if key.vulns {
			r.Vulns = &vulnerabilities[i]
		}
		answers[h.request].Results = append(answers[h.request].Results, r)
		found++
		_, _ = fmt.Fprintf(tag, "%s %s %s %d %s %v %v\n", h.space.ID, h.deviceID, h.bindingID, h.generation, version, h.closed, h.contested)
		if h.then != nil {
			_, _ = fmt.Fprintf(tag, "then %v %v %v\n", h.then.from.UnixNano(), r.HeldTo, h.then.certain)
		}
	}
	for _, w := range waiting {
		if slices.ContainsFunc(holders, func(h holder) bool { return h.request == w.request && h.space.ID == w.Space.ID && !h.closed }) {
			continue
		}
		answers[w.request].Waiting = append(answers[w.request].Waiting, w.waitingLookup)
		_, _ = fmt.Fprintf(tag, "waiting %d %v\n", w.request, w.waitingLookup)
	}
	etag := `"` + hex.EncodeToString(tag.Sum(nil)[:16]) + `"`
	if key.vulns {
		etag = ""
	}
	return answers, etag, s.logLookup(ctx, key, r.RemoteAddr, spaces, ips, at, found)
}

// choose returns the address spaces that a request is about. It answers the same for one that
// the key can't look in as for one that doesn't exist.
func (k lookupKey) choose(space string) ([]indexer.Ref, error) {
	switch space {
	case "":
		return k.spaces[:1], nil
	case allSpaces:
		return k.spaces, nil
	}
	for _, by := range []func(indexer.Ref) bool{
		func(r indexer.Ref) bool { return r.ID == space },
		func(r indexer.Ref) bool { return strings.EqualFold(r.Name, space) },
	} {
		if i := slices.IndexFunc(k.spaces, by); i >= 0 {
			return k.spaces[i : i+1], nil
		}
	}
	return nil, reject(http.StatusForbidden, "this key can't look in the address space %q", brief(space))
}

func idsOf(refs []indexer.Ref) []string {
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = r.ID
	}
	return ids
}

// brief shortens text from a request for use in an error.
func brief(s string) string {
	runes := []rune(s)
	if len(runes) <= 60 {
		return s
	}
	return string(runes[:60]) + "…"
}

// holder is who has an address, or had it last.
type holder struct {
	request           int // the position of the address in the request
	space             indexer.Ref
	deviceID          string
	version           int64 // the device's
	bindingID         string
	generation        int64
	contested, closed bool
	lastHeld          time.Time
	then              *heldThen // nil if it's about now
}

// holders finds out who has the addresses, or had them last if nobody does. That's always
// from the database, in one statement, because the index may not know about a change yet.
//
// Whoever has an address may have been merged since, and then it's the device it's part of
// now. Virtual gateways aren't devices, and retired devices aren't in the inventory.
func (s *Server) holders(ctx context.Context, orgID string, spaces []indexer.Ref, ips []netip.Addr) ([]holder, error) {
	spaceIDs, texts := idsOf(spaces), make([]string, len(ips))
	for i, ip := range ips {
		texts[i] = ip.String()
	}
	rows, err := s.pool.Query(ctx, `
		SELECT i.n - 1, k.n - 1, d.device_id, d.version, b.binding_id, b.generation, b.contested, b.closed_at IS NOT NULL, b.last_held
		FROM unnest($3::text[]) WITH ORDINALITY i (ip, n) CROSS JOIN unnest($2::text[]) WITH ORDINALITY k (space, n)
		CROSS JOIN LATERAL (
			SELECT * FROM bindings b
			WHERE b.org_id = $1 AND b.address_space_id = k.space AND b.ip = i.ip::inet
				AND (b.closed_at IS NULL OR b.close_reason NOT IN `+neverHeld+`)
			ORDER BY b.closed_at DESC NULLS FIRST, b.binding_id LIMIT 1
		) b
		LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = b.device_id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, b.device_id) AND d.status IN ('active', 'stale')
		ORDER BY i.n, k.n`, orgID, spaceIDs, texts)
	if err != nil {
		return nil, fmt.Errorf("looking up addresses: %w", err)
	}
	holders, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (h holder, err error) {
		var space int
		err = row.Scan(&h.request, &space, &h.deviceID, &h.version, &h.bindingID, &h.generation, &h.contested, &h.closed, &h.lastHeld)
		if err == nil {
			h.space = spaces[space]
		}
		return h, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking up addresses: %w", err)
	}
	return holders, nil
}

// openPorts returns what workers have found at each holder's address since it has had it. What
// devices only announce isn't in there: nobody has tried whether it's open.
func (s *Server) openPorts(ctx context.Context, orgID string, holders []holder, ips []netip.Addr) ([][]openPort, error) {
	n := len(holders)
	spaces, addresses, generations, out := make([]string, n), make([]string, n), make([]int64, n), make([][]openPort, n)
	for i, h := range holders {
		spaces[i], addresses[i], generations[i], out[i] = h.space.ID, ips[h.request].String(), h.generation, []openPort{}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT w.n - 1, s.port, s.transport, s.protocol, s.cpes, CASE WHEN s.protocol = 'http' THEN s.service END
		FROM unnest($2::text[], $3::text[], $4::bigint[]) WITH ORDINALITY w (space, ip, generation, n)
		CROSS JOIN LATERAL (SELECT * FROM active_services s
			WHERE s.org_id = $1 AND s.address_space_id = w.space AND s.ip = w.ip::inet AND s.generation = w.generation
			ORDER BY s.port, s.transport LIMIT $5) s
		ORDER BY w.n, s.port, s.transport`, orgID, spaces, addresses, generations, maxOpenPorts)
	if err != nil {
		return nil, fmt.Errorf("looking up services: %w", err)
	}
	var i int
	var p openPort
	var answer []byte
	if _, err := pgx.ForEachRow(rows, []any{&i, &p.Port, &p.Transport, &p.Protocol, &p.CPEs, &answer}, func() error {
		s := &enrichv1.Service{}
		p.PassedOn = len(answer) != 0 && proto.Unmarshal(answer, s) == nil && reverse.Elsewhere(s)
		p.CPEs = listed(p.CPEs)
		out[i] = append(out[i], p)
		p.CPEs = nil // the next one has its own
		return nil
	}); err != nil {
		return nil, fmt.Errorf("looking up services: %w", err)
	}
	return out, nil
}

// documents describes the devices, by ID. That's what the index has, unless it's older than
// what the database just said, or can't be reached. Then it comes from the database too.
//
// The index has whole devices, and can't tell what's from which address space. So for a key that's
// only for some of them, it's always the database that answers.
func (s *Server) documents(ctx context.Context, key lookupKey, holders []holder) (map[string]indexer.Document, error) {
	orgID, docs := key.orgID, map[string]indexer.Document{}
	versions := map[string]int64{}
	for _, h := range holders {
		versions[h.deviceID] = h.version
	}
	if len(versions) == 0 {
		return docs, nil
	}
	if s.cfg.Search != nil && !key.limited {
		indexed, err := s.indexed(ctx, orgID, versions)
		if err != nil {
			s.log.WarnContext(ctx, "lookups do without the search index", "error", err)
		}
		for _, d := range indexed {
			if want, ok := versions[d.DeviceID]; ok && d.OrgID == orgID && d.Version >= want {
				docs[d.DeviceID] = d
			}
		}
	}
	var missing []indexer.Key
	for id := range versions {
		if _, ok := docs[id]; !ok {
			missing = append(missing, indexer.Key{OrgID: orgID, DeviceID: id})
		}
	}
	if len(missing) == 0 {
		return docs, nil
	}
	inventory := indexer.NewPostgres(s.pool)
	read := inventory.Devices
	if key.limited {
		read = func(ctx context.Context, keys []indexer.Key) ([]indexer.Device, error) {
			return inventory.DevicesWithin(ctx, keys, idsOf(key.spaces))
		}
	}
	devices, err := read(ctx, missing)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if !d.Gone {
			docs[d.DeviceID] = indexer.Project(d)
		}
	}
	return docs, nil
}

// indexTime is how long a lookup waits for the index before it does without.
const indexTime = 2 * time.Second

func (s *Server) indexed(ctx context.Context, orgID string, versions map[string]int64) ([]indexer.Document, error) {
	ctx, cancel := context.WithTimeout(ctx, indexTime)
	defer cancel()
	var ids []string
	for id := range versions {
		ids = append(ids, orgID+"."+id)
	}
	var got struct {
		Docs []struct {
			Source *indexer.Document `json:"_source"`
		} `json:"docs"`
	}
	// Only what an answer has.
	path := "/" + s.cfg.Index + "/_mget?_source_includes=org_id,device_id,version,status,hostname,mac,vendor,randomized,site,tag,rule_tags,known,first_seen,last_seen,locations"
	if err := s.cfg.Search.Do(ctx, http.MethodPost, path, hostindex.Object{"ids": ids}, &got); err != nil {
		return nil, err
	}
	var docs []indexer.Document
	for _, d := range got.Docs {
		if d.Source != nil {
			docs = append(docs, *d.Source)
		}
	}
	return docs, nil
}

func (h holder) result(d indexer.Document) result {
	locations := []lookupLocation{}
	for _, l := range d.Locations[:min(len(d.Locations), maxListed)] {
		locations = append(locations, lookupLocation{indexer.Ref{ID: l.Switch.ID, Name: l.Switch.Name}, l.Switch.Port, l.VLAN})
	}
	r := result{
		Locations: locations,
		Space:     h.space, Stale: h.closed, Contested: h.contested, AddressLastSeen: h.lastHeld.UTC(),
		DeviceID: d.DeviceID, Status: d.Status, Hostnames: listed(d.Hostnames), MACs: listed(d.MACs), Vendors: listed(d.Vendors),
		Randomized: d.Randomized, Site: d.Site, Tags: append([]string{}, d.Tags...), RuleTags: append([]string{}, d.RuleTags...), Known: d.Known,
		FirstSeen: d.FirstSeen.UTC(), LastSeen: d.LastSeen.UTC(),
	}
	if t := h.then; t != nil {
		from := t.from.UTC()
		r.HeldFrom, r.Certain = &from, &t.certain
		if t.to != nil {
			to := t.to.UTC()
			r.HeldTo = &to
		}
	}
	return r
}

// listed returns the first few, and an empty list rather than null.
func listed(all []string) []string {
	return append([]string{}, all[:min(len(all), maxListed)]...)
}

// logLookup records who looked up what.
func (s *Server) logLookup(ctx context.Context, key lookupKey, remote string, spaces []indexer.Ref, ips []netip.Addr, about *time.Time, found int) error {
	spaceIDs, texts := idsOf(spaces), make([]string, len(ips))
	for i, ip := range ips {
		texts[i] = ip.String()
	}
	may := `true`
	args := []any{key.orgID, db.NewID(), key.id, s.now(), clientAddr(remote), spaceIDs, texts, found, about}
	t := trying(ctx)
	if t != nil {
		may, args = `EXISTS (`+fmt.Sprintf(mayTry, "$1", "$10", "$11", "$4")+`)`, append(args, t.who.id, t.who.sessionID)
	}
	done, err := s.pool.Exec(ctx, `
		INSERT INTO lookup_log (org_id, lookup_id, key_id, looked_up_at, client, address_space_ids, ips, found, about_time)
		SELECT $1::text, $2::text, $3::text, $4::timestamptz, $5::text, $6::text[], $7::text[]::inet[], $8::integer, $9::timestamptz WHERE `+may, args...)
	if err != nil {
		return fmt.Errorf("recording a lookup: %w", err)
	}
	if t != nil && done.RowsAffected() == 0 {
		return s.endTrial(ctx, t)
	}
	return nil
}

// clientAddr is the address of a client, without its port.
func clientAddr(remote string) string {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap().String()
	}
	return remote
}

func lookupHeaders(h http.Header, cache string) {
	h.Set("Cache-Control", cache)
	h.Set("Vary", "Authorization")
}

func writeLookup(w http.ResponseWriter, status int, cache string, v any) {
	raw, err := json.Marshal(v)
	if err == nil && len(raw) > maxLookupAnswer {
		status, cache = http.StatusRequestEntityTooLarge, "no-store"
		raw, err = json.Marshal(lookupRefusal{"the answer is too long; ask for fewer addresses at a time", lookupSchema})
	}
	if err != nil { // a time with a five-digit year, for one
		status, cache, raw = http.StatusInternalServerError, "no-store", []byte(`{"error":"the answer can't be encoded","schema_version":1}`)
	}
	h := w.Header()
	lookupHeaders(h, cache)
	h.Set("Content-Type", "application/json")
	if status != http.StatusOK {
		h.Del("ETag")
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

// matches reports whether an If-None-Match header has the tag.
func matches(header []string, tag string) bool {
	for _, line := range header {
		for item := range strings.SplitSeq(line, ",") {
			if item = strings.TrimPrefix(strings.TrimSpace(item), "W/"); item == tag || item == "*" {
				return true
			}
		}
	}
	return false
}
