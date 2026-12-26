package api

import (
	"bufio"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

const (
	// defaultExportLimit is how many devices one export has at most.
	defaultExportLimit = 50_000
	// exportPage is how many devices are read from the index at a time, and servicePage how many
	// if it also has to say which of their services match. On a crowded device, that's a lot.
	exportPage, servicePage = 250, 100
	// exporting is how many exports can run at the same time. More wait for their turn, for exportWait at most: a
	// proxy on the way gives up after a minute without an answer.
	exporting, exportWait = 4, 20 * time.Second
	// exportsEach is how many of them can be one user's. Somebody who reads slowly has theirs for a while.
	// exportsWaiting is how many more of theirs can wait.
	exportsEach, exportsWaiting = 2, 4
	// exportTime is how long one may take, and exportStall how long the browser may take to
	// receive a page of it.
	exportTime, exportStall = 15 * time.Minute, time.Minute
	// exportKeep is how long the index keeps its view of the moment between two pages.
	exportKeep = "2m"
)

// notInResults are the parts of a document that are only there to be searched, and are long.
var notInResults = []string{"note", "services.http.html", "services.ssl.text"}

// notInHits are what a page of results leaves out. One device can have thousands of
// vulnerabilities, and its own page lists them.
var notInHits = append([]string{"services.vulns", "vulns"}, notInResults...)

// export serves everything that a query finds, as a file. It's written as it's read, page by
// page, from the index as it was when the export began.
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), exportTime)
	defer cancel()
	began := false
	fail := func(err error) { s.exportFailed(ctx, w, began, err) }

	who := caller(ctx)
	e, err := s.newExport(ctx, r.FormValue("q"), r.FormValue("format"), r.FormValue("per"))
	if err != nil {
		fail(err)
		return
	}
	if err := s.untilItKnows(ctx, e.query); err != nil {
		fail(err)
		return
	}
	done, err := s.startExport(ctx)
	if err != nil {
		fail(err)
		return
	}
	defer done()
	pages, err := s.openPages(ctx, mine(ctx, e.compiled.Query), besides(ctx, notInResults))
	if err != nil {
		fail(err)
		return
	}
	defer pages.close(ctx)

	response := http.NewResponseController(w)
	out := bufio.NewWriterSize(w, 64<<10)
	size, written := exportPage, 0
	if e.perService {
		size = servicePage
	}
	for {
		// A whole export may take longer than any other answer, but no part of it may.
		if err := response.SetWriteDeadline(time.Now().Add(exportStall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			fail(err)
			return
		}
		hits, err := pages.next(ctx, min(size, s.cfg.ExportLimit-written))
		if err != nil {
			fail(err)
			return
		}
		// It takes minutes, and who's asking could have another role by now, or none.
		if err := s.stillMay(ctx, who); err != nil {
			fail(err)
			return
		}
		if !began {
			// Nothing leaves without a row about it. Whether all of it arrives, nobody can say.
			per := map[bool]string{false: "device", true: "service"}[e.perService]
			if err := s.logExport(ctx, facts{
				"format": e.format.name, "per": per, "devices": strconv.FormatUint(min(pages.total, uint64(s.cfg.ExportLimit)), 10), //nolint:gosec // it's positive
			}); err != nil {
				fail(err)
				return
			}
			s.exportHeaders(w, e.format.contentType, "panoptes", e.format.name)
			began = true
			err = e.format.begin(out, e, pages.total > uint64(s.cfg.ExportLimit)) //nolint:gosec // it's positive
		}
		if err == nil {
			err = s.callThem(ctx, who.orgID, hits)
		}
		for i := 0; i < len(hits) && err == nil; i++ {
			err = e.write(hits[i])
		}
		if written += len(hits); err == nil && (len(hits) < size || written >= s.cfg.ExportLimit) {
			if err = e.format.end(out, e); err == nil {
				err = out.Flush()
			}
			if err != nil {
				fail(err)
				return
			}
			s.log.InfoContext(ctx, "exported a search", "devices", written, "format", e.format.name, "by", who.id)
			return
		}
		if err == nil {
			err = out.Flush()
		}
		if err != nil {
			fail(err)
			return
		}
	}
}

// exportFailed answers for an export that isn't one, or breaks it off if it has begun.
func (s *Server) exportFailed(ctx context.Context, w http.ResponseWriter, began bool, err error) {
	if ctx.Err() == nil || !errors.Is(err, ctx.Err()) {
		err = s.problem(ctx, "export", err)
	}
	if began {
		// Whoever has the start of the file mustn't take it for all of it. Breaking the
		// connection off is the only way left to say so.
		panic(http.ErrAbortHandler)
	}
	w.Header().Del("Content-Disposition")
	message := "the export failed"
	if refused := (*connect.Error)(nil); errors.As(err, &refused) {
		message = refused.Message()
	}
	http.Error(w, message, cmp.Or(httpStatus[connect.CodeOf(err)], http.StatusInternalServerError))
}

// startExport lets the caller make one more export, once it's their turn. Call done after it.
func (s *Server) startExport(ctx context.Context) (done func(), err error) {
	who := caller(ctx)
	waiting, cancel := context.WithTimeout(ctx, s.exportWait)
	defer cancel()
	leave, err := s.ownExports.take(waiting, who)
	if err != nil {
		if errors.Is(err, errCrowd) || ctx.Err() == nil && waiting.Err() != nil {
			err = refuse(connect.CodeResourceExhausted, "your other exports are still running; try again in a moment")
		}
		return nil, err
	}
	select {
	case s.exports <- struct{}{}:
	case <-waiting.Done():
		leave()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, refuse(connect.CodeResourceExhausted, "other exports are still running; try again in a moment")
	}
	done = func() { <-s.exports; leave() }
	if err := often(s.exportsMade, who, "exports"); err != nil {
		done()
		return nil, err
	}
	return done, nil
}

// logExport writes into the log of changes that somebody gets a file. Nothing leaves without that, or if they
// may not have it any more by now.
func (s *Server) logExport(ctx context.Context, what facts) error {
	return s.write(ctx, func(tx pgx.Tx) error { return s.record(ctx, tx, logged{"export.made", "", "", compare(nil, what)}) })
}

func (s *Server) exportHeaders(w http.ResponseWriter, contentType, name, ending string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.%s"`, name, s.now().UTC().Format("20060102-150405"), ending))
	h.Set("Cache-Control", "no-store")
}

// export is one that's being written.
type export struct {
	query    *query.Query
	compiled *hostindex.Search
	format   *exportFormat
	// perService makes a row or an object for each service, and not for each device. aboutServices
	// is whether the query says which ones.
	perService, aboutServices bool
	// words is whether it has bare words, which services say, or devices are called so. A device that's only called so has
	// a row for each of its services.
	words bool
	now   time.Time
	// incomplete says whether something is missing of a device.
	incomplete func(indexer.Document) bool

	csv   *csv.Writer
	rows  int // with the header
	json  io.Writer
	wrote bool // at least one object
}

// exportFormat is a kind of file.
type exportFormat struct {
	name, contentType string
	begin             func(w io.Writer, e *export, more bool) error
	end               func(w io.Writer, e *export) error
}

func (s *Server) newExport(ctx context.Context, text, format, per string) (*export, error) {
	e := &export{incomplete: servicesMissing}
	switch format {
	case "csv":
		e.format = &exportFormat{"csv", "text/csv; charset=utf-8", beginCSV, endCSV}
	case "json":
		e.format = &exportFormat{"json", "application/json", beginJSON, endJSON}
	default:
		return nil, refuse(connect.CodeInvalidArgument, "the format is either csv or json")
	}
	switch per {
	case "", "device":
	case "service":
		e.perService = true
	default:
		return nil, refuse(connect.CodeInvalidArgument, "an export is per device or per service")
	}
	if e.query = s.parseFor(ctx, text); e.query.Err() != nil {
		return nil, refuse(connect.CodeInvalidArgument, "%s", e.query.Errors[0].Message)
	}
	e.aboutServices, e.words = about(e.query, query.Service), len(hostindex.Rank(e.query)) > 0
	e.now = s.minute()
	options := hostindex.Options{Now: e.now}
	if e.perService {
		options.Every = query.Service
	}
	var err error
	e.compiled, err = hostindex.Compile(e.query, options)
	return e, err
}

// about reports whether a query asks for something about a group's objects.
func about(q *query.Query, g *query.Group) bool {
	return slices.ContainsFunc(q.Alternatives, func(a query.Alternative) bool {
		return slices.ContainsFunc(a.Present, func(o *query.Object) bool { return o.Group == g })
	})
}

// write writes what the file has about a device.
func (e *export) write(h foundHit) error {
	d := h.Source
	services := d.Services
	if e.perService && (e.aboutServices || e.words) {
		services = nil
		for _, m := range e.compiled.Matches(h.Hit) {
			if m.Group == query.Service && m.Offset < len(d.Services) {
				services = append(services, d.Services[m.Offset])
			}
		}
		if e.words && len(services) == 0 {
			services = d.Services
		}
	}
	if e.csv != nil {
		if !e.perService {
			return e.row(deviceRow(h, e.now, e.incomplete(d)))
		}
		for _, sv := range services {
			if err := e.row(serviceRow(h, sv, e.incomplete(d))); err != nil {
				return err
			}
		}
		return nil
	}
	if !e.perService {
		return e.object(exportedDevice{d, h.name, d.IsNew(e.now)})
	}
	for _, sv := range services {
		if err := e.object(exportedService{d.DeviceID, h.name, d.Site, addressesOf(d), sv, d.MissingServices > 0}); err != nil {
			return err
		}
	}
	return nil
}

// exportedDevice is a device in a JSON file, as the index has it, and what depends on the time.
type exportedDevice struct {
	indexer.Document
	// Name is what it's called on the pages. The document has the names as the device gave them.
	Name string `json:"name,omitempty"`
	New  bool   `json:"new"`
}

// exportedService is a service in a JSON file, with what tells whose it is.
type exportedService struct {
	DeviceID  string          `json:"device_id"`
	Name      string          `json:"name,omitempty"`
	Site      *indexer.Ref    `json:"site,omitempty"`
	Addresses []string        `json:"addresses,omitempty"`
	Service   indexer.Service `json:"service"`
	// Incomplete says that the device has more services than the index holds, so some may be missing
	// here. A whole device has missing_services instead.
	Incomplete bool `json:"incomplete,omitempty"`
}

// callThem looks up what to call devices.
func (s *Server) callThem(ctx context.Context, orgID string, hits []foundHit) error {
	docs := make([]indexer.Document, len(hits))
	for i, h := range hits {
		docs[i] = h.Source
	}
	names, err := calledAs(ctx, s.pool, orgID, docs)
	for i := range hits {
		hits[i].name = names[hits[i].Source.DeviceID]
	}
	return err
}

// hostname is the device's primary name just as it is. The column with it is for whoever compares a file with another
// list, where the end of a MAC address would be in the way.
func hostname(d indexer.Document) string {
	if len(d.Hostnames) == 0 {
		return ""
	}
	return d.Hostnames[0]
}

func addressesOf(d indexer.Document) []string {
	var ips []string
	for _, b := range d.Bindings {
		if !slices.Contains(ips, b.IP) {
			ips = append(ips, b.IP)
		}
	}
	return ips
}

// ---------------------------------------------------------------- JSON

func beginJSON(w io.Writer, e *export, more bool) error {
	head, err := json.Marshal(struct {
		Query string `json:"query"`
		More  bool   `json:"more"`
	}{e.query.Normalized, more})
	if err != nil {
		return err
	}
	e.json = w
	list := "devices"
	if e.perService {
		list = "services"
	}
	_, err = fmt.Fprintf(w, "%s,%q:[", head[:len(head)-1], list)
	return err
}

func (e *export) object(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	separator := "\n"
	if e.wrote {
		separator = ",\n"
	}
	e.wrote = true
	_, err = fmt.Fprintf(e.json, "%s%s", separator, raw)
	return err
}

func endJSON(w io.Writer, _ *export) error {
	_, err := io.WriteString(w, "\n]}\n")
	return err
}

// ---------------------------------------------------------------- CSV

var (
	deviceColumns = []string{"device_id", "name", "status", "site", "ip_addresses", "mac_addresses", "vendors", "tags", "open_ports", "first_seen", "last_seen", "incomplete", "rule_tags", "new", "hostname",
		"port_speed", "port_duplex", "port_description", "running_since"}
	serviceColumns = []string{
		"device_id", "name", "site", "ip_address", "port", "transport", "protocol", "source", "product", "version",
		"http_status", "http_title", "tls_names", "tls_expires", "banner", "first_seen", "last_seen", "incomplete", "hostname", "passed_on",
	}
)

func beginCSV(w io.Writer, e *export, _ bool) error {
	e.csv = csv.NewWriter(w)
	if e.perService {
		return e.row(serviceColumns)
	}
	return e.row(deviceColumns)
}

func (e *export) row(cells []string) error {
	safe := make([]string, len(cells))
	for i, c := range cells {
		safe[i] = harmless(c)
	}
	e.rows++
	return e.csv.Write(safe)
}

func endCSV(_ io.Writer, e *export) error {
	e.csv.Flush()
	return e.csv.Error()
}

// harmless keeps a spreadsheet from taking a cell for a formula, or a part of it. Most of what's in a
// file comes from devices, and a formula can send what's in the other cells somewhere.
//
// Where a comma is the decimal point, spreadsheets split lines at semicolons, and some at tabs. They don't
// know of the quotes around a cell then, so anything after one of those can be the start of another cell.
func harmless(cell string) string {
	const breaks = "\t\r\n"
	var out strings.Builder
	copied, starts := 0, true
	for i, r := range cell {
		// The wide ones do the same in some languages, and a break at the start is skipped by some programs.
		if starts && strings.ContainsRune("=+-@＝＋－＠", r) || i == 0 && strings.ContainsRune(breaks, r) {
			out.WriteString(cell[copied:i])
			out.WriteByte('\'')
			copied = i
		}
		starts = strings.ContainsRune(breaks+";", r) || starts && r == '"'
	}
	out.WriteString(cell[copied:])
	return out.String()
}

// several puts a list into one cell.
func several(list []string) string { return strings.Join(list, ", ") }

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func siteName(r *indexer.Ref) string {
	if r == nil {
		return ""
	}
	return r.Name
}

// servicesMissing says whether a device has more services than the index holds.
func servicesMissing(d indexer.Document) bool { return d.MissingServices > 0 }

func deviceRow(h foundHit, now time.Time, incomplete bool) []string {
	d := h.Source
	var ports []string
	for _, p := range openPorts(d.Services) {
		ports = append(ports, strconv.Itoa(p.port)+"/"+p.transport)
	}
	speeds, modes, descriptions, since := runsOn(d)
	return []string{
		d.DeviceID, h.name, d.Status, siteName(d.Site), several(addressesOf(d)), several(d.MACs), several(d.Vendors), several(d.Tags),
		several(ports), when(d.FirstSeen), when(d.LastSeen), yes(incomplete), several(d.RuleTags), yes(d.IsNew(now)), hostname(d),
		several(speeds), several(modes), several(descriptions), when(since),
	}
}

// runsOn says how the switch ports run that a device is on, in Mbit/s, and what's written on them, each only once. since is
// when the device itself started, if it's gear that's read.
func runsOn(d indexer.Document) (speeds, modes, descriptions []string, since time.Time) {
	add := func(list *[]string, value string) {
		if value != "" && !slices.Contains(*list, value) {
			*list = append(*list, value)
		}
	}
	for _, l := range d.Locations {
		if p := l.Port; p != nil {
			if p.Speed > 0 {
				add(&speeds, strconv.FormatInt(p.Speed, 10))
			}
			add(&modes, p.Duplex)
			add(&descriptions, p.Description)
		}
	}
	if d.SNMP != nil {
		since = d.SNMP.StartedAt
	}
	return speeds, modes, descriptions, since
}

func serviceRow(h foundHit, s indexer.Service, incomplete bool) []string {
	d := h.Source
	ip := s.IP
	if ip == "" {
		ip = several(addressesOf(d))
	}
	row := []string{d.DeviceID, h.name, siteName(d.Site), ip, strconv.Itoa(s.Port), s.Transport, s.Protocol, s.Source, s.Product, s.Version, "", "", "", ""}
	if s.HTTP != nil {
		if s.HTTP.Status != 0 {
			row[10] = strconv.FormatUint(uint64(s.HTTP.Status), 10)
		}
		row[11] = s.HTTP.Title
	}
	if s.SSL != nil && s.SSL.Cert != nil {
		row[12], row[13] = several(s.SSL.Cert.Subject.Names), when(s.SSL.Cert.Expires)
	}
	return append(row, s.Data, when(s.FirstSeen), when(s.LastSeen), yes(incomplete), hostname(d), yes(s.PassedOn))
}

// yes says yes, or nothing.
func yes(so bool) string {
	if so {
		return "yes"
	}
	return ""
}

// portOf is an open port.
type portOf struct {
	port      int
	transport string
}

// openPorts lists the ports that something was found on by asking, in order.
func openPorts(services []indexer.Service) []portOf {
	var ports []portOf
	for _, s := range services {
		if p := (portOf{s.Port, s.Transport}); s.Source == "active" && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	slices.SortFunc(ports, func(a, b portOf) int {
		if a.port != b.port {
			return a.port - b.port
		}
		return strings.Compare(a.transport, b.transport)
	})
	return ports
}

// ---------------------------------------------------------------- pages

// foundHit is a device from the index.
type foundHit struct {
	Source indexer.Document  `json:"_source"`
	Sort   []json.RawMessage `json:"sort"`
	hostindex.Hit

	name string // what to call it, from calledAs
}

// pages goes through everything that a query finds, the last seen first. It sees the index as it
// was at the start, whatever happens to it meanwhile.
type pages struct {
	s     *Server
	view  string // what the index calls its view of that moment
	body  hostindex.Object
	total uint64
	after []json.RawMessage
}

// openPages begins with a search that's limited to an organization already.
func (s *Server) openPages(ctx context.Context, q hostindex.Object, without []string) (*pages, error) {
	var view struct {
		ID string `json:"pit_id"`
	}
	if err := s.askIndex(ctx, "/"+s.cfg.Index+"/_search/point_in_time?keep_alive="+exportKeep, nil, &view); err != nil {
		return nil, err
	}
	return &pages{s: s, view: view.ID, body: hostindex.Object{
		"query": q, "track_total_hits": true, "timeout": searchTime, "_source": hostindex.Object{"excludes": without},
		"sort": []hostindex.Object{{"last_seen": hostindex.Object{"order": "desc"}}, {"_id": hostindex.Object{"order": "asc"}}},
	}}, nil
}

func (p *pages) next(ctx context.Context, size int) ([]foundHit, error) {
	p.body["size"], p.body["pit"] = size, hostindex.Object{"id": p.view, "keep_alive": exportKeep}
	if p.after != nil {
		p.body["search_after"], p.body["track_total_hits"] = p.after, false
	}
	var f struct {
		View string `json:"pit_id"`
		Late bool   `json:"timed_out"`
		Hits struct {
			Total struct {
				Value uint64 `json:"value"`
			} `json:"total"`
			Hits []foundHit `json:"hits"`
		} `json:"hits"`
	}
	if err := p.s.askIndex(ctx, "/_search?allow_partial_search_results=false", p.body, &f); err != nil {
		return nil, err
	}
	if f.Late {
		return nil, errLate
	}
	if p.after == nil {
		p.total = f.Hits.Total.Value
	}
	if f.View != "" {
		p.view = f.View
	}
	if n := len(f.Hits.Hits); n > 0 {
		p.after = f.Hits.Hits[n-1].Sort
	}
	return f.Hits.Hits, nil
}

// close lets the index forget its view. It would by itself, a little later.
func (p *pages) close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := p.s.cfg.Search.Do(ctx, http.MethodDelete, "/_search/point_in_time", hostindex.Object{"pit_id": []string{p.view}}, nil); err != nil {
		p.s.log.DebugContext(ctx, "couldn't close an export's view of the index", "error", err)
	}
}
