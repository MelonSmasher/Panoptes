package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

const defaultReportSize = 10

// reportSizes are the most values that a report lists for each of its filters, by how many it
// has. They keep it to a hundred searches and a few thousand rows.
var reportSizes = []int{1: query.MaxFacetSize, 2: 50, 3: 10}

// branch is a part of a report that's still to be broken down: the devices that a query finds.
type branch struct {
	text string
	into **apiv1.ReportPart
}

// Report implements the service.
//
// The parts of a part come from searches of their own, for the query with the value added to it.
// So the numbers are the ones that whoever follows the row gets to see, by the same rules about
// which conditions are about one service.
func (s searchService) Report(ctx context.Context, req *connect.Request[apiv1.ReportRequest]) (*connect.Response[apiv1.ReportResponse], error) {
	names, size := req.Msg.GetFilters(), int(req.Msg.GetSize())
	if len(names) == 0 || len(names) >= len(reportSizes) {
		return nil, refuse(connect.CodeInvalidArgument, "a report breaks devices down by 1 to %d filters", len(reportSizes)-1)
	}
	if size == 0 {
		size = min(defaultReportSize, reportSizes[len(names)])
	}
	if most := reportSizes[len(names)]; size < 0 || size > most {
		return nil, refuse(connect.CodeInvalidArgument, "a report by %d filters can list up to %d values for each", len(names), most)
	}
	var asked []*apiv1.FacetRequest
	for _, name := range names {
		asked = append(asked, &apiv1.FacetRequest{Filter: name, Size: uint32(size)}) //nolint:gosec // checked above
	}
	facets, err := s.facets(ctx, asked)
	if err != nil {
		return nil, err
	}
	q := s.parseFor(ctx, req.Msg.GetQuery())
	resp := &apiv1.ReportResponse{Query: parsed(q)}
	if len(q.Errors) > 0 {
		return connect.NewResponse(resp), nil // which says what they are
	}
	if err := s.untilItKnows(ctx, q, facets...); err != nil {
		return nil, err
	}
	now := s.minute()
	level := []branch{{q.Normalized, &resp.Parts}}
	for i, facet := range facets {
		counts, next, err := s.breakDown(ctx, level, facet, now, i+1 < len(facets))
		if err != nil {
			return nil, err
		}
		if i == 0 {
			resp.Devices = counts[0]
		}
		if level = next; len(level) == 0 {
			break
		}
	}
	return connect.NewResponse(resp), nil
}

// breakDown fills in the parts of these branches by one filter. It returns how many devices each
// branch has, and the branches for the next filter, if there's to be one.
func (s *Server) breakDown(ctx context.Context, level []branch, facet query.Facet, now time.Time, deeper bool) (counts []uint64, next []branch, err error) {
	size, options := facet.Size, hostindex.Options{Now: now}
	var queries []*query.Query
	for _, b := range level {
		q := query.Parse(b.text, query.Options{Phase: indexer.Phase, Sites: true}) // as in parseFor
		if q.Err() != nil {
			return nil, nil, refuse(connect.CodeInvalidArgument, "this query is too long to be broken down like that")
		}
		queries = append(queries, q)
	}
	// ask sends a search for each branch, with what to break its devices down by. That can be nothing.
	ask := func(aggs func(*query.Query) (hostindex.Object, error)) ([]*found, error) {
		var bodies []hostindex.Object
		for _, q := range queries {
			compiled, err := hostindex.Compile(q, options)
			if err != nil {
				return nil, fmt.Errorf("compiling a query: %w", err)
			}
			body := hostindex.Object{"query": mine(ctx, compiled.Query), "size": 0, "track_total_hits": true, "timeout": searchTime}
			by, err := aggs(q)
			if err != nil {
				return nil, fmt.Errorf("compiling a facet: %w", err)
			}
			if by != nil {
				body["aggs"] = by
			}
			bodies = append(bodies, body)
		}
		return s.askMany(ctx, bodies)
	}
	by := func(q *query.Query) (hostindex.Object, error) {
		more := facet
		more.Size++ // to see whether there are more
		return hostindex.Facets(q, []query.Facet{more}, options)
	}
	var times []hostindex.Stretch
	if facet.Field.Type == query.Time {
		if times, err = stretches(facet, queries, options, ask); err != nil {
			return nil, nil, err
		}
		by = func(q *query.Query) (hostindex.Object, error) {
			if times == nil {
				return nil, nil // there are none
			}
			return hostindex.During(q, facet.Field, times, options)
		}
	}
	answers, err := ask(by)
	if err != nil {
		return nil, nil, err
	}
	for i, b := range level {
		if facet.Field.Type == query.Time && times == nil {
			*b.into = &apiv1.ReportPart{Filter: facet.Field.Name}
			counts = append(counts, answers[i].Hits.Total.Value)
			continue
		}
		buckets, err := hostindex.Buckets(answers[i].Aggregations[facet.Field.Name])
		if err != nil {
			return nil, nil, err
		}
		q, part := queries[i], &apiv1.ReportPart{Filter: facet.Field.Name}
		if facet.Field.Type != query.Time && len(buckets) > size {
			buckets, part.More = buckets[:size], true
		}
		if times != nil && len(buckets) != len(times) {
			return nil, nil, fmt.Errorf("the index counted %d of %d stretches of time", len(buckets), len(times))
		}
		for j, bucket := range buckets {
			row := &apiv1.ReportPart_Row{Value: bucket.Value, Devices: uint64(max(bucket.Devices, 0))} //nolint:gosec // not negative
			clause := facet.Field.With(bucket.Value)
			if times != nil {
				row.Value, row.Until = times[j].Ends()
				clause = times[j].Clause(facet.Field)
			}
			row.Query = narrowed(q, clause)
			part.Rows = append(part.Rows, row)
			if deeper && row.GetDevices() > 0 {
				next = append(next, branch{row.GetQuery(), &row.Parts})
			}
		}
		*b.into = part
		counts = append(counts, answers[i].Hits.Total.Value)
	}
	return counts, next, nil
}

// stretches returns the stretches of time that suit all branches of a level. If each had its own, a year of
// one would be next to a day of another. It's nil if none has any times.
func stretches(facet query.Facet, queries []*query.Query, options hostindex.Options, ask func(func(*query.Query) (hostindex.Object, error)) ([]*found, error)) ([]hostindex.Stretch, error) {
	answers, err := ask(func(q *query.Query) (hostindex.Object, error) { return hostindex.Extent(q, facet.Field, options) })
	if err != nil {
		return nil, err
	}
	var all hostindex.Reach
	for i := range queries {
		one, err := hostindex.ReadReach(answers[i].Aggregations[facet.Field.Name])
		if err != nil {
			return nil, err
		}
		all = all.With(one)
	}
	return all.Stretches(facet.Size), nil
}

// narrowed limits a query to one of a facet's values, written out in full.
func narrowed(q *query.Query, clause string) string {
	// Written the way that the rest of the query is.
	if c := query.Parse(clause, query.Options{Phase: indexer.Phase}); len(c.Errors) == 0 {
		clause = c.Normalized
	}
	return q.Narrow(clause)
}

// askMany sends several searches at once, and returns the answers in their order. If one of them
// fails, all do.
func (s *Server) askMany(ctx context.Context, bodies []hostindex.Object) ([]*found, error) {
	const atOnce = 25
	var all []*found
	for chunk := range slices.Chunk(bodies, atOnce) {
		var lines bytes.Buffer
		for _, body := range chunk {
			lines.WriteString(`{"allow_partial_search_results":false}` + "\n")
			lines.Write(hostindex.JSON(body)) // it's on one line
			lines.WriteByte('\n')
		}
		var answer struct {
			Responses []struct {
				found
				Status int             `json:"status"`
				Error  json.RawMessage `json:"error"`
			} `json:"responses"`
		}
		path := "/" + s.cfg.Index + "/_msearch?max_concurrent_searches=5"
		if err := s.askIndex(ctx, path, lines.Bytes(), &answer); err != nil {
			return nil, err
		}
		if len(answer.Responses) != len(chunk) {
			return nil, fmt.Errorf("the index answered %d of %d searches", len(answer.Responses), len(chunk))
		}
		for _, r := range answer.Responses {
			if r.Error != nil || r.Status >= http.StatusBadRequest {
				return nil, s.indexProblem(ctx, &opensearch.Error{Method: http.MethodPost, Path: path, Status: r.Status, Reason: string(r.Error)})
			}
			if r.Late {
				return nil, errLate
			}
			all = append(all, &r.found)
		}
	}
	return all, nil
}
