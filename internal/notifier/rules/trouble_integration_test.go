//go:build integration

package rules

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
)

// A rule that doesn't work for an hour is told about once, and once when it works again.
func TestIntegrationARuleThatStopsWorking(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.store(g.dev("d1", "", "192.0.2.1:22"), g.dev("d2", "", "192.0.2.2:22"), g.dev("d3", "", "192.0.2.3:22"))
	g.search("ssh", "port:22")
	g.rule("ssh", "ssh", New)
	g.r.Every = time.Minute
	pass := func(d time.Duration) {
		t.Helper()
		for ; d > 0; d -= 10 * time.Minute {
			g.now = g.now.Add(10 * time.Minute)
			_ = g.r.Check(t.Context()) // without an index, that's an error
		}
	}
	const told = `SELECT type FROM events WHERE type IN ('rule.failing', 'rule.works_again') ORDER BY occurred_at, event_id`
	pass(20 * time.Minute)
	g.want("while it works", told)

	// Only for a moment, as when the index is slow.
	g.r.Index.most = 2
	pass(30 * time.Minute)
	g.r.Index.most = 0
	pass(30 * time.Minute)
	g.r.Index.most = 2
	pass(50 * time.Minute)
	g.want("before the hour is over", told)
	pass(20 * time.Minute)
	g.want("after an hour", told, "rule.failing")
	g.want("who else hears", `SELECT subject FROM outbox WHERE subject LIKE 'evt.%.rule.failing'`, "evt.acme.rule.failing")

	// Somebody changes its name, and it still doesn't work.
	g.exec(`UPDATE alert_rules SET name = 'Other', problem = '', tried_at = NULL, updated_at = $1`, g.now)
	pass(3 * time.Hour)
	g.want("hours later", told, "rule.failing")
	g.r.Index.most = 0
	pass(3 * time.Hour)
	g.want("once it works again", told, "rule.failing", "rule.works_again")

	// If there's no index at all, no rule is to blame.
	client := g.r.Index.Client
	g.r.Index.Client = nil
	pass(3 * time.Hour)
	g.r.Index.Client = client
	pass(20 * time.Minute)
	g.want("without an index", told, "rule.failing", "rule.works_again")

	// Whoever turns it off knows that it doesn't work any more.
	g.r.Index.most = 2
	pass(2 * time.Hour)
	g.exec(`UPDATE alert_rules SET enabled = false, updated_at = $1`, g.now)
	pass(20 * time.Minute)
	g.want("once it's off", told, "rule.failing", "rule.works_again", "rule.failing")
	g.want("what's remembered of it", `SELECT rule_id FROM alert_rules WHERE failing_told OR failing_since IS NOT NULL`)
}

// between puts something between the rules and the index. answer may handle a request by itself, and returns false otherwise.
func (g *rig) between(answer func(w http.ResponseWriter, body string) bool) {
	g.t.Helper()
	target, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil {
		g.t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		if answer(w, string(body)) {
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		proxy.ServeHTTP(w, req)
	}))
	g.t.Cleanup(srv.Close)
	if g.r.Index.Client, err = opensearch.New(opensearch.Config{URLs: []string{srv.URL}}); err != nil {
		g.t.Fatal(err)
	}
}

// passes lets time go by, with a look every ten minutes. A look without an index is an error.
func (g *rig) passes(d time.Duration) {
	for ; d > 0; d -= 10 * time.Minute {
		g.now = g.now.Add(10 * time.Minute)
		_ = g.r.Check(g.t.Context())
	}
}

// troubles returns the events about rules that don't work or do again: which rules each is about, and what's wrong with the first.
func (g *rig) troubles() (all []string) {
	g.t.Helper()
	rows, _ := g.pool.Query(g.t.Context(), `SELECT event FROM events WHERE type IN ('rule.failing', 'rule.works_again') ORDER BY occurred_at, event_id`)
	raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		g.t.Fatal(err)
	}
	for _, raw := range raws {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(raw, ev); err != nil {
			g.t.Fatal(err)
		}
		kind, rules := "works", ev.GetRuleWorksAgain().GetRules()
		if f := ev.GetRuleFailing(); f != nil {
			kind, rules = "fails", f.GetRules()
		}
		var ids []string
		for _, r := range rules {
			ids = append(ids, r.GetRuleId())
		}
		all = append(all, strings.TrimSuffix(kind+" "+strings.Join(ids, ",")+": "+rules[0].GetProblem()+" / "+rules[0].GetHelp(), ":  / "))
	}
	return all
}

func (g *rig) saysOfTrouble(what string, want ...string) {
	g.t.Helper()
	if got := g.troubles(); !slices.Equal(got, want) {
		g.t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

const lateAnswer = `{"timed_out": true, "hits": {"total": {"value": 0}, "hits": []}}`

// An index that's slow for every rule is one thing to tell, and not as many as there are rules.
func TestIntegrationManyRulesLateAtOnce(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	for _, id := range []string{"a", "b", "c", "d"} {
		g.search(id, "port:22")
		g.rule(id, id, New)
	}
	g.r.Every = time.Minute
	var slow atomic.Bool
	g.between(func(w http.ResponseWriter, _ string) bool {
		if slow.Load() {
			_, _ = io.WriteString(w, lateAnswer)
		}
		return slow.Load()
	})
	g.passes(20 * time.Minute)
	slow.Store(true)
	g.passes(3 * time.Hour)
	told := "fails a,b,c,d: " + ErrLate.Error() + " / " + helpWith(ErrLate.Error(), true)
	g.saysOfTrouble("while it's slow", told)
	slow.Store(false)
	g.passes(time.Hour)
	g.saysOfTrouble("once it isn't", told, "works a,b,c,d")
}

// What was wrong with a rule before the index went away isn't told while nobody can try it.
func TestIntegrationLateAndThenNoIndex(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("ssh", "ssh", New)
	g.r.Every = time.Minute
	var slow atomic.Bool
	g.between(func(w http.ResponseWriter, _ string) bool {
		if slow.Load() {
			_, _ = io.WriteString(w, lateAnswer)
		}
		return slow.Load()
	})
	g.passes(20 * time.Minute)
	slow.Store(true)
	g.passes(10 * time.Minute)
	client := g.r.Index.Client
	g.r.Index.Client = nil
	g.passes(2 * time.Hour)
	g.want("what the page says", `SELECT problem FROM alert_rules`, ErrNoIndex.Error())
	g.saysOfTrouble("without an index")
	g.r.Index.Client = client
	g.passes(50 * time.Minute)
	g.saysOfTrouble("before it has been tried for an hour")
	g.passes(20 * time.Minute)
	g.saysOfTrouble("after that", "fails ssh: "+ErrLate.Error()+" / "+helpWith(ErrLate.Error(), false))
}

// An index that's gone hides nothing that's wrong afterwards.
func TestIntegrationNoIndexAndThenAMistake(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("ssh", "ssh", New)
	g.r.Every = time.Minute
	client := g.r.Index.Client
	g.r.Index.Client = nil
	g.passes(20 * time.Minute)
	g.r.Index.Client = client
	g.store(g.dev("d\x00", "", "192.0.2.1:22")) // Postgres takes no such text
	g.passes(80 * time.Minute)
	g.want("what the page says", `SELECT problem FROM alert_rules`, somethingWrong)
	g.saysOfTrouble("after an hour", "fails ssh: "+somethingWrong+" / "+helpWith(somethingWrong, false))
}

// A search that the index can't answer keeps no other rule from being tried.
func TestIntegrationASearchThatTheIndexRefuses(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ftp", "port:21")
	g.search("ssh", "port:22")
	g.rule("a", "ftp", New)
	g.rule("b", "ssh", New)
	g.between(func(w http.ResponseWriter, body string) bool {
		if strings.Contains(body, "21") {
			http.Error(w, `{"error": {"type": "search_phase_execution_exception", "reason": "all shards failed"}, "status": 400}`, http.StatusBadRequest)
			return true
		}
		return false
	})
	g.check()
	g.want("what's wrong", `SELECT rule_id || ' ' || problem FROM alert_rules ORDER BY rule_id`, "a "+noAnswer, "b ")
	g.want("who was tried", `SELECT rule_id FROM alert_rules WHERE tried_at IS NOT NULL ORDER BY rule_id`, "a", "b")
}

// An index that says nothing isn't there. That's nobody's search's fault.
func TestIntegrationAnIndexThatHangs(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	done := make(chan struct{})
	g.between(func(http.ResponseWriter, string) bool { <-done; return true })
	t.Cleanup(func() { close(done) })
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := g.r.Index.Find(ctx, "acme", Parse("port:22"), g.now); !errors.Is(err, ErrNoIndex) {
		t.Errorf("got %v, want ErrNoIndex", err)
	}
}

// The first page arrives in time, but the second uses up the rule's whole deadline.
func TestIntegrationSecondPageHangs(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	rows, err := g.pool.Query(t.Context(), selectRules)
	if err != nil {
		t.Fatal(err)
	}
	one, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[rule])
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var second atomic.Bool
	g.between(func(w http.ResponseWriter, body string) bool {
		if strings.Contains(body, `"search_after"`) {
			second.Store(true)
			<-done
		} else {
			hit := `{"_source":{"device_id":"a"},"sort":["a"]}`
			_, _ = io.WriteString(w, `{"hits":{"hits":[`+strings.Repeat(hit+",", page-1)+hit+`]}}`)
		}
		return true
	})
	t.Cleanup(func() { close(done) })
	if err := g.r.check(t.Context(), one, time.Second); err != nil {
		t.Errorf("recording a late search: %v", err)
	}
	if !second.Load() {
		t.Fatal("the search never asked for the second page")
	}
	g.want("what the rule says", `SELECT problem FROM alert_rules WHERE tried_at IS NOT NULL`, ErrLate.Error())
}

// A long interval between searches must not turn one slow answer into an hour of failures.
func TestIntegrationOneFailedTry(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	g.r.Every = 2 * time.Hour
	g.between(func(w http.ResponseWriter, _ string) bool {
		_, _ = io.WriteString(w, lateAnswer)
		return true
	})
	g.check()
	g.passes(110 * time.Minute)
	g.saysOfTrouble("after just one try")
	g.now = g.now.Add(10 * time.Minute)
	g.check()
	g.saysOfTrouble("after the second try", "fails a: "+ErrLate.Error()+" / "+helpWith(ErrLate.Error(), false))
}
