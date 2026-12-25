package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// failedSignIns decides which failed sign-ins get a row in the log of changes. Anybody can cause them, so
// there can't be a row for each. Whatever doesn't get one is counted, and there's a row about those every
// hour. It's kept in memory, so each process counts on its own.
type failedSignIns struct {
	// How many get a row: for each account, from each address, and for names that don't exist.
	accounts, clients, strangers *limiter

	mu sync.Mutex
	// more are those without a row since the last hour's, by account. Those with a name that doesn't exist
	// are under the empty one.
	more map[account]int
	// refused are the tries that weren't even looked at, because there were too many.
	refused int
}

// account is somebody's, or nobody's.
type account struct {
	org, id, name string
	// signedIn means that somebody was signed in there already, and didn't know the password when they were
	// asked for it again.
	signedIn bool
}

const (
	// tellEvery is how often there's a row about the failed sign-ins without one.
	tellEvery = time.Hour
	// writeLater is how long something may take that nobody waits for.
	writeLater = 10 * time.Second
)

func newFailedSignIns(now func() time.Time) *failedSignIns {
	return &failedSignIns{
		accounts: newLimiter(10, time.Hour/10, now), clients: newLimiter(10, time.Hour/10, now), strangers: newLimiter(1000, 24*time.Hour/1000, now),
		more: map[account]int{},
	}
}

// count counts one, and reports whether it gets a row.
func (f *failedSignIns) count(who account, client string) bool {
	most, key := f.accounts, who.org+" "+who.id
	if who.id == "" {
		most, key = f.strangers, ""
	}
	if _, ok := f.clients.take(client, 1); ok {
		if _, ok := most.take(key, 1); ok {
			return true
		}
		f.clients.giveBack(client, 1)
	}
	f.add(map[account]int{who: 1}, 0)
	return false
}

func (f *failedSignIns) add(more map[account]int, refused int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for who, n := range more {
		f.more[who] += n
	}
	f.refused += refused
}

// rest returns those without a row, and forgets them.
func (f *failedSignIns) rest() (more map[account]int, refused int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	more, refused = f.more, f.refused
	f.more, f.refused = map[account]int{}, 0
	return more, refused
}

// later does something that nobody has to wait for. The role waits for it before it ends.
func (s *Server) later(ctx context.Context, what string, do func(ctx context.Context) error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeLater)
	s.unfinished.Go(func() {
		defer cancel()
		if err := do(ctx); err != nil {
			s.log.ErrorContext(ctx, "couldn't "+what, "error", err)
		}
	})
}

// signInFailed writes down that somebody couldn't sign in. It never says what they typed: people type their
// password there by mistake. Whoever tried doesn't wait for it, or they could tell from the time that it
// takes whether there's such a user.
func (s *Server) signInFailed(ctx context.Context, who account, client string) {
	if s.failed.count(who, client) {
		s.later(ctx, "write a failed sign-in into the log of changes", func(ctx context.Context) error {
			return s.logFailed(ctx, who, client, nil)
		})
	}
}

func (s *Server) logFailed(ctx context.Context, who account, client string, details facts) error {
	if who.org == "" {
		// There's only one organization, as far as the web UI goes.
		var err error
		if who.org, err = onlyOrganization(ctx, s.pool); err != nil || who.org == "" {
			return err
		}
	}
	if who.signedIn {
		return s.writeLogged(ctx, s.pool, who.org, "user", who.id, client, logged{"user.confirmation_failed", who.id, who.name, compare(nil, details)})
	}
	return s.writeLogged(ctx, s.pool, who.org, "nobody", "", client, logged{"user.sign_in_failed", who.id, who.name, compare(nil, details)})
}

// onlyOrganization returns the ID of the organization, or "" if there are none, or several.
func onlyOrganization(ctx context.Context, q db.Querier) (string, error) {
	rows, _ := q.Query(ctx, `SELECT org_id FROM organizations LIMIT 2`)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", fmt.Errorf("looking up the organization: %w", err)
	}
	if len(ids) != 1 {
		return "", nil
	}
	return ids[0], nil
}

// tellOfFailed writes a row for each account that somebody couldn't sign in to more often than the log
// shows. What can't be written is there the next time.
func (s *Server) tellOfFailed(ctx context.Context) error {
	more, refused := s.failed.rest()
	if refused > 0 && more[account{}] == 0 {
		more[account{}] = 0
	}
	var problems []error
	for _, who := range slices.SortedFunc(maps.Keys(more), func(a, b account) int { return cmp.Or(cmp.Compare(a.org, b.org), cmp.Compare(a.id, b.id)) }) {
		details := facts{}
		if n := more[who]; n > 0 {
			details["more"] = number(n)
		}
		n := 0
		if who == (account{}) && refused > 0 {
			n = refused
			details["not_checked"] = number(n)
		}
		if err := s.logFailed(ctx, who, "", details); err != nil {
			s.failed.add(map[account]int{who: more[who]}, n)
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// watchSignIns calls tellOfFailed every hour, and once more in the end.
func (s *Server) watchSignIns(ctx context.Context) {
	t := time.NewTicker(tellEvery)
	defer t.Stop()
	for {
		tell := ctx
		select {
		case <-ctx.Done():
			var cancel context.CancelFunc
			tell, cancel = context.WithTimeout(context.WithoutCancel(ctx), writeLater)
			defer cancel()
		case <-t.C:
		}
		if err := s.tellOfFailed(tell); err != nil {
			s.log.ErrorContext(ctx, "couldn't write the failed sign-ins into the log of changes", "error", err)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// often refuses what somebody does more often than anybody needs to. Each time writes a row into the log,
// which nobody can shorten.
func often(l *limiter, u user, what string) error {
	if wait, ok := l.take(u.orgID+" "+u.id, 1); !ok {
		return refuse(connect.CodeResourceExhausted, "too many %s in an hour; wait %s", what, wait.Round(time.Second)+time.Second)
	}
	return nil
}
