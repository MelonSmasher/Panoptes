package api

import (
	"context"
	"sync"

	"connectrpc.com/connect"
)

// shares lets each user do only so many things at the same time. The database, the index and the exports
// are there for everybody, and somebody who asks for a hundred things at once would have all of them.
type shares struct {
	// each is how many a user can do, and crowd how many more can wait for that.
	each, crowd int

	mu sync.Mutex
	of map[string]*ownShare // only of those who are doing something
}

type ownShare struct {
	slots chan struct{}
	users int // that have a slot, or wait for one
}

func newShares(each, crowd int) *shares {
	return &shares{each: each, crowd: crowd, of: map[string]*ownShare{}}
}

var errCrowd = refuse(connect.CodeResourceExhausted, "you're doing too many things at the same time; try again in a moment")

// take waits until a user can do one more thing. Call done after it. If too many wait already, it's
// errCrowd.
func (s *shares) take(ctx context.Context, who user) (done func(), err error) {
	key := who.orgID + " " + who.id
	s.mu.Lock()
	mine := s.of[key]
	if mine == nil {
		mine = &ownShare{slots: make(chan struct{}, s.each)}
		s.of[key] = mine
	}
	if mine.users >= s.each+s.crowd {
		s.mu.Unlock()
		return nil, errCrowd
	}
	mine.users++
	s.mu.Unlock()
	leave := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if mine.users--; mine.users == 0 {
			delete(s.of, key)
		}
	}
	select {
	case mine.slots <- struct{}{}:
		return func() { <-mine.slots; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}
