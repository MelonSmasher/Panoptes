package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// cheap makes hashes fast enough for tests.
var cheap = argonParams{memory: 64, passes: 1, threads: 1}

func TestPasswords(t *testing.T) {
	t.Parallel()
	p := newPasswords(cheap)
	const password = "correct horse battery 🐴"
	stored, err := p.hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := p.hash(t.Context(), password); again == stored {
		t.Error("two hashes of one password are the same, so there's no salt")
	}
	for _, tt := range []struct {
		password, stored string
		ok               bool
	}{
		{password, stored, true},
		{password + " ", stored, false},
		{"", stored, false},
		{password, "", false}, // nobody has that name
		{"", "", false},
		{strings.Repeat("x", 1<<20), stored, false},
	} {
		ok, outdated, err := p.verify(t.Context(), tt.password, tt.stored)
		if ok != tt.ok || outdated || err != nil {
			t.Errorf("%.30q: ok %v, outdated %v, %v", tt.password, ok, outdated, err)
		}
	}
	stronger := newPasswords(argonParams{memory: 128, passes: 2, threads: 1})
	if ok, outdated, err := stronger.verify(t.Context(), password, stored); !ok || !outdated || err != nil {
		t.Errorf("a hash with old parameters: ok %v, outdated %v, %v", ok, outdated, err)
	}
}

func TestDamagedHashes(t *testing.T) {
	t.Parallel()
	good := cheap.encode(make([]byte, 16), make([]byte, 32))
	if _, _, _, err := decodeHash(good); err != nil {
		t.Fatalf("%s: %v", good, err)
	}
	for _, bad := range []string{
		"x", strings.Replace(good, "argon2id", "argon2i", 1), strings.Replace(good, "v=19", "v=16", 1),
		strings.Replace(good, "m=64", "m=99999999", 1), strings.Replace(good, "t=1", "t=0", 1), strings.Replace(good, "p=1", "p=0", 1),
		good[:strings.LastIndex(good, "$")+1], good + "!", good + "$",
	} {
		if _, _, _, err := decodeHash(bad); err == nil {
			t.Errorf("%s can be read", bad)
		}
	}
}

func TestOnlyAFewHashesAtATime(t *testing.T) {
	t.Parallel()
	p := newPasswords(cheap)
	for range hashing {
		p.slots <- struct{}{} // somebody is at work
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := p.hash(ctx, "a password"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("another one doesn't wait: %v", err)
	}
}

func TestCheckNew(t *testing.T) {
	t.Parallel()
	for password, ok := range map[string]bool{
		"": false, "eleven char": false, "twelve chars": true, "äääääääääääß": true,
		strings.Repeat("x", 256): true, strings.Repeat("x", 257): false, "not \xff valid text": false,
	} {
		if err := checkNew(password); (err == nil) != ok {
			t.Errorf("%.20q: %v", password, err)
		}
	}
}

// clock is a time that only moves when it's told to.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestLimiter(t *testing.T) {
	t.Parallel()
	c := newClock()
	l := newLimiter(3, time.Minute, c.now)
	for range 3 {
		if _, ok := l.take("a", 1); !ok {
			t.Fatal("the first three don't get through")
		}
	}
	if wait, ok := l.take("a", 1); ok || wait != time.Minute {
		t.Errorf("the fourth: %v, wait %v", ok, wait)
	}
	if _, ok := l.take("b", 3); !ok {
		t.Error("another key counts against this one")
	}
	c.advance(90 * time.Second)
	if _, ok := l.take("a", 1); !ok {
		t.Error("nothing comes back")
	}
	if wait, ok := l.take("a", 2); ok || wait != 90*time.Second {
		t.Errorf("two more: %v, wait %v", ok, wait)
	}
	l.giveBack("a", 1)
	if _, ok := l.take("a", 1); !ok {
		t.Error("what was given back is gone")
	}
	c.advance(time.Hour)
	if _, ok := l.take("a", 4); ok {
		t.Error("a bucket holds more than it should")
	}
	if _, ok := l.takeFrom("c", 1000, 1000, time.Millisecond); !ok {
		t.Error("a key with limits of its own doesn't have them")
	}
}

func TestLimiterForgets(t *testing.T) {
	t.Parallel()
	c := newClock()
	l := newLimiter(2, time.Minute, c.now)
	for i := range maxBuckets {
		l.take(fmt.Sprint(i), 1)
	}
	c.advance(time.Hour)
	l.take("busy", 2)
	if n := len(l.buckets); n != 1 {
		t.Errorf("%d buckets are left, though the others are full again", n)
	}
	for i := range maxBuckets * 2 {
		l.take(fmt.Sprint("new", i), 1)
	}
	if n := len(l.buckets); n > maxBuckets {
		t.Errorf("there are %d buckets", n)
	}
}

// Whoever tries to sign in needs no account for it, and chooses the name. That mustn't fill the memory.
func TestTriesTakeLittleMemory(t *testing.T) {
	t.Parallel()
	c := newClock()
	s := &Server{clientTries: newLimiter(30, 10*time.Second, c.now), userTries: newLimiter(5, time.Minute, c.now)}
	client := "192.0.2.7"
	for i := range 200 {
		_, err := s.try(client, client+" "+strings.Repeat("x", 1<<20)+fmt.Sprint(i))
		if (err == nil) != (i < 30) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	size := 0
	for key := range s.userTries.buckets {
		size += len(key)
	}
	if n := len(s.userTries.buckets); n > 30 || size > 30*longKey {
		t.Errorf("30 tries that counted left %d names of %d bytes", n, size)
	}

	// Long names are still different ones, and count.
	c.advance(time.Hour)
	long := client + " " + strings.Repeat("y", 200)
	for i := range 6 {
		giveBack, err := s.try(client, long)
		if (err == nil) != (i < 5) {
			t.Errorf("try %d with a long name: %v", i, err)
		}
		if i == 0 { // that one was right
			giveBack()
			giveBack, err = s.try(client, long)
			_ = giveBack
			if err != nil {
				t.Error(err)
			}
		}
	}
	if _, err := s.try(client, long+"z"); err != nil {
		t.Errorf("another long name: %v", err)
	}
	// A name that's locked doesn't lock others out who come from the same address.
	for range 100 {
		if _, err := s.try(client, long); err == nil {
			t.Fatal("a name with too many tries gets another one")
		}
	}
	if _, err := s.try(client, client+" sam"); err != nil {
		t.Errorf("somebody else at that address: %v", err)
	}
}

func TestClientKey(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]string{
		"192.0.2.7:1234": "192.0.2.7", "[::ffff:192.0.2.7]:1234": "192.0.2.7",
		"[2001:db8:1:2:3:4:5:6]:80": "2001:db8:1:2::/64", "[fe80::1%eth0]:80": "fe80::/64", "pipe": "pipe",
	} {
		if got := clientKey(addr); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

func TestCheckUsername(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"sam": "sam", " Sam.O-Neil_1+x@example.com ": "Sam.O-Neil_1+x@example.com", "Zoë": "Zoë",
		"": "", "   ": "", "two words": "", "a\x00b": "", "a\u202eb": "", strings.Repeat("x", 65): "", "a:b": "",
	} {
		if got, err := checkUsername(name); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", name, got, err)
		}
	}
}

func TestSetupCode(t *testing.T) {
	t.Parallel()
	a, errA := setupCode("")
	b, errB := setupCode("")
	if errA != nil || errB != nil || a == b || len(a) < 20 || cleanCode(a) != a {
		t.Errorf("made up %q and %q, %v, %v", a, b, errA, errB)
	}
	if code, err := setupCode("abcd-efgh-ijkl-mn23"); err != nil || code != "ABCDEFGHIJKLMN23" {
		t.Errorf("%q, %v", code, err)
	}
	if _, err := setupCode("short"); err == nil {
		t.Error("a short code is fine")
	}
}

func TestTokenHash(t *testing.T) {
	t.Parallel()
	for value, ok := range map[string]bool{
		strings.Repeat("A", 43): true, "": false, "AAAA": false, strings.Repeat("A", 44): false, strings.Repeat("!", 43): false,
	} {
		h := http.Header{"Cookie": {"other=1; " + cookieName + "=" + value}}
		if _, got := tokenHash(h, cookieName); got != ok {
			t.Errorf("%q: %v", value, got)
		}
	}
	if _, ok := tokenHash(http.Header{}, cookieName); ok {
		t.Error("no cookie counts as one")
	}
}

// Even a matching hash must not make verification accept an oversized input.
func TestOversizedPassword(t *testing.T) {
	t.Parallel()
	p := newPasswords(cheap)
	long := strings.Repeat("🐴", maxPassword+1)
	stored, err := p.hash(t.Context(), long)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := p.verify(t.Context(), long, stored); err != nil || ok {
		t.Errorf("oversized password: accepted %t, %v", ok, err)
	}
}
