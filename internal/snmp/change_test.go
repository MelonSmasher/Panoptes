package snmp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// changedUser is testUser with other passphrases: both of them, or only the one for encryption.
func changedUser(onlyPriv bool) (User, snmptest.User) {
	u, a := testUser()
	if !onlyPriv {
		u.AuthPassphrase, a.AuthPassphrase = NewSecret("another auth passphrase"), "another auth passphrase"
	}
	u.PrivPassphrase, a.PrivPassphrase = NewSecret("another priv passphrase"), "another priv passphrase"
	return u, a
}

// changing is a bench with one switch that's read over SNMPv3, and whose login is being changed. It remembers in a file.
func changing(t *testing.T, onlyPriv bool) (b *bench, d Device, renewed snmptest.User) {
	t.Helper()
	b = newBench(t, 1)
	b.sharing = true
	b.ledger = openLedger(b.file("logins.json"))
	d = overV3(b.add("sw", "access-switch"))
	u, renewed := changedUser(onlyPriv)
	d.Change = &Change{ID: "c1", New: Credentials{User: &u}}
	return b, d, renewed
}

// restart is what's left of the poller after the eye has restarted: its file.
func (b *bench) restart() {
	b.Stop()
	p, err := NewPoller(b.opts)
	if err != nil {
		b.t.Fatal(err)
	}
	p.ledger = openLedger(b.ledger.path)
	b.Poller = p
	b.t.Cleanup(p.Stop)
}

// askedAs is how many questions the switch got from a user that it knows.
func (b *bench) askedAs(user string) (n int) {
	for _, r := range b.agents["sw"].Requests() {
		if r.User == user {
			n++
		}
	}
	return n
}

// mostAnHour is how many wrong tries there were in the worst hour.
func mostAnHour(wrong []time.Time) (most int) {
	for i, from := range wrong {
		n := 0
		for _, t := range wrong[i:] {
			if t.Sub(from) < time.Hour {
				n++
			}
		}
		most = max(most, n)
	}
	return most
}

// A switch gets its new passphrase an hour and a half after somebody has entered it. Until then, it's read with the old
// one, and an hour later at most with the new one. It doesn't matter how it turns a wrong one down.
func TestLoginChangesWithTheDevice(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ onlyPriv, quiet bool }{
		"both":                              {},
		"both, and it says nothing":         {quiet: true},
		"only the encryption":               {onlyPriv: true},
		"only the encryption, says nothing": {onlyPriv: true, quiet: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, renewed := changing(t, test.onlyPriv)
				_, was := testUser()
				b.agents["sw"].SetLogin("", test.quiet, was)
				b.apply(1, d)
				time.Sleep(90 * time.Minute)
				h := b.health("sw")
				if c := h.Change; h.Failure != nil || c == nil || c.ID != "c1" || c.Worked || !c.ReadsWithOld || c.Tried.IsZero() || c.Problem == nil {
					t.Fatalf("before the switch has it: %+v, change %+v", h, h.Change)
				}
				if n := len(b.agents["sw"].Wrong()); n != 2 {
					t.Errorf("in 90 minutes, the switch saw %d wrong tries, want 2", n)
				}
				for _, r := range b.taken() {
					if !r.Snapshot.Header.Complete {
						t.Errorf("a reading failed, although only a try did: %v", r.Snapshot.Header.Errors)
					}
				}
				b.agents["sw"].SetLogin("", test.quiet, renewed)
				time.Sleep(time.Hour + time.Minute)
				b.taken()
				if h := b.health("sw"); h.Failure != nil || !h.Change.Worked || h.Change.ReadsWithOld || h.Change.Problem != nil {
					t.Errorf("after the switch has it: %+v, change %+v", h, h.Change)
				}
				time.Sleep(time.Hour)
				if len(b.taken()) < 10 {
					t.Error("it's hardly read with the new one")
				}
				if n := mostAnHour(b.agents["sw"].Wrong()); n > oldAnHour+newAnHour {
					t.Errorf("the switch saw %d wrong tries in an hour", n)
				}
			})
		})
	}
}

// Somebody changes the login on the switch in the middle of a reading. If it says that it's wrong, that counts like any
// other. If it says nothing, the eye asks twice whether it still takes the login, and then stops.
func TestLoginChangesDuringAReading(t *testing.T) {
	t.Parallel()
	for quiet, most := range map[bool]int{false: oldAnHour + newAnHour, true: inAReading + newAnHour} {
		t.Run(fmt.Sprintf("quiet %v", quiet), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, renewed := changing(t, false)
				b.agents["sw"].SetFaults(snmptest.Slow(200 * time.Millisecond))
				b.apply(1, d)
				time.Sleep(90 * time.Minute)
				for range 6000 { // the next reading is due within ten minutes
					if time.Sleep(100 * time.Millisecond); b.health("sw").Running {
						break
					}
				}
				time.Sleep(time.Second) // past the first question
				if !b.health("sw").Running {
					t.Fatal("no reading is under way, so this shows nothing")
				}
				b.agents["sw"].SetLogin("", quiet, renewed)
				time.Sleep(2 * time.Hour)
				if h := b.health("sw"); h.Failure != nil || !h.Change.Worked {
					t.Errorf("afterwards: %+v, change %+v", h, h.Change)
				}
				if n := mostAnHour(b.agents["sw"].Wrong()); n > most {
					t.Errorf("the switch saw %d wrong tries in an hour, want %d at most: %v", n, most, b.agents["sw"].Wrong())
				}
			})
		})
	}
}

// Somebody changes the login on the switch while the eye asks for something that a reading is fine without: when each port last changed. That
// it can't have that is no reason to stop, and there's more of the kind after it. But the switch has refused the login, so it isn't
// sent again in that reading, whether Panoptes knows about the change or not.
func TestRefusedLoginEndsTheReading(t *testing.T) {
	t.Parallel()
	for _, known := range []bool{true, false} {
		t.Run(fmt.Sprintf("known %v", known), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, renewed := changing(t, false)
				if !known {
					d.Change = nil
				}
				a, lastChange := b.agents["sw"], ifTable.entry.Append(9)
				var changed atomic.Bool
				var before atomic.Int64
				a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
					// Slowly, so that it's changed before the next question comes. This one is still answered.
					if r.Delay = 200 * time.Millisecond; len(req.OIDs) > 0 && req.OIDs[0].HasPrefix(lastChange) && changed.CompareAndSwap(false, true) {
						go func() {
							before.Store(int64(len(a.Wrong())))
							a.SetLogin("", false, renewed)
						}()
					}
				})
				b.apply(1, d)
				time.Sleep(4 * time.Minute)
				if !changed.Load() {
					t.Fatal("nobody asks when its ports last changed, so this shows nothing")
				}
				if n := len(a.Wrong()) - int(before.Load()); n != 1 {
					t.Errorf("in that reading, the switch saw %d wrong tries, want 1", n)
				}
				if h := b.health("sw"); h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
					t.Errorf("afterwards, it's %+v", h)
				}
				time.Sleep(3 * time.Hour)
				if n := mostAnHour(a.Wrong()); known && n > oldAnHour+newAnHour {
					t.Errorf("the switch saw %d wrong tries in an hour", n)
				}
			})
		})
	}
}

// A switch that's silent about one table is read just as often while its login is being changed. After more than an hour, a
// reading begins with that very table, and that's no wrong login either.
func TestSilentTableIsNoWrongLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		read := func(change bool) (n int) {
			b, d, _ := changing(t, false)
			if !change {
				d.Change = nil
			}
			b.agents["sw"].SetFaults(snmptest.SilentUnder("1.0.8802.1.1.2")) // LLDP
			b.apply(1, d)
			time.Sleep(3 * time.Hour)
			if h := b.health("sw"); h.Failure != nil || change && !h.Change.ReadsWithOld {
				t.Errorf("it's %+v, change %+v", h, h.Change)
			}
			for _, r := range b.taken() {
				if r.Snapshot.Header.Method == fdb && r.Snapshot.Header.Complete {
					n++
				}
			}
			b.Stop()
			return n
		}
		if with, without := read(true), read(false); without < 10 || with < without-1 {
			t.Errorf("its forwarding table was read %d times in 3 hours, and %d times without a change", with, without)
		}
	})
}

// A switch that sends something for one table that nobody can understand still takes its login. It's read just as often as without a
// change, and only that table fails.
func TestGarbledTableIsNoWrongLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		garbled, lldp := snmptest.Garbled(), oid.MustParse("1.0.8802.1.1.2")
		b, d, _ := changing(t, false)
		b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			if len(req.OIDs) > 0 && req.OIDs[0].HasPrefix(lldp) {
				garbled(req, r)
			}
		})
		b.apply(1, d)
		time.Sleep(3 * time.Hour)
		if h := b.health("sw"); h.Failure != nil || !h.Change.ReadsWithOld {
			t.Errorf("it's %+v, change %+v", h, h.Change)
		}
		tables := 0
		for _, r := range b.taken() {
			if h := r.Snapshot.Header; h.Method == fdb && h.Complete {
				tables++
			}
		}
		if tables < 10 {
			t.Errorf("its forwarding table was read %d times in 3 hours", tables)
		}
	})
}

// Somebody has made the new user on the switch, and not yet said what it may read. The switch takes the login, and tells it
// nothing. That's one try an hour like any other, across restarts too, and it's read on with the old one.
func TestNewLoginThatSeesNothing(t *testing.T) {
	t.Parallel()
	for name, hides := range map[string]snmptest.Fault{
		"it refuses": func(_ snmptest.Request, r *snmptest.Reply) {
			r.ErrorStatus, r.ErrorIndex = snmptest.AuthorizationError, 1
		},
		"it says that there's nothing": func(_ snmptest.Request, r *snmptest.Reply) {
			for i := range r.Vars {
				r.Vars[i].Value = snmptest.Value{Type: snmptest.NoSuchObject}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, renewed := changing(t, false)
				_, was := testUser()
				d.Change.New.User.Name, renewed.Name = "newcomer", "newcomer"
				b.agents["sw"].SetLogin("", false, was, renewed)
				b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
					if req.User == "newcomer" {
						hides(req, r)
					}
				})
				b.apply(1, d)
				time.Sleep(85 * time.Minute)
				b.restart()
				b.apply(1, d)
				time.Sleep(85 * time.Minute)
				if tries := b.askedAs("newcomer"); tries != 3 {
					t.Errorf("in less than 3 hours, the new one was tried %d times, want 3", tries)
				}
				if h := b.health("sw"); h.Failure != nil || h.Change.Worked || !h.Change.ReadsWithOld || h.Change.Problem == nil {
					t.Errorf("it's %+v, change %+v", h, h.Change)
				}
				if n := len(b.taken()); n < 20 {
					t.Errorf("it was read %d times in 3 hours", n)
				}
				b.agents["sw"].SetFaults()
				time.Sleep(time.Hour)
				if !b.health("sw").Change.Worked {
					t.Error("it may read by now, and the eye doesn't notice")
				}
			})
		})
	}
}

// Somebody has made the new user on the switch, and it may only read what the switch is. With that alone, nobody would know its ports
// any more. So the old one goes on until the new one may read them too. The first try comes after a reading, or nobody would know that
// the old one can.
func TestNewLoginThatSeesLittle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		_, was := testUser()
		d.Change.New.User.Name, renewed.Name = "newcomer", "newcomer"
		b.agents["sw"].SetLogin("", false, was, renewed)
		system := oid.MustParse("1.3.6.1.2.1.1")
		b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			if req.User == "newcomer" && len(req.OIDs) > 0 && !req.OIDs[0].HasPrefix(system) {
				for i := range r.Vars {
					r.Vars[i].Value = snmptest.Value{Type: snmptest.EndOfMIBView}
				}
			}
		})
		b.apply(1, d)
		time.Sleep(90 * time.Minute)
		if h := b.health("sw"); h.Failure != nil || h.Change.Worked || !h.Change.ReadsWithOld || !strings.Contains(h.Change.Problem.GetMessage(), "its interfaces") {
			t.Errorf("it's %+v, change %+v", h, h.Change)
		}
		b.agents["sw"].SetFaults()
		time.Sleep(time.Hour)
		if !b.health("sw").Change.Worked {
			t.Error("it may read them by now, and the eye doesn't notice")
		}
	})
}

// newcomer has a second user on the switch, who's to take the place of the first one. seesLittle has it read nothing but what the switch is.
func newcomer(t *testing.T) (b *bench, d Device, was, renewed snmptest.User) {
	t.Helper()
	b, d, renewed = changing(t, false)
	_, was = testUser()
	d.Change.New.User.Name, renewed.Name = "newcomer", "newcomer"
	b.agents["sw"].SetLogin("", false, was, renewed)
	return b, d, was, renewed
}

func seesLittle(req snmptest.Request, r *snmptest.Reply) {
	if len(req.OIDs) > 0 && !req.OIDs[0].HasPrefix(oid.MustParse("1.3.6.1.2.1.1")) {
		for i := range r.Vars {
			r.Vars[i].Value = snmptest.Value{Type: snmptest.EndOfMIBView}
		}
	}
}

// Some devices say nothing to a question for many rows. That says nothing about the login.
func TestNewLoginOfASwitchThatSendsLittle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		b.agents["sw"].SetFaults(snmptest.SilentOver(10))
		b.apply(1, d)
		time.Sleep(90 * time.Minute)
		b.agents["sw"].SetLogin("", false, renewed)
		time.Sleep(65 * time.Minute)
		if h := b.health("sw"); h.Failure != nil || !h.Change.Worked {
			t.Errorf("the switch has the new login, and it's %+v, change %+v", h, h.Change)
		}
	})
}

// A switch takes the new login, and doesn't answer when it's asked for its interfaces with that. As long as the old one works, that one stays.
// Once somebody has taken it off the switch, the new one is all there is.
func TestNoSwitchIsLeftWithoutALogin(t *testing.T) {
	t.Parallel()
	for how, spoil := range map[string]snmptest.Fault{"silent": func(_ snmptest.Request, r *snmptest.Reply) { r.Silent = true }, "garbled": snmptest.Garbled()} {
		for _, quiet := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, and quiet %v", how, quiet), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b, d, _, renewed := newcomer(t)
					b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
						if req.User == "newcomer" && len(req.OIDs) > 0 && req.OIDs[0].HasPrefix(ifTable.entry) {
							spoil(req, r)
						}
					})
					b.apply(1, d)
					time.Sleep(3 * time.Hour)
					if h := b.health("sw"); h.Failure != nil || h.Change.Worked || !h.Change.ReadsWithOld {
						t.Errorf("the old one works, and it's %+v, change %+v", h, h.Change)
					}
					b.agents["sw"].SetLogin("", quiet, renewed)
					time.Sleep(150 * time.Minute)
					if h := b.health("sw"); !h.Change.Worked {
						t.Errorf("there's only the new one, and it's %+v, change %+v", h, h.Change)
					}
				})
			})
		}
	}
}

// The new login shows nothing but what the switch is, and the first messages with the old one are lost, after each start of the eye. That says
// nothing about what the old one shows, so it isn't given up.
func TestOldLoginIsKeptAsLongAsNobodyKnows(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, was, _ := newcomer(t)
		var began atomic.Int64
		b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			switch {
			case req.User == "newcomer":
				seesLittle(req, r)
			case req.User == was.Name && time.Now().UnixNano()-began.Load() < int64(2*time.Minute):
				r.Silent = true
			}
		})
		for n := range 3 {
			began.Store(time.Now().UnixNano())
			b.apply(1, d)
			time.Sleep(50 * time.Minute)
			if h := b.health("sw"); h.Change.Worked {
				t.Fatalf("start %d, before the old one is tried again: change %+v", n, h.Change)
			}
			time.Sleep(2 * time.Hour)
			if h := b.health("sw"); h.Failure != nil || h.Change.Worked || !h.Change.ReadsWithOld || !strings.Contains(h.Change.Problem.GetMessage(), "its interfaces") {
				t.Errorf("start %d: it's %+v, change %+v", n, h, h.Change)
			}
			b.restart()
		}
	})
}

// The eye was in another network for hours, where it sends nothing, and the old login's first messages are lost once it's back. That's no hour in
// which the old one didn't work, so it isn't given up for a new one that doesn't show the interfaces.
func TestTimeAwayIsNotHeldAgainstTheOldLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, was, _ := newcomer(t)
		var away, lost atomic.Bool
		b.opts.May = func(context.Context, string, netip.Addr) error {
			if away.Load() {
				return errAway
			}
			return nil
		}
		b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			if req.User == was.Name && lost.Load() || req.User == "newcomer" && len(req.OIDs) > 0 && req.OIDs[0].HasPrefix(ifTable.entry) {
				r.Silent = true
			}
		})
		away.Store(true)
		lost.Store(true)
		b.apply(1, d)
		time.Sleep(5 * time.Hour)
		away.Store(false)
		b.Back()
		time.Sleep(40 * time.Minute)
		if h := b.health("sw"); h.Change.Worked || b.askedAs("newcomer") == 0 {
			t.Fatalf("while the old one's messages are lost: change %+v, the new one was sent %d times", h.Change, b.askedAs("newcomer"))
		}
		lost.Store(false)
		time.Sleep(2 * time.Hour)
		if h := b.health("sw"); h.Failure != nil || h.Change.Worked || !h.Change.ReadsWithOld {
			t.Errorf("the old one works, and it's %+v, change %+v", h, h.Change)
		}
	})
}

// The eye has read the interfaces before somebody changed the login, and then the old one gets no answer any more. The new one shows none, and is
// tried once an hour because of that, also after a restart. If nobody knew what the old one shows, it would be every ten minutes.
func TestWhatTheOldLoginShowsIsRemembered(t *testing.T) {
	t.Parallel()
	for _, restarts := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarts %v", restarts), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, was, _ := newcomer(t)
				change := d.Change
				d.Change = nil
				b.apply(1, d)
				time.Sleep(time.Hour)
				var tries atomic.Int32
				b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
					if r.Silent = r.Silent || req.User == was.Name; req.User == "newcomer" && len(req.OIDs) > 0 && req.OIDs[0].HasPrefix(ifTable.entry) {
						tries.Add(1)
					}
					if req.User == "newcomer" {
						seesLittle(req, r)
					}
				})
				d.Change = change
				b.apply(2, d)
				if restarts {
					time.Sleep(time.Minute)
					b.restart()
					b.apply(2, d)
				}
				time.Sleep(170 * time.Minute)
				if n := tries.Load(); n != 3 || b.health("sw").Change.Worked {
					t.Errorf("it was asked for its interfaces %d times, want 3, change %+v", n, b.health("sw").Change)
				}
			})
		})
	}
}

// Neither of them shows any interfaces. So there's nothing to lose.
func TestNewLoginThatSeesNoLess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, _, _ := newcomer(t)
		b.agents["sw"].SetFaults(seesLittle)
		b.apply(1, d)
		time.Sleep(30 * time.Minute)
		if c := b.health("sw").Change; !c.Worked {
			t.Errorf("change %+v", c)
		}
	})
}

// A switch has refused its login a few times, and then somebody enters another one, which is wrong too. What it has refused before that was in
// the same hour, for the same user.
func TestWhatWasRefusedBeforeAChangeCounts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, _ := changing(t, false)
		_, a := testUser()
		a.AuthPassphrase = "a third auth passphrase"
		b.agents["sw"].SetLogin("", false, a)
		change := d.Change
		d.Change = nil
		b.apply(1, d)
		time.Sleep(36 * time.Minute)
		before := len(b.agents["sw"].Wrong())
		b.restart()
		d.Change = change
		b.apply(2, d)
		time.Sleep(3 * time.Hour)
		wrong := b.agents["sw"].Wrong()
		if n := mostAnHour(wrong); before != 4 || n != before+newAnHour {
			t.Errorf("it saw %d wrong tries before the change, want 4, and %d in the worst hour, want %d: %v", before, n, before+newAnHour, wrong)
		}
	})
}

// What nobody can understand isn't silence, and people hear that.
func TestGarbledAnswerToANewLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		_, was := testUser()
		d.Change.New.User.Name, renewed.Name = "newcomer", "newcomer"
		b.agents["sw"].SetLogin("", false, was, renewed)
		garbled := snmptest.Garbled()
		b.agents["sw"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			if req.User == "newcomer" {
				garbled(req, r)
			}
		})
		b.apply(1, d)
		time.Sleep(30 * time.Minute)
		if c := b.health("sw").Change; c.Worked || c.Problem.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER {
			t.Errorf("it says %+v", c)
		}
		if n := b.askedAs("newcomer"); n != 1 {
			t.Errorf("it was asked %d times with the new one", n)
		}
	})
}

// Once the new one has worked, the old one is never used again: not after a restart, not if the device goes back to it, and not
// while the new one is kept back.
func TestNoWayBackToTheOldLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		b.agents["sw"].SetLogin("", false, renewed)
		b.apply(1, d)
		time.Sleep(time.Minute)
		if !b.health("sw").Change.Worked {
			t.Fatal("it isn't tried right away")
		}
		if n := len(b.agents["sw"].Wrong()); n != 0 {
			t.Errorf("there were %d wrong tries on the way", n)
		}
		_, was := testUser()
		b.agents["sw"].SetLogin("", false, was)
		b.restart()
		before := len(b.agents["sw"].Requests())
		b.apply(1, d)
		time.Sleep(5 * time.Hour)
		if n := len(b.agents["sw"].Requests()) - before; n != 0 {
			t.Errorf("it was read %d times with the old one", n)
		}

		d.Change = &Change{ID: "c1"} // two devices have its address
		b.apply(2, d)
		wrong := len(b.agents["sw"].Wrong())
		time.Sleep(5 * time.Hour)
		if n := len(b.agents["sw"].Requests()) - before; n != 0 || len(b.agents["sw"].Wrong()) != wrong {
			t.Errorf("while the new one is kept back, the old one was sent: %d answers", n)
		}
		if f := b.health("sw").Failure; !strings.Contains(f.GetMessage(), "keeps that back") {
			t.Errorf("it says %v", f)
		}

		// The device isn't in the plan for a while, but its change is.
		if err := b.Apply(Config{Version: 3, Changing: map[string]string{"sw": "c1"}}); err != nil {
			t.Fatal(err)
		}
		u, _ := changedUser(false)
		d.Change = &Change{ID: "c1", New: Credentials{User: &u}}
		b.apply(4, d)
		if !b.health("sw").Change.Worked {
			t.Error("it has forgotten that the new one worked")
		}
	})
}

// A device that's off for a week is back with either of them, and is read soon.
func TestLoginChangesWhileTheDeviceIsOff(t *testing.T) {
	t.Parallel()
	for _, has := range []string{"old", "new"} {
		t.Run(has, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, renewed := changing(t, false)
				_, was := testUser()
				b.agents["sw"].SetLogin("", false) // nobody answers anything
				b.apply(1, d)
				time.Sleep(7 * 24 * time.Hour)
				if h := b.health("sw"); h.Failure == nil || h.Change.Worked || h.Change.ReadsWithOld {
					t.Errorf("while it's off: %+v, change %+v", h, h.Change)
				}
				b.taken()
				b.agents["sw"].SetLogin("", false, map[string]snmptest.User{"old": was, "new": renewed}[has])
				time.Sleep(lastRetry + 5*time.Minute)
				h := b.health("sw")
				if h.Failure != nil || h.Change.Worked != (has == "new") || len(b.taken()) == 0 {
					t.Errorf("after it's back: %+v, change %+v", h, h.Change)
				}
				if n := mostAnHour(b.agents["sw"].Wrong()); n > oldAnHour+newAnHour {
					t.Errorf("it saw %d wrong tries in an hour", n)
				}
			})
		})
	}
}

// The device takes neither, and the eye restarts every few minutes. It mustn't lock the user out for that.
func TestAccountIsNeverLockedByTrying(t *testing.T) {
	t.Parallel()
	for _, quiet := range []bool{false, true} {
		for _, onlyNew := range []bool{false, true} {
			t.Run(fmt.Sprintf("quiet %v, only the new one %v", quiet, onlyNew), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b, d, _ := changing(t, false)
					_, a := testUser()
					a.AuthPassphrase = "a third auth passphrase"
					b.agents["sw"].SetLogin("", quiet, a)
					most := oldAnHour + newAnHour
					if onlyNew {
						d.Credentials, d.Change = d.Change.New, &Change{ID: "c1", OnlyNew: true}
						most = newAnHour
					}
					b.apply(1, d)
					for i := range 30 {
						time.Sleep(7 * time.Minute)
						if _, _, err := b.PollNow("sw"); err != nil { // somebody is impatient
							t.Fatal(err)
						}
						settle()
						if i%2 == 0 {
							b.restart()
							b.apply(1, d)
						}
					}
					wrong := b.agents["sw"].Wrong()
					if n := mostAnHour(wrong); n != most {
						t.Errorf("it saw %d wrong tries in an hour, want %d: %v", n, most, wrong)
					}
					if b.health("sw").Failure == nil {
						t.Error("it's said to be fine")
					}
					// A person who presses gets an answer now, for one try with each.
					before := len(wrong)
					if r, err := b.Test(t.Context(), "sw"); err != nil || r.Failure == nil {
						t.Errorf("a test says %+v, %v", r, err)
					}
					if n := len(b.agents["sw"].Wrong()) - before; n > most || n < 1 || n > 2 {
						t.Errorf("a test took %d wrong tries", n)
					}
				})
			})
		}
	}
}

// The eye stops each time a second after it has asked a silent switch, which is before anybody knows what became of the question.
// It was sent all the same.
func TestStoppingBeforeAnAnswerForgetsNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, _ := changing(t, false)
		_, a := testUser()
		a.AuthPassphrase = "a third auth passphrase"
		b.agents["sw"].SetLogin("", true, a)
		for range 60 {
			b.apply(1, d)
			time.Sleep(time.Second)
			b.restart()
			time.Sleep(time.Minute)
		}
		if n := mostAnHour(b.agents["sw"].Wrong()); n != oldAnHour+newAnHour {
			t.Errorf("it saw %d wrong tries in an hour, want %d", n, oldAnHour+newAnHour)
		}
	})
}

// Somebody changes the login once more while a test waits for what the switch says to the one before. That one works, and it says
// nothing about the newest: the switch has never answered to it.
func TestTestOfTheChangeBefore(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		d.Change.New.User.Name, renewed.Name = "newcomer", "newcomer"
		b.apply(1, d)
		time.Sleep(10 * time.Minute)
		b.agents["sw"].SetLogin("", false, renewed)
		b.agents["sw"].SetFaults(snmptest.Slow(time.Second))
		tested := make(chan struct{})
		go func() {
			defer close(tested)
			_, _ = b.Test(t.Context(), "sw")
		}()
		for wait := 0; b.askedAs("newcomer") == 0; wait++ {
			if time.Sleep(10 * time.Millisecond); wait > 1000 {
				t.Fatal("the test doesn't try the new login, so this shows nothing")
			}
		}
		next := *d.Change.New.User
		next.AuthPassphrase = NewSecret("the newest auth passphrase")
		newest := d
		newest.Change = &Change{ID: "c2", New: Credentials{User: &next}}
		b.apply(2, newest)
		<-tested
		time.Sleep(time.Minute)
		if h := b.health("sw").Change; h.ID != "c2" || h.Worked {
			t.Errorf("the switch has never answered to the newest login, and the eye says %+v", h)
		}
	})
}

// Somebody who has just changed it on the switch presses "Test", and needn't wait for the next hour.
func TestTestTriesTheNewLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		b.apply(1, d)
		time.Sleep(10 * time.Minute)
		before := len(b.agents["sw"].Wrong())
		if r, err := b.Test(t.Context(), "sw"); err != nil || r.Failure != nil {
			t.Fatalf("a test with the old one says %+v, %v", r.Failure, err)
		}
		if n := len(b.agents["sw"].Wrong()); n != before {
			t.Errorf("the switch is read, and a test took %d wrong tries", n-before)
		}
		b.agents["sw"].SetLogin("", false, renewed)
		if r, err := b.Test(t.Context(), "sw"); err != nil || r.Failure != nil {
			t.Errorf("a test with the new one says %+v, %v", r.Failure, err)
		}
		if !b.health("sw").Change.Worked {
			t.Error("the test has worked, and the change hasn't")
		}
	})
}

// A switch that takes three seconds for each answer is read, because the second question waits longer. The new login has only one, so
// that one waits as long. The same goes if somebody presses "Test".
func TestNewLoginOfASlowSwitch(t *testing.T) {
	t.Parallel()
	for _, press := range []bool{false, true} {
		t.Run(fmt.Sprintf("press %v", press), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, renewed := changing(t, false)
				b.agents["sw"].SetFaults(snmptest.Slow(3 * time.Second))
				b.apply(1, d)
				time.Sleep(10 * time.Minute)
				b.agents["sw"].SetLogin("", false, renewed)
				if press {
					if _, err := b.Test(t.Context(), "sw"); err != nil {
						t.Fatal(err)
					}
				} else {
					time.Sleep(65 * time.Minute)
				}
				if c := b.health("sw").Change; !c.Worked {
					t.Errorf("the switch has the new login, and the eye says %+v", c)
				}
			})
		})
	}
}

// What the eye remembers is written down twice in each reading, and a few times for each try. That's as much for each switch if many
// of them are read at the same time: an answer to one doesn't have it written down because of the others.
func TestChangesAreSeldomWrittenDown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		each := func(switches int) int {
			b := newBench(t, switches)
			b.sharing = true
			b.ledger = openLedger(b.file("logins.json"))
			writes, put := 0, b.ledger.put
			b.ledger.put = func(devices any) { writes++; put(devices) } // one after the other
			var all []Device
			for n := range switches {
				id := fmt.Sprintf("sw%d", n)
				d := overV3(b.add(id, "access-switch"))
				u, _ := changedUser(false)
				d.Change = &Change{ID: "c1", New: Credentials{User: &u}}
				b.agents[id].SetFaults(snmptest.Slow(50 * time.Millisecond))
				all = append(all, d)
			}
			b.apply(1, all...)
			time.Sleep(time.Hour)
			b.Stop()
			return writes / switches
		}
		alone := each(1)
		if alone == 0 {
			t.Fatal("nothing is written down at all")
		}
		if n := each(4); n > alone+alone/4 {
			t.Errorf("with four switches, it's written down %d times for each, and %d times for one alone", n, alone)
		}
	})
}

// lateConn hands over each answer half a second after it has come.
type lateConn struct{ net.Conn }

func (c lateConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	time.Sleep(500 * time.Millisecond)
	return n, err //nolint:wrapcheck // the library looks at it
}

// A switch that refuses its login is left alone for a while, and longer each time. An eye that starts again goes on with that, however
// often it does, and also if it stops in the middle of a try. If the config is another one by then, somebody can have corrected the
// login, and it's tried at once.
func TestRefusedLoginAcrossRestarts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		wrong := func(how string) (tries int, b *bench, d Device) {
			b, d, _ = changing(t, false)
			right := d.Credentials
			u := *right.User
			u.AuthPassphrase = NewSecret("a wrong passphrase")
			d.Change, d.Credentials = nil, Credentials{User: &u}
			a, dial := b.agents["sw"], b.opts.dial
			if how == "in each try" {
				b.opts.dial = func(d Device) (net.Conn, error) {
					c, err := dial(d)
					return lateConn{c}, err
				}
			}
			b.apply(1, d)
			time.Sleep(30 * time.Second) // no try begins when a minute does
			for seen, end := len(a.Wrong()), time.Now().Add(3*time.Hour); time.Now().Before(end); {
				switch how {
				case "in each minute":
					time.Sleep(time.Minute)
					b.restart()
					b.apply(1, d)
				case "in each try":
					if time.Sleep(100 * time.Millisecond); len(a.Wrong()) > seen {
						seen = len(a.Wrong())
						b.restart()
						b.apply(1, d)
					}
				default:
					time.Sleep(time.Minute)
				}
			}
			if h := b.health("sw"); h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH || h.FailingSince.After(b.started.Add(time.Minute)) {
				t.Errorf("restarts %s: it's %+v", how, h)
			}
			d.Credentials = right
			return len(a.Wrong()), b, d
		}
		calm, b, _ := wrong("never")
		b.Stop()
		inATry, b, _ := wrong("in each try")
		b.Stop()
		often, b, d := wrong("in each minute")
		if calm < 4 || often != calm || inATry > calm || inATry < calm-1 {
			t.Errorf("in three hours, the switch saw %d wrong tries, %d with a restart in each minute, and %d with one in each try", calm, often, inATry)
		}
		// Something else is different in the config, and the eye was there when it came. So it knows that this login is the same.
		same := d
		same.Credentials = Credentials{User: b.devices["sw"].device.Credentials.User}
		b.apply(2, same)
		b.restart()
		b.apply(2, same)
		time.Sleep(time.Minute)
		if n := len(b.agents["sw"].Wrong()); n != often {
			t.Errorf("after another version of the config with the same login, it saw %d more", n-often)
		}
		b.Stop()
		b.restart()
		b.apply(3, d)
		time.Sleep(time.Minute)
		h := b.health("sw")
		if b.Stop(); h.Failure != nil || len(b.ledger.devices) != 0 {
			t.Errorf("a minute after somebody has corrected it, it's %+v, and the eye still remembers %v", h, b.ledger.devices)
		}
	})
}

// From SNMPv2c to SNMPv3, and never the other way round next to each other.
func TestLoginChangesToV3(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, renewed := changing(t, false)
		d.Credentials = Credentials{Community: NewSecret(testCommunity)}
		b.agents["sw"].SetLogin(testCommunity, false)
		b.apply(1, d)
		time.Sleep(30 * time.Minute)
		if h := b.health("sw"); h.Failure != nil || !h.Change.ReadsWithOld {
			t.Errorf("before: %+v, change %+v", h, h.Change)
		}
		b.agents["sw"].SetLogin("", false, renewed)
		time.Sleep(time.Hour)
		if h := b.health("sw"); h.Failure != nil || !h.Change.Worked {
			t.Errorf("after: %+v, change %+v", h, h.Change)
		}
		back := overV3(testDevice())
		back.Change = &Change{ID: "c2", New: Credentials{Community: NewSecret("hush")}}
		if err := (&Config{Devices: []Device{back}}).Validate(); err == nil || strings.Contains(err.Error(), "hush") {
			t.Errorf("SNMPv2c next to SNMPv3 says %v", err)
		}
	})
}

// What the eye remembers has no login in it, and nothing in there can make it wait for longer than an hour.
func TestLedger(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "logins.json")
	now := time.Now()
	raw, _ := json.Marshal(map[string]*entry{"sw": {Change: "c1", New: []time.Time{now.Add(1000 * time.Hour)}}, "gone": {Change: "c0", Worked: true}, "nothing": nil})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	l := openLedger(path)
	if at := l.next("sw", newLogin, now); at.After(now.Add(time.Hour)) {
		t.Errorf("after the clock was wrong, it waits until %v", at)
	}
	l.tried("sw", "c1", now, now.Add(1000*time.Hour), snapshotError(errSeesNothing))
	if at := l.next("sw", newLogin, now); at.After(now.Add(time.Hour)) {
		t.Errorf("after a try, it waits until %v", at)
	}
	l.only(map[string]string{"sw": "c2"}, 1, nil, now)
	if l.tried("sw", "c1", now, now, nil); l.worked("sw", "c2") {
		t.Error("the login of the change before has worked, and the newest counts as that")
	}
	if len(l.devices) != 1 || l.spend("sw", newLogin, false, false, now) || !l.spend("sw", newLogin, true, false, now) {
		t.Errorf("with another change, the device has forgotten the last hour: %+v", l.devices)
	}
	for _, broken := range []string{"", "null", "{", "[]"} {
		_ = os.WriteFile(path, []byte(broken), 0o600)
		if l := openLedger(path); l.devices == nil || len(l.devices) != 0 {
			t.Errorf("%q gives %v", broken, l.devices)
		}
	}
}

type mute struct{ net.Conn }

func (mute) Write(b []byte) (int, error) { return len(b), nil }

// A device that has turned a message down for its time has looked at the signature, so the same with the right time isn't
// one more try. But that's only believed once.
func TestTimeIsNoWrongTry(t *testing.T) {
	t.Parallel()
	asked := 0
	w := &wire{Conn: mute{}, gate: func() error { asked++; return nil }}
	send := func() { _, _ = w.Write([]byte("a message")) }
	send()
	w.late = true
	send()
	send()
	if asked != 2 {
		t.Errorf("of three messages, %d counted, want 2", asked)
	}
}

func TestChangeHidesTheLogin(t *testing.T) {
	t.Parallel()
	_, d, _ := changing(t, false)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(verb, *d.Change); slices.ContainsFunc([]string{"another", "made-up"}, func(s string) bool { return strings.Contains(text, s) }) {
			t.Errorf("%s shows it: %s", verb, text)
		}
	}
}

// Reading was too much for a switch, so its tables aren't read for a few hours, and it refuses its login. Neither wait ends the other one, also
// not after a restart: nothing is sent before the login goes out again, and once that works, only what the switch is gets read for as long as the
// pause lasts.
func TestPauseAndRefusedLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 1)
		b.ledger = openLedger(b.file("logins.json"))
		state := b.file("switches.json")
		b.holds = openHolds(state)
		for range 4 {
			b.holds.strained("sw", envelopev1.Method_METHOD_SNMP_FDB, "it was too much", true)
		}
		until := b.holds.paused("sw")
		if time.Until(until) < 2*time.Hour {
			t.Fatalf("the pause ends at %v, so this shows nothing", until)
		}
		d := overV3(b.add("sw", "access-switch"))
		_, was := testUser()
		_, other := changedUser(false)
		a := b.agents["sw"]
		a.SetLogin("", false, other)
		b.apply(1, d)
		time.Sleep(20 * time.Minute)
		if n := len(a.Wrong()); n != 3 {
			t.Fatalf("it saw %d wrong tries in 20 minutes, want 3", n)
		}
		b.restart()
		b.holds = openHolds(state)
		a.SetLogin("", false, was)
		b.taken()
		before := len(a.Requests())
		b.apply(1, d)
		time.Sleep(10 * time.Minute)
		if n := len(a.Requests()) - before; n != 0 {
			t.Errorf("%d messages went out before the wait was over", n)
		}
		time.Sleep(time.Hour)
		got := b.runs(b.taken(), "sw")
		if b.health("sw").Failure != nil || len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return !strings.HasSuffix(s, " system") }) {
			t.Errorf("it takes its login again, and it was read during the pause: %v, failure %v", got, b.health("sw").Failure)
		}
		time.Sleep(time.Until(until) + time.Hour)
		if got := b.runs(b.taken(), "sw"); !slices.ContainsFunc(got, func(s string) bool { return strings.HasSuffix(s, " fdb") }) {
			t.Errorf("the pause is over, and what's read is %v", got)
		}
	})
}
