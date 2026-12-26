package snmp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The login of a device can be changed while nobody knows when the device gets the new one. Until that has worked once,
// the device is read with the one that worked last, and the new one is tried now and then. After that, there's no way back.
//
// Some devices lock out a user after a few wrong passphrases, whoever sends them. So everything that a device can count as
// one goes through a ledger, right before it leaves. While a change is on, that's at most oldAnHour + newAnHour messages in
// any hour. A device that answers to a login has forgiven what came before with it.
const (
	oldAnHour, newAnHour = 2, 1
	countedFor           = time.Hour
	// inAReading is how many messages in a row can go unanswered once the device has answered to the login: a question, and two
	// for something that every device has, see session.still. If it gets the new login in the middle of a reading, and says
	// nothing to the old one, these were all wrong. Then there's none for an hour.
	inAReading = 3
	// tryQuiet is how soon to try the new login again if nothing of it was sent, because the device is off or can't be
	// reached.
	tryQuiet = 10 * time.Minute
)

// Change is a new login for a device that takes the place of its credentials.
type Change struct {
	// ID stands for this change, and says nothing about the login.
	ID string
	// New is the new login. It's empty with OnlyNew, or if it's kept back for now.
	New Credentials
	// OnlyNew means that the device's credentials are the new ones already, and that nobody may use the old ones.
	OnlyNew bool
}

func (c *Change) validate(d *Device) error {
	given := c.New.User != nil || c.New.Community.reveal() != ""
	switch {
	case c.ID == "":
		return errors.New("the change of its login has no ID")
	case c.OnlyNew && given:
		return errors.New("the change of its login has the new one twice")
	case !given:
		return nil
	case d.Credentials.User != nil && c.New.User == nil:
		// It would answer anybody who's silent on SNMPv3 with the community string.
		return errors.New("a device that takes SNMPv3 isn't tried with a community string")
	}
	return c.New.validate()
}

// ChangeHealth is how far the change of a device's login is.
type ChangeHealth struct {
	ID string
	// Worked is whether the device has answered to the new login.
	Worked bool
	// Tried is when it was tried last, and Problem why it didn't work.
	Tried   time.Time
	Problem *envelopev1.SnapshotError
	// ReadsWithOld is whether the device is still read with the one that worked last.
	ReadsWithOld bool
}

// side is one of the two logins of a device while they change.
type side int

const (
	oldLogin side = iota + 1
	newLogin
)

func (s side) most() int {
	if s == newLogin {
		return newAnHour
	}
	return oldAnHour
}

// ledger has what an eye has to remember about changes of logins, across restarts too. There's nothing of a login in it.
type ledger struct {
	mu      sync.Mutex
	path    string // empty: it's only in memory
	devices map[string]*entry
	put     func(devices any) // replaces the file
}

type entry struct {
	Change string `json:"change"`
	// Worked is whether the new login of this change has.
	Worked bool `json:"worked,omitempty"`
	// Old and New are when messages left with either login that haven't been answered.
	Old   []time.Time `json:"old,omitempty"`
	New   []time.Time `json:"new,omitempty"`
	Tried time.Time   `json:"tried,omitzero"`
	// Next is the soonest that the new login is tried again after a try that didn't end the change. A device can answer to it,
	// and still not let it read.
	Next    time.Time `json:"next,omitzero"`
	Code    int32     `json:"code,omitempty"`
	Problem string    `json:"problem,omitempty"`

	// stored is whether this device has had the file written with messages that left with either login. Another one can have done
	// that as well while this one waited for an answer. After a restart, that counts as one more, and never as one less.
	stored struct{ old, new bool }
}

func (e *entry) sent(s side) *[]time.Time {
	if s == newLogin {
		return &e.New
	}
	return &e.Old
}

// prune forgets what doesn't count any more. A time that's ahead is from when the clock was wrong.
func (e *entry) prune(now time.Time) {
	if last := now.Add(countedFor); e.Next.After(last) {
		e.Next = last
	}
	for _, list := range []*[]time.Time{&e.Old, &e.New} {
		for i, t := range *list {
			if t.After(now) {
				(*list)[i] = now
			}
		}
		*list = slices.DeleteFunc(*list, func(t time.Time) bool { return now.Sub(t) >= countedFor })
	}
}

// openLedger reads the file, if there's one. One that can't be read is as good as none.
func openLedger(path string) *ledger {
	l := &ledger{path: path, devices: map[string]*entry{}, put: func(devices any) { replaceFile(path, devices) }}
	if path == "" {
		return l
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the eye's own directory
	if err != nil || json.Unmarshal(raw, &l.devices) != nil || l.devices == nil {
		l.devices = map[string]*entry{}
	}
	for id, e := range l.devices {
		if e == nil {
			delete(l.devices, id)
			continue
		}
		e.inFile()
	}
	return l
}

// inFile notes that the file has the entry as it is.
func (e *entry) inFile() { e.stored.old, e.stored.new = len(e.Old) > 0, len(e.New) > 0 }

// only forgets every change but these, by device. What was sent in the last hour still counts: the device doesn't know that
// somebody has changed their mind.
func (l *ledger) only(changes map[string]string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	for id, e := range l.devices {
		if changes[id] != "" && e.Change == changes[id] {
			continue
		}
		e.prune(now)
		switch {
		case changes[id] == "" && len(e.Old)+len(e.New) == 0:
			delete(l.devices, id)
			changed = true
		case e.Change != changes[id]:
			*e = entry{Change: changes[id], Old: e.Old, New: e.New}
			e.inFile()
			changed = true
		}
	}
	for id, change := range changes {
		if l.devices[id] == nil {
			l.devices[id], changed = &entry{Change: change}, true
		}
	}
	if changed {
		l.save()
	}
}

// spend writes down a message before it leaves, or returns false if there have been enough. A person who presses for one is
// allowed it. trusted is whether the device has answered to it in this session. Until then, it's on the disk before it leaves, or
// an eye that stops while it waits for the answer would have forgotten it. After that, one that's waited for isn't worth a write.
func (l *ledger) spend(device string, s side, press, trusted bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.devices[device]
	if e == nil {
		return false // its change is over, and so is whoever asks
	}
	e.prune(now)
	list := e.sent(s)
	most := s.most()
	if trusted {
		most = inAReading
	}
	if len(*list) >= most && !press {
		return false
	}
	*list = append(*list, now)
	if s == newLogin || !trusted || len(*list) > 1 {
		e.inFile()
		l.save()
	}
	return true
}

// answered forgives what a device hasn't answered with a login of a change. What comes after another change has begun says
// nothing about that one.
func (l *ledger) answered(device, change string, s side) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.devices[device]; e != nil && e.Change == change {
		*e.sent(s) = nil
		if s == oldLogin && e.stored.old || s == newLogin && e.stored.new {
			e.inFile()
			l.save()
		}
	}
}

// next is when a login can be sent again. It's zero if that's now.
func (l *ledger) next(device string, s side, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.devices[device]
	if e == nil {
		return time.Time{}
	}
	e.prune(now)
	var at time.Time
	if list := *e.sent(s); len(list) >= s.most() {
		at = list[len(list)-s.most()].Add(countedFor)
	}
	if s == newLogin {
		at = latest(at, e.Next)
	}
	return at
}

// tried notes how it went with the new login of a change, and when it's tried again if that didn't end it. Somebody can have
// changed the login once more meanwhile. Then it says nothing about the newest one.
func (l *ledger) tried(device, change string, now, next time.Time, problem *envelopev1.SnapshotError) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.devices[device]
	if e == nil || e.Change != change {
		return
	}
	e.Tried, e.Next, e.Code, e.Problem = now, latest(e.Next, next), int32(problem.GetCode()), problem.GetMessage()
	if e.Worked = e.Worked || problem == nil; e.Worked {
		e.Old, e.New, e.Next = nil, nil, time.Time{}
	}
	e.inFile()
	l.save()
}

func (l *ledger) worked(device, change string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.devices[device]
	return e != nil && e.Change == change && e.Worked
}

func (l *ledger) health(device, change string) *ChangeHealth {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := &ChangeHealth{ID: change}
	if e := l.devices[device]; e != nil && e.Change == change {
		h.Worked, h.Tried = e.Worked, e.Tried
		if e.Code != 0 {
			h.Problem = &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode(e.Code), Message: e.Problem}
		}
	}
	return h
}

// keep writes down what a device hasn't answered, once a reading has failed.
func (l *ledger) keep(device string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.devices[device]; e != nil {
		e.inFile()
		l.save()
	}
}

// save replaces the file. l.mu is held.
func (l *ledger) save() { l.put(l.devices) }

// replaceFile writes something that the eye remembers. If that fails, everything still works until it restarts.
func replaceFile(path string, v any) {
	if path == "" {
		return
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails once it's been renamed
	_, err = f.Write(append(raw, '\n'))
	if errors.Join(err, f.Close()) == nil {
		_ = os.Rename(f.Name(), path)
	}
}

// changing is whether nobody knows yet that the device takes the new login.
func (d *polled) changing() bool {
	c := d.device.Change
	return c != nil && !d.poller.ledger.worked(d.device.ID, c.ID)
}

var (
	errOnlyNew = &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, wholeDevice: true,
		msg: "the device's login was changed, and it hasn't taken the new one yet. The old one isn't used any more",
	}
	errNewKeptBack = &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, wholeDevice: true,
		msg: "the device takes its new login, and the server keeps that back for now",
	}
	errEnough = &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, wholeDevice: true,
		msg: "the device is there, and doesn't answer to the login that worked last. While that's being changed, it's only asked twice an hour, so that it doesn't lock the user out",
	}
)

// inUse returns the device with the login that it's read with now, and which of the two that is if they're changing. An
// error is why there's none.
func (d *polled) inUse() (Device, side, error) {
	out, c := d.device, d.device.Change
	out.Change = nil
	switch {
	case c == nil:
		return out, 0, nil
	case !d.changing() && c.OnlyNew:
		return out, 0, nil
	case d.changing() && c.OnlyNew:
		return out, 0, errOnlyNew
	case d.changing():
		return out, oldLogin, nil
	case c.New.User == nil && c.New.Community.reveal() == "":
		return out, 0, errNewKeptBack // and never the old one again
	}
	return d.renewed(), 0, nil
}

// renewed returns the device with its new login.
func (d *polled) renewed() Device {
	out, c := d.device, d.device.Change
	out.Change = nil
	if !c.OnlyNew {
		out.Credentials = c.New
	}
	if out.Credentials.User != nil {
		out.MAC, out.MACs = nil, nil // it's only for whoever could read a community string
	}
	return out
}

// watch has a session ask before each message that the device could count as a wrong login.
func (d *polled) watch(s *session, which side, press bool) {
	if which == 0 || which == oldLogin && s.device.Credentials.User == nil {
		return // a community string has no user that could be locked out
	}
	s.unsure = which == oldLogin
	pressed := press
	s.wire.gate = func() error {
		if !d.poller.ledger.spend(d.device.ID, which, pressed, s.trusted, time.Now()) {
			return errEnough
		}
		pressed = false
		return nil
	}
	change := d.device.Change.ID
	s.onAnswer = func() { d.poller.ledger.answered(d.device.ID, change, which) }
}

// untilTry is how long until the new login is tried, or less than 0 if it isn't.
func (d *polled) untilTry() time.Duration {
	c := d.device.Change
	if c == nil || !d.changing() || !c.OnlyNew && c.New.User == nil && c.New.Community.reveal() == "" {
		return -1
	}
	now := time.Now()
	return max(0, d.poller.ledger.next(d.device.ID, newLogin, now).Sub(now))
}

// tryNew asks the device for one value with its new login. How that goes is in its health, and nowhere else: no reading has
// failed. With press, somebody is waiting for it.
func (d *polled) tryNew(ctx context.Context, press bool) error {
	d.trying.Lock()
	defer d.trying.Unlock()
	if !d.changing() {
		return nil
	}
	sent := false
	err := func() error {
		dev := d.renewed()
		s, err := d.open(ctx, &dev, newLimits(dev.MaxRepetitions), newSentry(d.poller.opts.Guard))
		if err != nil {
			return err
		}
		defer s.close()
		s.turn, s.tries = d.turn, 2
		s.timeout *= 2 // there's only one message, and a reading waits as long for an answer the second time
		d.watch(s, newLogin, press)
		gate := s.wire.gate
		s.wire.gate = func() error {
			if sent {
				if dev.Credentials.User == nil {
					return errNoCommunity
				}
				return errNoAnswer // one is all it takes, and nobody knows what the device made of it
			}
			err := gate()
			sent = err == nil
			return err
		}
		vars, err := s.get(ctx, sysUpTime)
		switch {
		case err != nil:
			return err
		case vars[0].value.missing():
			return errSeesNothing
		}
		return nil
	}()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	now, change := time.Now(), d.device.Change.ID
	next := now.Add(countedFor) // whatever the device made of it, or said to it
	if !sent {
		next = now.Add(tryQuiet)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		d.poller.ledger.tried(d.device.ID, change, now, next, snapshotError(err))
		if d.device.Change.OnlyNew {
			if d.failure = snapshotError(err); d.since.IsZero() {
				d.since = now
			}
			d.retry = d.poller.ledger.next(d.device.ID, newLogin, now)
		}
		return err
	}
	d.poller.ledger.tried(d.device.ID, change, now, next, nil)
	d.failures, d.failure, d.since, d.retry = 0, nil, time.Time{}, time.Time{}
	select {
	case d.wake <- struct{}{}:
	default: // it's about to look anyway
	}
	return nil
}

var (
	errNoAnswer = &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, wholeDevice: true,
		msg: "the device is there, and doesn't answer to the new login",
	}
	errNoCommunity = &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, wholeDevice: true,
		msg: "nothing answers to the new community string",
	}
	errSeesNothing = &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, wholeDevice: true,
		msg: "the device knows the new login, and doesn't let it read anything",
	}
)
