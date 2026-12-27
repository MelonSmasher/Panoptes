package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// handOver is for gear that an administrator has set by hand, one device at a time. With one press, its network looks
// after it: with the network's login, by the network's eyes, and wherever it moves. Its history stays.
//
// The network's login is tried on it first, next to its own one, which goes on. Only once that has worked it's the
// network's. If it doesn't, nothing changes, and the list says why. See tender.takeOver.
func (n *gearNetwork) handOver(ctx context.Context, tx pgx.Tx, orgID string, list []*find) error {
	var ips []netip.Addr
	for _, f := range list {
		if f.byHand != nil {
			ips = append(ips, f.readAt)
		}
	}
	if len(ips) == 0 {
		return nil
	}
	about, err := mayuse.AtAddresses(ctx, tx, orgID, n.space, ips)
	if err != nil {
		return err
	}
	for _, f := range list {
		if f.byHand == nil {
			continue
		}
		if f.byHand.port != mayuse.Port {
			f.HandOverProblem = fmt.Sprintf("in a network with gear, only port %d is asked, and it's read on port %d", mayuse.Port, f.byHand.port)
			continue
		}
		if f.byHand.version != "v3" {
			f.HandOverProblem = "it's read over SNMPv2c, and only what's read over SNMPv3 can be handed over"
			continue
		}
		if f.byHand.changing {
			// The network has the new one, which nobody has answered to. Trying that for this as well would be one more wrong try.
			f.HandOverProblem = "its login is being changed, and it hasn't taken the new one yet"
			continue
		}
		// While it goes on by itself, there's nothing to press.
		if !f.byHand.pressed.After(n.widened) || n.tryHandOver(f, about[f.readAt]) {
			f.HandOverKey = n.handOverKey(f)
		}
	}
	return nil
}

func (n *gearNetwork) handOverKey(f *find) string {
	h := sha256.Sum256(fmt.Appendf(nil, "hand over|%s|%s|%s", n.GetManagementNetworkId(), f.GetRecord().GetId(), f.readAt))
	return hex.EncodeToString(h[:16])
}

// tryHandOver says which login of the network is tried next on something that's to be handed over, or why none is. over
// says that it doesn't go on now, whether for good or until somebody has seen to something. Then somebody can press again.
func (n *gearNetwork) tryHandOver(f *find, a mayuse.Asked) (over bool) {
	const asBefore = ", so it's still read with its own"
	refused, silent, inVain, other := map[string]bool{}, map[string]int{}, 0, 0
	var last *gearTry
	for _, t := range n.tries[f.readAt] { // the last one first
		if t.handOver != f.GetRecord().GetId() || t.made.Before(f.byHand.pressed) {
			continue
		}
		if last == nil {
			last = &t
		}
		switch t.state {
		case "refused":
			for _, l := range n.logins {
				refused[l.id] = refused[l.id] || l.id == t.login && l.entered.Equal(t.entered)
			}
		case "silent":
			if n.asEntered(t) {
				silent[t.login]++
				inVain++
			}
		case "other":
			other++
		}
	}
	if last != nil && last.state == "trying" {
		f.Why = "it gets the network's login, and until that has worked, it's read with its own"
		return false
	}
	if last != nil && last.state == "unclear" {
		f.Why, f.Help = last.why+asBefore, "look at what's at its address"
		return true
	}
	// Whoever presses has a deleted switch looked after again if this is that one. If only somebody at its address is, or nobody has read
	// this one yet, they haven't said that.
	if deleted := mayuse.Deleted.Because(mayuse.About{}); len(f.deleted) > 0 || last != nil && last.state == "dropped" && last.why == deleted {
		f.Why, f.Help = deleted+asBefore, ""
		return true
	}
	// The login that it's read with comes first, if the network has it. That one works. If it says nothing to that, each of the others gets a turn
	// before any gets a second one.
	var login *gearLogin
	for i := range n.logins {
		l := &n.logins[i]
		if !l.v3 || refused[l.id] {
			continue
		}
		if login == nil || silent[l.id] < silent[login.id] || silent[l.id] == silent[login.id] && l.id == f.byHand.login {
			login = l
		}
	}
	a.Login, a.Port, a.Pressed, a.Network = mayuse.V3, mayuse.Port, true, &mayuse.Network{HasLogin: true, HasEye: true}
	answers := slices.Clone(f.answers)
	slices.SortStableFunc(answers, n.better)
	why := mayuse.Yes
	for _, x := range answers {
		if x.ip != f.readAt {
			continue
		}
		a.EyeLetIn, a.EyeSaysWhere, a.Unreachable = n.letIn[x.eye], n.ready[x.eye], n.plan.unreadable(x.eye, x.ip, n.space, n.GetAddressSpace().GetName())
		if why = mayuse.May(a); why == mayuse.Yes {
			f.target = x
			break
		}
	}
	switch {
	case login == nil:
		f.Why, f.Help = "it refused every login of the network"+asBefore, "enter the network's user and passphrases on the device, and it's looked after with the next change of the network"
		return true
	case other >= maxSilent, silent[login.id] > 0 && inVain+other >= maxSilent:
		f.Why, f.Help = "it hasn't answered with "+n.named(silent)+asBefore, "check on the device whether that user may read it, with encryption, and it's looked after with the next change of the network"
		return true
	case why != mayuse.Yes:
		f.Why, f.Help = why.Because(mayuse.About{})+asBefore, why.Help(mayuse.About{})
		return true
	case f.target.eye == "" && n.notAsked(f):
		// The network was named a moment ago, say. That's no fault of the device.
		f.Why, f.Help = n.waitsForEyes()
		f.Why += asBefore
	case f.target.eye == "":
		f.Why, f.Help = "no eye of the network has got an answer from it over SNMPv3 yet"+asBefore, "turn on SNMPv3 on the device, and wait for the eyes, which ask each address once a day"
		return true
	case last != nil && last.ended != nil && !future(*last.ended, n.now) && n.now.Before(last.ended.Add(betweenTries)):
		next := last.ended.Add(betweenTries)
		f.Why, f.NextTryAt = "it gets the network's login again in a few minutes"+asBefore, timestamp(&next)
	default:
		f.login, f.wanted, f.pressed, f.handOver = login.id, true, true, true
		f.Why = "it gets the network's login within a minute" + asBefore
	}
	return false
}
