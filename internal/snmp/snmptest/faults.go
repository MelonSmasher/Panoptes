package snmptest

import (
	"bytes"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

// Silence makes the agent stop answering.
func Silence() Fault { return func(_ Request, r *Reply) { r.Silent = true } }

// SilentAfter makes the agent stop answering after some more requests.
func SilentAfter(requests int) Fault {
	return func(_ Request, r *Reply) {
		requests--
		r.Silent = r.Silent || requests < 0
	}
}

// Lossy loses every nth answer.
func Lossy(n int) Fault {
	count := 0
	return func(_ Request, r *Reply) {
		count++
		r.Silent = r.Silent || count%n == 0
	}
}

// Slow makes every answer take a while.
func Slow(d time.Duration) Fault { return func(_ Request, r *Reply) { r.Delay += d } }

// InContext limits a fault to one context.
func InContext(context string, f Fault) Fault {
	return func(req Request, r *Reply) {
		if req.Context == context {
			f(req, r)
		}
	}
}

// Unauthorized makes the agent refuse everything, as if the user's group had no access. Use it with
// InContext: that's what a switch does if a VLAN's context isn't in the group's configuration.
func Unauthorized() Fault {
	return func(_ Request, r *Reply) { r.ErrorStatus, r.ErrorIndex, r.Vars = AuthorizationError, 1, nil }
}

// SilentUnder makes the agent say nothing when an answer would have something under this
// name.
func SilentUnder(name string) Fault {
	return under(name, func(r *Reply, _ int) { r.Silent = true })
}

// ErrorUnder makes the agent answer with an error status, such as GenErr, when an answer
// would have something under this name.
func ErrorUnder(name string, status int) Fault {
	return under(name, func(r *Reply, i int) { r.ErrorStatus, r.ErrorIndex, r.Vars = status, i+1, nil })
}

func under(name string, fault func(r *Reply, i int)) Fault {
	prefix := oid.MustParse(name)
	return func(_ Request, r *Reply) {
		for i, v := range r.Vars {
			if v.OID.HasPrefix(prefix) {
				fault(r, i)
				return
			}
		}
	}
}

// SilentOver makes the agent say nothing to a GETBULK for more rows than this. Some devices
// do that, or something on the way there drops an answer that comes in fragments.
func SilentOver(rows int) Fault {
	return func(req Request, r *Reply) {
		r.Silent = r.Silent || req.PDU == GetBulk && req.MaxRepetitions > rows
	}
}

// TooBigOver makes the agent refuse a GETBULK for more rows than this. The standard has it
// send fewer rows instead, and some don't.
func TooBigOver(rows int) Fault {
	return func(req Request, r *Reply) {
		if req.PDU == GetBulk && req.MaxRepetitions > rows {
			r.ErrorStatus, r.Vars = TooBig, nil
		}
	}
}

// AtMost makes the agent answer a GETBULK with no more than this many values, however many
// rows were asked for.
func AtMost(values int) Fault {
	return func(req Request, r *Reply) {
		if req.PDU == GetBulk {
			r.Vars = r.Vars[:min(len(r.Vars), values)]
		}
	}
}

// Garbled makes the agent answer with something that isn't SNMP.
func Garbled() Fault {
	return func(_ Request, r *Reply) { r.Raw = bytes.Repeat([]byte{0x30, 0x84, 0xff}, 9) }
}

// Endless makes a column go on for ever. index and value are for its nth row.
func Endless(column string, index func(n uint32) oid.OID, value func(n uint32) Value) Fault {
	under, n := oid.MustParse(column), uint32(0)
	return func(req Request, r *Reply) {
		if req.PDU != GetBulk || len(req.OIDs) != 1 || !req.OIDs[0].HasPrefix(under) {
			return
		}
		if len(req.OIDs[0]) == len(under) {
			n = 0
		}
		r.ErrorStatus, r.Vars = 0, nil
		for size := 0; len(r.Vars) < req.MaxRepetitions && (size < maxMessage/2 || len(r.Vars) == 0); n++ {
			v := Var{under.Append(index(n)...), value(n)}
			r.Vars = append(r.Vars, v)
			size += len(encodeVar(v))
		}
	}
}

// NextInstead makes the agent answer a GET for something that it doesn't have with what comes after that in the view, as if it were a
// GETNEXT.
func NextInstead(v *View) Fault {
	return func(req Request, r *Reply) {
		if req.PDU != Get {
			return
		}
		for i, o := range req.OIDs {
			if i < len(r.Vars) && (r.Vars[i].Value.Type == NoSuchObject || r.Vars[i].Value.Type == NoSuchInstance) {
				r.Vars[i] = v.next(o)
			}
		}
	}
}

// Shifted makes the agent answer every GET with what comes after it in the view.
func Shifted(v *View) Fault {
	return func(req Request, r *Reply) {
		if req.PDU != Get {
			return
		}
		r.Vars = nil
		for _, o := range req.OIDs {
			r.Vars = append(r.Vars, v.next(o))
		}
	}
}
