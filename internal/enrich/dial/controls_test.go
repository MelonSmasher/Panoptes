package dial

import (
	"errors"
	"net/netip"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Whatever a target says, it can't have the worker connect to a control. And what's excluded holds for controls too.
func TestTargetsAndControlsAreKeptApart(t *testing.T) {
	t.Parallel()
	target, control, excluded := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.200"), netip.MustParseAddr("192.0.2.201")
	d := &Dialer{rules: rules{
		targets: map[netip.Addr]bool{target: true}, exclusions: []netip.Prefix{netip.PrefixFrom(excluded, 32)}, space: "hq", limits: &Limits{},
	}, near: map[netip.Addr]bool{}}
	d.rules.limits.Set(Moment(), map[string][]netip.Prefix{"hq": nil})
	others := d.Controls(&enrichv1.Job{Targets: []*enrichv1.Target{{Ip: target.AsSlice(), Controls: []*enrichv1.Control{{Ip: control.AsSlice()}, {Ip: excluded.AsSlice()}}}}})
	why := func(err error) Why {
		if refused, ok := errors.AsType[*RefusedError](err); ok {
			return refused.Why
		}
		return ""
	}
	for _, c := range []struct {
		what string
		got  Why
		want Why
	}{
		{"a target", why(d.Check(target)), ""},
		{"a control, for the target's dialer", why(d.Check(control)), NotATarget},
		{"a control", why(others.Check(control)), ""},
		{"a target, for the controls' dialer", why(others.Check(target)), NotATarget},
		{"an excluded control", why(others.Check(excluded)), Excluded},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
		}
	}
}
