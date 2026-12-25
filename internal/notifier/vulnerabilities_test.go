package notifier

import (
	"testing"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// An event about vulnerabilities that nobody took care of would come without naming them.
func TestEveryVulnerabilityEventIsDescribed(t *testing.T) {
	t.Parallel()
	about := 0
	fields := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		ev := &eventsv1.Event{}
		m := ev.ProtoReflect()
		m.Set(f, m.NewField(f))
		if f.Message().Fields().ByName("vulnerabilities") == nil {
			if vulnerabilitiesOf(ev) != nil {
				t.Errorf("%s isn't about vulnerabilities", f.Name())
			}
			continue
		}
		about++
		if vulnerabilitiesOf(ev) == nil || triggerOf(ev) == "" {
			t.Errorf("%s is about vulnerabilities, but nobody can subscribe to it, or its alerts don't name them", f.Name())
		}
	}
	if about != 3 {
		t.Errorf("there are %d events about vulnerabilities, want 3", about)
	}
}

func TestPercent(t *testing.T) {
	t.Parallel()
	for p, want := range map[float32]string{0: "0%", 0.00042: "under 1%", 0.0099: "under 1%", 0.01: "1%", 0.125: "13%", 0.94: "94%", 1: "100%"} {
		if got := percent(p); got != want {
			t.Errorf("%v is written %q, want %q", p, got, want)
		}
	}
}

func TestNumber(t *testing.T) {
	t.Parallel()
	if got := number(nil); got != nil {
		t.Errorf("nothing is %v", got)
	}
	for _, want := range []float64{0, 0.94, 9.8, 10, 0.00042} {
		v := float32(want)
		if got := number(&v); got != want {
			t.Errorf("%v became %v", want, got)
		}
	}
}
