package chosen

import (
	"testing"
	"time"
)

func TestWhatCountsOfTwo(t *testing.T) {
	t.Parallel()
	yes, no, other := &Word{Allowed: true, By: "u"}, &Word{By: "v"}, &Word{Allowed: true, By: "w"}
	const day = 24 * time.Hour
	for _, tt := range []struct{ a, b, both, no Choice }{
		{Choice{}, Choice{}, Choice{}, Choice{}},
		{Choice{Off: true}, Choice{Every: day}, Choice{Off: true, Every: day}, Choice{Off: true}},
		{Choice{Every: day, Full: true}, Choice{Every: 7 * day}, Choice{Every: 7 * day}, Choice{}},
		{Choice{Full: true, VNC: yes}, Choice{Full: true, VNC: no}, Choice{Full: true, VNC: no}, Choice{}},
		{Choice{VNC: no, Camera: yes}, Choice{VNC: yes}, Choice{VNC: no}, Choice{VNC: no}},
		{Choice{Camera: yes}, Choice{Camera: other}, Choice{Camera: yes}, Choice{}},
	} {
		if got := tt.a.And(tt.b); got != tt.both {
			t.Errorf("%+v and %+v are %+v, want %+v", tt.a, tt.b, got, tt.both)
		}
		if got := tt.a.No(); got != tt.no {
			t.Errorf("the no in %+v is %+v, want %+v", tt.a, got, tt.no)
		}
	}
}
