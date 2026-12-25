package api

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestCheckEdit(t *testing.T) {
	t.Parallel()
	text := func(s string) *string { return &s }
	tags := func(tags ...string) *apiv1.UpdateDeviceRequest_Tags {
		return &apiv1.UpdateDeviceRequest_Tags{Tags: tags}
	}
	e, err := checkEdit(&apiv1.UpdateDeviceRequest{Name: text("  Front desk "), Notes: text("a\r\n\tb\n"), Tags: tags("b", " a ", "B", "a")})
	if err != nil {
		t.Fatal(err)
	}
	if *e.name != "Front desk" || *e.notes != "a\n\tb" || cmp.Diff([]string{"a", "b"}, e.tags) != "" || !e.setTags || e.known != nil {
		t.Errorf("got %q, %q, %q, %v", *e.name, *e.notes, e.tags, e.known)
	}
	if e, err := checkEdit(&apiv1.UpdateDeviceRequest{}); err != nil || e.name != nil || e.notes != nil || e.setTags {
		t.Errorf("no changes: %+v, %v", e, err)
	}
	if e, err := checkEdit(&apiv1.UpdateDeviceRequest{Name: text(""), Tags: tags()}); err != nil || *e.name != "" || !e.setTags || len(e.tags) != 0 {
		t.Errorf("removing them: %+v, %v", e, err)
	}
	many := make([]string, 101)
	for i := range many {
		many[i] = strings.Repeat("x", i+1)
	}
	for what, r := range map[string]*apiv1.UpdateDeviceRequest{
		"a name of two lines":    {Name: text("a\nb")},
		"a name that's too long": {Name: text(strings.Repeat("x", 201))},
		"a name that hides":      {Name: text("a\u202eb")},
		"notes with a NUL":       {Notes: text("a\x00b")},
		"endless notes":          {Notes: text(strings.Repeat("x", 10001))},
		"an empty tag":           {Tags: tags("a", " ")},
		"a tag that's too long":  {Tags: tags(strings.Repeat("x", 101))},
		"too many tags":          {Tags: tags(many...)},
	} {
		if _, err := checkEdit(r); err == nil {
			t.Errorf("%s is fine", what)
		}
	}
}

func TestPosition(t *testing.T) {
	t.Parallel()
	p := position{time.Date(2026, 12, 22, 12, 0, 0, 123456000, time.UTC), "started dev mdns 80 tcp Fröhlich \xff 🦀"}
	got, err := parsePosition(p.String())
	if err != nil || !got.at.Equal(p.at) || got.key != strings.ToValidUTF8(p.key, "") {
		t.Errorf("%v comes back as %v, %v", p, got, err)
	}
	for _, bad := range []string{"x", "!!", "eCB5", position{key: "a\x00"}.String()} {
		if p, err := parsePosition(bad); err == nil {
			t.Errorf("%q is read as %v", bad, p)
		}
	}
}
