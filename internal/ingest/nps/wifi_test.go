package nps

import (
	"strings"
	"testing"
	"time"
)

func TestWifiName(t *testing.T) {
	const radio = "02-00-5E-00-53-10:"
	long := strings.Repeat("a", 32)
	for _, c := range []struct{ station, want string }{
		{radio + "Example", "Example"},
		{"02:00:5e:00:53:10:Example", "Example"},
		{"0200.5e00.5310:Example", "Example"},
		{"02005E005310:Example", "Example"},
		{radio + "Example: 2nd floor", "Example: 2nd floor"},
		{radio + " Example ", " Example "}, // it's called that
		{radio + "Café", "Café"},
		{radio + long, long},
		{radio + long + "a", ""},
		{radio + strings.Repeat("é", 16), strings.Repeat("é", 16)},
		{radio + strings.Repeat("é", 17), ""}, // 34 bytes
		{"", ""},
		{"02-00-5E-00-53-10", ""},
		{radio, ""},
		{radio + "  ", ""},
		{"Example", ""},
		{"ap-lobby:Example", ""},
		{"02-00-5E-00-53:Example", ""},
		{"02-00:5E-00-53-10:Example", ""},
		{"02-00-5E-00-53-1G:Example", ""},
		{" " + radio + "Example", ""},
		{radio + "Exam\x00ple", ""},
		{radio + "Exam\nple", ""},
		{radio + "Exam\u202eple", ""},
		{radio + "Exam\ufffdple", ""},
		{radio + "Exam\xffple", ""},
		{radio + strings.Repeat("a", 5000), ""},
	} {
		r := sampleRecord(time.Now())
		r.CalledStationID = c.station
		if got := r.wifi(); got != c.want {
			t.Errorf("%q is the Wi-Fi %q, want %q", c.station, got, c.want)
		}
		// Whatever it is, the sign-in counts, also once it has waited in the database.
		for range 2 {
			if kind, _ := r.classify(); kind != "person" || r.wifi() != c.want {
				t.Errorf("%q made it %q on %q, want a person on %q", c.station, kind, r.wifi(), c.want)
			}
		}
		if c.want == "" && r.CalledStationID != "" {
			t.Errorf("%q was kept", c.station)
		}
		wired := r
		wired.CalledStationID, wired.Port = c.station, "Ethernet"
		refused := r
		refused.CalledStationID, refused.Event = c.station, 6273
		if wired.wifi() != "" || refused.wifi() != "" {
			t.Errorf("%q gave a Wi-Fi to a cable or to who was refused", c.station)
		}
	}
}

func TestJoins(t *testing.T) {
	start := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	at := func(minute int, name string) Record {
		r := sampleRecord(start.Add(time.Duration(minute) * time.Minute))
		r.Number = int64(minute) + 1
		if name != "" {
			r.CalledStationID = "02-00-5E-00-53-10:" + name
		}
		return r
	}
	for name, c := range map[string]struct {
		records []Record
		want    string
		last    int
		since   int
		always  bool
	}{
		"one":                  {[]Record{at(3, "Staff")}, "Staff", 3, 3, true},
		"several":              {[]Record{at(3, "Staff"), at(1, "Staff"), at(2, "Staff")}, "Staff", 3, 1, true},
		"another in between":   {[]Record{at(1, "Staff"), at(2, "Guests"), at(3, "Staff"), at(4, "Staff")}, "Staff", 4, 3, false},
		"another before":       {[]Record{at(1, "Guests"), at(2, "Staff")}, "Staff", 2, 2, false},
		"one without a name":   {[]Record{at(1, "Staff"), at(2, ""), at(3, "Staff")}, "Staff", 3, 1, true},
		"the last has no name": {[]Record{at(1, "Staff"), at(2, "")}, "Staff", 1, 1, true},
	} {
		got := joins(c.records)
		if len(got) != 1 || got[0].name != c.want || !got[0].At.Equal(at(c.last, "").At) || !got[0].since.Equal(at(c.since, "").At) || got[0].always != c.always {
			t.Errorf("%s: %+v", name, got)
		}
	}
	other := at(1, "Guests")
	other.MAC = "02:00:5e:00:53:02"
	if got := joins([]Record{other, at(5, "Staff")}); len(got) != 2 || got[0].MAC != testMAC || got[0].name != "Staff" || got[1].name != "Guests" {
		t.Errorf("two devices: %+v", got)
	}
	if got := joins([]Record{at(1, "")}); len(got) != 0 {
		t.Errorf("without a name: %+v", got)
	}
}
