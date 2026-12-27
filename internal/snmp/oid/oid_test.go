package oid

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]OID{
		"":                 {},
		"1.3.6.1":          {1, 3, 6, 1},
		".1.0.8802.1.1.2":  {1, 0, 8802, 1, 1, 2},
		"1.2.4294967295.0": {1, 2, 4294967295, 0},
	} {
		got, err := Parse(in)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Parse(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"1..2", "1.x", "1.4294967296", "-1", "1.2."} {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %v, want an error", in, got)
		}
	}
	if got := MustParse(".1.3.6").String(); got != "1.3.6" {
		t.Errorf("String() = %q", got)
	}
}

func TestOrder(t *testing.T) {
	t.Parallel()
	want := []string{"1.3", "1.3.6", "1.3.6.0", "1.3.6.2", "1.3.6.10", "1.4"}
	var got []OID
	for _, i := range []int{4, 0, 5, 2, 1, 3} {
		got = append(got, MustParse(want[i]))
	}
	slices.SortFunc(got, Compare)
	for i, o := range got {
		if o.String() != want[i] {
			t.Fatalf("in order: %v, want %v", got, want)
		}
	}
}

func TestPrefix(t *testing.T) {
	t.Parallel()
	column := MustParse("1.3.6.2")
	for in, want := range map[string]bool{"1.3.6.2": true, "1.3.6.2.1": true, "1.3.6.20": false, "1.3.6": false} {
		if got := MustParse(in).HasPrefix(column); got != want {
			t.Errorf("%s under %v: %v", in, column, got)
		}
	}
}

func TestAppendCopies(t *testing.T) {
	t.Parallel()
	base := append(make(OID, 0, 8), 1, 3)
	a, b := base.Append(6), base.Append(7)
	if a.String() != "1.3.6" || b.String() != "1.3.7" {
		t.Errorf("%v and %v share memory", a, b)
	}
}

func TestBytes(t *testing.T) {
	t.Parallel()
	if b, ok := (OID{192, 0, 2, 1}).Bytes(); !ok || !slices.Equal(b, []byte{192, 0, 2, 1}) {
		t.Errorf("%v, %v", b, ok)
	}
	if b, ok := (OID{256}).Bytes(); ok {
		t.Errorf("256 fits in a byte: %v", b)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("")
	f.Add("1.3.6.1.2.1")
	f.Add(".1.0.8802.1.1.2.1.4")
	f.Add("1.2.4294967295.0")
	f.Add("1..2")
	f.Add("1.4294967296")
	f.Add("-1")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		o1, err1 := Parse(s)
		o2, err2 := Parse(s)
		if (err1 == nil) != (err2 == nil) || !slices.Equal(o1, o2) {
			t.Fatalf("nondeterministic Parse(%q): (%v,%v) vs (%v,%v)", s, o1, err1, o2, err2)
		}
		if err1 != nil {
			return
		}
		// Round-trip: String -> Parse must yield identical OID.
		text := o1.String()
		back, err := Parse(text)
		if err != nil || !slices.Equal(back, o1) {
			t.Fatalf("round-trip %q -> %q -> (%v, %v)", s, text, back, err)
		}
		if Compare(o1, back) != 0 || !o1.HasPrefix(back) {
			t.Fatalf("Compare/HasPrefix mismatch for %v", o1)
		}
		if b, ok := o1.Bytes(); ok && len(b) != len(o1) {
			t.Fatalf("Bytes length %d != OID length %d", len(b), len(o1))
		}
	})
}
