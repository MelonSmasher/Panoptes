package match_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// The records are all that the NVD had about these systems in December 2026, but for iDRAC9 without those of other controllers. A
// question mark stands before the reason why something is only possible.
func TestMachines(t *testing.T) {
	t.Parallel()
	var records map[string][]match.Configuration
	read(t, "machines.json", &records)
	const (
		sure, probable = true, false
		// Every AXIS OS before 12.6.28, by the NVD. Axis says that it began with 12.0.
		since12 = " 2025-6298?branches"
		old7214 = "2018-10658 2018-10659 2018-10660 2018-10661 2018-10662 2018-10663 2018-10664 2023-5677"
	)
	telephone := func(model, firmware string) match.Machine {
		return match.Machine{Maker: "Polycom", Model: model, Firmware: firmware, ModelIsSure: sure}
	}
	camera := func(model, firmware string) match.Machine {
		return match.Machine{Maker: "Axis", Model: model, Firmware: firmware, ModelIsSure: sure}
	}
	controller := func(firmware string) match.Machine {
		return match.Machine{Maker: "Dell", Firmware: firmware, Type: "remote management"}
	}
	ilo := func(model, firmware string) match.Machine {
		return match.Machine{Maker: "HP", Model: model, Firmware: firmware, ModelIsSure: sure, Type: "remote management"}
	}
	for _, tt := range []struct {
		is   match.Machine
		want string
	}{
		// Each kind of telephone has its own versions. By those of the VVX, every SoundPoint would be affected.
		{telephone("SoundPoint IP 331", "4.0.14.1579"), "2019-12948"},
		{telephone("SoundPoint IP 331", "4.0.14.1580"), ""},
		{telephone("SoundPoint IP 331", "4.0.15.1009"), ""},
		{telephone("SoundPoint IP 331", "3.2.3.1734"), "2019-12948?older_line"},
		{telephone("VVX 500", "5.9.2.3446"), ""},
		{telephone("VVX 500", "5.9.3.2856"), "2019-12948"},
		{telephone("VVX 500", "5.8.4.4106"), "2019-12948"},
		{match.Machine{Maker: "Polycom", Firmware: "4.0.14.1580"}, "2017-12857?system 2019-12948?system"}, // it could be a VVX

		// 10.12 is repaired by itself. The range before 11.7.57 says nothing about it.
		{camera("P3265-LV", "10.12.165"), "2023-21413 2023-21414 2023-21415 2023-21416 2023-21417 2023-21418 2023-5553?conditional 2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		{camera("P3727-PLE", "10.12.165"), "2023-21413 2023-21415 2023-21416 2023-21417 2023-21418 2023-5553?conditional 2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		{camera("P3265-LV", "10.12.213"), "2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		{camera("P3265-LV", "10.12.276"), strings.TrimSpace(since12)},
		{camera("P3265-LV", "11.11.100"), "2024-47259 2024-47261 2024-8160 2025-0324 2025-0359 2025-0360 2025-0361" + since12},
		{camera("P3265-LV", "11.11.141"), strings.TrimSpace(since12)},
		{camera("P3265-LV", "12.10.37"), ""},
		// The NVD says nothing about 10.5 in 2023-21415. Axis does.
		{camera("P3265-LV", "10.5.60"), "2021-31986 2021-31987 2021-31988 2023-21413 2023-21415 2023-21416 2023-21417 2023-21418 2023-5800 2025-6298"},
		// These two are of no line, and what a record says about one says nothing about them. In 2025-0324, the NVD has 2024 begin with 11.8.
		{camera("P3265-LV", "11.9.40"), "2024-0055 2024-47261 2024-8160 2025-0324 2025-6298"},
		{camera("P3265-LV", "12.5.10"), "2025-30027 2025-3892 2025-4645 2025-5452 2025-5454 2025-5718 2025-6298 2025-6779 2025-8108 " +
			"2026-0541 2026-0802 2026-0804 2026-1185"},
		// It could be an A8207-VE Mk II, for which the NVD only has the repair of the newer line.
		{match.Machine{Maker: "Axis", Model: "P3265-LV", Firmware: "10.12.213", ModelIsSure: probable}, "2023-21414?branches?system 2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		{camera("A8207-VE Mk II", "10.12.213"), "2023-21414?branches 2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		{match.Machine{Maker: "Axis", Model: "P3265-LV", Firmware: "10.12.178", ModelIsSure: probable},
			"2023-21405?system 2023-21413 2023-21414?system 2023-21415 2023-21416 2023-21417 2023-21418 2023-5553?conditional 2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		{camera("A8207-VE", "10.12.178"), "2023-21405?system 2023-21413 2023-21414?branches?system 2023-21415 2023-21416 2023-21417 2023-21418 2023-5553?conditional 2023-5800 2024-0055 2024-47261 2024-8160" + since12},
		// Older ones have a product for each model.
		{camera("P7214", "5.51.4"), old7214},
		{camera("P7214", "5.51.5.1"), "2023-5677"},
		{camera("P7214", "5.51.7.7"), ""},

		// iDRAC9 has two lines, and 7.00.00 can be on a server of either.
		{controller("7.00.00.171"), "2024-25943 2025-22397 2025-26482"},
		{controller("7.00.00.181"), "2024-25943?branches 2025-26482?branches"},
		{controller("7.00.00.184"), "2024-25943?branches 2025-22397?branches 2025-26482?branches"},
		{controller("7.10.30.00"), "2024-25943 2025-22397 2025-26482"},
		{controller("7.20.10.50"), ""},
		// Each iLO has its own versions, on every server that it's in.
		{ilo("iLO 5", "2.43"), "2021-29201 2022-28637 2023-28083 2023-30911"},
		{ilo("iLO 5", "2.72"), "2023-28083 2023-30911 2023-50272"},
		{ilo("iLO 5", "3.00"), "2023-50272"},
		{ilo("iLO 5", "3.01"), ""},
		{ilo("iLO 6", "1.55"), "2023-50272 2026-63457"},
		{ilo("iLO 6", "1.78"), ""},
		{ilo("iLO 4", "2.61"), "2019-11982 2021-29201 2023-28083"},
		{ilo("iLO 4", "2.82"), ""},
		{ilo("iLO 7", "1.05"), ""}, // the NVD has no record with it yet
		{controller("5.00.10.00"), "2021-36347 2021-36348 2022-24422 2022-34435 2024-25943 2025-26482"},
	} {
		it, ok := match.Runs(tt.is)
		if !ok || !it.ByFirmware || it.Version != tt.is.Firmware {
			t.Fatalf("%+v runs %+v, %t", tt.is, it, ok)
		}
		s := match.New(it.Service())
		var got []string
		for id, configurations := range records {
			if m, ok := s.Consider(id, configurations, nil); ok {
				one := strings.TrimPrefix(id, "CVE-")
				for _, c := range m.Caveats {
					one += "?" + string(c)
				}
				if (m.Confidence == match.Likely) == strings.Contains(one, "?") {
					t.Errorf("%+v: %s is %s with %v", tt.is, id, m.Confidence, m.Caveats)
				}
				got = append(got, one)
			}
		}
		want := strings.Fields(tt.want)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s %s %s has\n %v, want\n %v", tt.is.Maker, tt.is.Model, tt.is.Firmware, got, want)
		}
	}

	for _, m := range []match.Machine{
		{Maker: "Dell", Firmware: "7.00.00.181"}, controller("2.61.60.60"), controller("1.20.25.00"), controller("7.0.0.1"), // which one is it?
		{Maker: "Axis", Firmware: "5.51.5.1"}, camera("P7214", "latest"), telephone("VVX 500", "5.9"), {Maker: "Example", Firmware: "10.12.165"},
		ilo("iLO", "2.72"), ilo("iLO 5", "2.72.1"), {Maker: "HP", Model: "iLO 5", Firmware: "2.72"},
	} {
		if it, ok := match.Runs(m); ok {
			t.Errorf("%+v runs %+v", m, it)
		}
	}
}

// What to update to is of the same line, and for the same machine. What only another line would end is no reason to go further.
func TestWhatToUpdateAMachineTo(t *testing.T) {
	t.Parallel()
	var all map[string][]match.Configuration
	read(t, "machines.json", &all)
	var records []match.Record
	for id, configurations := range all {
		records = append(records, match.Record{CVE: id, NVD: configurations})
	}
	for _, tt := range []struct {
		is   match.Machine
		want string
	}{
		{match.Machine{Maker: "Axis", Model: "P3265-LV", Firmware: "10.12.165", ModelIsSure: true}, "10.12.276"},
		{match.Machine{Maker: "Axis", Model: "P3265-LV", Firmware: "11.11.100", ModelIsSure: true}, "11.11.141"},
		{match.Machine{Maker: "Polycom", Model: "SoundPoint IP 331", Firmware: "4.0.14.1579", ModelIsSure: true}, "4.0.14.1580"},
		{match.Machine{Maker: "Polycom", Model: "VVX 500", Firmware: "5.9.3.2856", ModelIsSure: true}, "5.9.3.2857"},
		{match.Machine{Maker: "Dell", Firmware: "5.00.10.00", Type: "remote management"}, "7.00.00.181"},
		{match.Machine{Maker: "Dell", Firmware: "7.10.30.00", Type: "remote management"}, "7.20.10.50"},
		{match.Machine{Maker: "HP", Model: "iLO 5", Firmware: "2.43", ModelIsSure: true}, "later than 3.00"},
	} {
		it, ok := match.Runs(tt.is)
		if !ok {
			t.Fatalf("%+v can't be compared", tt.is)
		}
		r := match.RepairOf(it.Service(), records)
		got := r.Version
		if r.Later {
			got = "later than " + got
		}
		if got != tt.want {
			t.Errorf("%s %s %s: %q, want %q", tt.is.Maker, tt.is.Model, tt.is.Firmware, got, tt.want)
		}
	}
}

// The versions are those of the makers: 10.6r1a comes after 10.6r1. Which one repairs it depends on the model.
func TestHiveOS(t *testing.T) {
	t.Parallel()
	var all map[string][]match.Configuration
	read(t, "machines.json", &all)
	const known, unknown = true, false
	for _, tt := range []struct {
		model, version string
		sure           bool
		want, update   string
	}{
		{"AP305C", "10.0r8a", known, "35802 35803", "10.6r2"},
		{"AP305C", "10.5r4", known, "35802 35803", "10.6r2"},
		{"AP305C", "10.6r1", known, "35803", "10.6r2"},
		{"AP305C", "10.6r1a", known, "35803", "10.6r2"},
		{"AP305C", "10.6r2", known, "", ""},
		{"AP305C", "10.6r10", known, "", ""},
		{"AP130", "10.6r1a", known, "35803", "10.6r5"},
		{"AP130", "10.6r5", known, "", ""},
		{"AP550", "10.6r4", known, "35802 35803", "10.6r5"},
		{"AP999", "10.5r4", known, "", ""}, // the NVD doesn't list it
		{"AP305C", "10.5r4", unknown, "35802?system 35803?system", ""},
		{"", "10.6r4", unknown, "35802?system 35803?system", ""},
		{"", "10.6r5", unknown, "", ""},
	} {
		it, ok := match.Runs(match.Machine{System: "hiveos", Version: tt.version, Firmware: tt.version, Maker: "Extreme Networks", Model: tt.model, ModelIsSure: tt.sure})
		if !ok || it.ByFirmware || it.Version != tt.version {
			t.Fatalf("%s runs %+v, %t", tt.version, it, ok)
		}
		var got []string
		var records []match.Record
		for id, configurations := range all {
			records = append(records, match.Record{CVE: id, NVD: configurations})
			if m, ok := match.New(it.Service()).Consider(id, configurations, nil); ok {
				one := strings.TrimPrefix(id, "CVE-2023-")
				for _, c := range m.Caveats {
					one += "?" + string(c)
				}
				if (m.Confidence == match.Likely) == strings.Contains(one, "?") {
					t.Errorf("%s %s: %s is %s with %v", tt.model, tt.version, id, m.Confidence, m.Caveats)
				}
				got = append(got, one)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, strings.Fields(tt.want)) {
			t.Errorf("%s %s has %v, want %s", tt.model, tt.version, got, tt.want)
		}
		if tt.update != "" {
			if r := match.RepairOf(it.Service(), records); r.Version != tt.update || r.Later {
				t.Errorf("%s %s: update to %+v, want %s", tt.model, tt.version, r, tt.update)
			}
		}
	}
	// Most of them don't say their version, or only the word "Engine".
	for _, version := range []string{"", "Engine", "10.6", "10.6r1a-build"} {
		if it, ok := match.Runs(match.Machine{System: "hiveos", Version: version, Maker: "Extreme Networks"}); ok {
			t.Errorf("%q runs %+v", version, it)
		}
	}
}

// A maker's notice is filed as a system or as an application by the product's name. If the device's own name were filed otherwise, no
// line of notices.txt would ever be about it, and nobody would notice.
func TestRunsAreFiledAsTheNoticesAre(t *testing.T) {
	t.Parallel()
	for _, m := range []match.Machine{
		{System: "exos", Version: "31.7.1.4"}, {System: "hiveos", Version: "10.6r1"},
		{Maker: "HP", Firmware: "2309025_582092"}, {Maker: "HP", Firmware: "2410028_055003"}, {Maker: "HP", Firmware: "2507252_046123"},
		{Maker: "Polycom", Firmware: "5.9.3.2856"}, {Maker: "Axis", Firmware: "10.12.165"}, {Maker: "Axis", Model: "P7214", Firmware: "5.51.4", ModelIsSure: true},
		{Maker: "Dell", Firmware: "7.00.00.171", Type: "remote management"}, {Maker: "HP", Model: "iLO 4", Firmware: "2.61", ModelIsSure: true, Type: "remote management"},
		{Maker: "HP", Model: "iLO 7", Firmware: "1.05", ModelIsSure: true, Type: "remote management"},
		{System: "pan-os", Firmware: "11.1.2-h16"}, {System: "junos", Version: "23.2R1-S2.3"}, {System: "junos", Version: "23.2R1.11-EVO"}, {System: "eos", Version: "4.33.1F"},
	} {
		it, ok := match.Runs(m)
		n, err := cpe.Parse(it.CPE)
		if !ok || err != nil || n.Part != n.Key().Part() {
			t.Errorf("%+v runs %q, and the notices would have it as %q (%t, %v)", m, it.CPE, n.Key().Part(), ok, err)
		}
	}
}

// A record can have a configuration for each model. What it says about a line on one of them settles nothing for another one.
func TestLinesByMachine(t *testing.T) {
	t.Parallel()
	on := func(model string, c match.Criterion) match.Configuration {
		c.Vulnerable = true
		if c.Criteria == "" {
			c.Criteria = "cpe:2.3:o:axis:axis_os:*:*:*:*:*:*:*:*"
		}
		nodes := []match.Node{{Operator: "OR", Criteria: []match.Criterion{c}}}
		if model == "" {
			return match.Configuration{Nodes: nodes}
		}
		return match.Configuration{Operator: "AND", Nodes: append(nodes, match.Node{Operator: "OR", Criteria: []match.Criterion{{Criteria: "cpe:2.3:h:axis:" + model + ":-:*:*:*:*:*:*:*"}}})}
	}
	before := func(v string) match.Criterion { return match.Criterion{EndExcluding: v} }
	eachModel := []match.Configuration{on("p3265", before("10.12.178")), on("q1656", match.Criterion{StartIncluding: "9.80", EndExcluding: "9.80.47"})}
	sameModel := []match.Configuration{on("p3265", before("10.12.178")), on("p3265", match.Criterion{StartIncluding: "9.80", EndExcluding: "9.80.47"})}
	everything := []match.Configuration{on("", match.Criterion{}), on("", match.Criterion{Criteria: "cpe:2.3:o:axis:axis_os_2022:*:*:*:*:*:*:*:*", EndExcluding: "10.12.213"})}
	forOne := []match.Configuration{on("p3265", match.Criterion{}), on("q1656", match.Criterion{Criteria: "cpe:2.3:o:axis:axis_os_2022:*:*:*:*:*:*:*:*", EndExcluding: "10.12.213"})}
	year := func(from string) []match.Configuration {
		return []match.Configuration{on("", match.Criterion{Criteria: "cpe:2.3:o:axis:axis_os_2024:*:*:*:*:lts:*:*:*", StartIncluding: from, EndExcluding: "11.11.126"})}
	}
	active := []match.Configuration{on("", match.Criterion{Criteria: "cpe:2.3:o:axis:axis_os:*:*:*:*:active:*:*:*", EndExcluding: "12.6.28"})}
	for _, tt := range []struct {
		what, model, version string
		record               []match.Configuration
		want                 string
	}{
		{"the other model's line", "P3265", "9.80.20", eachModel, "possible branches"},
		{"its own line", "P3265", "10.12.100", eachModel, "likely"},
		{"its own line, repaired", "P3265", "10.12.178", eachModel, ""},
		{"that other model", "Q1656", "9.80.20", eachModel, "likely"},
		{"that other model, repaired", "Q1656", "9.80.47", eachModel, ""},
		{"nobody knows which", "", "9.80.20", eachModel, "possible system"},
		{"nobody knows which, and one of them is repaired", "", "9.80.47", eachModel, "possible branches system"},
		{"the same model in both", "P3265", "9.80.47", sameModel, ""},
		{"the same model in both, whichever it is", "", "9.80.47", sameModel, ""},
		{"all versions, and its line has an end", "P3265", "10.12.213", everything, ""},
		{"all versions, and it's before that end", "P3265", "10.12.100", everything, "likely"},
		{"all versions, and another line", "P3265", "9.80.20", everything, "possible branches every_version"},
		{"all versions of this model, and another one's end", "P3265", "10.12.213", forOne, "possible branches every_version"},
		{"the name of its own line", "P3265", "11.11.100", year(""), "likely"},
		{"the name of a newer line", "P3265", "10.12.213", year(""), ""},
		{"the name of a line, and it is of none", "P3265", "11.9.40", year(""), ""},
		{"the name of a line that is said to begin earlier", "P3265", "11.9.40", year("11.8.0"), "likely"},
		{"what is no line, and it is of none", "P3265", "12.5.10", active, "likely"},
		{"what is no line, and it is of one", "P3265", "11.11.141", active, "possible branches"},
	} {
		it, ok := match.Runs(match.Machine{Maker: "Axis", Model: tt.model, Firmware: tt.version, ModelIsSure: tt.model != ""})
		if !ok {
			t.Fatalf("%s: it can't be compared", tt.what)
		}
		m, ok := match.New(it.Service()).Evaluate(tt.record)
		var caveats []string
		for _, c := range m.Caveats {
			caveats = append(caveats, string(c))
		}
		slices.Sort(caveats)
		if got := strings.Join(append([]string{string(m.Confidence)}, caveats...), " "); got != tt.want || ok != (tt.want != "") {
			t.Errorf("%s: %q, want %q", tt.what, got, tt.want)
		}
	}
}

// Two CVEs about HiveOS name no product and no version. Only Extreme's notices do, by model.
func TestWhatOnlyANoticeDescribes(t *testing.T) {
	t.Parallel()
	for _, cve := range []string{"CVE-2023-46272", "CVE-2023-46273"} {
		if got := match.Noticed(cve); len(got) != 1 || got[0] != (cpe.Product{Vendor: "extremenetworks", Name: "iq_engine"}) || !slices.Contains(match.WithNotices(), cve) {
			t.Errorf("the notices about %s are for %v", cve, got)
		}
		for version, want := range map[string]bool{"10.0r8a": true, "10.6r1a": true, "10.6r4": true, "10.6r5": false, "10.7r1": false} {
			it, ok := match.Runs(match.Machine{System: "hiveos", Version: version, Maker: "Extreme Networks", Model: "AP305C", ModelIsSure: true})
			if !ok {
				t.Fatalf("%s can't be compared", version)
			}
			m, ok := match.New(it.Service()).Consider(cve, nil, nil)
			if ok != want || ok && (m.Confidence != match.Possible || m.Source != match.Vendor || !slices.Equal(m.Caveats, []match.Caveat{match.Conditional})) {
				t.Errorf("%s for %s: %t, %+v; want %t", cve, version, ok, m, want)
			}
			if n, noticed := match.NoticeFor(cve, it.CPE, nil); noticed != want || want && n.By != "Extreme" {
				t.Errorf("%s for %s: the notice is %+v, %t", cve, version, n, noticed)
			}
		}
	}
	if got := match.Noticed("CVE-2024-0001"); len(got) != 0 {
		t.Errorf("a CVE without a notice is about %v", got)
	}
}
