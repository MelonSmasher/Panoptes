//go:build integration

package ingest

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Somebody has set a switch by hand, and one day something else may answer at its address. For an hour, nothing of that gets into the history of the one that
// was there. Then surely other hardware is marked, and whatever isn't surely that goes on.
//
// Each reading is its minute and what it says. p12 are the interfaces of the units 1 and 2, m12 the same with one MAC address for each unit, n1 those of unit 1
// without any, l1 with some that software has made up, sAB the serial numbers of the units A and B, tAB the same in other words, and a is a table that says nothing about the hardware. +1 and so on is
// after another start, or something else that has been running for long. ~ isn't signed, and has no clock. At a !, somebody says that it was replaced,
// and at a -, the api ends the wait, because nobody has said anything of the hardware for an hour.
func TestIntegrationOtherHardwareSetByHand(t *testing.T) {
	t.Parallel()
	const stack, one = "0 p12, 5 sAB, 10 p12, 12 a, ", "0 m1, 5 sA, 10 m1, 12 a, "
	const third = "0 p12, 10 p12, 12 a, 22 p12, 82 sDE+2, 92 p45+2, 112 a+2, 122 sDE+2, 131 p45+5, 178 sC+1, "
	for name, test := range map[string]struct {
		readings string
		v2c      bool
		// want is what's marked, by its serial numbers and how many MAC addresses it has, the serial numbers and the ports in the history, when its name, its interfaces
		// and the other table were last taken into that, and since when it's waited for what's there, if it still is.
		want string
	}{
		"the original ports return after a third device sends a serial":   {readings: third + "179 p12", want: "the same; -; 01 02; - 179 12; -"},
		"the third device confirms its own ports":                         {readings: third + "179 p3+1", want: "SNC 3; -; 01 02; - 22 12; -"},
		"a shared serial alone after restart does not confirm identity":   {readings: "0 p1, 5 sA, 10 p1, 12 a, 17 p1, 37 sA, 170 sA+4", want: "the same; SNA; 01; 37 17 12; -"},
		"a partial stack does not inherit a different serial":             {readings: stack + "175 a+5, 195 a+5, 199 sDE+6, 253 p16+8", want: "the same; SNA+SNB; 01 06; 5 253 12; since 175"},
		"an unsigned serial older than the latest interfaces is ignored":  {readings: one + "177 m1+7, 150 sA+6", v2c: true, want: "the same; SNA; 01; 5 177 12; -"},
		"an unverified serial does not become part of a returning device": {readings: "0 p1, 10 p1, 12 a, 185 sA+4, 203 a, 213 p1", v2c: true, want: "the same; -; 01; - 213 203; -"},
		"a single shared serial cannot identify a stack":                  {readings: stack + "15 sA+1", v2c: true, want: "the same; SNA+SNB; 01 02; 5 10 12; -"},
		"returning serial does not claim a previous port":                 {readings: "0 p1, 5 sA, 10 p1, 12 a, 15 m3+1, 20 sA", want: "the same; SNA; 01; 20 10 12; -"},
		"an older unconfirmed interface is not admitted":                  {readings: one + "15 m3+1, 13 m3+1", v2c: true, want: "the same; SNA; 01; 5 10 12; since 15"},
		"other hardware, after 59 minutes":                                {readings: stack + "15 p3+1, 20 sC+1, 21 a+1, 74 p3+1", want: "the same; SNA+SNB; 01 02; 5 10 12; since 15"},
		"other hardware, after an hour":                                   {readings: stack + "15 p3+1, 20 sC+1, 21 a+1, 74 p3+1, 75 p3+1", want: "SNC 3; SNA+SNB; 01 02; 5 10 12; -"},
		"its serial numbers come first":                                   {readings: stack + "15 sC+1, 20 p3+1, 75 p3+1", want: "SNC 3; SNA+SNB; 01 02; 5 10 12; -"},
		"another table comes first":                                       {readings: stack + "15 a+1, 20 p3+1, 75 a+1, 80 p3+1", want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"it starts again and again":                                       {readings: stack + "15 p3+1, 30 p3+2, 45 a+3, 60 p3+4, 75 p3+5", want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"one after the other is there":                                    {readings: stack + "15 p3+1, 20 sC+1, 40 p4+2, 75 p4+2", want: " 3; SNA+SNB; 01 02; 5 10 12; -"},

		"another one for two minutes":                               {readings: stack + "15 p3+1, 16 a+1, 17 p12, 18 a", want: "the same; SNA+SNB; 01 02; 5 17 18; -"},
		"for two minutes, and its interfaces come later":            {readings: stack + "15 sC+1, 16 a+1, 17 a", want: "the same; SNA+SNB; 01 02; 5 10 17; -"},
		"for two minutes, and it has started meanwhile":             {readings: stack + "15 p3+1, 17 a+2, 20 p12+2, 21 a+2", want: "the same; SNA+SNB; 01 02; 5 20 21; -"},
		"for two minutes, twice, an hour apart":                     {readings: stack + "15 p3+1, 17 p12, 75 p3+1, 77 a", want: "the same; SNA+SNB; 01 02; 5 17 77; -"},
		"for an hour, and it's back just before that's decided":     {readings: stack + "15 p3+1, 70 p3+1, 76 a+2, 78 sAB+2, 79 a+2, 80 p12+2", want: "the same; SNA+SNB; 01 02; 78 80 79; -"},
		"one unit, and it's back just before that's decided":        {readings: "0 p1, 5 sA, 10 p1, 12 a, 15 p3+1, 70 p3+1, 76 a+2, 78 sA+2, 79 a+2, 80 p1+2", want: "the same; SNA; 01; 78 80 79; -"},
		"over SNMPv2c, another one for two minutes":                 {readings: stack + "15 p3+1, 16 a+1, 17 p12, 18 a", v2c: true, want: "the same; SNA+SNB; 01 02; 5 17 18; -"},
		"over SNMPv2c, it's back just before that's decided":        {readings: stack + "15 p3+1, 70 p3+1, 76 a, 78 p12, 79 a", v2c: true, want: "the same; SNA+SNB; 01 02; 5 78 79; -"},
		"over SNMPv2c, other hardware":                              {readings: stack + "15 p3+1, 16 a+1, 75 p3+1", v2c: true, want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"over SNMPv2c, its serial numbers come first":               {readings: stack + "15 sC+1, 16 a+1, 20 p3+1, 75 p3+1", v2c: true, want: "SNC 3; SNA+SNB; 01 02; 5 10 12; -"},
		"over SNMPv2c, nobody says since when it has been running":  {readings: "0 p12~, 5 sAB~, 10 p12~, 12 a~, 15 p3~, 45 p3~, 75 p3~", v2c: true, want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"over SNMPv2c, one MAC address, and an older serial number": {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 76 a+1", v2c: true, want: "the same; SNA; 03; 5 75 76; since 15"},

		"over SNMPv2c, its number is written in other words, once": {readings: stack + "15 p12+1, 20 tAB+1, 25 p12+1, 26 a+1", v2c: true, want: "the same; SNA+SNB; 01 02; 5 25 26; -"},
		"twice": {readings: stack + "15 p12+1, 20 tAB+1, 25 p12+1, 200 tAB+1, 205 p12+1, 400 tAB+1, 401 a+1", v2c: true, want: "the same; SNAA+SNBB; 01 02; 400 205 401; -"},
		"twice, and its ports don't follow the second time":     {readings: stack + "15 p12+1, 20 tAB+1, 25 p12+1, 200 tAB+1, 201 a+1", v2c: true, want: "the same; SNA+SNB; 01 02; 5 25 12; since 200"},
		"twice, with other ports in between":                    {readings: stack + "20 tAB+1, 25 p12, 100 p3+2, 102 p12, 200 tAB+1, 205 p12, 400 tAB+1, 401 a+1", v2c: true, want: "the same; SNA+SNB; 01 02; 5 205 12; since 400"},
		"twice, with other ports after it":                      {readings: stack + "20 tAB+1, 25 p12, 200 tAB+1, 202 p3+2, 205 p12, 400 tAB+1, 401 a+1", v2c: true, want: "the same; SNA+SNB; 01 02; 5 205 12; since 400"},
		"twice, with another one's only MAC address after it":   {readings: one + "20 tA+1, 25 m1, 200 tA+1, 202 m3+2, 205 m1, 400 tA+1, 401 a+1", v2c: true, want: "the same; SNA; 01; 5 205 12; since 400"},
		"twice, with the old number in between":                 {readings: stack + "20 tAB+1, 25 p12, 100 sAB, 200 tAB+1, 205 p12, 400 tAB+1, 401 a+1", v2c: true, want: "the same; SNA+SNB; 01 02; 100 205 12; since 400"},
		"it starts again":                                       {readings: stack + "15 a+1, 20 p12+1, 25 a+1", want: "the same; SNA+SNB; 01 02; 5 20 25; -"},
		"it starts, and says who it is":                         {readings: stack + "15 a+1, 20 sAB+1, 25 a+1", want: "the same; SNA+SNB; 01 02; 20 10 25; -"},
		"it starts again, over SNMPv2c":                         {readings: stack + "15 p12+1, 16 a+1", v2c: true, want: "the same; SNA+SNB; 01 02; 5 15 16; -"},
		"an update says its numbers in other words":             {readings: stack + "15 p12+1, 20 tAB+1, 25 p12+1", want: "the same; SNAA+SNBB; 01 02; 20 25 12; -"},
		"that, without a start":                                 {readings: stack + "20 tAB, 25 p12", want: "the same; SNAA+SNBB; 01 02; 20 25 12; -"},
		"other ports while it's running":                        {readings: stack + "15 p3, 16 a", want: "the same; SNA+SNB; 03; 5 15 16; -"},
		"an older eye doesn't say who has signed":               {readings: "0 p12~, 5 sAB~, 10 p12~, 12 a~, 15 a+1, 20 p12+1", want: "the same; SNA+SNB; 01 02; 5 20 15; -"},
		"it says nothing of its hardware":                       {readings: "0 n1, 5 s, 10 n1, 12 a, 15 n1+1, 16 a+1", want: "the same; -; -; 5 15 16; -"},
		"software makes up its MAC addresses":                   {readings: "0 l1, 5 s, 10 l1, 12 a, 15 l1+1, 16 a+1", want: "the same; -; 01; 5 15 16; -"},
		"a stack loses its master":                              {readings: stack + "15 p2+1, 16 a+1, 20 sB+1, 25 p2+1", want: "the same; SNB; 02; 20 25 16; -"},
		"a switch gets two more, and they lead":                 {readings: "0 p1, 5 sA, 10 p1, 12 a, 15 p321+1, 20 sCBA+1, 25 p321+1", want: "the same; SNA+SNB+SNC; 01 02 03; 20 25 12; -"},
		"a new unit starts first, its ports before":             {readings: stack + "15 p3+1, 20 sC+1, 28 p123+1, 29 a+1", want: "the same; SNA+SNB; 01 02 03; 5 28 29; -"},
		"a new unit starts first, its number before":            {readings: stack + "15 sC+1, 20 p3+1, 28 p123+1, 29 a+1", want: "the same; SNA+SNB; 01 02 03; 5 28 29; -"},
		"one unit after the other is replaced":                  {readings: stack + "15 p23, 20 sBC, 25 p23, 30 p34, 35 sCD, 40 p34", want: "the same; SNC+SND; 03 04; 35 40 12; -"},
		"the board with all ports is new, and the chassis said": {readings: "0 p1, 5 sA, 10 p1, 12 a, 15 p3+1, 60 sA+1, 61 a+1, 74 p3+1, 75 p3+1, 76 a+1", want: "the same; SNA; 03; 5 75 76; -"},
		"one MAC address, and another master":                   {readings: "0 m1, 5 sAB, 10 m1, 12 a, 15 m2+1, 16 a+1, 50 sB+1, 51 a+1, 55 m2+1", want: "the same; SNB; 02; 50 55 51; -"},
		"one MAC address, and other hardware":                   {readings: one + "15 m3+1, 20 sC+1, 75 m3+1", want: "SNC 1; SNA; 01; 5 10 12; -"},

		"nobody has said its serial number":                          {readings: one + "15 m3+1, 74 a+1, 75 m3+1, 80 a+1", want: "the same; SNA; 03; 5 75 80; since 15"},
		"nobody has, and it's another one, ten hours later":          {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 80 a+1, 600 sC+1", want: "SNC 1; SNA; 03; 5 75 80; -"},
		"nobody has, and it's the same, ten hours later":             {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 80 a+1, 600 sA+1, 601 a+1, 605 m3+1", want: "the same; SNA; 03; 600 605 601; -"},
		"nobody has, and it starts again":                            {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 80 m3+2, 81 a+2", want: "the same; SNA; 03; 5 80 81; since 15"},
		"nobody has, and it starts, and something else comes first":  {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 80 a+2", want: "the same; SNA; 03; 5 75 80; since 15"},
		"nobody has, and then a third one comes":                     {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 80 m4+2, 81 a+2", want: "the same; SNA; 04; 5 80 81; since 15"},
		"nobody has, and the first one is back":                      {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 80 m1+2, 81 a+2", want: "the same; SNA; 01; 5 80 81; -"},
		"nobody says who it is":                                      {readings: stack + "15 a+1, 45 a+1, 75 a+1, 105 a+1", want: "the same; SNA+SNB; 01 02; 5 10 12; since 15"},
		"nobody does, and then nobody waits any more":                {readings: stack + "15 a+1, 45 a+1, 75 a+1, 76 -, 80 a+1", want: "the same; SNA+SNB; 01 02; 5 10 80; -"},
		"its interfaces don't, after an hour":                        {readings: stack + "15 a+1, 20 n1+1, 74 n1+1", want: "the same; SNA+SNB; 01 02; 5 10 12; since 15"},
		"they don't, and it goes on":                                 {readings: stack + "15 a+1, 20 n1+1, 75 n1+1, 76 a+1", want: "the same; SNA+SNB; -; 5 75 76; since 15"},
		"other hardware without any MAC address":                     {readings: stack + "15 a+1, 20 sC+1, 25 n1+1, 75 n1+1", want: "SNC 0; SNA+SNB; 01 02; 5 10 12; -"},
		"an outage, and then the old one is back":                    {readings: stack + "15 p3+1, 20 p3+1, 81 -, 200 a+2, 205 p12+2, 206 a+2", want: "the same; SNA+SNB; 01 02; 5 205 206; -"},
		"an outage, and then the other one is back":                  {readings: stack + "15 p3+1, 20 p3+1, 81 -, 200 p3+1, 201 a+1, 259 p3+1", want: "the same; SNA+SNB; 01 02; 5 10 12; since 200"},
		"that, for an hour":                                          {readings: stack + "15 p3+1, 20 p3+1, 81 -, 200 p3+1, 201 a+1, 260 p3+1", want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"somebody says that it was replaced":                         {readings: stack + "14 !, 15 a+1, 20 p3+1", want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"that, and its serial numbers come first":                    {readings: stack + "14 !, 15 sC+1", want: "SNC 0; SNA+SNB; 01 02; 5 10 12; -"},
		"that, with one MAC address":                                 {readings: one + "14 !, 15 a+1, 20 m3+1, 21 a+1", want: "the same; SNA; 03; 5 20 21; over since -46"},
		"that, and then its serial number":                           {readings: one + "14 !, 15 a+1, 20 m3+1, 21 a+1, 600 sC+1", want: "SNC 1; SNA; 03; 5 20 21; -"},
		"that, and it's still the old one, and then something else":  {readings: stack + "14 !, 15 a, 20 p3+1, 25 a+1", want: "the same; SNA+SNB; 01 02; 5 10 15; since 20"},
		"that, after something else was noticed":                     {readings: stack + "13 a+1, 14 !, 15 p3+1", want: " 3; SNA+SNB; 01 02; 5 10 12; -"},
		"a reading of the old one comes late":                        {readings: "0 p12, 5 sAB, 10 p12, 15 p3+1, 12 a, 11 p12", want: "the same; SNA+SNB; 01 02; 5 11 12; since 15"},
		"it comes after the other one was heard again":               {readings: stack + "15 a+2, 50 p3+1, 20 p12+2, 51 a+1", want: "the same; SNA+SNB; 01 02; 5 20 12; since 15"},
		"another table of the old one does":                          {readings: stack + "15 p3+1, 50 p3+1, 20 a, 51 a+1", want: "the same; SNA+SNB; 01 02; 5 10 20; since 15"},
		"another table of the other one does":                        {readings: stack + "15 p3+1, 50 p3+1, 49 a+1", want: "the same; SNA+SNB; 01 02; 5 10 12; since 15"},
		"another table does, once it's unclear":                      {readings: one + "15 m3+1, 45 m3+1, 75 m3+1, 74 a+1", want: "the same; SNA; 03; 5 75 74; since 15"},
		"only serial numbers that fit in part, again and again":      {readings: stack + "15 p3+1, 20 sAC+1, 50 sAC+1, 80 sAC+1, 81 a+1", want: "the same; SNA+SNC; 01 02; 80 10 81; since 15"},
		"a board with all ports is new, and the number comes last":   {readings: "0 p1, 5 sA, 10 p1, 12 a, 15 p3+1, 60 p3+1, 80 sA+1, 81 a+1, 85 p3+1", want: "the same; SNA; 03; 80 85 81; -"},
		"a reading of the other one comes late":                      {readings: stack + "15 p3+1, 14 a+1, 13 p3+1", want: "the same; SNA+SNB; 01 02; 5 10 12; since 15"},
		"two readings at one time, and one is of the other hardware": {readings: "0 p12, 5 sAB, 10 p12, 10 sC+1, 11 a", want: "the same; SNA+SNB; 01 02; 5 10 11; -"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newClocked(t)
			c.reads(t, test.v2c)
			for _, reading := range strings.Split(strings.TrimSuffix(test.readings, ", "), ", ") {
				c.says(t, test.v2c, reading)
			}
			minute := func(column string) string {
				return `coalesce(round(extract(epoch FROM ` + column + ` - '` + c.w.at(0).Format("2006-01-02T15:04:05.999999Z07:00") + `'::timestamptz) / 60)::text, '-')`
			}
			c.w.want(t, name, `SELECT concat_ws('; ', coalesce((SELECT array_to_string(h.serial_numbers, '+') || ' ' || cardinality(h.port_macs) FROM infrastructure_hardware h WHERE h.first_at = d.displaced_at AND d.other_at = d.displaced_at), 'the same'),
				coalesce((SELECT string_agg(serial_number, '+' ORDER BY serial_number) FROM infrastructure_units WHERE class = 'chassis' AND serial_number <> ''), '-'),
				coalesce((SELECT string_agg(DISTINCT substr(mac::text, 13, 2), ' ' ORDER BY substr(mac::text, 13, 2)) FROM infrastructure_interfaces), '-'),
				concat_ws(' ', `+minute("s.system_at")+`, `+minute("s.interfaces_at")+`, `+minute("s.addresses_at")+`),
				coalesce((SELECT CASE WHEN `+minute("h.part_since")+` LIKE '-%' THEN 'over ' ELSE '' END || 'since ' || `+minute("h.part_since")+` FROM infrastructure_hardware h WHERE h.part_since IS NOT NULL), '-')) AS a
				FROM infrastructure_devices d LEFT JOIN infrastructure_state s USING (org_id, infrastructure_device_id)`, test.want)
		})
	}
}

// theReading is one of the notation above.
var theReading = regexp.MustCompile(`^(\d+) (?:([!-])|([pmnlsta])([0-9A-Z]*)(?:\+(\d+))?(~?))$`)

// reads has access-1 read over SNMPv3 or SNMPv2c.
func (c *clocked) reads(t *testing.T, v2c bool) {
	t.Helper()
	version, user := "v3", "reader"
	if v2c {
		version, user = "v2c", ""
	}
	c.w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username) VALUES ('acme', 'access-1', 'x', $1, $2)
		ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET version = EXCLUDED.version, username = EXCLUDED.username`, version, user)
}

// says delivers one reading of that notation, or does what the api does then.
func (c *clocked) says(t *testing.T, v2c bool, reading string) {
	t.Helper()
	part := theReading.FindStringSubmatch(reading)
	if part == nil {
		t.Fatalf("what's %q?", reading)
	}
	minute, _ := strconv.Atoi(part[1])
	kind, units, start, unsure := part[3], part[4], 0, part[6] != ""
	var err error
	switch part[2] {
	case "!":
		_, err = inventory.ItWasReplaced(t.Context(), c.w.seen, "acme", "access-1", c.w.at(float64(minute)))
	case "-":
		err = inventory.EndWaits(t.Context(), c.w.seen, c.w.at(float64(minute)))
	}
	if err != nil {
		t.Fatal(err)
	}
	if kind == "" {
		return
	}
	if part[5] != "" {
		start, _ = strconv.Atoi(part[5])
	}
	method := map[string]envelopev1.Method{"s": envelopev1.Method_METHOD_SNMP_SYSTEM, "t": envelopev1.Method_METHOD_SNMP_SYSTEM, "a": envelopev1.Method_METHOD_SNMP_ADDRESSES}[kind]
	if method == 0 {
		method = envelopev1.Method_METHOD_SNMP_INTERFACES
	}
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	c.w.one(t, c.i, c.w.run("east", c.w.at(float64(minute)), method, target, func(x *envelopev1.SnapshotChunk) {
		runs := uint32(60 * (minute + 100 + 1000*start)) //nolint:gosec // it's small
		if !v2c && !unsure {
			x.Header.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04core"), Boots: 3 + uint32(start), Seconds: runs} //nolint:gosec // it's small
		}
		switch kind {
		case "a":
			x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{}}
			return
		case "s", "t":
			var rows []*envelopev1.PhysicalUnitRow
			for i, u := range units {
				serial := "SN" + string(u)
				if kind == "t" {
					serial += string(u)
				}
				rows = append(rows, &envelopev1.PhysicalUnitRow{Index: uint32(i + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String(serial)}) //nolint:gosec // it's small
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("access-1"), Units: rows}}
			return
		}
		said := &envelopev1.SnmpInterfacesRows{}
		for _, u := range units {
			for port := byte(1); port <= 3; port++ {
				unit := byte(u - '0') //nolint:gosec // it's a digit
				i := c.eth(uint32(unit)*10+uint32(port), fmt.Sprintf("%d/%d", unit, port), upNow, -60)
				switch i.Mac = []byte{0, 0, 0x5e, 0, unit, port}; kind {
				case "m":
					i.Mac[5] = 1
				case "n":
					i.Mac = nil
				case "l":
					i.Mac[0] = 2
				}
				said.Interfaces = append(said.Interfaces, i)
			}
		}
		if !unsure {
			said.UpTime = proto.Uint32(100 * runs)
		}
		x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: said}
	}))
}
