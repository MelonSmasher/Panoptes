//go:build integration

package api

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

func adds(tag string, ids ...string) *apiv1.UpdateDevicesRequest {
	return &apiv1.UpdateDevicesRequest{DeviceIds: ids, Change: &apiv1.UpdateDevicesRequest_AddTag{AddTag: tag}}
}

func takesOff(tag string, ids ...string) *apiv1.UpdateDevicesRequest {
	return &apiv1.UpdateDevicesRequest{DeviceIds: ids, Change: &apiv1.UpdateDevicesRequest_RemoveTag{RemoveTag: tag}}
}

func belong(yes bool, ids ...string) *apiv1.UpdateDevicesRequest {
	return &apiv1.UpdateDevicesRequest{DeviceIds: ids, Change: &apiv1.UpdateDevicesRequest_Known{Known: yes}}
}

// says is what people have said about each of acme's devices.
func (f *fixture) says() map[string]string {
	f.t.Helper()
	rows, err := f.pool.Query(f.t.Context(), `SELECT device_id, known, ARRAY(SELECT tag FROM device_tags t WHERE t.org_id = d.org_id AND t.device_id = d.device_id ORDER BY tag) FROM devices d WHERE org_id = 'acme'`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id string
		var known bool
		var tags []string
		if err := rows.Scan(&id, &known, &tags); err != nil {
			f.t.Fatal(err)
		}
		if out[id] = strings.Join(tags, " "); known {
			out[id] += " known"
		}
	}
	return out
}

func (f *fixture) wantSaid(what string, want map[string]string) {
	f.t.Helper()
	if diff := cmp.Diff(want, f.says()); diff != "" {
		f.t.Errorf("%s (-want +got):\n%s", what, diff)
	}
}

// in is what an answer says in short.
func in(changed, unchanged uint32, left *apiv1.LeftAlone) string {
	out := fmt.Sprintf("%d changed, %d unchanged", changed, unchanged)
	for _, x := range left.GetDevices() {
		out += fmt.Sprintf(", %s %s", x.GetDevice().GetId(), strings.TrimPrefix(x.GetWhy().String(), "WHY_"))
	}
	return out
}

func (f *fixture) wantDone(what string, r *apiv1.UpdateDevicesResponse, want string) {
	f.t.Helper()
	if got := in(r.GetChanged(), r.GetUnchanged(), r.GetLeftAlone()); got != want {
		f.t.Errorf("%s: %s, want %s", what, got, want)
	}
}

func (f *fixture) wantUndone(b *browser, batch, want string) {
	f.t.Helper()
	r := call(f.t, b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch})
	if got := in(r.GetChanged(), 0, r.GetLeftAlone()); got != want {
		f.t.Errorf("undoing: %s, want %s", got, want)
	}
}

func TestIntegrationManyAtOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, id := range []string{"a", "b", "c"} {
		f.device("acme", id, "active")
	}
	f.device("acme", "hidden", "retired")
	f.merged("acme", "part", "a")
	f.device("other", "theirs", "active")
	b := f.as("acme-member")
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "b", Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"VoIP", "desk"}}})
	version := func(id string) (n int) {
		if err := f.pool.QueryRow(t.Context(), `SELECT version FROM devices WHERE org_id = 'acme' AND device_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	f.exec(`DELETE FROM outbox`)
	a, bs := version("a"), version("b")

	// Each device counts once, whatever it's called, and other people's don't at all.
	r := call(t, b.devices().UpdateDevices, adds(" voip ", "a", "part", "b", "c", "c", "hidden", "nobody", "theirs"))
	f.wantDone("adding a tag", r, "2 changed, 1 unchanged, hidden HIDDEN, nobody GONE, theirs GONE")
	f.wantSaid("adding a tag", map[string]string{"a": "voip", "b": "desk VoIP", "c": "voip", "hidden": "", "part": ""})
	if version("a") != a+1 || version("b") != bs {
		t.Errorf("the versions are %d and %d, and were %d and %d", version("a"), version("b"), a, bs)
	}
	var subjects []string
	if err := f.pool.QueryRow(t.Context(), `SELECT array_agg(subject ORDER BY subject) FROM outbox`).Scan(&subjects); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(subjects, []string{"idx.acme.a", "idx.acme.c"}) {
		t.Errorf("the index hears of %v", subjects)
	}
	var events int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE org_id = 'acme' AND device_id IN ('a', 'c')`).Scan(&events); err != nil || events != 0 {
		t.Errorf("%d events, %v", events, err)
	}

	edited := func(id string) string {
		e := call(t, b.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: id}).GetEntries()[0].GetEdited()
		return strings.Join(strings.Fields(e.String()), " ")
	}
	if got, want := edited("a"), `by:"acme-member" fields:"tags" together:{others:1 tag_added:"voip"}`; got != want {
		t.Errorf("the timeline says %s, want %s", got, want)
	}
	if got, want := edited("b"), `by:"acme-member" fields:"tags"`; got != want {
		t.Errorf("the timeline of the one that had it says %s, want %s", got, want)
	}

	f.clock.advance(time.Second)
	off := call(t, b.devices().UpdateDevices, takesOff("VOIP", "a", "b", "c"))
	f.wantDone("taking it off", off, "3 changed, 0 unchanged")
	f.wantSaid("taking it off", map[string]string{"a": "", "b": "desk", "c": "", "hidden": "", "part": ""})
	f.wantUndone(b, off.GetBatchId(), "3 changed, 0 unchanged")
	f.wantSaid("undoing that", map[string]string{"a": "voip", "b": "desk VoIP", "c": "voip", "hidden": "", "part": ""})
	if got, want := edited("b"), `by:"acme-member" fields:"tags" together:{others:2 tag_added:"VOIP" undone:true}`; got != want {
		t.Errorf("the timeline says %s, want %s", got, want)
	}
	refused(t, "twice", b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: off.GetBatchId()}, connect.CodeFailedPrecondition, "already")

	f.clock.advance(time.Second)
	known := call(t, b.devices().UpdateDevices, belong(true, "a", "b"))
	f.wantDone("belonging here", known, "2 changed, 0 unchanged")
	f.wantDone("again", call(t, b.devices().UpdateDevices, belong(true, "a")), "0 changed, 1 unchanged")
	f.wantDone("not belonging here", call(t, b.devices().UpdateDevices, belong(false, "a", "c")), "1 changed, 1 unchanged")
	f.wantSaid("belonging here", map[string]string{"a": "voip", "b": "desk VoIP known", "c": "voip", "hidden": "", "part": ""})
	f.wantUndone(b, known.GetBatchId(), "1 changed, 0 unchanged, a CHANGED_SINCE")

	entries := func() (out []string) {
		for _, e := range call(t, f.as("acme-admin").audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{Kind: "devices"}).GetEntries() {
			out = append(out, fmt.Sprintf("%s %q %v", e.GetAction(), e.GetObjectName(), e.GetCanUndo()))
		}
		return out
	}
	if diff := cmp.Diff([]string{
		`devices.change_undone "" false`, `devices.not_known "" true`, `devices.known "" false`, `devices.change_undone "VOIP" false`, `devices.untagged "VOIP" false`, `devices.tagged "voip" true`,
	}, entries()); diff != "" {
		t.Errorf("the log (-want +got):\n%s", diff)
	}

	f.clock.advance(undoFor + time.Hour)
	b = f.as("acme-member")
	refused(t, "after a month", b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: r.GetBatchId()}, connect.CodeFailedPrecondition, "30 days")
	if slices.ContainsFunc(entries(), func(e string) bool { return strings.HasSuffix(e, "true") }) {
		t.Errorf("the log still offers it: %v", entries())
	}
}

// What nobody may ask for, and what one device that can't have it does to all others.
func TestIntegrationManyAtOnceRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.device("acme", "a", "active")
	f.device("acme", "full", "active")
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag, created_at) SELECT 'acme', 'full', 't' || n, now() FROM generate_series(1, $1) n`, maxTags)
	b := f.as("acme-member")
	refused(t, "a full one", b.devices().UpdateDevices, adds("voip", "a", "full"), connect.CodeFailedPrecondition, "full")
	if got := f.says()["a"]; got != "" {
		t.Errorf("the other one has %q", got)
	}
	f.wantDone("a tag that the full one has", call(t, b.devices().UpdateDevices, adds("T1", "a", "full")), "1 changed, 1 unchanged")
	refused(t, "none", b.devices().UpdateDevices, adds("voip"), connect.CodeInvalidArgument, "1000")
	refused(t, "too many", b.devices().UpdateDevices, adds("voip", make([]string, maxMany+1)...), connect.CodeInvalidArgument, "1001")
	refused(t, "no tag", b.devices().UpdateDevices, adds(" ", "a"), connect.CodeInvalidArgument, "characters")
	refused(t, "nothing", b.devices().UpdateDevices, &apiv1.UpdateDevicesRequest{DeviceIds: []string{"a"}}, connect.CodeInvalidArgument, "what to change")
	refused(t, "a viewer", f.as("acme-viewer").devices().UpdateDevices, adds("voip", "a"), connect.CodePermissionDenied, "editor")
	batch := call(t, b.devices().UpdateDevices, adds("voip", "a")).GetBatchId()
	refused(t, "another organization", f.as("other-member").devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch}, connect.CodeNotFound, "no such")
}

// Undoing takes back what the change did, and nothing that anybody has said since.
func TestIntegrationUndoingLeavesWhatCameLater(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, id := range []string{"same", "off", "back", "else", "gone"} {
		f.device("acme", id, "active")
	}
	b, other := f.as("acme-member"), f.as("acme-admin")
	tags := func(id string, tags ...string) {
		f.clock.advance(time.Second)
		call(t, other.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: id, Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: tags}})
	}
	all := []string{"same", "off", "back", "else", "gone"}

	added := call(t, b.devices().UpdateDevices, adds("voip", all...)).GetBatchId()
	tags("off")
	tags("back")
	tags("back", "voip")
	tags("else", "voip", "desk")
	f.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'gone'`)
	f.wantUndone(b, added, "2 changed, 0 unchanged, back CHANGED_SINCE, gone HIDDEN, off CHANGED_SINCE")
	f.wantSaid("after adding", map[string]string{"same": "", "off": "", "back": "voip", "else": "desk", "gone": "voip"})

	f.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'gone'`)
	call(t, b.devices().UpdateDevices, adds("voip", all...))
	f.clock.advance(time.Second)
	removed := call(t, b.devices().UpdateDevices, takesOff("voip", all...)).GetBatchId()
	tags("off", "voip")
	tags("back", "VoIP")
	tags("back")
	tags("else")
	f.wantUndone(b, removed, "3 changed, 0 unchanged, back CHANGED_SINCE, off CHANGED_SINCE")
	f.wantSaid("after taking off", map[string]string{"same": "voip", "off": "voip", "back": "", "else": "voip", "gone": "voip"})
}

// A device that has been merged or split since is another one. What was said about it can come from somewhere else.
func TestIntegrationUndoingLeavesMergedDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	f.sees("acme", f.clock.now().Add(-time.Hour), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.23"}, host{mac: "00:00:5e:00:53:a4", ip: "10.0.0.24"}, host{mac: "00:00:5e:00:53:a5", ip: "10.0.0.25"})
	three, four, five := f.having("acme", "00:00:5e:00:53:a3"), f.having("acme", "00:00:5e:00:53:a4"), f.having("acme", "00:00:5e:00:53:a5")
	b := f.as("acme-member")
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: cable, Known: proto.Bool(true)})
	f.clock.advance(time.Second)
	batch := call(t, b.devices().UpdateDevices, belong(true, cable, radio, three, four, five)).GetBatchId()
	merge := func(a, c string) *apiv1.MergeDevicesResponse {
		f.clock.advance(time.Second)
		return call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: a, OtherDeviceId: c})
	}
	one := merge(cable, radio).GetDeviceId()
	// Also if it's two again.
	call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: merge(three, four).GetDecisionId()})
	r := call(t, b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch})
	if r.GetChanged() != 1 || r.GetLeftAlone().GetTotal() != 3 {
		t.Errorf("undoing: %s", in(r.GetChanged(), 0, r.GetLeftAlone()))
	}
	said := f.says()
	if said[one] != " known" || said[three] != " known" || said[four] != " known" || said[five] != "" {
		t.Errorf("what's said: %v", said)
	}
}

// Sam says of three devices that they belong here, and Kit says so of one of them. If Sam takes that back, Kit's word
// stays. It's the same for tags, and nothing about it is in the timeline, because nothing was different.
func TestIntegrationUndoingLeavesWhatOthersHaveSaidToo(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, id := range []string{"a", "b", "c"} {
		f.device("acme", id, "active")
	}
	sam, kit := f.as("acme-member"), f.as("acme-admin")
	for _, c := range []struct {
		all, again *apiv1.UpdateDevicesRequest
		has        string
	}{
		{belong(true, "a", "b", "c"), belong(true, "b"), " known"},
		{adds("voip", "a", "b", "c"), adds("VOIP", "b"), "voip"},
	} {
		first := call(t, sam.devices().UpdateDevices, c.all)
		f.clock.advance(time.Second)
		before := len(call(t, sam.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "b"}).GetEntries())
		again := call(t, kit.devices().UpdateDevices, c.again)
		f.wantDone("saying it again", again, "0 changed, 1 unchanged")
		if again.GetBatchId() != "" {
			t.Error("there's something to undo about it")
		}
		if n := len(call(t, sam.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "b"}).GetEntries()); n != before {
			t.Errorf("the timeline has %d entries, and had %d", n, before)
		}
		f.clock.advance(time.Second)
		f.wantUndone(sam, first.GetBatchId(), "2 changed, 0 unchanged, b SAID_AGAIN")
		f.wantSaid("what's left", map[string]string{"a": "", "b": c.has, "c": ""})
		f.clock.advance(time.Second)
		call(t, sam.devices().UpdateDevices, belong(false, "b"))
		call(t, sam.devices().UpdateDevices, takesOff("voip", "b"))
		f.clock.advance(time.Second)
	}
	// Another tag is something else.
	first := call(t, sam.devices().UpdateDevices, adds("voip", "a", "b"))
	call(t, sam.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "c", Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"desk"}}})
	f.clock.advance(time.Second)
	call(t, kit.devices().UpdateDevices, belong(false, "b"))
	call(t, kit.devices().UpdateDevices, adds("desk", "c"))
	f.wantUndone(sam, first.GetBatchId(), "2 changed, 0 unchanged")
}

// Somebody says it of a and b, and then of all three. If they take both back, nobody has said it of any.
func TestIntegrationUndoingOneAfterTheOther(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, id := range []string{"a", "b", "c"} {
		f.device("acme", id, "active")
	}
	b := f.as("acme-member")
	first := call(t, b.devices().UpdateDevices, belong(true, "a", "b")).GetBatchId()
	second := call(t, b.devices().UpdateDevices, belong(true, "a", "b", "c")).GetBatchId()
	f.wantUndone(b, second, "1 changed, 0 unchanged")
	f.wantUndone(b, first, "2 changed, 0 unchanged")
	f.wantSaid("in the end", map[string]string{"a": "", "b": "", "c": ""})
}

// What came later doesn't go by the time. Somebody has set the clock back, or another server's is behind.
func TestIntegrationUndoingWithAClockThatWasSetBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, id := range []string{"back", "again", "same", "before"} {
		f.device("acme", id, "active")
	}
	b := f.as("acme-member")
	tags := func(id string, tags ...string) {
		call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: id, Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: tags}})
	}
	f.clock.advance(10 * time.Minute)
	tags("before", "voip") // this was earlier, and has a later time
	tags("before")
	f.clock.advance(-5 * time.Minute)
	batch := call(t, b.devices().UpdateDevices, adds("voip", "back", "again", "same", "before")).GetBatchId()
	f.clock.advance(-3 * time.Minute)
	tags("back")
	tags("back", "voip")
	call(t, b.devices().UpdateDevices, adds("voip", "again"))
	f.wantUndone(b, batch, "2 changed, 0 unchanged, again SAID_AGAIN, back CHANGED_SINCE")
	f.wantSaid("after that", map[string]string{"back": "voip", "again": "voip", "same": "", "before": ""})
}

// Not every rule about letters agrees that two tags are the same. There's only one here, or somebody's removal of a tag
// could go unnoticed.
func TestIntegrationUndoingWithLettersThatDiffer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "a", "active")
	b := f.as("acme-member")
	tags := func(tags ...string) {
		f.clock.advance(time.Second)
		call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "a", Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: tags}})
	}
	for _, c := range []struct{ was, then, left string }{
		{"σ", "ς", "σ"}, // two tags, to searches as well. The other one says nothing about this one.
		{"Σ", "σ", ""},
		{"Ärger", "ärger", ""},
	} {
		tags(c.was)
		f.clock.advance(time.Second)
		batch := call(t, b.devices().UpdateDevices, takesOff(c.was, "a")).GetBatchId()
		tags(c.then)
		tags()
		f.clock.advance(time.Second)
		r, err := b.devices().UndoUpdateDevices(t.Context(), connect.NewRequest(&apiv1.UndoUpdateDevicesRequest{BatchId: batch}))
		if got := f.says()["a"]; got != c.left {
			t.Errorf("%s, and then %s: it has %q, want %q (%v, %v)", c.was, c.then, got, c.left, r, err)
		}
		tags()
	}
}

// Somebody takes a merge back while a change waits for the lock. The change is about the device that was asked for, and
// that isn't the one that it was a part of.
func TestIntegrationManyAtOnceWhileAMergeIsUndone(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.sees("acme", f.clock.now().Add(-time.Hour), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.23"}, host{mac: "00:00:5e:00:53:a4", ip: "10.0.0.24"})
	stays, part := f.having("acme", "00:00:5e:00:53:a3"), f.having("acme", "00:00:5e:00:53:a4")
	b := f.as("acme-member")
	merge := call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: stays, OtherDeviceId: part})
	if merge.GetDeviceId() == part {
		stays, part = part, stays
	}
	// What undoing it does to the two rows, as far as this looks at them.
	err := f.meanwhile(`WITH a AS (DELETE FROM device_aliases WHERE org_id = 'acme' AND old_device_id = $2 RETURNING 1)
		UPDATE devices SET status = 'active', merged_into = NULL WHERE org_id = 'acme' AND device_id = ANY($1) AND EXISTS (SELECT 1 FROM a)`, []any{[]string{stays, part}, part}, func() error {
		_, err := b.devices().UpdateDevices(t.Context(), connect.NewRequest(adds("voip", part)))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	f.wantSaid("after that", map[string]string{stays: "", part: "voip"})
}

// Two people press the same button at the same moment. One of them has done it, and the other one hears of that.
func TestIntegrationUndoingAtTheSameTime(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "a", "active")
	b, other := f.as("acme-member"), f.as("acme-admin")
	for range 20 {
		batch := call(t, b.devices().UpdateDevices, adds("voip", "a")).GetBatchId()
		var both sync.WaitGroup
		errs := make([]error, 2)
		for n, who := range []*browser{b, other} {
			both.Go(func() {
				_, errs[n] = who.devices().UndoUpdateDevices(t.Context(), connect.NewRequest(&apiv1.UndoUpdateDevicesRequest{BatchId: batch}))
			})
		}
		both.Wait()
		if (errs[0] == nil) == (errs[1] == nil) || !strings.Contains(errors.Join(errs...).Error(), "already") {
			t.Fatalf("they hear %v and %v", errs[0], errs[1])
		}
		f.clock.advance(time.Second)
	}
}

// If Postgres ends it because it and somebody else wait for each other, it's done all the same, and once.
func TestIntegrationManyAtOnceAfterADeadlock(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "a", "active")
	f.device("acme", "b", "active")
	b := f.as("acme-member")
	tx, err := f.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	lock := func(id string) {
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM devices WHERE org_id = 'acme' AND device_id = $1 FOR NO KEY UPDATE`, id); err != nil {
			t.Fatal(err)
		}
	}
	lock("b")
	var me int32
	if err := tx.QueryRow(t.Context(), `SELECT pg_backend_pid()`).Scan(&me); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := b.devices().UpdateDevices(t.Context(), connect.NewRequest(adds("voip", "a", "b")))
		done <- err
	}()
	for start, waiting := time.Now(), false; !waiting; time.Sleep(5 * time.Millisecond) { // it has a, and waits for b
		if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, me).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > 20*time.Second {
			t.Fatal("it doesn't wait")
		}
	}
	lock("a") // whoever has waited the longest notices first
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	f.wantSaid("after that", map[string]string{"a": "voip", "b": "voip"})
}

// Ingest works on the same devices all the time, and each of the two takes many locks.
func TestIntegrationManyAtOnceDuringIngest(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const count = 200
	hosts := make([]host, count)
	at := f.clock.now().Add(-time.Hour)
	for n := range hosts {
		hosts[n] = host{mac: fmt.Sprintf("00:00:5e:00:53:%02x", n), ip: fmt.Sprintf("10.0.1.%d", n+1)}
	}
	f.sees("acme", at, hosts...)
	ids := make([]string, count)
	for n, h := range hosts {
		ids[n] = f.having("acme", h.mac)
	}
	b := f.as("acme-member")
	stop := make(chan struct{})
	var ingest sync.WaitGroup
	for worker := range 2 {
		ingest.Go(func() {
			for n := 1; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				turned := slices.Concat(hosts[n%count:], hosts[:n%count])
				f.sees("acme", at.Add(time.Duration(2*n+worker)*time.Second), turned...)
			}
		})
	}
	var people sync.WaitGroup
	for person := range 2 {
		people.Go(func() {
			tag := fmt.Sprint("t", person)
			for range 10 {
				order := slices.Clone(ids)
				slices.Reverse(order)
				for _, r := range []*apiv1.UpdateDevicesRequest{adds(tag, order...), takesOff(tag, order...), adds(tag, order...)} {
					resp, err := b.devices().UpdateDevices(t.Context(), connect.NewRequest(r))
					if err != nil || resp.Msg.GetChanged()+resp.Msg.GetUnchanged() != count {
						t.Errorf("%v: %v", resp, err)
						return
					}
				}
				if _, err := b.devices().UpdateDevices(t.Context(), connect.NewRequest(takesOff(tag, order[:count/2]...))); err != nil {
					t.Error(err)
				}
			}
		})
	}
	people.Wait()
	close(stop)
	ingest.Wait()
	for n, id := range ids {
		if got, want := f.says()[id], map[bool]string{true: "t0 t1", false: ""}[n < count/2]; got != want {
			t.Fatalf("device %d has %q, want %q", n, got, want)
		}
	}
}

// All that a search finds are those very devices, and never only some of them.
func TestIntegrationListFound(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, func(c *Config) { c.Search, c.Index = x.os, x.name })
	f.networks()
	device := func(org, id string, tags ...string) indexer.Device {
		return indexer.Device{State: indexer.State{OrgID: org, DeviceID: id, Version: 1}, FirstSeen: noon, LastSeen: noon, Tags: tags}
	}
	docs := []indexer.Device{device("other", "x", "few")}
	for n := range maxMany + 1 {
		docs = append(docs, device("acme", fmt.Sprintf("d%04d", n), map[bool]string{true: "few", false: "many"}[n < 30], "all"))
	}
	x.store(docs...)
	b := f.as("acme-member")
	found := call(t, b.search().ListFound, &apiv1.ListFoundRequest{Query: "tag:few"}).GetDeviceIds()
	slices.Sort(found)
	if len(found) != 30 || found[0] != "d0000" || found[29] != "d0029" {
		t.Errorf("found %v", found)
	}
	if n := len(call(t, b.search().ListFound, &apiv1.ListFoundRequest{Query: "tag:many"}).GetDeviceIds()); n != maxMany+1-30 {
		t.Errorf("found %d", n)
	}
	refused(t, "too many", b.search().ListFound, &apiv1.ListFoundRequest{Query: "tag:all"}, connect.CodeFailedPrecondition, "1001")
	refused(t, "a mistake", b.search().ListFound, &apiv1.ListFoundRequest{Query: "port:x"}, connect.CodeInvalidArgument, "mistake")
}
