//go:build integration

package results

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

func (w *world) roundNews() {
	w.t.Helper()
	n := NewRoundNews(w.r.pool)
	if err := n.Look(w.t.Context(), w.now); err != nil {
		w.t.Fatal(err)
	}
}

// Only what no usual scan would have found is what a round was good for.
func TestIntegrationWhatARoundFinds(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	w.newcomer("d1", home)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.step(day)
	j := w.ask("d1", "lan")
	if j.GetBlock() == nil {
		t.Fatal("there's no seventh in the daily scan")
	}
	first, last := uint16(j.GetBlock().GetStartPort()), j.GetBlock().GetEndPort() //nolint:gosec // ports
	usual, err := contract.PortsIn(j.GetProfile().GetTcpPorts())
	if err != nil {
		t.Fatal(err)
	}
	odd := first
	for usual.Has(odd) {
		odd++
	}
	w.apply(w.found(j, 0, complete, ports{22: ssh("9.6"), 2222: ssh("9.6")}, nil, nil))
	w.roundNews()
	w.want("while it isn't over", `SELECT port::text FROM round_finds`)
	w.step(5 * time.Minute)
	w.apply(w.blockResult(j, complete, last, ports{odd: ssh("9.6")}, nil, false, false, false, false))
	w.roundNews()
	w.roundNews() // once is enough
	w.want("the open port that turned up", `SELECT device_id || ' ' || host(ip) || ' ' || port FROM round_finds`, "d1 "+home+" "+strconv.Itoa(int(odd)))
	w.want("all parts have been looked through", `SELECT run_id FROM enrichment_runs WHERE is_block AND NOT finds_noted`)

	// Nothing happens where it's off, or if this version doesn't have it.
	w.exec(`DELETE FROM round_finds`)
	w.exec(`UPDATE enrichment_runs SET finds_noted = false`)
	if err := NewRoundNews(w.r.pool).Look(context.WithValue(t.Context(), notInThisVersion{}, true), w.now); err != nil {
		t.Fatal(err)
	}
	w.want("in a version that doesn't have it", `SELECT port::text FROM round_finds`)
	w.exec(`DELETE FROM round_finds`)
	w.exec(`UPDATE enrichment_runs SET finds_noted = false`)
	w.exec(`UPDATE organizations SET whole_blocks = false`)
	w.roundNews()
	w.want("while it's off", `SELECT port::text FROM round_finds`)
}

func TestIntegrationAWorkerThatIsShutOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	begun := w.now
	hold := func(device, ip string, port int, last time.Duration) {
		w.exec(`INSERT INTO doubted_closings (org_id, address_space_id, ip, transport, port, device_id, worker_id, job_id, first_at, at, held, told) VALUES ('acme', 'lan', $1, 'tcp', $2, $3, 'w1', 'j', $4, $5, true, false)
			ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET at = EXCLUDED.at`, ip, port, device, begun, begun.Add(last))
	}
	told := func(when string, want int) *eventsv1.WorkerShutOut {
		t.Helper()
		w.roundNews()
		list := w.toldOf("worker.shut_out")
		if len(list) != want {
			t.Fatalf("%s, people have heard of it %d times, want %d", when, len(list), want)
		}
		if want == 0 {
			return nil
		}
		return list[len(list)-1].GetWorkerShutOut()
	}
	for id, ip := range map[string]string{"a": "192.0.2.21", "b": "192.0.2.22"} {
		w.device(id)
		w.bind(id, "lan", ip)
		hold(id, ip, 22, time.Hour)
		hold(id, ip, 80, time.Hour)
	}
	told("at first", 0)
	w.step(25 * time.Hour)
	told("a day later, without another look", 0)
	hold("a", "192.0.2.21", 22, 23*time.Hour)
	hold("b", "192.0.2.22", 22, 23*time.Hour)
	if ev := told("after a day", 1); ev.GetDevices() != 2 || ev.GetName() != "One" || !ev.GetSince().AsTime().Equal(begun) {
		t.Errorf("people hear %v", ev)
	}
	w.step(time.Hour)
	told("an hour later", 1)

	// One device has answered since, and the other isn't in doubt any more. The next time is news again.
	w.exec(`DELETE FROM doubted_closings`)
	told("once it's let in", 1)
	begun = w.now
	hold("a", "192.0.2.21", 22, 22*time.Hour)
	w.step(25 * time.Hour)
	told("the next time", 2)
}

func TestIntegrationStopsAreTold(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, every_port_off) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0', false), ('acme', 'left', 'hq', 'lan', 'east', 'attached', '198.51.100.0/24', 'eth1', true)`)
	for i, id := range []string{"a", "b", "c", "d"} {
		w.device(id)
		w.exec(`INSERT INTO block_harm_events (org_id, event_id, address_space_id, worker_id, device_id, range_cidr, occurred_at) VALUES ('acme', $1, 'lan', 'w1', $1, '192.0.2.0/24', $2)`, id, w.now.Add(time.Duration(i-4)*time.Minute))
	}
	stop := func(id, cidr string) {
		w.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, worker_id, cidr, reason, created_at, until_at) VALUES ('acme', $1, 'lan', 'w1', nullif($2, '')::cidr, 'three devices stopped answering within an hour', $3, $3::timestamptz + interval '1 day')`, id, cidr, w.now)
	}
	stop("s1", "192.0.2.0/24")
	w.roundNews()
	stop("s2", "192.0.2.0/24") // one more device had trouble
	w.roundNews()
	list := w.toldOf("range.rounds_stopped")
	if len(list) != 1 {
		t.Fatalf("people have heard of %d stops, want 1: what somebody switched off is none", len(list))
	}
	if ev := list[0].GetRangeRoundsStopped(); ev.GetCidr() != "192.0.2.0/24" || ev.GetDevices() != 4 || ev.GetWorkerName() != "One" || ev.GetEyeId() != "east" || ev.GetSiteId() != "hq" || !ev.GetUntil().AsTime().Equal(w.now.Add(day)) {
		t.Errorf("people hear %v", ev)
	}
	w.step(2 * day)
	stop("s3", "192.0.2.0/24")
	stop("s4", "") // in several networks at once, which is more than that
	w.roundNews()
	if n := len(w.toldOf("range.rounds_stopped")); n != 3 {
		t.Errorf("people have heard of %d stops, want 3", n)
	}
}

func TestIntegrationDevicesThatAreLeftAlone(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	for i := range 9 {
		id := fmt.Sprintf("d%d", i)
		w.device(id)
		w.bind(id, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.device("far")
	w.bind("far", "lan", "198.51.100.9")
	off := func(id, reason string) {
		w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, blocked_off, blocked_reason) VALUES ('acme', $1, 'lan', true, $2)
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET blocked_off = true, blocked_reason = $2`, id, reason)
	}
	single := func(when, id string, want int) *eventsv1.DeviceRoundsOff {
		t.Helper()
		got := w.told(id, "device.rounds_off")
		if len(got) != want {
			t.Fatalf("%s, people have heard of %s alone %d times, want %d", when, id, len(got), want)
		}
		if want == 0 {
			return nil
		}
		return got[want-1].GetDeviceRoundsOff()
	}
	networks := func(when string, want int) *eventsv1.RangeRoundsStopped {
		t.Helper()
		got := w.toldOf("range.rounds_stopped")
		if len(got) != want {
			t.Fatalf("%s, people have heard of %d networks, want %d", when, len(got), want)
		}
		if want == 0 {
			return nil
		}
		return got[want-1].GetRangeRoundsStopped()
	}

	// One by itself waits a day for others. That it's a machine or that it only pauses is no trouble.
	off("far", "stopped_answering")
	off("d7", "machine")
	w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, harm_count) VALUES ('acme', 'd8', 'lan', 2)`)
	w.roundNews()
	single("at once", "far", 0)
	w.step(offWaits)
	w.roundNews()
	w.roundNews()
	if why := single("a day later", "far", 1).GetReason(); why != eventsv1.DeviceRoundsOff_REASON_SCANS {
		t.Errorf("the reason is %v", why)
	}
	single("a day later", "d7", 0)
	single("a day later", "d8", 0)

	// Somebody allows it again, and it's too much for it once more.
	w.exec(`UPDATE device_block_state SET blocked_off = false WHERE device_id = 'far'`)
	w.roundNews()
	off("far", "harm_suspected")
	w.roundNews()
	w.step(offWaits)
	w.roundNews()
	if why := single("the next time", "far", 2).GetReason(); why != eventsv1.DeviceRoundsOff_REASON_ROUNDS {
		t.Errorf("the next time, the reason is %v", why)
	}

	// Most of a network, one after the other: that's one alert.
	w.exec(`INSERT INTO block_harm_events (org_id, event_id, address_space_id, worker_id, device_id, range_cidr, occurred_at) VALUES ('acme', 'h', 'lan', 'w1', 'd0', '192.0.2.0/24', $1)`, w.now)
	off("d0", "harm_suspected")
	off("d1", "harm_suspected")
	w.roundNews()
	networks("with two", 0)
	w.step(time.Hour)
	off("d2", "harm_suspected")
	w.roundNews()
	if ev := networks("with three", 1); ev.GetCidr() != "192.0.2.0/24" || ev.GetDevices() != 3 || !ev.GetForGood() || ev.GetUntil() != nil || ev.GetWorkerName() != "One" {
		t.Errorf("people hear %v", ev)
	}
	for _, id := range []string{"d3", "d4"} {
		w.step(2 * day)
		off(id, "harm_suspected")
		w.roundNews()
	}
	w.step(2 * day)
	w.roundNews()
	networks("with more of them", 1)
	for i := range 5 {
		single("with more of them", fmt.Sprintf("d%d", i), 0)
	}

	// People know already that something shuts the worker out, and this is one of the devices that say so.
	w.exec(`UPDATE workers SET shut_out_told = true WHERE worker_id = 'w1'`)
	w.device("shut")
	w.bind("shut", "lan", "203.0.113.5")
	w.exec(`INSERT INTO doubted_closings (org_id, address_space_id, ip, transport, port, device_id, worker_id, job_id, first_at, at, held, told) VALUES ('acme', 'lan', '203.0.113.5', 'tcp', 22, 'shut', 'w1', 'j', $1, $2, true, false)`, w.now.Add(-2*day), w.now)
	off("shut", "harm_suspected")
	w.roundNews()
	w.step(offWaits)
	w.roundNews()
	single("while the worker is shut out", "shut", 0)
}

// Somebody has to look at a device as soon as it has stopped answering, and not only once it's left alone.
func TestIntegrationTheFirstHarmIsTold(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	for i, id := range []string{"plug", "lamp", "tv"} {
		w.comes(id, fmt.Sprintf("192.0.2.%d", 20+i), usualTwo)
	}
	w.step(day)
	w.hangs(w.block("plug"))
	w.roundNews()
	w.roundNews()
	first := w.told("plug", "device.rounds_off")
	if len(first) != 1 || first[0].GetDeviceRoundsOff().GetTimes() != 1 || !first[0].GetDeviceRoundsOff().GetUntil().AsTime().After(w.now) {
		t.Fatalf("after the first time, people hear %v", first)
	}

	// Still silent in the next usual scan. Nobody says that it was three times.
	w.step(day)
	w.looksAt("plug", nil)
	w.step(offWaits)
	w.roundNews()
	w.step(offWaits)
	w.roundNews()
	if got := w.told("plug", "device.rounds_off"); len(got) != 2 || got[1].GetDeviceRoundsOff().GetTimes() != 1 || got[1].GetDeviceRoundsOff().GetUntil() != nil {
		t.Errorf("once it's left alone, people hear %v", got)
	}

	// Where people know that the network is stopped, one more device there says nothing new.
	w.looksAt("lamp", usualTwo)
	w.step(day)
	w.hangs(w.block("lamp"))
	w.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, worker_id, cidr, reason, created_at, until_at) VALUES ('acme', 's', 'lan', 'w1', '192.0.2.0/24', 'three devices stopped answering', $1, $1::timestamptz + interval '1 day')`, w.now)
	w.roundNews()
	if got := w.told("lamp", "device.rounds_off"); len(got) != 0 {
		t.Errorf("while its network is stopped, people hear %v", got)
	}
	if n := len(w.toldOf("range.rounds_stopped")); n != 1 {
		t.Errorf("people hear of %d networks, want 1", n)
	}
}

// While it's only tried with a few devices, the settings are about those.
func TestIntegrationEveryPortOnTrial(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	for i, id := range []string{"server", "pc", "printer", "old"} {
		w.newcomer(id, fmt.Sprintf("192.0.2.%d", 30+i))
	}
	w.apply(w.found(w.ask("printer", "lan"), 0, complete, ports{9100: {Protocol: "jetdirect"}}, nil, nil))
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', device_id, 'lan', $1, 'scheduled' FROM devices ON CONFLICT DO NOTHING`, w.now)
	w.device("before")
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'before', 'server', $1)`, w.now)
	now := func(ids ...string) (e *EveryPort) {
		t.Helper()
		ctx := context.WithValue(t.Context(), onlyThese{}, ids)
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) (err error) {
			e, err = EveryPortNow(ctx, tx, "acme", w.now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if e := now(); e.Trial != nil || e.Estimates[0].Devices != 3 || e.Printers.Total != 1 {
		t.Errorf("for all: %+v, %+v", e.Trial, e)
	}
	// One goes by the ID from before it was merged, twice, and one ID is wrong.
	e := now("before", "server", "pc", "nobody")
	if e.Trial == nil || e.Trial.Total != 2 || len(e.Trial.First) != 2 || e.TrialUnknown != 1 || e.Estimates[0].Devices != 2 || e.Printers.Total != 0 {
		t.Errorf("on trial with two: %+v, %+v", e.Trial, e)
	}
	// One part of the server isn't named, so it doesn't take part, and the page says which.
	if e := now("server", "pc"); e.Trial.Total != 1 || e.Estimates[0].Devices != 1 || len(e.TrialMissing) != 1 || e.TrialMissing[0].ID != "before" {
		t.Errorf("without a part: %+v, %+v", e.Trial, e.TrialMissing)
	}
	if e := now("printer"); len(e.Estimates) != 0 || e.Printers.Total != 1 {
		t.Errorf("on trial with a printer: %+v", e)
	}
	// It takes every connection, and that came out in another address space. It gets no more parts until somebody allows it.
	w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, takes_everything_at) VALUES ('acme', 'pc', 'lab', $1)`, w.now)
	if e := now(); e.Troubled.Total != 1 || e.Estimates[0].Devices != 2 {
		t.Errorf("one takes everything: %+v", e)
	}
}

// Somebody leaves a range out in the settings. That stops it like trouble on the way there would, but its ports close as anywhere else.
func TestIntegrationPortsCloseInARangeLeftOut(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.exec(`UPDATE ranges SET every_port_off = true WHERE cidr >>= $1::inet`, home)
	w.exec(`UPDATE block_stops SET created_at = $1`, w.now) // the database goes by its own clock
	w.want("the range is stopped", `SELECT reason FROM block_stops`, rangeStopReason)
	w.comes("d1", home, ports{22: ssh("9.6"), 80: {Protocol: "http"}, 443: {Protocol: "http"}})
	for range 3 {
		w.step(day)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{80, 443}, []uint16{22}))
		w.clean()
	}
	w.want("what was refused", `SELECT port FROM active_services WHERE port <> 22 ORDER BY 1`)
}
