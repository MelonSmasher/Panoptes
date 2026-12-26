//go:build integration

package api

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/ingest/whose"
)

func (b *browser) whose() apiv1connect.WhoseServiceClient {
	return apiv1connect.NewWhoseServiceClient(b, b.f.web.URL)
}

// Whose devices are, from an administrator's first look at the settings to the timeline of a device.
func TestIntegrationWhose(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b, member := f.as("acme-admin"), f.as("acme-member")
	client := b.whose()
	mac := func(n int) string { return fmt.Sprintf("02:00:5e:00:54:%02x", n) }
	device := func(id string, n int) {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac(n), id)
	}
	device("phone", 1)
	device("laptop", 2)
	device("radio", 3)
	device("shy", 4)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'radio', 'dhcp', 'pc-042.example.net', now(), now())`)
	key := call(t, b.networkSignIns().CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "East"})
	now := f.clock.now().UTC()
	sign := func(at time.Time, n int, account, policy string) { // as package nps stores it
		t.Helper()
		kind, sid := "person", fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+len(account))
		switch {
		case account == "":
			kind, sid, account = "hint", "", "PC-077"
		case strings.HasSuffix(account, "$"):
			kind, account = "computer", `EXAMPLE\`+account
		default:
			account = `EXAMPLE\` + account
		}
		f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			VALUES ('acme', $1, $2::text::macaddr, $3, $4, $5, ($6::timestamptz AT TIME ZONE 'UTC')::date, $6, $6, 1, 1, 1, $7, '', '', 'Wi-Fi', '', '')`, key.GetServerId(), mac(n), kind, sid, policy, at, account)
	}
	for d := range 6 {
		at := now.AddDate(0, 0, -d)
		sign(at, 1, "sam", "Own")
		sign(at, 2, "alma", "Staff")
		sign(at, 2, "PC-042$", "")
	}
	sign(now, 4, "", "")
	for n := 20; n < 31; n++ { // eleven devices in a week
		device(fmt.Sprintf("room-%d", n), n)
		sign(now, n, "copier", "Staff")
	}
	run := func() {
		t.Helper()
		if _, err := whose.Run(t.Context(), f.pool, "acme", now); err != nil {
			t.Fatal(err)
		}
	}
	get := func(id string) *apiv1.GetDeviceWhoseResponse {
		t.Helper()
		return call(t, client.GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: id})
	}
	if n := call(t, b.networkSignIns().ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()[0].GetDevices(); n != 13 {
		t.Errorf("before the first run, its deletion would touch %d devices", n)
	}
	if !get("laptop").GetWorkingOut() {
		t.Error("nobody has gone through the sign-ins yet")
	}
	run()
	if get("laptop").GetWorkingOut() {
		t.Error("the first run is through")
	}
	if g := get("laptop"); g.GetOwnership() != apiv1.Ownership_OWNERSHIP_UNSPECIFIED || !g.GetComputersUnanswered() || g.GetComputer() != `EXAMPLE\PC-042$` || g.GetPerson() != `EXAMPLE\alma` || g.GetUse() != apiv1.GetDeviceWhoseResponse_USE_MAIN || g.GetPersonDays() != 6 || g.GetDays() != 6 {
		t.Errorf("the laptop: %v", g)
	}
	if g := get("radio"); g.GetNamesake().GetId() != "laptop" {
		t.Errorf("a device with the laptop's name: %v", g)
	}

	set := call(t, client.GetWhoseSettings, &apiv1.GetWhoseSettingsRequest{})
	if p := set.GetPolicies(); len(p) != 2 || p[0].GetPolicy() != "Own" || p[0].GetServerName() != "East" || p[0].GetDevices() != 1 || p[1].GetPeople() != 2 || p[0].GetPersonal() {
		t.Errorf("policies: %v", p)
	}
	if set.GetComputers() != 1 || set.OnlyCompanyComputers != nil {
		t.Errorf("computers: %v", set)
	}
	if a := set.GetAccounts(); len(a) != 1 || a[0].GetAccount() != `EXAMPLE\copier` || a[0].GetDevices() != 11 || len(a[0].GetSome()) != 5 {
		t.Errorf("accounts: %v", a)
	}
	if i := set.GetIntroduced(); len(i) != 1 || i[0].GetDevice().GetId() != "shy" || i[0].GetComputer() != "PC-077" || set.GetIntroducedTotal() != 1 {
		t.Errorf("introduced: %v", i)
	}

	call(t, client.MarkPolicy, &apiv1.MarkPolicyRequest{ServerId: key.GetServerId(), Policy: "Own", Personal: true})
	call(t, client.AnswerComputers, &apiv1.AnswerComputersRequest{OnlyCompany: proto.Bool(true)})
	call(t, client.MarkAccount, &apiv1.MarkAccountRequest{AccountId: set.GetAccounts()[0].GetAccountId(), Person: proto.Bool(false)})
	refused(t, "no such policy", client.MarkPolicy, &apiv1.MarkPolicyRequest{ServerId: key.GetServerId(), Policy: "Other"}, connect.CodeNotFound, "nobody has signed in")
	refused(t, "a policy without a name", client.MarkPolicy, &apiv1.MarkPolicyRequest{ServerId: key.GetServerId(), Policy: whose.Other, Personal: true}, connect.CodeInvalidArgument, "nobody knows which")
	run()
	if g := get("phone"); g.GetOwnership() != apiv1.Ownership_OWNERSHIP_PERSONAL || g.GetPerson() != `EXAMPLE\sam` || g.GetOwnershipByHand() != nil {
		t.Errorf("the phone: %v", g)
	}
	if g := get("laptop"); g.GetOwnership() != apiv1.Ownership_OWNERSHIP_COMPANY || g.GetComputersUnanswered() {
		t.Errorf("the laptop is the company's: %v", g)
	}
	if g := get("room-20"); g.GetPerson() != "" || g.GetUse() != apiv1.GetDeviceWhoseResponse_USE_UNSPECIFIED || len(g.GetLeftOut()) != 1 {
		t.Errorf("a device that only the copier uses: %v", g)
	}
	set = call(t, client.GetWhoseSettings, &apiv1.GetWhoseSettingsRequest{})
	if !set.GetOnlyCompanyComputers() || set.GetComputersAnswered().GetBy() == "" || !set.GetPolicies()[0].GetPersonal() || set.GetAccounts()[0].Person == nil || set.GetAccounts()[0].GetPerson() {
		t.Errorf("the settings: %v", set)
	}

	// The devices with a computer's name are confirmed together, with one that isn't there.
	company := apiv1.Ownership_OWNERSHIP_COMPANY
	said := call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"shy", "phone", "nowhere"}, Ownership: &company, Person: proto.String(`example\SAM`)})
	if said.GetChanged() != 2 || said.GetLeftAlone().GetTotal() != 1 {
		t.Errorf("by hand: %v", said)
	}
	if g := get("phone"); g.GetOwnership() != company || g.GetOwnershipByHand().GetBy() == "" || g.GetPerson() != `example\SAM` || g.GetPersonByHand() == nil {
		t.Errorf("the phone by hand: %v", g)
	}
	var account string
	if err := f.pool.QueryRow(t.Context(), `SELECT person FROM device_whose_now WHERE org_id = 'acme' AND device_id = 'phone'`).Scan(&account); err != nil || !strings.HasPrefix(account, "S-1-5-21") {
		t.Errorf("the person's account is %q: %v", account, err)
	}
	if n := len(call(t, client.GetWhoseSettings, &apiv1.GetWhoseSettingsRequest{}).GetIntroduced()); n != 0 {
		t.Errorf("%d devices are still offered", n)
	}
	if again := call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"shy"}, Ownership: &company}); again.GetChanged() != 0 || again.GetUnchanged() != 1 {
		t.Errorf("the same again: %v", again)
	}
	unset := apiv1.Ownership_OWNERSHIP_UNSPECIFIED
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"phone"}, Ownership: &unset, Person: proto.String("")})
	if g := get("phone"); g.GetOwnership() != apiv1.Ownership_OWNERSHIP_PERSONAL || g.GetPerson() != `EXAMPLE\sam` {
		t.Errorf("the phone, taken back: %v", g)
	}
	refused(t, "nothing said", client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"phone"}}, connect.CodeInvalidArgument, "what to change")
	refused(t, "a member", member.whose().GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: "phone"}, connect.CodePermissionDenied, "")

	if got := call(t, client.ListPeople, &apiv1.ListPeopleRequest{Search: "SA"}).GetAccounts(); !slices.Equal(got, []string{`EXAMPLE\sam`}) {
		t.Errorf("people: %q", got)
	}
	var news []string
	for _, e := range call(t, b.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "phone"}).GetEntries() {
		if c := e.GetWhoseChanged(); c != nil {
			news = append(news, c.GetOldOwnership()+">"+c.GetOwnership()+" "+c.GetAccount())
		}
	}
	if !slices.Equal(news, []string{`unknown>personal EXAMPLE\sam`, `>unknown EXAMPLE\sam`}) {
		t.Errorf("the timeline: %q", news)
	}
	// Who signs in is only for administrators, and so is that. It's left out before the pages are cut, not after.
	for who, c := range map[string]*browser{"a member": member, "an administrator": b} {
		var there bool
		for _, e := range call(t, c.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "phone"}).GetEntries() {
			there = there || e.GetWhoseChanged() != nil
		}
		log := call(t, c.events().ListEvents, &apiv1.ListEventsRequest{DeviceId: "phone"})
		if slices.Contains(log.GetTypes(), whoseChanged) != (c == b) {
			t.Errorf("%s is offered %q", who, log.GetTypes())
		}
		list := log.GetEvents()
		for _, e := range list {
			if d := e.GetWhoseChanged(); e.GetType() == whoseChanged && d.GetAccount() != `EXAMPLE\sam` {
				t.Errorf("the event says %v", d)
			}
		}
		if listed := slices.ContainsFunc(list, func(e *apiv1.Event) bool { return e.GetType() == "device.whose_changed" }); there != (c == b) || listed != (c == b) {
			t.Errorf("%s sees it in the timeline: %v, in the events: %v", who, there, listed)
		}
	}

	// Every device that used a policy is gone. It's still marked, so it's still listed, and the mark can be removed. Then it's gone, too.
	f.exec(`DELETE FROM signin_seen WHERE policies ? 'Own'`)
	marked := func() (list []*apiv1.SignInPolicy) {
		for _, p := range call(t, client.GetWhoseSettings, &apiv1.GetWhoseSettingsRequest{}).GetPolicies() {
			if p.GetPolicy() == "Own" {
				list = append(list, p)
			}
		}
		return list
	}
	if p := marked(); len(p) != 1 || !p[0].GetPersonal() || p[0].GetLastDay() != nil || p[0].GetDevices() != 0 {
		t.Errorf("a marked policy that nobody uses any more: %v", p)
	}
	call(t, client.MarkPolicy, &apiv1.MarkPolicyRequest{ServerId: key.GetServerId(), Policy: "Own"})
	if p := marked(); len(p) != 0 {
		t.Errorf("without the mark: %v", p)
	}
	run() // it's written down again from the days

	// Deleting a server says how many devices that touches, and their pages say from when on sign-ins count.
	servers := call(t, b.networkSignIns().ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()
	if len(servers) != 1 || servers[0].GetDevices() != 13 {
		t.Errorf("the server: %v", servers)
	}
	if g := get("laptop"); g.GetCountsFrom() != nil {
		t.Errorf("nothing was taken away yet: %v", g)
	}
	call(t, b.networkSignIns().DeleteSignInServer, &apiv1.DeleteSignInServerRequest{ServerId: key.GetServerId()})
	run()
	if g := get("laptop"); g.GetCountsFrom() == nil || g.GetPerson() != "" || g.GetComputer() != "" {
		t.Errorf("after its server was deleted: %v", g)
	}
}

// What the settings can do about names and accounts, and taking back what was said about many.
func TestIntegrationWhoseByHand(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b := f.as("acme-admin")
	client, now := b.whose(), f.clock.now().UTC()
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	mac := func(n int) string { return fmt.Sprintf("02:00:5e:00:55:%02x", n) }
	sign := func(days, n int, kind, account, policy string) {
		t.Helper()
		sid := "S-1-5-21-9-9-9-" + strconv.Itoa(1000+len(account))
		if kind == "hint" {
			sid = ""
		}
		at := now.AddDate(0, 0, -days)
		f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			VALUES ('acme', 'east', $1::text::macaddr, $2, $3, $4, ($5::timestamptz AT TIME ZONE 'UTC')::date, $5, $5, 1, 1, 1, $6, '', '', 'Wi-Fi', '', '')`, mac(n), kind, sid, policy, at, account)
	}
	for n, id := range []string{"one", "two", "three", "joined"} {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac(n), id)
		sign(0, n, "hint", "PC-0"+strconv.Itoa(n), "")
	}
	f.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', 'one', 'phone', 'acme-admin', now())`)
	sign(0, 3, "computer", `EXAMPLE\PC-03$`, "")
	for d := range 6 {
		sign(d, 0, "person", `EXAMPLE\sam`, "Own")
		sign(d, 1, "person", `EXAMPLE\help-desk`, "Own")
	}
	sign(0, 0, "person", `EXAMPLE\help-desk`, "Own")
	call(t, client.AnswerComputers, &apiv1.AnswerComputersRequest{OnlyCompany: proto.Bool(true)})
	run := func() {
		t.Helper()
		if _, err := whose.Run(t.Context(), f.pool, "acme", now); err != nil {
			t.Fatal(err)
		}
	}
	run()

	names := func() (list []string) {
		for _, i := range call(t, client.GetWhoseSettings, &apiv1.GetWhoseSettingsRequest{}).GetIntroduced() {
			list = append(list, i.GetDevice().GetId())
		}
		return list
	}
	if got := names(); !slices.Equal(got, []string{"one", "two", "three"}) { // "joined" has proved it
		t.Errorf("offered are %q", got)
	}
	if n := call(t, client.DismissNames, &apiv1.DismissNamesRequest{DeviceIds: []string{"three", "nowhere"}}).GetChanged(); n != 1 {
		t.Errorf("%d are dismissed", n)
	}
	if got := names(); !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("then offered are %q", got)
	}

	p := call(t, client.PreviewPolicy, &apiv1.PreviewPolicyRequest{ServerId: "east", Policy: "Own", Personal: true})
	if p.GetDevices() != 2 || len(p.GetKinds()) != 2 || p.GetKinds()[1].GetType() != "phone" {
		t.Errorf("marking the policy would change %v", p)
	}

	// An account that isn't on many devices can be left out, too. It counts nowhere then, and is named nowhere.
	found := call(t, client.FindAccounts, &apiv1.FindAccountsRequest{Search: "HELP"}).GetAccounts()
	if len(found) != 1 || found[0].GetAccount() != `EXAMPLE\help-desk` || found[0].GetDevices() != 2 {
		t.Fatalf("found %v", found)
	}
	call(t, client.MarkAccount, &apiv1.MarkAccountRequest{AccountId: found[0].GetAccountId(), Person: proto.Bool(false)})
	run()
	get := func(id string) *apiv1.GetDeviceWhoseResponse {
		t.Helper()
		return call(t, client.GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: id})
	}
	if g := get("one"); !slices.Equal(g.GetLeftOut(), []string{`EXAMPLE\help-desk`}) || g.GetPerson() != `EXAMPLE\sam` {
		t.Errorf("Sam's: %v", g)
	}
	if g := get("two"); len(g.GetLeftOut()) != 1 || g.GetPerson() != "" {
		t.Errorf("the help desk's own: %v", g)
	}

	// Two are said to be the company's, one of which somebody had said to be personal. Then one is said to be something else.
	company, personal, unset := apiv1.Ownership_OWNERSHIP_COMPANY, apiv1.Ownership_OWNERSHIP_PERSONAL, apiv1.Ownership_OWNERSHIP_UNSPECIFIED
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one"}, Ownership: &personal})
	batch := call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one", "two", "three"}, Ownership: &company}).GetBatchId()
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"three"}, Ownership: &personal})
	undone := call(t, b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch})
	if undone.GetChanged() != 2 || undone.GetLeftAlone().GetTotal() != 1 || undone.GetLeftAlone().GetDevices()[0].GetWhy() != apiv1.LeftAlone_WHY_CHANGED_SINCE {
		t.Errorf("taken back: %v", undone)
	}
	for id, want := range map[string]apiv1.Ownership{"one": personal, "two": unset, "three": personal} {
		if g := get(id); g.GetOwnership() != want || (g.GetOwnershipByHand() != nil) != (want == personal) {
			t.Errorf("%s after that: %v", id, g)
		}
	}
	refused(t, "a second time", b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch}, connect.CodeFailedPrecondition, "taken that back already")
	// Leaving whose it is to the sign-ins doesn't touch who somebody has said has it.
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"two"}, Ownership: &company, Person: proto.String("Room 7")})
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"two", "three"}, Ownership: &unset})
	if g := get("two"); g.GetPerson() != "Room 7" || g.GetPersonByHand() == nil || g.GetOwnershipByHand() != nil {
		t.Errorf("who has it, after leaving whose it is to the sign-ins: %v", g)
	}
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"two"}, Person: proto.String("")})
	// What was left to the sign-ins can be taken back as well.
	batch = call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one", "two"}, Ownership: &unset}).GetBatchId()
	if g := get("one"); g.GetOwnershipByHand() != nil {
		t.Errorf("left to the sign-ins: %v", g)
	}
	call(t, b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch})
	if g := get("one"); g.GetOwnership() != personal || g.GetOwnershipByHand() == nil {
		t.Errorf("and taken back: %v", g)
	}

	// Taking back what was said about many respects what somebody has said since, also if that was taken back again.
	batch = call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one", "two"}, Ownership: &unset}).GetBatchId()
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one"}, Ownership: &company})
	call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one"}, Ownership: &unset})
	refused(t, "what somebody has decided since", b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch}, connect.CodeFailedPrecondition, "nothing was taken back")
	refused(t, "a member", f.as("acme-member").devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch}, connect.CodePermissionDenied, "")

	// In the log of changes, it can be taken back like any other change of many.
	batch = call(t, client.SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"one", "two"}, Ownership: &company, Person: proto.String("Room 12")}).GetBatchId()
	// Names go with the devices, so they mustn't be in what stays.
	var stays, goes bool
	if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT to_jsonb(b)::text LIKE '%Room 12%' FROM device_batches b WHERE b.batch_id = $1), (SELECT bool_and(c.said ->> 'person' = 'Room 12') FROM device_batch_changes c WHERE c.batch_id = $1)`, batch).Scan(&stays, &goes); err != nil || stays || !goes {
		t.Errorf("the name is in what stays: %v, and in what goes with a device: %v, %v", stays, goes, err)
	}
	entries := call(t, b.audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{Actions: []string{"devices.whose_set"}, PageSize: 1}).GetEntries()
	if len(entries) != 1 || entries[0].GetObjectId() != batch || !entries[0].GetCanUndo() {
		t.Errorf("the log of changes: %v", entries)
	}
	call(t, b.devices().UndoUpdateDevices, &apiv1.UndoUpdateDevicesRequest{BatchId: batch})
	if g := get("two"); g.GetOwnershipByHand() != nil || g.GetPersonByHand() != nil {
		t.Errorf("taken back: %v", g)
	}

	// Two devices become one by mistake. Afterwards, each has what it had, and what was said about the two together is gone.
	before := []*apiv1.GetDeviceWhoseResponse{get("one"), get("two")}
	d := call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "one", OtherDeviceId: "two"}).GetDecisionId()
	run()
	call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: d})
	run()
	for i, id := range []string{"one", "two"} {
		if g := get(id); g.GetPerson() != before[i].GetPerson() || g.GetUse() != before[i].GetUse() || g.GetDays() != before[i].GetDays() {
			t.Errorf("%s after the merge was undone: %v\nbefore: %v", id, g, before[i])
		}
	}

	// Whoever isn't an administrator doesn't learn that somebody has said something about it either.
	for who, c := range map[string]*browser{"a member": f.as("acme-member"), "an administrator": b} {
		var there bool
		for _, e := range call(t, c.devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "one"}).GetEntries() {
			there = there || slices.Contains(e.GetEdited().GetFields(), "ownership")
		}
		if there != (c == b) {
			t.Errorf("%s sees that somebody has said whose it is: %v", who, there)
		}
	}
}

// If only a gap in a server's log is in the way of personal, or a sign-in that wasn't stored, the page can say which.
func TestIntegrationWhoseIsMissingSomething(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	now := f.clock.now().UTC()
	f.device("acme", "phone", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:54:01', 'phone')`)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name) VALUES ('acme', 'east', 'East'), ('acme', 'west', 'West')`)
	f.exec(`INSERT INTO signin_policies (org_id, server_id, policy, personal, set_by, set_at) VALUES ('acme', 'east', 'Own', true, 'acme-admin', now())`)
	signIn := func(d int) {
		f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			VALUES ('acme', 'east', '02:00:5e:00:54:01', 'person', 'S-1', 'Own', ($1::timestamptz AT TIME ZONE 'UTC')::date, $1, $1, 1, 1, 1, 'EXAMPLE\sam', '', '', '', '', '')`, now.AddDate(0, 0, -d))
	}
	for d := range 4 {
		signIn(d)
	}
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days).Truncate(time.Microsecond) }
	is := func(when string, ownership apiv1.Ownership, notStored, gap time.Time) {
		t.Helper()
		if _, err := whose.Run(t.Context(), f.pool, "acme", now); err != nil {
			t.Fatal(err)
		}
		got := call(t, f.as("acme-admin").whose().GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: "phone"})
		if got.GetOwnership() != ownership || (got.GetNotStored() == nil) != notStored.IsZero() || (got.GetGapUntil() == nil) != gap.IsZero() ||
			!notStored.IsZero() && !got.GetNotStored().AsTime().Equal(notStored) || !gap.IsZero() && !got.GetGapUntil().AsTime().Equal(gap) {
			t.Errorf("%s: %v, not stored %v, a gap until %v", when, got.GetOwnership(), got.GetNotStored().AsTime(), got.GetGapUntil().AsTime())
		}
	}
	gap := func(days int) {
		f.exec(`INSERT INTO signin_gaps (org_id, server_id, since, until_at) VALUES ('acme', 'west', $1::timestamptz - interval '1 hour', $1)`, ago(days))
	}
	const unknown, personal = apiv1.Ownership_OWNERSHIP_UNSPECIFIED, apiv1.Ownership_OWNERSHIP_PERSONAL
	gap(100)
	is("a gap from long before", personal, time.Time{}, time.Time{})
	f.exec(`INSERT INTO signin_taken (org_id, mac, skipped_at) VALUES ('acme', '02:00:5e:00:54:01', $1)`, ago(4))
	is("a sign-in wasn't stored", unknown, ago(4), time.Time{})
	gap(5)
	is("and a gap before that", unknown, ago(4), time.Time{})
	gap(4)
	is("both at once", unknown, ago(4), time.Time{})
	gap(2)
	is("and one after it", unknown, time.Time{}, ago(2))
	f.exec(`DELETE FROM signin_taken`)
	is("only the gaps", unknown, time.Time{}, ago(2))
	signIn(4)
	is("five days with a gap", personal, time.Time{}, time.Time{})
	f.exec(`INSERT INTO signin_taken (org_id, mac, skipped_at) VALUES ('acme', '02:00:5e:00:54:01', $1)`, ago(4))
	is("five days and a skipped sign-in before the gap", unknown, ago(4), time.Time{})
}
