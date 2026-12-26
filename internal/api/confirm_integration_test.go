//go:build integration

package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
)

// asked returns how somebody is to confirm who they are, and why, if that's what an error is about.
func asked(err error) (with apiv1.ConfirmationNeeded_With, why string) {
	var refused *connect.Error
	if !errors.As(err, &refused) || refused.Code() != connect.CodeFailedPrecondition {
		return 0, ""
	}
	for _, d := range refused.Details() {
		if m, err := d.Value(); err == nil {
			if n, ok := m.(*apiv1.ConfirmationNeeded); ok {
				return n.GetWith(), refused.Message()
			}
		}
	}
	return 0, ""
}

// Whoever adds a call that changes something says here whether it takes somebody who has just confirmed who
// they are. It does if a stolen session could leave itself something with it that outlasts the session: a way in,
// whatever the role, credentials, or a place that alerts go to. It also does if it destroys what nobody can put back, or shows what's on a screen or in a room. The others say why they don't.
var asksForConfirmation = []string{
	"NetworkSignInService/CreateSignInServer", "NetworkSignInService/DeleteSignInServer",
	"DhcpLeaseService/CreateLeaseServer", "DhcpLeaseService/DeleteLeaseServer",
	"EyeService/CreateEnrollmentToken", "WorkerService/CreateWorker", "WorkerService/CreateWorkerToken", "LookupKeyService/CreateLookupKey", "ScriptKeyService/CreateScriptKey", "ScriptKeyService/WakeScriptKey", "InfrastructureService/CreateInfrastructureDevice", "InfrastructureService/UpdateInfrastructureDevice", "InfrastructureService/PutSnmpLoginsTogether", "InfrastructureService/UpdateSnmpLogin", "InfrastructureService/UpdateSingleSnmpLogin",
	"SessionService/ConfirmLink", "UserService/CreateUser", "UserService/SetUserRole", "UserService/LetIn", "UserService/ResetPassword", "UserService/RemoveLink", "UserService/EnableUser", "UserService/RemoveUser",
	"UserService/BecomeOwner",
	"NotificationService/CreateChannel", "NotificationService/UpdateChannel",
	"SignInSettingsService/CreateSignInDraft", "SignInSettingsService/UpdateSignInDraft", "SignInSettingsService/DeleteSignInDraft", "SignInSettingsService/TestSignInDraft", "SignInSettingsService/StartSignInTest", "SignInSettingsService/TurnOnDirectory", "SignInSettingsService/EditDirectory",
	"DirectoryComputersService/CreateDirectoryComputerSource", "DirectoryComputersService/UpdateDirectoryComputerSource", "DirectoryComputersService/DeleteDirectoryComputerSource", "DirectoryComputersService/TurnOnDirectoryComputerSource",
	"DeviceService/DeleteDevice",
	"SameDeviceService/MergeDevices", "SameDeviceService/UndoDecision",
	"SettingsService/CreateRange", "SettingsService/UpdateRange", "SettingsService/DeleteRange", "EyeService/RevokeEye",
	"SettingsService/UpdateExclusion", "SettingsService/DeleteExclusion", "SettingsService/ConfirmClock", "SettingsService/SetDeletion",
	"InfrastructureService/BringInfrastructureDeviceBack", "InfrastructureService/ApproveInfrastructureMac", "InfrastructureService/CreateManagementNetwork", "InfrastructureService/UpdateManagementNetwork",
	"InfrastructureService/AddManagementNetworks", "InfrastructureService/LeaveManagementNetworkAlone",
	"InfrastructureService/StartAskingManagementNetwork", "InfrastructureService/ReadGear", "InfrastructureService/ReadGearOverV2C", "InfrastructureService/SaveSingleSnmp", "InfrastructureService/TestSingleSnmp",
	"ScanService/AllowVncPictures", "ScanService/AllowCameraPictures", "ScanService/UpdatePictureSettings",
	"InfrastructureService/MarkInfrastructureDeviceReplaced",
}

var asksForNothing = map[string][]string{
	"it's about addresses that nobody has, and nobody gets in with it": {
		"AddressService/ReserveAddresses", "AddressService/CancelReservation", "AddressService/SetDhcpPart", "AddressService/LetGoOfAddress", "AddressService/SetAllReachable",
	},
	"it only takes something away, and that mustn't be held up": {
		"SettingsService/UnmarkVisitorNetwork",
		"SessionService/SignOutEverywhere", "UserService/DisableUser", "UserService/TurnAway", "LookupKeyService/RevokeLookupKey", "ScriptKeyService/RevokeScriptKey", "NetworkSignInService/RevokeSignInServer", "EyeService/RevokeEnrollmentToken", "WorkerService/RevokeWorker",
		"SettingsService/DeleteSite", "SettingsService/RemoveMacConvention", "SettingsService/RemoveWifiName", "SettingsService/DeleteAddressSpace", "SettingsService/RemoveOwnedNetwork", "SettingsService/RemoveDhcpServer",
		"InfrastructureService/DeleteInfrastructureDevice", "InfrastructureService/RemoveInfrastructureMac", "InfrastructureService/DeleteManagementNetwork", "InfrastructureService/TakeInfrastructureDeviceOutOfService", "InfrastructureService/DeleteSnmpLogin", "InfrastructureService/DeleteSingleSnmpLogin", "InfrastructureService/StopSingleSnmp", "NotificationService/DeleteChannel", "SignInSettingsService/TurnOffDirectory", "SignInSettingsService/RemoveDirectory", "DirectoryComputersService/TurnOffDirectoryComputerSource", "AlertRuleService/DeleteAlertRule", "SavedSearchService/DeleteSavedSearch",
	},
	"it takes the password itself":                                      {"SessionService/ChangePassword"},
	"whoever makes it enters the credentials, and no call returns them": {"InfrastructureService/CreateSnmpLogin", "InfrastructureService/CreateSingleSnmpLogin"},
	"credentials go where they always go": {
		"InfrastructureService/TestInfrastructureDevice", "InfrastructureService/PollInfrastructureDevice", "DirectoryComputersService/ReadDirectoryComputersNow",
	},
	"alerts only go through channels, and whoever made one, or said where it leads, has confirmed it": {
		"NotificationService/SetSubscriptions", "NotificationService/TestChannel", "NotificationService/RetryDeliveries", "AlertRuleService/CreateAlertRule", "AlertRuleService/UpdateAlertRule",
	},
	"it says what eyes and workers do. Those are let in already, and what they find is only for accounts and lookup keys": {
		"SettingsService/CreateSite", "SettingsService/UpdateSite", "SettingsService/CreateAddressSpace", "SettingsService/UpdateAddressSpace",
		"SettingsService/CreateExclusion", "SettingsService/AddOwnedNetwork", "EyeService/UpdateEye", "EyeService/CollectNow", "WorkerService/UpdateWorker",
		"ScanService/ScanNow", "ScanService/ScanAllPorts", "ScanService/AllowAllPorts", "WhoseService/SetWhose", "WhoseService/DismissNames", "WhoseService/MarkPolicy", "WhoseService/AnswerComputers", "WhoseService/MarkAccount", "ScanService/CancelScan", "ScanService/UpdateScanSettings", "SettingsService/SetWholeBlocks", "SettingsService/SetRangeEveryPort",
	},
	"it changes what people see, for everybody with an account. That stays, and the log of changes has it, but nobody gets in with it": {
		"TagRuleService/CreateTagRule", "TagRuleService/UpdateTagRule", "TagRuleService/DeleteTagRule", "TagRuleService/SetTagRuleException",
		"DeviceService/UpdateDevice", "ScanService/SetOwnPort", "SameDeviceService/SplitDevice", "SameDeviceService/KeepApart",
		"DeviceService/UpdateDevices", "DeviceService/UndoUpdateDevices",
		"VulnerabilityService/SuppressVulnerability", "VulnerabilityService/UnsuppressVulnerability", "TrendService/TrackSearch", "TrendService/UntrackSearch", "SavedSearchService/CreateSavedSearch", "SavedSearchService/UpdateSavedSearch",
		"SettingsService/AddMacConvention", "SettingsService/AddWifiName", "SettingsService/MarkVisitorNetwork", "SettingsService/UpdateVisitorNetwork", "SettingsService/SetCommonPorts", "SettingsService/AllowDhcpServer", "InfrastructureService/DismissInfrastructureSuggestion", "InfrastructureService/RestoreInfrastructureSuggestion",
		"SettingsService/DismissRangeOffer", "SettingsService/RestoreRangeOffer",
	},
}

// handsOut reports whether a message has a secret in it. A channel's address is one that somebody has entered.
func handsOut(m protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) bool {
	if seen[m.FullName()] {
		return false
	}
	seen[m.FullName()] = true
	for i := range m.Fields().Len() {
		f := m.Fields().Get(i)
		options, _ := f.Options().(*descriptorpb.FieldOptions)
		if options.GetDebugRedact() && f.FullName() != "panoptes.api.v1.WebhookSettings.url" || f.Message() != nil && handsOut(f.Message(), seen) {
			return true
		}
	}
	return false
}

func TestEveryChangeAsksOrDoesnt(t *testing.T) {
	t.Parallel()
	all := slices.Clone(asksForConfirmation)
	for _, name := range asksForConfirmation {
		if c := calls["/panoptes.api.v1."+name]; c.asks == "" && !c.mayAsk {
			t.Errorf("%s should ask, and the table says that it doesn't", name)
		}
	}
	for why, names := range asksForNothing {
		for _, name := range names {
			if c := calls["/panoptes.api.v1."+name]; c.asks != "" || c.mayAsk {
				t.Errorf("%s asks, and there's a reason not to: %s", name, why)
			}
			if slices.Contains(all, name) {
				t.Errorf("%s is there twice", name)
			}
			all = append(all, name)
		}
	}
	// Whatever hands out a secret asks, always.
	for _, name := range changesInTable() {
		service, method, _ := strings.Cut(name, "/")
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName("panoptes.api.v1." + service))
		if err != nil {
			t.Fatal(err)
		}
		if out := d.(protoreflect.ServiceDescriptor).Methods().ByName(protoreflect.Name(method)).Output(); handsOut(out, map[protoreflect.FullName]bool{}) && calls["/panoptes.api.v1."+name].asks == "" {
			t.Errorf("%s hands out a secret, and doesn't ask", name)
		}
	}
	slices.Sort(all)
	if changes := changesInTable(); !slices.Equal(all, changes) {
		for _, name := range changes {
			if !slices.Contains(all, name) {
				t.Errorf("nobody has said whether %s takes somebody who has just confirmed who they are", name)
			}
		}
		for _, name := range all {
			if !slices.Contains(changes, name) {
				t.Errorf("there's no change called %s", name)
			}
		}
	}
}

// ways are requests to the calls that ask, by what somebody is doing, and requests to the same calls that
// don't have to.
func ways(s *stage) (asks map[string]func(*browser) error, others map[string]func(*browser) error) {
	t := s.t
	ctx := t.Context()
	s.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, id, id, 'admin', password_hash FROM users, unnest(ARRAY['third', 'fourth']) id WHERE user_id = 'acme-admin'`)
	s.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, disabled_at) SELECT org_id, 'gone-admin', 'gone-admin', 'admin', password_hash, now() FROM users WHERE user_id = 'acme-admin'`)
	s.linked("acme", "linked-admin", "linked-admin", provider, "sub-9")
	s.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'linked-admin'`)
	s.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	s.exec(`UPDATE deletion_settings SET by_age = false`) // on a stage it's on, and turning it on again asks nobody
	move := func(b *browser, change func(*apiv1.UpdateInfrastructureDeviceRequest)) error {
		r := &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: s.ids["switch"], Settings: readBy("east", "Core", "10.0.0.1")}
		change(r)
		_, err := b.infrastructure().UpdateInfrastructureDevice(ctx, connect.NewRequest(r))
		return err
	}
	n := 0
	name := func() string { n++; return "user" + strings.Repeat("x", n) }
	create := func(b *browser, role apiv1.Role) error {
		_, err := b.users().CreateUser(ctx, connect.NewRequest(&apiv1.CreateUserRequest{Username: name(), Password: password, Role: role}))
		return err
	}
	role := func(b *browser, id string, role apiv1.Role) error {
		_, err := b.users().SetUserRole(ctx, connect.NewRequest(&apiv1.SetUserRoleRequest{UserId: id, Role: role}))
		return err
	}
	letIn := func(b *browser, role apiv1.Role) error {
		s.exec(`INSERT INTO sign_on_waiting (org_id, waiting_id, issuer, subject, username, name, email, email_confirmed, first_seen, last_seen) VALUES ('acme', 'new', $1, 'sub-new', 'new', '', '', false, $2, $2)
			ON CONFLICT DO NOTHING`, provider, s.clock.now())
		_, err := b.users().LetIn(ctx, connect.NewRequest(&apiv1.LetInRequest{WaitingId: "new", Role: role}))
		return err
	}
	reset := func(b *browser, id string) error {
		_, err := b.users().ResetPassword(ctx, connect.NewRequest(&apiv1.ResetPasswordRequest{UserId: id, NewPassword: "another password"}))
		return err
	}
	unlink := func(b *browser, id string) error {
		_, err := b.users().RemoveLink(ctx, connect.NewRequest(&apiv1.RemoveLinkRequest{UserId: id, NewPassword: "another password"}))
		return err
	}
	enable := func(b *browser, id string) error {
		_, err := b.users().EnableUser(ctx, connect.NewRequest(&apiv1.EnableUserRequest{UserId: id}))
		return err
	}
	s.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'watcher', 'watcher', 'viewer', password_hash FROM users WHERE user_id = 'acme-admin'`)
	// The page sends back what it has been shown. A change to any of these leads elsewhere.
	mail := &apiv1.EmailSettings{Host: "mail.example.com", Port: 465, Security: apiv1.EmailSettings_SECURITY_TLS, Username: "panoptes", From: "panoptes@example.com", Recipients: []string{"desk@example.com"}}
	channel := func(b *browser, change func(*apiv1.UpdateChannelRequest)) error {
		for _, c := range call(t, b.notifications().GetNotifications, &apiv1.GetNotificationsRequest{}).GetChannels() {
			r := &apiv1.UpdateChannelRequest{ChannelId: c.GetChannelId(), Settings: proto.CloneOf(c.GetSettings())}
			if change(r); !proto.Equal(r.GetSettings(), c.GetSettings()) || r.Secret != nil {
				_, err := b.notifications().UpdateChannel(ctx, connect.NewRequest(r))
				return err
			}
		}
		t.Fatal("no channel changes")
		return nil
	}
	call(t, s.as("acme-admin").notifications().CreateChannel, &apiv1.CreateChannelRequest{Settings: &apiv1.ChannelSettings{Name: "Mail", Enabled: true, Kind: &apiv1.ChannelSettings_Email{Email: mail}}, Secret: "x"})
	call(t, s.as("acme-admin").notifications().CreateChannel, &apiv1.CreateChannelRequest{Settings: &apiv1.ChannelSettings{Name: "Room", Enabled: true, Kind: &apiv1.ChannelSettings_Matrix{Matrix: &apiv1.MatrixSettings{RoomIds: []string{"!a:example.com"}, AllowedUserIds: []string{"@sam:example.com"}}}}})
	elsewhere := map[string]func(*apiv1.UpdateChannelRequest){
		"another address": func(r *apiv1.UpdateChannelRequest) {
			if w := r.GetSettings().GetWebhook(); w != nil {
				w.Url, r.Secret = "https://thief.example.net/hook", proto.String(hookSecret)
			}
		},
		"another secret": func(r *apiv1.UpdateChannelRequest) {
			if r.GetSettings().GetWebhook() != nil {
				r.Secret = proto.String(hookSecret + " too")
			}
		},
		"another recipient": func(r *apiv1.UpdateChannelRequest) {
			if m := r.GetSettings().GetEmail(); m != nil {
				m.Recipients = append(m.Recipients, "thief@example.net")
			}
		},
		"another room": func(r *apiv1.UpdateChannelRequest) {
			if m := r.GetSettings().GetMatrix(); m != nil {
				m.RoomIds = append(m.RoomIds, "!b:example.net")
			}
		},
		"another reader": func(r *apiv1.UpdateChannelRequest) {
			if m := r.GetSettings().GetMatrix(); m != nil {
				m.AllowedUserIds = append(m.AllowedUserIds, "@thief:example.net")
			}
		},
	}
	asks = map[string]func(*browser) error{
		"making an enrollment token": func(b *browser) error {
			_, err := b.eyes().CreateEnrollmentToken(ctx, connect.NewRequest(&apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}}))
			return err
		},
		"making an enrollment token for an eye": func(b *browser) error {
			_, err := b.eyes().CreateEnrollmentToken(ctx, connect.NewRequest(&apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_EyeId{EyeId: "east"}}))
			return err
		},
		"making a token for a worker": func(b *browser) error {
			_, err := b.workers().CreateWorkerToken(ctx, connect.NewRequest(&apiv1.CreateWorkerTokenRequest{WorkerId: "w-lan"}))
			return err
		},
		"making a token for a worker, who's new": func(b *browser) error {
			_, err := b.workers().CreateWorker(ctx, connect.NewRequest(&apiv1.CreateWorkerRequest{Name: name(), AddressSpaceIds: []string{"lan"}}))
			return err
		},
		"making a key for scripts": func(b *browser) error {
			_, err := b.scripts().CreateScriptKey(ctx, connect.NewRequest(&apiv1.CreateScriptKeyRequest{Name: name()}))
			return err
		},
		"waking a key for scripts": func(b *browser) error {
			_, err := b.scripts().WakeScriptKey(ctx, connect.NewRequest(&apiv1.WakeScriptKeyRequest{KeyId: s.ids["yearly"]}))
			return err
		},
		"making a lookup key": func(b *browser) error {
			_, err := b.keys().CreateLookupKey(ctx, connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: name(), AddressSpaceIds: []string{"lan"}}))
			return err
		},
		"giving the login of a switch to another eye, after nobody had them": func(b *browser) error {
			s.exec(`UPDATE infrastructure_devices SET poller_eye_id = NULL WHERE infrastructure_device_id = $1`, s.ids["switch"])
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.PollerEyeId = "west" })
		},
		"giving the login of a switch to another eye": func(b *browser) error {
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.PollerEyeId = "west" })
		},
		"having devices deleted": func(b *browser) error {
			s.exec(`UPDATE users SET owner = false WHERE owner`)
			s.exec(`UPDATE users SET owner = true WHERE user_id = 'second'`)
			_, err := b.settings().SetDeletion(ctx, connect.NewRequest(&apiv1.SetDeletionRequest{ByAge: ptr(true)}))
			return err
		},
		"becoming the owner": func(b *browser) error {
			s.exec(`UPDATE users SET owner = false`)
			_, err := b.users().BecomeOwner(ctx, connect.NewRequest(&apiv1.BecomeOwnerRequest{}))
			return err
		},
		"adding somebody, as a viewer":                              func(b *browser) error { return create(b, apiv1.Role_ROLE_VIEWER) },
		"adding somebody, as an administrator":                      func(b *browser) error { return create(b, apiv1.Role_ROLE_ADMIN) },
		"deciding about somebody's role, as an editor":              func(b *browser) error { return role(b, "watcher", apiv1.Role_ROLE_MEMBER) },
		"deciding about somebody's role, as an administrator":       func(b *browser) error { return role(b, "acme-member", apiv1.Role_ROLE_ADMIN) },
		"letting somebody in, as a viewer":                          func(b *browser) error { return letIn(b, apiv1.Role_ROLE_VIEWER) },
		"letting somebody in, as an administrator":                  func(b *browser) error { return letIn(b, apiv1.Role_ROLE_ADMIN) },
		"giving somebody a password, who's an editor":               func(b *browser) error { return reset(b, "acme-member") },
		"giving somebody a password, who's an administrator":        func(b *browser) error { return reset(b, "third") },
		"giving somebody a password, an editor who had none":        func(b *browser) error { return unlink(b, "linked") },
		"giving somebody a password, an administrator who had none": func(b *browser) error { return unlink(b, "linked-admin") },
		"letting somebody in again, who's an editor":                func(b *browser) error { return enable(b, "former") },
		"letting somebody in again, who's an administrator":         func(b *browser) error { return enable(b, "gone-admin") },
		"linking your account": func(b *browser) error {
			s.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files) VALUES ('acme', 'login', $1, false) ON CONFLICT DO NOTHING`, provider)
			s.exec(`INSERT INTO sign_on_links (org_id, session_id, issuer, subject, username, name, email, email_confirmed, expires_at, provider_id, provider_revision)
				SELECT org_id, session_id, $1, 'sub-me', '', '', '', false, $2, 'login', 1 FROM sessions WHERE user_id = 'second' ON CONFLICT DO NOTHING`, provider, s.clock.now().Add(tripLife))
			_, err := b.session().ConfirmLink(ctx, connect.NewRequest(&apiv1.ConfirmLinkRequest{}))
			return err
		},
		"adding a channel for alerts": func(b *browser) error {
			_, err := b.notifications().CreateChannel(ctx, connect.NewRequest(&apiv1.CreateChannelRequest{Settings: webhookSettings(name()), Secret: hookSecret}))
			return err
		},
	}
	// A login goes to whoever is there. A stolen session mustn't have it sent to somebody of its own.
	admin := s.as("acme-admin").infrastructure()
	for i, kind := range []struct {
		name  string
		login *apiv1.SnmpAccess
	}{{"v3", v3("everywhere")}, {"v2c", v2c("everywhere", nil)}} {
		login := func(name string) *apiv1.SnmpAccess {
			id := call(t, admin.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: name + " " + kind.name, Access: kind.login}).GetLogin().GetLoginId()
			return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: id}}
		}
		one, other := login("One"), login("Other")
		set := readBy("east", "Shares "+kind.name, "10.0.0."+strconv.Itoa(20+i))
		id := call(t, admin.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: one}).GetDevice().GetInfrastructureDeviceId()
		change := func(change func(*apiv1.UpdateInfrastructureDeviceRequest)) func(b *browser) error {
			return func(b *browser) error {
				r := &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: proto.CloneOf(set)}
				change(r)
				_, err := b.infrastructure().UpdateInfrastructureDevice(ctx, connect.NewRequest(r))
				return err
			}
		}
		for what, do := range map[string]func(*browser) error{
			"to another address": change(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.Address = "10.0.0.99" }),
			"to another port":    change(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.Port = 10161 }),
			"of another name":    change(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Access = other }),
			"to another address, chosen again": change(func(r *apiv1.UpdateInfrastructureDeviceRequest) {
				r.Settings.Address, r.Access = "10.0.0.77", one
			}),
			"through another eye, chosen again": change(func(r *apiv1.UpdateInfrastructureDeviceRequest) {
				r.Settings.PollerEyeId, r.Access = "west", one
			}),
			"to a new device": func(b *browser) error {
				_, err := b.infrastructure().CreateInfrastructureDevice(ctx, connect.NewRequest(&apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name(), "10.0.0.88"), Access: one}))
				return err
			},
		} {
			asks[sendingLogin+", "+kind.name+" "+what] = do
		}
		enter := func(a *apiv1.SnmpAccess) func(*browser) error {
			return func(b *browser) error {
				_, err := b.infrastructure().UpdateSnmpLogin(ctx, connect.NewRequest(&apiv1.UpdateSnmpLoginRequest{LoginId: one.GetLoginId(), Name: "One " + kind.name, Access: a}))
				return err
			}
		}
		algorithm := v3("everywhere")
		algorithm.GetUser().AuthProtocol = "sha1"
		for what, a := range map[string]*apiv1.SnmpAccess{
			"another community string": v2c("known to a thief", nil), "another user": v3("known to a thief"), "another algorithm": algorithm,
			"the ones that it has": kind.login, // or whether it asks would tell which those are
		} {
			asks[changingLogin+", "+kind.name+" to "+what] = enter(a)
		}
		asks[askingAnyway+", with "+kind.name] = change(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.CarefulNeighbors = carefulAnyway })
		asks["giving the login of a switch to another eye, a login of "+kind.name] = change(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.PollerEyeId = "west" })
	}
	single := func(name string, a *apiv1.SnmpAccess) func(*browser) error {
		return func(b *browser) error {
			_, err := b.infrastructure().UpdateSingleSnmpLogin(ctx, connect.NewRequest(&apiv1.UpdateSingleSnmpLoginRequest{LoginId: s.ids["singleLogin"], Name: name, Access: a}))
			return err
		}
	}
	asks[changingLogin+", for every printer that takes it"] = single("Printers", v2c("known to a thief", nil))
	// Somebody else can have the address by the time that a switch comes back. Without an eye, nothing is sent.
	back := func(eye, address string) func(*browser) error {
		id := call(t, admin.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy(eye, "Away "+address, address), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
		call(t, admin.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
		return func(b *browser) error {
			_, err := b.infrastructure().BringInfrastructureDeviceBack(ctx, connect.NewRequest(&apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: id}))
			return err
		}
	}
	asks[sendingLogin+", bringing a switch back"] = back("east", "10.0.0.30")
	asks[sendingLogin+", approving a new MAC"] = func(b *browser) error {
		_, err := b.infrastructure().ApproveInfrastructureMac(ctx, connect.NewRequest(&apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: s.ids["switch"], Mac: "00:00:5e:00:53:99"}))
		return err
	}
	asks[sendingLogin+", saying that a switch was replaced"] = func(b *browser) error {
		_, err := b.infrastructure().MarkInfrastructureDeviceReplaced(ctx, connect.NewRequest(&apiv1.MarkInfrastructureDeviceReplacedRequest{InfrastructureDeviceId: s.ids["switch"]}))
		return err
	}
	asks[openingManagement+", sending a community string by itself"] = func(b *browser) error {
		_, err := b.infrastructure().UpdateManagementNetwork(ctx, connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: s.ids["oldgear"], Settings: &apiv1.ManagementNetworkSettings{
			Cidr: "10.0.0.112/28", AddressSpaceId: "lan", LoginIds: []string{s.ids["login3"]}, EyeIds: []string{"east"}, ReadV2CByItself: true,
		}}))
		return err
	}
	asks[openingManagement+", several at once"] = func(b *browser) error {
		_, err := b.infrastructure().AddManagementNetworks(ctx, connect.NewRequest(&apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: s.ids["login2"]}, Networks: []*apiv1.AddManagementNetworksRequest_Network{{Cidr: "10.0.9.0/28", AddressSpaceId: "lan"}}}))
		return err
	}
	leftAlone := call(t, admin.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{Cidr: "10.0.9.16/28", AddressSpaceId: "lan", LoginIds: []string{s.ids["login2"]}, EyeIds: []string{"east"}}}).GetNetwork().GetManagementNetworkId()
	call(t, admin.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: leftAlone, Alone: true})
	asks[lookingAgain] = func(b *browser) error {
		_, err := b.infrastructure().LeaveManagementNetworkAlone(ctx, connect.NewRequest(&apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: leftAlone}))
		return err
	}
	asks[sendingLogin+", reading gear over SNMPv2c"] = func(b *browser) error {
		_, err := b.infrastructure().ReadGearOverV2C(ctx, connect.NewRequest(&apiv1.ReadGearOverV2CRequest{ManagementNetworkId: s.ids["oldgear"], NetworkRevision: s.ids["oldrevision"], LoginId: s.ids["login3"], Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: "10.0.0.120", Mac: "00:00:5e:00:53:01", EyeId: "east"}}}))
		return err
	}
	notRead := back("", "10.0.0.31")
	// Two say that they have a switch's address, so its login may be kept back until somebody says that they're one.
	merge := func(a, b string) func(*browser) error {
		return func(b2 *browser) error {
			_, err := b2.same().MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: s.having("acme", a), OtherDeviceId: s.having("acme", b)}))
			return err
		}
	}
	for i, mac := range []string{"00:00:5e:00:53:b0", "00:00:5e:00:53:b1", "00:00:5e:00:53:b2", "00:00:5e:00:53:b3", "00:00:5e:00:53:b4", "00:00:5e:00:53:b5", "00:00:5e:00:53:b6", "00:00:5e:00:53:b7", "00:00:5e:00:53:b8"} {
		s.sees("acme", s.clock.now().Add(-time.Hour), host{mac: mac, ip: "10.0.0." + strconv.Itoa(40+i)})
	}
	for _, at := range []string{"10.0.0.40", "10.0.0.44"} {
		call(t, admin.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Two at "+at, at), Access: v2c("a community", nil)})
	}
	unread := call(t, admin.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("", "Unread", "10.0.0.42"), Access: v3("reader")}).GetDevice()
	s.contest("acme", s.having("acme", "00:00:5e:00:53:b0"), s.having("acme", "00:00:5e:00:53:b1"), "10.0.0.40")
	s.contest("acme", s.having("acme", "00:00:5e:00:53:b2"), s.having("acme", "00:00:5e:00:53:b3"), unread.GetSettings().GetAddress())
	asks[settlingAddress+", by merging them"] = merge("00:00:5e:00:53:b0", "00:00:5e:00:53:b1")
	asks[settlingAddress+", by merging one with a third"] = merge("00:00:5e:00:53:b1", "00:00:5e:00:53:b8")
	one := call(t, s.as("acme-admin").same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: s.having("acme", "00:00:5e:00:53:b4"), OtherDeviceId: s.having("acme", "00:00:5e:00:53:b5")}).GetDeviceId()
	parted := call(t, s.as("acme-admin").same().SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: one, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: "00:00:5e:00:53:b5"}}}}).GetDecisionId()
	s.contest("acme", s.having("acme", "00:00:5e:00:53:b4"), s.having("acme", "00:00:5e:00:53:b5"), "10.0.0.44")
	asks[settlingAddress+", by undoing that they're two"] = func(b *browser) error {
		_, err := b.same().UndoDecision(ctx, connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: parted}))
		return err
	}
	for what, change := range elsewhere {
		asks["sending alerts elsewhere, with "+what] = func(b *browser) error { return channel(b, change) }
	}
	others = map[string]func(*browser) error{
		"another name for a switch": func(b *browser) error {
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.Name = "Center" })
		},
		"another name for a login": func(b *browser) error {
			_, err := b.infrastructure().UpdateSnmpLogin(ctx, connect.NewRequest(&apiv1.UpdateSnmpLoginRequest{LoginId: s.ids["login"], Name: "Older"}))
			return err
		},
		"another name for a login of printers": single("Older printers", nil),
		"a switch at another site": func(b *browser) error {
			s.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'barn', 'Barn', 'lan') ON CONFLICT DO NOTHING`)
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.SiteId = "barn" })
		},
		"a switch that nobody reads any more": func(b *browser) error {
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.PollerEyeId = "" })
		},
		"never asking a switch for something that can restart it": func(b *browser) error {
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.CarefulNeighbors = "never" })
		},
		"a switch for another eye, with its credentials": func(b *browser) error {
			return move(b, func(r *apiv1.UpdateInfrastructureDeviceRequest) {
				r.Settings.PollerEyeId, r.Access = "west", v3("reader")
			})
		},
		"bringing a switch back that nobody reads":                          notRead,
		"merging two that are at the address of a switch that nobody reads": merge("00:00:5e:00:53:b2", "00:00:5e:00:53:b3"),
		"merging two that have nothing to do with a switch":                 merge("00:00:5e:00:53:b6", "00:00:5e:00:53:b7"),
		"a new switch, whose credentials somebody enters": func(b *browser) error {
			_, err := b.infrastructure().CreateInfrastructureDevice(ctx, connect.NewRequest(&apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name(), "10.0.0.88"), Access: v3("reader")}))
			return err
		},
		"a new switch with a login, that nobody reads": func(b *browser) error {
			_, err := b.infrastructure().CreateInfrastructureDevice(ctx, connect.NewRequest(&apiv1.CreateInfrastructureDeviceRequest{
				Settings: readBy("", name(), "10.0.0.88"), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: s.ids["login"]}},
			}))
			return err
		},
		"an administrator who isn't one any more": func(b *browser) error { return role(b, "fourth", apiv1.Role_ROLE_MEMBER) },
		"the role that somebody has already":      func(b *browser) error { return role(b, "fourth", apiv1.Role_ROLE_ADMIN) },
		"another name for a channel, that's off": func(b *browser) error {
			return channel(b, func(r *apiv1.UpdateChannelRequest) { r.Settings.Name, r.Settings.Enabled = "Other", false })
		},
		"shutting an administrator out": func(b *browser) error {
			_, err := b.users().DisableUser(ctx, connect.NewRequest(&apiv1.DisableUserRequest{UserId: "fourth"}))
			return err
		},
	}
	screen := func(allowed bool) func(*browser) error {
		return func(b *browser) error {
			_, err := b.scans().AllowVncPictures(ctx, connect.NewRequest(&apiv1.AllowVncPicturesRequest{DeviceId: "dev", Allowed: allowed}))
			return err
		}
	}
	camera := func(allowed, retry bool) func(*browser) error {
		return func(b *browser) error {
			_, err := b.scans().AllowCameraPictures(ctx, connect.NewRequest(&apiv1.AllowCameraPicturesRequest{DeviceId: "dev", Allowed: allowed, RetryOnly: retry}))
			return err
		}
	}
	cameras := func(allowed bool) func(*browser) error {
		return func(b *browser) error {
			_, err := b.scans().UpdatePictureSettings(ctx, connect.NewRequest(&apiv1.UpdatePictureSettingsRequest{CamerasAllowed: allowed}))
			return err
		}
	}
	asks[allowingScreen], asks[allowingCamera], asks[allowingCameras] = screen(true), camera(true, false), cameras(true)
	// It takes something away, so nobody is held up, also not if it was allowed before.
	allowed := func(do, undo func(*browser) error) func(*browser) error {
		return func(b *browser) error { return errors.Join(do(s.as("acme-admin")), undo(b)) }
	}
	others["no more pictures of a screen"] = allowed(screen(true), screen(false))
	others["no more pictures of a camera"] = allowed(camera(true, false), camera(false, false))
	others["no more pictures of all cameras"] = allowed(cameras(true), cameras(false))
	others["asking a camera once more that wanted a login"] = allowed(camera(true, false), camera(true, true))
	return asks, others
}

// A session that's older than ten minutes can't do these things by itself. After the password, it can.
func TestIntegrationConfirming(t *testing.T) {
	t.Parallel()
	for _, what := range func() []string { a, _ := ways(newStage(t)); return slices.Sorted(maps.Keys(a)) }() {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := newStage(t)
			asks, _ := ways(s)
			b, elsewhere := s.as("second"), s.as("second")
			s.clock.advance(confirmedFor)
			before := s.everything()
			s.entries()
			for who, session := range map[string]*browser{"one": b, "the other": elsewhere} {
				with, why := asked(asks[what](session))
				if doing, _, _ := strings.Cut(what, ","); with != apiv1.ConfirmationNeeded_WITH_PASSWORD || !strings.HasPrefix(why, strings.TrimSuffix(doing, " for an eye")+" takes your password again") {
					t.Fatalf("%s session after ten minutes: %v, %q", who, with, why)
				}
			}
			if after := s.everything(); !strings.HasPrefix(what, "letting somebody in, ") && !strings.HasSuffix(what, "after nobody had them") && !maps.Equal(before, after) || len(s.entries()) != 0 {
				t.Error("something has changed anyway")
			}
			call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			// It's good for this session, and for no other one of the same user.
			if with, _ := asked(asks[what](elsewhere)); with == 0 {
				t.Error("confirming it in one session is good for another one")
			}
			s.clock.advance(confirmedFor - time.Second)
			if err := asks[what](b); err != nil {
				t.Errorf("after confirming: %v", err)
			}
		})
	}
}

func TestIntegrationNoNeedToConfirm(t *testing.T) {
	t.Parallel()
	for _, what := range func() []string { _, o := ways(newStage(t)); return slices.Sorted(maps.Keys(o)) }() {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := newStage(t)
			_, others := ways(s)
			b := s.as("second")
			s.clock.advance(time.Hour)
			if err := others[what](b); err != nil {
				t.Errorf("an hour later: %v", err)
			}
		})
	}
}

func TestIntegrationWhatCountsAsConfirming(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	b := s.as("second")
	can := func(b *browser) bool {
		t.Helper()
		_, err := b.keys().CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: "Key", AddressSpaceIds: []string{"lan"}}))
		if with, _ := asked(err); err != nil && with == 0 {
			t.Fatal(err)
		}
		return err == nil
	}
	wrong := func(typed string) error {
		_, err := b.session().Confirm(t.Context(), connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: typed}))
		return err
	}
	if !can(b) {
		t.Error("somebody who has just signed in has to confirm it")
	}
	s.clock.advance(confirmedFor)
	// A wrong password doesn't count, and is in the log. There's a limit, as there is for signing in.
	s.entries()
	if err := wrong(""); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("no password: %v", err)
	}
	limited := 0
	for range 8 {
		switch err := wrong("wrong"); connect.CodeOf(err) {
		case connect.CodePermissionDenied:
		case connect.CodeResourceExhausted:
			limited++
		default:
			t.Errorf("a wrong password: %v", err)
		}
	}
	s.srv.unfinished.Wait()
	if err := s.srv.tellOfFailed(t.Context()); err != nil {
		t.Fatal(err)
	}
	const failed = `user second from 127.0.0.1: user.confirmation_failed user second "second" {}`
	got := s.entries()
	if limited != 3 || len(got) != 6 || got[0] != failed || got[5] != `user second from : user.confirmation_failed user second "second" {"more": "3"}` {
		t.Errorf("%d tries were refused, and the log has\n%s", limited, strings.Join(got, "\n"))
	}
	if can(b) {
		t.Error("a wrong password counts")
	}
	s.clock.advance(time.Hour)
	// The other calls that take the password count too, and their wrong ones are in the log as well.
	if _, err := b.session().ChangePassword(t.Context(), connect.NewRequest(&apiv1.ChangePasswordRequest{CurrentPassword: "wrong", NewPassword: "another password"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("changing the password with a wrong one: %v", err)
	}
	s.srv.unfinished.Wait()
	if got := s.entries(); len(got) != 1 || got[0] != failed {
		t.Errorf("the log has %q", got)
	}
	call(t, b.session().ChangePassword, &apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: "another password"})
	if !can(b) {
		t.Error("whoever has just changed their password has to confirm it")
	}
	// The password was reset while it was being checked.
	s.clock.advance(confirmedFor)
	if err := s.meanwhile(`UPDATE users SET password_hash = $1 WHERE user_id = 'second'`, []any{s.hash("a third password", cheap)}, func() error { return wrong("another password") }); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a password that was reset in the meantime: %v", err)
	}
	if can(b) {
		t.Error("the old password counts")
	}

	// A clock was wrong, and now it's right again. What was written then doesn't count for years.
	for ahead, want := range map[time.Duration]bool{time.Second: true, time.Minute: false, 24 * 365 * time.Hour: false, -time.Minute: true, -confirmedFor: false} {
		s.exec(`UPDATE sessions SET confirmed_at = $1 WHERE user_id = 'second'`, s.clock.now().Add(ahead))
		if can(b) != want {
			t.Errorf("confirmed %v from now, it counts: %v", ahead, !want)
		}
	}

	// Somebody without a password can't do it this way, and hears how.
	s.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'linked'`)
	linked := s.signedIn("acme", "linked")
	s.clock.advance(confirmedFor)
	refused(t, "a password that isn't there", linked.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: "x"}, connect.CodeFailedPrecondition, "no password here")
	_, err := linked.keys().CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: "Key", AddressSpaceIds: []string{"lan"}}))
	if with, why := asked(err); with != apiv1.ConfirmationNeeded_WITH_PROVIDER || why != "making a lookup key takes a fresh sign-in at login.example.com" {
		t.Errorf("somebody without a password hears %q, %v", why, with)
	}
}

// Whoever has only an administrator's session, by a stolen cookie or an open laptop, wants the credentials of
// the switches. They know two ways: an eye of their own that the switches are moved to, and new keys for an eye
// that's there. This goes both, with the real endpoint and the program that eyes enroll with.
func TestIntegrationAStolenSession(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	f := newFixtureOn(t, i.DB.App, func(c *Config) {
		c.CA, c.Configs, c.Secrets, c.EnrollURL, c.now = i.CA.Cert, &i.Configs, enrolltest.Secrets(t), i.URL, time.Now
	})
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'acme-admin', 'acme-admin', 'admin', $1)`, f.hash(password, cheap))
	admin := f.as("acme-admin")
	join := func(b *browser, r *apiv1.CreateEnrollmentTokenRequest, name string) (client.Identity, error) {
		resp, err := b.eyes().CreateEnrollmentToken(t.Context(), connect.NewRequest(r))
		if err != nil {
			return client.Identity{}, err
		}
		return client.Enroll(t.Context(), client.EnrollRequest{Dir: t.TempDir(), Server: i.URL, Token: resp.Msg.GetSecret(), Name: name})
	}
	forSite := &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}}
	east, err := join(admin, forSite, "East")
	if err != nil {
		t.Fatal(err)
	}
	set := &apiv1.InfrastructureSettings{Name: "Core", Address: "10.0.0.1", Port: 161, SiteId: "hq", AddressSpaceId: "home", PollerEyeId: east.EyeID, Profile: "auto"}
	id := call(t, admin.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	opener := func(eye client.Identity) enroll.Opener {
		key, err := nkeys.FromCurveSeed([]byte(eye.Keys.Curve))
		if err != nil {
			t.Fatal(err)
		}
		return enroll.Opener{OrgID: eye.OrgID, EyeID: eye.EyeID, Key: key, API: eye.APICurveKey}
	}
	// knows reports whether an eye with these keys can read the credentials of the switch.
	knows := func(eye client.Identity) bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		for {
			var payload []byte
			if err := f.pool.QueryRow(ctx, `SELECT coalesce((SELECT payload FROM eye_configs WHERE org_id = 'acme' AND eye_id = $1 ORDER BY version DESC LIMIT 1), '')`, eye.EyeID).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			sealed := &enrollv1.SealedEyeConfig{}
			if err := proto.Unmarshal(payload, sealed); err != nil {
				t.Fatal(err)
			}
			if c, err := opener(eye).Open(sealed); len(payload) > 0 && err == nil {
				return slices.ContainsFunc(c.GetInfrastructureDevices(), func(d *enrollv1.InfrastructureDevice) bool {
					return d.GetCredentials().GetUser().GetAuthPassphrase() == hush+" auth"
				})
			}
			time.Sleep(50 * time.Millisecond) // the api writes it a moment after the eye has enrolled
		}
	}
	if !knows(east) {
		t.Fatal("the switch's own eye can't read it")
	}
	// Another eye that the thief has, however they came by it.
	theirs, err := join(admin, forSite, "Theirs")
	if err != nil {
		t.Fatal(err)
	}
	take := func() error {
		moved := proto.CloneOf(set)
		moved.PollerEyeId = theirs.EyeID
		_, err := admin.infrastructure().UpdateInfrastructureDevice(t.Context(), connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: moved}))
		return err
	}
	forEast := &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_EyeId{EyeId: east.EyeID}}

	f.exec(`UPDATE sessions SET confirmed_at = now() - interval '11 minutes'`)
	if _, err := join(admin, forSite, "New"); func() bool { with, _ := asked(err); return with == 0 }() {
		t.Errorf("a token for an eye of their own: %v", err)
	}
	if _, err := join(admin, forEast, ""); func() bool { with, _ := asked(err); return with == 0 }() {
		t.Errorf("a token to take an eye's place: %v", err)
	}
	if with, _ := asked(take()); with == 0 || knows(theirs) {
		t.Error("the switch goes to an eye of theirs")
	}

	// With the password, both work: that's why it's asked for.
	call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	if err := take(); err != nil || !knows(theirs) {
		t.Errorf("after confirming, the switch moves: %v", err)
	}
	call(t, admin.infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: set})
	again, err := join(admin, forEast, "")
	if err != nil || !knows(again) {
		t.Errorf("after confirming, an eye gets new keys: %v", err)
	}
}

// Somebody without a password goes to the provider again. What counts is when they signed in there, and that it
// says so. Whoever is signed in there already can come back without being asked for anything.
func TestIntegrationConfirmingThroughTheProvider(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-sam")
	f.linked("acme", "robin", "Robin", "https://login.example.net", "sub-sam")
	f.exec(`UPDATE users SET role = 'admin' WHERE user_id IN ('sam', 'robin')`)
	// visit is Sam at the provider, or somebody else. ago is how long ago they signed in there, or what the
	// provider says instead.
	visit := func(address, subject string, ago any) url.Values {
		t.Helper()
		switch a := ago.(type) {
		case nil:
			l.says = nil
		case time.Duration:
			l.says = map[string]any{"auth_time": f.clock.now().Add(-a).Unix()}
		default:
			l.says = map[string]any{"auth_time": ago}
		}
		return l.visit(address, subject, "sam")
	}
	n := 0
	can := func(b *browser) bool {
		t.Helper()
		n++
		_, err := b.users().CreateUser(t.Context(), connect.NewRequest(&apiv1.CreateUserRequest{Username: fmt.Sprint("user", n), Password: password, Role: apiv1.Role_ROLE_ADMIN}))
		if with, _ := asked(err); err != nil && with != apiv1.ConfirmationNeeded_WITH_PROVIDER {
			t.Fatal(err)
		}
		return err == nil
	}
	start := func(b *browser, returnTo string) string {
		t.Helper()
		f.clock.advance(time.Minute) // there's a limit
		return call(t, b.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: returnTo}).GetUrl()
	}
	// old is a session that's older than ten minutes.
	old := func() *browser {
		t.Helper()
		b := f.signedIn("acme", "sam")
		f.clock.advance(confirmedFor)
		return b
	}

	for what, tt := range map[string]struct {
		subject string
		ago     any
		end     string
		lasts   time.Duration
	}{
		"asked just now":                  {"sub-sam", time.Duration(0), "confirmed", confirmedFor},
		"nine minutes ago":                {"sub-sam", 9 * time.Minute, "confirmed", time.Minute},
		"ten minutes ago":                 {"sub-sam", 10 * time.Minute, "not_fresh", 0},
		"let through without being asked": {"sub-sam", 24 * time.Hour, "not_fresh", 0},
		"nobody knows when":               {"sub-sam", nil, "not_fresh", 0},
		"a time that isn't one":           {"sub-sam", "now", "not_fresh", 0},
		"a clock that's a bit ahead":      {"sub-sam", -50 * time.Second, "confirmed", confirmedFor},
		"a clock that's wrong":            {"sub-sam", -70 * time.Second, "not_fresh", 0},
		"in ten years":                    {"sub-sam", -87600 * time.Hour, "not_fresh", 0},
		"somebody else":                   {"sub-other", time.Duration(0), "another_person", 0},
		"somebody else, long ago":         {"sub-other", nil, "another_person", 0},
	} {
		b, elsewhere, before := old(), old(), len(f.logOf("acme"))
		if can(b) {
			t.Fatalf("%s: they can before that", what)
		}
		if end := b.back(visit(start(b, "/confirmed"), tt.subject, tt.ago)); end != "/confirmed?result="+tt.end {
			t.Errorf("%s: it ends at %s", what, end)
		}
		if tt.lasts > 0 {
			f.clock.advance(tt.lasts - time.Second)
			if !can(b) {
				t.Errorf("%s: it doesn't count for %v", what, tt.lasts)
			}
			f.clock.advance(time.Second)
		}
		if can(b) {
			t.Errorf("%s: it counts for more than %v", what, tt.lasts)
		}
		if can(elsewhere) {
			t.Errorf("%s: it counts for another session", what)
		}
		failed := slices.Contains(f.logOf("acme")[before:], `user sam 127.0.0.1 user.confirmation_failed sam Sam`)
		if want := tt.end == "another_person"; failed != want {
			t.Errorf("%s: it's in the log: %v", what, failed)
		}

		// Signing in goes by the same time, and it's never a reason not to let somebody in.
		f.clock.advance(time.Minute)
		if fresh := f.browser(); tt.subject == "sub-sam" {
			if end := fresh.back(visit(fresh.start("/"), tt.subject, tt.ago)); end != "/" || fresh.who() != "Sam" {
				t.Errorf("%s: signing in ends at %s as %q", what, end, fresh.who())
			}
			if can(fresh) != (tt.lasts > 0) {
				t.Errorf("%s: signing in counts: %v", what, tt.lasts == 0)
			}
		}
	}

	// The provider is told to ask again, and only for this.
	b := old()
	for what, address := range map[string]string{
		"confirming": start(b, "/"), "signing in": b.start("/"), "linking": call(t, f.as("acme-member").session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}).GetUrl(),
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Query().Get("prompt") + u.Query().Get("max_age"); got != map[string]string{"confirming": "login300"}[what] {
			t.Errorf("%s says %q", what, got)
		}
	}
	// At some providers, the ID token ends that long after somebody has signed in. They may take a moment to come back.
	l.short = true
	q := visit(start(b, "/confirmed"), "sub-sam", time.Duration(0))
	f.clock.advance(4 * time.Minute)
	if end := b.back(q); end != "/confirmed?result=confirmed" || !can(b) {
		t.Errorf("with a token that ends early, it ends at %s\n%s", end, f.log)
	}
	f.clock.advance(confirmedFor)
	l.short = false
	// It ends where it's wanted, and never anywhere else.
	for to, want := range map[string]string{
		"/confirmed?for=a%26b": "/confirmed?for=a%26b&result=cancelled", "/confirmed?result=confirmed": "/confirmed?result=cancelled",
		"https://evil.example.net/": "/?result=cancelled", "//evil.example.net": "/?result=cancelled", "": "/?result=cancelled",
	} {
		q := visit(start(b, to), "sub-sam", time.Duration(0))
		q.Set("error", "access_denied")
		if end := b.back(q); end != want {
			t.Errorf("back to %q, it ends at %s", to, end)
		}
	}
	// A thief has the session, and sends the way there to whoever it belongs to. They sign in, and it's no good.
	q = visit(start(b, "/confirmed"), "sub-sam", time.Duration(0))
	theirs := f.signedIn("acme", "sam")
	if end := theirs.back(q); end != "/sign-in?result=expired" || can(b) {
		t.Errorf("from another browser, it ends at %s", end)
	}
	// Coming back a second time doesn't make it last longer.
	if end := b.back(q); end != "/confirmed?result=confirmed" || !can(b) {
		t.Errorf("from this browser, it ends at %s", end)
	}
	f.clock.advance(confirmedFor)
	if end := b.back(q); end != "/sign-in?result=expired" || can(b) {
		t.Errorf("a second time, it ends at %s", end)
	}
	// The session has ended while they were there, or they were shut out.
	// In this order: once they're shut out, they have no session to start with.
	for _, tt := range [][2]string{
		{"no session", `DELETE FROM sessions WHERE user_id = 'sam'`}, {"shut out", `UPDATE users SET disabled_at = now() WHERE user_id = 'sam'`},
	} {
		what, sql := tt[0], tt[1]
		b := old()
		jar := b.Jar
		q := visit(start(b, "/confirmed"), "sub-sam", time.Duration(0))
		f.exec(sql)
		b = &browser{&http.Client{Transport: b.Transport, Jar: jar}, f}
		if end := b.back(q); end != "/confirmed?result=signed_out" {
			t.Errorf("%s: it ends at %s", what, end)
		}
	}

	refused(t, "nobody", f.browser().session().StartConfirm, &apiv1.StartConfirmRequest{}, connect.CodeUnauthenticated, "")
	refused(t, "somebody with a password", f.as("second").session().StartConfirm, &apiv1.StartConfirmRequest{}, connect.CodeFailedPrecondition, "confirm it with that")
	refused(t, "somebody from another provider", f.signedIn("acme", "robin").session().StartConfirm, &apiv1.StartConfirmRequest{}, connect.CodeFailedPrecondition, "isn't in the settings")
}

// copied is a thief's browser: it has the session's cookie, which they got hold of some time ago, and nothing else.
func (b *browser) copied() *browser {
	b.f.t.Helper()
	u, err := url.Parse(b.f.web.URL)
	if err != nil {
		b.f.t.Fatal(err)
	}
	thief := b.f.browser()
	for _, c := range b.Jar.Cookies(u) {
		if c.Name == cookieName {
			thief.Jar.SetCookies(u, []*http.Cookie{{Name: c.Name, Value: c.Value, Path: "/", Secure: true}})
		}
	}
	return thief
}

// A thief has a copy of the session's cookie, and tries again and again until its owner confirms who they are, in
// whatever way. That's good for the owner's browser, and never for the copy.
func TestIntegrationConfirmingIsForOneBrowser(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-sam")
	f.exec(`UPDATE users SET role = 'admin'`)
	n := 0
	can := func(b *browser) bool {
		t.Helper()
		n++
		_, err := b.users().CreateUser(t.Context(), connect.NewRequest(&apiv1.CreateUserRequest{Username: fmt.Sprint("user", n), Password: password, Role: apiv1.Role_ROLE_ADMIN}))
		if with, _ := asked(err); err != nil && with == 0 {
			t.Fatal(err)
		}
		return err == nil
	}
	provider := func(address string) url.Values {
		l.says = map[string]any{"auth_time": f.clock.now().Unix()}
		return l.visit(address, "sub-sam", "sam")
	}
	old := func(b *browser) *browser { f.clock.advance(time.Hour); return b }
	for what, confirm := range map[string]func() (owner, thief *browser){
		"signing in": func() (*browser, *browser) { b := f.as("second"); return b, b.copied() },
		"their password": func() (*browser, *browser) {
			b := old(f.as("second"))
			thief := b.copied()
			call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			return b, thief
		},
		"a new password": func() (*browser, *browser) {
			b := old(f.as("second"))
			thief := b.copied()
			call(t, b.session().ChangePassword, &apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: password})
			return b, thief
		},
		"beginning to link": func() (*browser, *browser) {
			b := old(f.as("second"))
			thief := b.copied()
			call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password})
			return b, thief
		},
		"signing in at the provider": func() (*browser, *browser) {
			b := old(f.browser())
			b.back(provider(b.start("/")))
			return b, b.copied()
		},
		"the provider": func() (*browser, *browser) {
			b := old(f.signedIn("acme", "sam"))
			thief := b.copied()
			if end := b.back(provider(call(t, b.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/"}).GetUrl())); end != "/?result=confirmed" {
				t.Errorf("it ends at %s", end)
			}
			return b, thief
		},
	} {
		owner, thief := confirm()
		if owner.who() == "" || owner.who() != thief.who() {
			t.Fatalf("%s: the owner is %q, and the thief %q", what, owner.who(), thief.who())
		}
		if can(thief) || can(owner.copied()) {
			t.Errorf("%s is good for a copy of the session's cookie too", what)
		}
		if !can(owner) {
			t.Errorf("%s isn't good for whoever did it", what)
		}
	}

	fresh := newFixture(t).browser()
	call(t, fresh.session().SetUp, &apiv1.SetUpRequest{Code: fresh.f.srv.setupCode, Organization: "Example", Username: "founder", Password: password})
	if can(fresh.copied()) || !can(fresh) {
		t.Error("setting up is good for a copy too, or not for whoever did it")
	}

	// What's in the browser is worth nothing by itself, once it's old, or in another session.
	b := f.as("second")
	u, _ := url.Parse(f.web.URL)
	var proof *http.Cookie
	for _, c := range b.Jar.Cookies(u) {
		if c.Name == confirmedCookie {
			proof = &http.Cookie{Name: c.Name, Value: c.Value, Path: "/", Secure: true}
		}
	}
	with := func(b *browser) *browser { b.Jar.SetCookies(u, []*http.Cookie{proof}); return b }
	if with(f.browser()).who() != "" {
		t.Error("somebody is signed in with it alone")
	}
	if can(with(f.as("acme-admin").copied())) {
		t.Error("it's good in another session")
	}
	f.clock.advance(confirmedFor)
	if can(with(b)) {
		t.Error("it's good for more than ten minutes")
	}
	var stored int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM sessions WHERE encode(confirmed_by, 'escape') LIKE '%' || $1 || '%'`, proof.Value[:20]).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the database has it, %v", err)
	}
	// Signing out takes it away.
	call(t, b.session().SignOut, &apiv1.SignOutRequest{})
	if left := b.Jar.Cookies(u); len(left) != 0 {
		t.Errorf("after signing out, the browser still has %v", left)
	}
}
