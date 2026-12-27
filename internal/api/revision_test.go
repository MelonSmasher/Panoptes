package api

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Every field of a device's edits has a part of its own in the revision, and UpdateDevice knows which one it's about. A new field
// that's missing in one of them could be written over without a word.
func TestEveryEditHasARevision(t *testing.T) {
	t.Parallel()
	other := map[string]string{"tags": "added and removed one by one", "revision": "itself"}
	fields := (&apiv1.Edits{}).ProtoReflect().Descriptor().Fields()
	was := strings.Split(editsRevision(&apiv1.Edits{}), ".")
	if len(was) != len(editFields) {
		t.Fatalf("a revision has %d parts for %d fields", len(was), len(editFields))
	}
	for i := range fields.Len() {
		f := fields.Get(i)
		name := string(f.Name())
		if other[name] != "" {
			continue
		}
		at := slices.Index(editFields, name)
		if at < 0 {
			t.Errorf("%s isn't in the revision; add it to editFields and editsRevision, or say here why not", name)
			continue
		}
		e := &apiv1.Edits{}
		setSome(e.ProtoReflect(), f)
		for j, part := range strings.Split(editsRevision(e), ".") {
			if (part != was[j]) != (j == at) {
				t.Errorf("another %s changes the part of %s: %v", name, editFields[j], part != was[j])
			}
		}

		// And the update that sets it is checked against that part.
		r := &apiv1.UpdateDeviceRequest{}
		in := r.ProtoReflect().Descriptor().Fields().ByName(f.Name())
		if in == nil {
			t.Errorf("UpdateDevice has no field %s", name)
			continue
		}
		setSome(r.ProtoReflect(), in)
		switch name { // these take only certain values
		case "type":
			r.Type = proto.String("printer")
		case "system":
			r.System = proto.String("windows")
		case "virtual":
			r.Virtual = proto.String("no")
		case "reverse_proxy":
			r.ReverseProxy = proto.String("no")
		}
		got, err := checkEdit(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !slices.Equal(got.fields(), []string{name}) {
			t.Errorf("an update of %s is taken for one of %v", name, got.fields())
		}
	}
}

// setSome gives a field some value that isn't its usual one.
func setSome(m protoreflect.Message, f protoreflect.FieldDescriptor) {
	switch f.Kind() {
	case protoreflect.BoolKind:
		m.Set(f, protoreflect.ValueOfBool(true))
	default:
		m.Set(f, protoreflect.ValueOfString("x"))
	}
}

// What an update replaces has to be in the revision. Where the settings are a message, all of it is. Elsewhere, somebody has listed
// the fields by hand, and a new one would be forgotten. So they're listed here once more, next to where that is.
func TestEverySettingIsInItsRevision(t *testing.T) {
	t.Parallel()
	for call, known := range map[string]string{
		"UpdateAlertRule": "settings", "UpdateSavedSearch": "settings", "UpdateRange": "settings", "UpdateTagRule": "settings", "UpdateScanSettings": "settings",
		"UpdateChannel":              "settings secret", // describeChannel, which has updated_at for the secret
		"SetSubscriptions":           "subscriptions",
		"UpdateSite":                 "name address_space_id",                                          // listSites
		"UpdateAddressSpace":         "name",                                                           // listSpaces
		"UpdateExclusion":            "cidr address_space_id reason",                                   // listExclusions
		"UpdateVisitorNetwork":       "vlans scan ask_names",                                           // visitorNetworks
		"SetCommonPorts":             "tcp udp reset",                                                  // listCommonPorts
		"SetDhcpPart":                "spans unknown",                                                  // read
		"UpdateEye":                  "name site_id routed_address_space_id routed_packets_per_second", // listEyes
		"UpdateWorker":               "name address_space_ids sites",                                   // listWorkers
		"UpdateSnmpLogin":            "name access short_passphrases_accepted",                         // listLogins, which has snmp_logins.revision for the secret
		"UpdateSingleSnmpLogin":      "name access",                                                    // listSingleLogins, which has single_snmp_logins.revision for the secret
		"UpdateManagementNetwork":    "settings",                                                       // listManagementNetworks
		"UpdateInfrastructureDevice": "settings access",                                                // listInfrastructure, which has the sealed own credentials and VRF strings
	} {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName("panoptes.api.v1." + call + "Request"))
		if err != nil {
			t.Fatal(err)
		}
		fields := d.(protoreflect.MessageDescriptor).Fields()
		if first := string(fields.Get(0).Name()); !strings.HasSuffix(first, "_id") && first != "trigger" {
			t.Errorf("%s doesn't start with what it's about, but with %s", call, first)
		}
		var has []string
		for i := range fields.Len() {
			if name := string(fields.Get(i).Name()); i > 0 && name != "revision" {
				has = append(has, name)
			}
		}
		if got := strings.Join(has, " "); got != known {
			t.Errorf("%s replaces %q, and its revision is known to cover %q; add what's new to both", call, got, known)
		}
	}
}
