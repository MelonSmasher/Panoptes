package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestCompare(t *testing.T) {
	t.Parallel()
	const secret = "https://hooks.example.com/services/T0/B0/x?key=y"
	for _, tt := range []struct {
		what          string
		before, after facts
		want          string
	}{
		{"the same", facts{"name": "a", "note": long("x"), "sites": listOf{"1", "2"}, "url": link(secret)}, facts{"name": "a", "note": long("x"), "sites": listOf{"2", "1"}, "url": link(secret)}, `{}`},
		{"a name", facts{"name": "a"}, facts{"name": "b"}, `{"name":["a","b"]}`},
		{"one that's new", facts{"name": ""}, facts{"name": "b"}, `{"name":["","b"]}`},
		{"added", nil, facts{"name": "a", "empty": "", "note": long("x"), "sites": listOf{"1", "2"}, "url": link(secret)}, `{"name":"a","sites":{"added":2,"removed":0},"url":"https://hooks.example.com"}`},
		{"removed", facts{"name": "a", "note": long("x"), "sites": listOf{"1", "2"}, "url": link(secret)}, nil, `{"name":"a","sites":{"added":0,"removed":2},"url":"https://hooks.example.com"}`},
		{"a long text", facts{"note": long("x")}, facts{"note": long("y")}, `{"note":true}`},
		{"a list", facts{"sites": listOf{"1", "2", "3"}}, facts{"sites": listOf{"3", "4"}}, `{"sites":{"added":1,"removed":2}}`},
		{"a list that was empty", facts{"sites": listOf(nil)}, facts{"sites": listOf{"4"}}, `{"sites":{"added":1,"removed":0}}`},
		{"the same host", facts{"url": link(secret)}, facts{"url": link(secret + "z")}, `{"url":true}`},
		{"another host", facts{"url": link(secret)}, facts{"url": link("http://user:pass@other.example.com:8080/x")}, `{"url":["https://hooks.example.com","http://other.example.com:8080"]}`},
		{"no address", facts{"url": link(secret)}, facts{"url": link("%zz pass")}, `{"url":["https://hooks.example.com","?"]}`},
		{"something that only one of them has", facts{"kind": "x", "interface": "eth0"}, facts{"kind": "x", "anchor": "10.0.0.1"}, `{"anchor":["","10.0.0.1"],"interface":["eth0",""]}`},
		{"at the end of something long", facts{"name": strings.Repeat("a", 300)}, facts{"name": strings.Repeat("a", 299) + "b"}, `{"name":true}`},
		{"what isn't text", facts{"name": "a\x00\xff"}, facts{"name": "b"}, `{"name":["a�","b"]}`},
	} {
		raw, err := json.Marshal(compare(tt.before, tt.after))
		if err != nil || string(raw) != tt.want {
			t.Errorf("%s: got  %s (%v)\nwant %s", tt.what, raw, err, tt.want)
		}
	}
}

// However long the names are, and in whatever script, the row fits. Otherwise nobody could make the change.
func TestDetailsFit(t *testing.T) {
	t.Parallel()
	for _, letter := range []string{"a", "ß", "語", "\U0001F5A8", "<", "\"", "\x01"} {
		before, after := facts{}, facts{}
		for i := range 60 {
			before[fmt.Sprint("fact ", i)], after[fmt.Sprint("fact ", i)] = strings.Repeat(letter, 400), strings.Repeat(letter, i)
		}
		details := compare(before, after)
		if len(details) != maxDetails {
			t.Errorf("%q: there are %d details", letter, len(details))
		}
		raw, err := fitting(details)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil || len(raw) > maxDetailBytes || len(got) != maxDetails {
			t.Errorf("%q: %d bytes with %d details, %v", letter, len(raw), len(got), err)
		}
		kept := 0
		for _, v := range got {
			if v != true {
				kept++
			}
		}
		if kept == 0 {
			t.Errorf("%q: nothing is left of the details", letter)
		}
	}
	if raw, err := fitting(map[string]any{"role": []string{"member", "admin"}}); err != nil || string(raw) != `{"role":["member","admin"]}` {
		t.Errorf("a short one: %s, %v", raw, err)
	}
}

// Whatever prints a message leaves out the fields that are marked with debug_redact. So every secret has to
// be, and what only sounds like one is listed here.
func TestSecretsAreMarked(t *testing.T) {
	t.Parallel()
	sounds := []string{"secret", "password", "passphrase", "token", "community", "code", "url", "key", "credential"}
	harmless := []string{
		// These identify the current disk row. Editing still requires permission on the device.
		"Device.Reading.disk_token", "UpdateDeviceRequest.Disk.token",

		"CreateEnrollmentTokenResponse.server_url", "WorkerToken.server_url", // where to connect to
		"Issue.code", "TestSingleSnmpResponse.failure_code", "Service.key", "HitFact.key", "Device.Fact.key", "ListSystemsResponse.System.key", // which problem, which service, and which system
		"Gear.key", "ReadGearRequest.Choice.key", // which row of the list was meant, as it was then. It opens nothing: whoever presses confirms who they are
		"Gear.hand_over_key",      // the same, for one that was set by hand
		"VulnerabilityNotice.url", // a maker's notice, which anybody can read
	}
	n := 0
	var look func(all protoreflect.MessageDescriptors)
	look = func(all protoreflect.MessageDescriptors) {
		for i := range all.Len() {
			m := all.Get(i)
			for j := range m.Fields().Len() {
				f := m.Fields().Get(j)
				if f.Kind() != protoreflect.StringKind && f.Kind() != protoreflect.BytesKind || m.IsMapEntry() {
					continue
				}
				name := strings.TrimPrefix(string(f.FullName()), "panoptes.api.v1.")
				options, _ := f.Options().(*descriptorpb.FieldOptions)
				last := string(f.Name())[strings.LastIndex(string(f.Name()), "_")+1:]
				if options.GetDebugRedact() {
					n++
				} else if slices.Contains(sounds, last) && !slices.Contains(harmless, name) {
					t.Errorf("%s sounds like a secret: mark it with debug_redact, or list it here", name)
				}
			}
			look(m.Messages())
		}
	}
	protoregistry.GlobalFiles.RangeFilesByPackage("panoptes.api.v1", func(f protoreflect.FileDescriptor) bool { look(f.Messages()); return true })
	if n < 15 {
		t.Errorf("only %d fields are marked", n)
	}
}
