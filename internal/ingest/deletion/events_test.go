package deletion

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// Events that name another device than the one that they're about, or a MAC address, forget it when it's deleted. Which kinds those
// are is in the migration, since only the database may change events. Whoever adds a kind with such a field sees that here.
func TestEveryEventThatNamesOthersIsCovered(t *testing.T) {
	t.Parallel()
	dir := "../../db/migrations/"
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	const sweeps, deletes = "FUNCTION delete_leftovers(", "FUNCTION delete_device("
	newest := map[string]string{} // the newest file that has each function
	for _, f := range files {
		b, err := os.ReadFile(dir + f.Name()) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		for _, function := range []string{sweeps, deletes} {
			if strings.Contains(string(b), function) {
				newest[function] = string(b)
			}
		}
	}
	_, later, _ := strings.Cut(newest[sweeps], sweeps)
	covered := map[string]bool{}
	for _, m := range regexp.MustCompile(`'([a-z]+\.[a-z_]+)'`).FindAllStringSubmatch(later[:strings.Index(later, "$$;")], -1) {
		covered[m[1]] = true
	}
	_, now, _ := strings.Cut(newest[deletes], "A few kinds of events have a MAC address without the device's ID")
	atOnce := map[string]bool{}
	for _, m := range regexp.MustCompile(`'([a-z]+\.[a-z_]+)'`).FindAllStringSubmatch(now[:strings.Index(now, "END\n$$;")], -1) {
		atOnce[m[1]] = true
	}
	// These are about the device itself, so they go with it.
	own := map[string]string{"device.conflict": "its own MAC address, with a conflict between address spaces", "signin.guessing": "Stores has it, so delete_rows looks there"}
	details := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range details.Len() {
		f := details.Get(i)
		kind := strings.Replace(string(f.Name()), "_", ".", 1)
		ids, macs := names(f.Message(), nil)
		if ids && !covered[kind] {
			t.Errorf("%s names other devices, and delete_leftovers doesn't look there. Make a migration that adds it", kind)
		}
		if macs && !ids && !atOnce[kind] && own[kind] == "" {
			t.Errorf("%s has a MAC address, and delete_device doesn't look there. Make a migration that adds it, or say in this test why it needn't", kind)
		}
	}
}

// names says whether a message has a device's ID in it, or a MAC address.
func names(m protoreflect.MessageDescriptor, seen []protoreflect.FullName) (ids, macs bool) {
	if slices.Contains(seen, m.FullName()) {
		return false, false
	}
	for i := range m.Fields().Len() {
		f := m.Fields().Get(i)
		name := string(f.Name())
		ids = ids || f.Kind() == protoreflect.StringKind && regexp.MustCompile(`(^|_)device_ids?$`).MatchString(name) && !strings.HasPrefix(name, "infrastructure_")
		macs = macs || f.Kind() == protoreflect.BytesKind && regexp.MustCompile(`(^|_)mac$|^said_by$`).MatchString(name)
		if f.Kind() == protoreflect.MessageKind {
			i, m := names(f.Message(), append(seen, m.FullName()))
			ids, macs = ids || i, macs || m
		}
	}
	return ids, macs
}
