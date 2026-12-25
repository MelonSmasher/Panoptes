package hostguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeInterfaces makes a /proc and a /sys with one interface in them.
func fakeInterfaces(t *testing.T, name, arpIgnore, arpAnnounce string) interfaces {
	t.Helper()
	root := t.TempDir()
	i := interfaces{proc: filepath.Join(root, "proc"), sys: filepath.Join(root, "sys")}
	conf := filepath.Join(i.proc, "sys/net/ipv4/conf", name)
	for _, dir := range []string{conf, filepath.Join(i.sys, "class/net", name)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for file, value := range map[string]string{"arp_ignore": arpIgnore, "arp_announce": arpAnnounce} {
		if err := os.WriteFile(filepath.Join(conf, file), []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return i
}

func (i interfaces) setting(t *testing.T, name, setting string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(i.proc, "sys/net/ipv4/conf", name, setting))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestARPSettings(t *testing.T) {
	t.Parallel()
	i := fakeInterfaces(t, "vlan10", "0", "0")
	for _, want := range []bool{true, false} { // the second time there's nothing to do
		changed, err := i.ensure("vlan10")
		if err != nil {
			t.Fatal(err)
		}
		if changed != want {
			t.Errorf("changed = %t, want %t", changed, want)
		}
		if got := i.setting(t, "vlan10", "arp_ignore"); got != "1" {
			t.Errorf("arp_ignore = %s, want 1", got)
		}
		if got := i.setting(t, "vlan10", "arp_announce"); got != "2" {
			t.Errorf("arp_announce = %s, want 2", got)
		}
	}
}

func TestARPSettingsOfAMissingInterface(t *testing.T) {
	t.Parallel()
	i := fakeInterfaces(t, "vlan10", "0", "0")
	if changed, err := i.ensure("vlan20"); changed || err != nil {
		t.Errorf("changed = %t, error = %v; want neither", changed, err)
	}
}

func TestARPSettingsThatCantBeSet(t *testing.T) {
	t.Parallel()
	i := fakeInterfaces(t, "vlan10", "0", "0")
	path := filepath.Join(i.proc, "sys/net/ipv4/conf/vlan10/arp_announce")
	// A directory fails for root too, unlike a read-only file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := i.ensure("vlan10"); err == nil {
		t.Error("no error, although arp_announce couldn't be set")
	}
}

func TestInterfaceInsideABridge(t *testing.T) {
	t.Parallel()
	i := fakeInterfaces(t, "vlan10", "1", "2")
	if err := os.Symlink("../br10", filepath.Join(i.sys, "class/net/vlan10/master")); err != nil {
		t.Fatal(err)
	}
	_, err := i.ensure("vlan10")
	if err == nil || !strings.Contains(err.Error(), "configure br10") {
		t.Errorf("error = %v, want one that points at br10", err)
	}
}
