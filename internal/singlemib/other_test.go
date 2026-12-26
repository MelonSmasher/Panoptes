package singlemib

import "testing"

func TestOtherDisk(t *testing.T) {
	for label, want := range map[string]bool{
		"/mnt/tank/ix-applications": true, "/mnt/tank/ix-applications/docker/a": true, "/mnt/.ix-apps/docker": true, "/volume1/@docker/x": true, "/var/lib/docker/overlay2/x": true,
		"/mnt/tank": false, "/mnt/tank/photos": false, "/mnt/tank/ix-applications-old": false, "/volume1": false, "/volume1/docker": false,
	} {
		if got := OtherDisk(label); got != want {
			t.Errorf("%s: %t, want %t", label, got, want)
		}
	}
}
