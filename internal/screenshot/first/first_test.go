package first

import (
	"os/exec"
	"strings"
	"testing"
)

// The tests of the images show what these do in a container. Anywhere else, they leave everything
// alone.
func TestOutsideOfAContainer(t *testing.T) {
	t.Parallel()
	if err := Alone(); err == nil || !strings.Contains(err.Error(), "init: false") {
		t.Errorf("as any other process: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), "cat")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	KillOthers()
	CollectOthers()
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Errorf("another process: %v", err)
	}
}
