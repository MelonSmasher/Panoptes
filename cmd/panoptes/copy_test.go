package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The copy is whole, and takes the place of one that's at work.
func TestCopyProgram(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "app")
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(sleep) //nolint:gosec // a program that's on every host
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, old, 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	busy := exec.CommandContext(t.Context(), file, "60") //nolint:gosec // the one above
	if err := busy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Process.Kill(); _ = busy.Wait() })

	if code, out, errs := panoptes(t, nil, "copy-program", file); code != 0 {
		t.Fatalf("it exits with %d and says %q\n%s", code, out, errs)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(self) //nolint:gosec // this test
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(file) //nolint:gosec // the copy
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the copy has %d bytes, and the program %d", len(got), len(want))
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the copy can't be run by others: %v, %v", info.Mode(), err)
	}
	if info, err := os.Stat(filepath.Dir(file)); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("others can't get to the copy: %v, %v", info.Mode(), err)
	}
	if code, _, _ := panoptes(t, nil, "copy-program"); code == 0 {
		t.Error("without a file, it says that it worked")
	}
}
