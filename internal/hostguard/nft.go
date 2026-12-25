package hostguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// commandTimeout is far longer than nft needs. It keeps a hung command from hanging the
// guard, whose status would go stale without a word about why.
const commandTimeout = 10 * time.Second

// nft runs the nft command. It works on the network namespace of the calling thread.
func nft(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", args...) //nolint:gosec // the arguments are all fixed in this file
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.String(), nil
}

// Table is one nftables table in the inet family, as a table block that nft can load.
type Table struct {
	Name string
	Text string
}

// listing returns the table that's in the kernel, as nft prints it, without counters.
func (t Table) listing(ctx context.Context) (string, error) {
	return nft(ctx, "", "--stateless", "list", "table", "inet", t.Name)
}

// swap replaces the rules inside the table's chains, and creates what isn't there yet.
// The base chains stay attached to the kernel throughout. A packet meets either all of
// the old rules or all of the new ones.
//
// It can't change how a chain is attached, and it leaves chains it doesn't know.
func (t Table) swap(ctx context.Context) error {
	_, err := nft(ctx, fmt.Sprintf("add table inet %[1]s\nflush table inet %[1]s\n%[2]s", t.Name, t.Text), "-f", "-")
	return err
}

// replace starts over with a new table, in one transaction. A packet that's between two
// chains at that very moment can meet the new, still empty chain first and then the old,
// already empty one. So swap is tried first.
func (t Table) replace(ctx context.Context) error {
	_, err := nft(ctx, fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n%[2]s", t.Name, t.Text), "-f", "-")
	return err
}

// expected returns what listing gives when the table is in place and nobody has touched
// it. nft doesn't print a table the way it was written, so this loads it into a network
// namespace made for the purpose, with nothing else in it, and lists it there. That also
// shows whether this kernel and this nft can load it at all.
func (t Table) expected(ctx context.Context) (listing string, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Only this thread moves to the new namespace, and the commands it starts. The
		// thread is never unlocked, so it ends with the goroutine and the namespace
		// with it.
		runtime.LockOSThread()
		if err = unix.Unshare(unix.CLONE_NEWNET); err != nil {
			err = fmt.Errorf("making a network namespace to check the rules in: %w", err)
			return
		}
		if err = t.replace(ctx); err == nil {
			listing, err = t.listing(ctx)
		}
	}()
	<-done
	return listing, err
}

// Check reports whether this kernel and this nft can load the table. It loads it, but
// not where it has any effect.
func (t Table) Check(ctx context.Context) error {
	_, err := t.expected(ctx)
	return err
}

// ensure puts the table in place if it isn't there exactly as it should be, and reports
// whether it had to. want is what expected returned; ensure updates it if a new version
// of nft has started to print tables differently.
func (t Table) ensure(ctx context.Context, want *string) (changed bool, err error) {
	inPlace := func() bool {
		var got string
		got, err = t.listing(ctx)
		if err == nil && got != *want {
			err = errors.New("the table in the kernel isn't the configured one")
		}
		return err == nil
	}
	if inPlace() {
		return false, nil
	}
	// More than once, in case someone else is changing it at the same time.
	var swapErr error
	for range 3 {
		if swapErr = t.swap(ctx); swapErr == nil && inPlace() {
			return true, nil
		}
	}
	if again, err := t.expected(ctx); err == nil && again != *want {
		*want = again
		if inPlace() {
			return true, nil
		}
	}
	if err := t.replace(ctx); err != nil {
		return true, errors.Join(swapErr, err)
	}
	inPlace()
	return true, err
}
