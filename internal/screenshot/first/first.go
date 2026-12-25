// Package first is for a program that's the first process of its container, and has others there do
// what's dangerous. Only the first one can be sure that nothing of them is left: a process that
// leaves its group and its session, or whose parent is gone, still belongs to the container.
package first

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Alone makes sure that this is the first process, and keeps the others out of its memory.
func Alone() error {
	if os.Getpid() != 1 {
		return errors.New("it has to be the first process of its container, so that nothing of one page is still there for the next. The container needs init: false")
	}
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// KillOthers ends every other process in the container. If this isn't the first process, such as in a
// test, it does nothing.
func KillOthers() {
	if os.Getpid() == 1 {
		_ = syscall.Kill(-1, syscall.SIGKILL)
	}
}

// CollectOthers waits for the ones that nobody else waits for, until they're all gone. Processes that
// this one waits for by itself have to be done by then.
func CollectOthers() {
	if os.Getpid() != 1 {
		return
	}
	for range 1000 {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return // there are none
		}
		if pid == 0 {
			time.Sleep(5 * time.Millisecond) // they've been killed, and are on their way
		}
	}
}
