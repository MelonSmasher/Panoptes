// Command update downloads the lists from the IEEE and writes the copy that's built into
// Panoptes. Run it with "go generate ./internal/oui".
package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/melonsmasher/panoptes/internal/oui"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: update <file>")
		os.Exit(2)
	}
	if err := update(context.Background(), http.DefaultClient, os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func update(ctx context.Context, client *http.Client, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	r, err := oui.Fetch(ctx, client)
	if err != nil {
		return err
	}
	// The same rule as Refresh has. What's written here stays for longer.
	if have := oui.Embedded().Len(); r.Len() < have-have/10 {
		return fmt.Errorf("the lists have shrunk from %d blocks to %d; not writing %s", have, r.Len(), path)
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "# Who registered each block of hardware addresses: its first digits, and a name.\n"+
		"# From the IEEE Registration Authority's public lists at %s, on %s.\n"+
		"# Written by internal/oui/update. Don't edit it.\n", oui.Source, time.Now().UTC().Format(time.DateOnly))
	if _, err := r.WriteTo(&out); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0o644) //nolint:gosec // it's source code, for everyone to read
}
