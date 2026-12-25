// Command panoptes-decoder decodes pictures of cameras for a worker. It runs in a container of its own,
// without a network. deploy/images/decoder has the recipe for the image, which nobody ships.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/melonsmasher/panoptes/internal/screenshot/decoder"
	"github.com/melonsmasher/panoptes/internal/screenshot/first"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stderr))
}

const usage = `usage: panoptes-decoder run|healthcheck

It decodes pictures of cameras for the worker that it shares /run/panoptes-decoder with.

Settings are environment variables:
  PANOPTES_LOG_LEVEL  debug, info, warn or error (default info)
`

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	var level slog.Level
	if s := getenv("PANOPTES_LOG_LEVEL"); s != "" {
		if err := level.UnmarshalText([]byte(s)); err != nil {
			_, _ = fmt.Fprintln(stderr, "panoptes-decoder: PANOPTES_LOG_LEVEL has to be debug, info, warn or error")
			return 2
		}
	}
	var err error
	switch args[0] {
	case "run":
		if err = first.Alone(); err != nil {
			break
		}
		decoder.Clean(decoder.Dir)
		err = decoder.Serve(ctx, decoder.Dir, slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level})), decoder.FFmpeg)
	case "healthcheck":
		err = decoder.Healthy(decoder.Dir)
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-decoder: %v\n", err)
		return 1
	}
	return 0
}
