// Command panoptes-ocr reads the text in pictures for a worker. It runs in a container of its own,
// without a network. deploy/images/ocr has the image.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/melonsmasher/panoptes/internal/screenshot/first"
	"github.com/melonsmasher/panoptes/internal/screenshot/ocr"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stderr))
}

const usage = `usage: panoptes-ocr run|healthcheck

It reads the text in pictures for the worker that it shares /run/panoptes-ocr with.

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
			_, _ = fmt.Fprintln(stderr, "panoptes-ocr: PANOPTES_LOG_LEVEL has to be debug, info, warn or error")
			return 2
		}
	}
	var err error
	switch args[0] {
	case "run":
		if err = first.Alone(); err != nil {
			break
		}
		ocr.Clean(ocr.Dir)
		err = ocr.Serve(ctx, ocr.Dir, slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level})), ocr.Tesseract)
	case "healthcheck":
		err = ocr.Healthy(ocr.Dir)
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-ocr: %v\n", err)
		return 1
	}
	return 0
}
