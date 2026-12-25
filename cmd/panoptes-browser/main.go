// Command panoptes-browser takes pictures of web pages for a worker. It runs in a container of its
// own, without a network. deploy/images/chromium has the image.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/browser"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stderr))
}

const usage = `usage: panoptes-browser run|healthcheck

It takes pictures of web pages for the worker that it shares /run/panoptes-browser with.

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
			_, _ = fmt.Fprintln(stderr, "panoptes-browser: PANOPTES_LOG_LEVEL has to be debug, info, warn or error")
			return 2
		}
	}
	var err error
	switch args[0] {
	case "run":
		err = browser.Run(ctx, browser.Defaults(slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))))
	case "healthcheck":
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err = browser.Healthy(ctx)
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-browser: %v\n", err)
		return 1
	}
	return 0
}
