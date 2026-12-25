package ocr

import (
	"context"
	"errors"
	"log/slog"

	"github.com/melonsmasher/panoptes/internal/screenshot/handoff"
)

// Tesseract is the command that reads one picture. It reads from its input and writes to its output, so
// it needs no files. 11 is for text that's all over the place, as on a page. The hardest pictures of the largest size
// take it 180 MiB of addresses, so 768 are four times what it needs.
var Tesseract = handoff.Confined(768<<10, "/usr/bin/tesseract", "stdin", "stdout", "-l", "eng", "--psm", "11", "--dpi", "192")

// Serve reads the pictures that the worker puts into a directory, until ctx is cancelled. The command
// gets a picture as its input, and writes the text.
func Serve(ctx context.Context, dir string, log *slog.Logger, command []string) error {
	return handoff.Serve(ctx, desk(dir), log, func(b []byte) (*handoff.Task, error) {
		number, err := check(b)
		return &handoff.Task{Number: number, Command: command, Input: b}, err
	})
}

// Healthy reports whether a reader works on a directory.
func Healthy(dir string) error {
	d := desk(dir)
	if p := d.Problem(); p != "" {
		return errors.New(p)
	}
	return nil
}

// Clean removes what an earlier reader has left.
func Clean(dir string) {
	d := desk(dir)
	d.Clean()
}
