// Package install holds the files that set up the host firewall guard, so that tests can
// take them along into the VM.
package install

import "embed"

// Files are install.sh and what it needs next to it, except the program.
//
//go:embed install.sh panoptes-hostguard.service hostguard.example.toml
var Files embed.FS
