// Package shared holds what every script has in common that sends something to Panoptes from a Windows server.
package shared

import "embed"

// Files go into the zip of each of them.
//
//go:embed Invoke-PanoptesSender.ps1 OwnRoot.cs PanoptesSender.ps1
var Files embed.FS
