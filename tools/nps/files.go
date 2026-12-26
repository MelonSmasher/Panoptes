// Package nps holds the scripts for a Windows network policy server, so that the api can hand out the ones of its own version.
package nps

import "embed"

// Files are the installer and what it needs next to it. The tests, and the older installer with an account of its own, stay out.
// Test-ScheduledSignIns.ps1 reads this list.
//
//go:embed Get-PanoptesSignIns.ps1 Install-PanoptesSignIns.ps1 NpsAudit.cs PanoptesSignIns.ps1 Remove-PanoptesSignIns.ps1 Send-NetworkSignIns.ps1
var Files embed.FS
