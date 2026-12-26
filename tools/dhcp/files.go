// Package dhcp holds the Windows DHCP sender and its administrator commands.
package dhcp

import "embed"

// Files are the DHCP scripts for the setup download. The API adds the shared installer and scheduled action.
//
//go:embed Get-PanoptesDhcpLeases.ps1 Install-PanoptesDhcpLeases.ps1 PanoptesDhcpLeases.ps1 Remove-PanoptesDhcpLeases.ps1 Send-DhcpLeases.ps1
var Files embed.FS
