# Names and addresses from the leases of DHCP servers

A DHCP server knows which address it has given to which device, and what the device calls itself. It can send that to
Panoptes. That's useful for networks behind routers, where no eye hears DHCP.

**What Panoptes does with it:** it names devices that it knows already, and shows on a device's page which server has
leased it an address, and until when. It doesn't add devices, and it doesn't take a lease as a sign that a device is
there, because leases last long after a device has gone. It uses nothing about visitors or their networks. Of leases that
belong to nobody it knows, it only keeps how many there are.

**Which name counts:** one that somebody has typed in comes first, then one that an eye has heard over DHCP, and then the
one from a lease. If several servers name the same device, the name that changed last counts.

**What's read and sent:** the address, its network, the MAC address, the name, until when the lease lasts, and whether the
address is reserved. That's for all leases, also those of visitors and strangers. Panoptes drops these on arrival.
Descriptions, policies and DNS settings stay on the server. Nothing is changed there.

## Windows Server

### Send every 15 minutes

On each DHCP server, use 64-bit Windows PowerShell 5.1 as an administrator. The local computer must trust the HTTPS
certificate of your Panoptes installation.

1. In **Settings → DHCP servers**, choose **Add a server that sends leases**, pick the address space and create a separate
   key for each server. Keep that page open until you have pasted the key.
2. Download the scripts on the DHCP server. In the folder with the download, run the command on the page. It uses your
   version in place of `dev`. Use a local folder that other users cannot change.
3. Check the address that the installer shows, then paste the key at the hidden prompt.

```powershell
Unblock-File .\panoptes-leases-dev.zip -ErrorAction Stop; Expand-Archive .\panoptes-leases-dev.zip . -Force -ErrorAction Stop; .\panoptes-leases\Install-PanoptesDhcpLeases.ps1
```

The installer creates a Windows task named **Panoptes DHCP Leases**. It runs as SYSTEM and first checks that it can
read the IPv4 scopes and the leases in every scope. If any read fails, it stops before contacting Panoptes.
If the reads succeed, it sends only `{"form":1,"check":true}` with the server key. This checks the key and address
without replacing the list, interrupting an upload or updating the server's last complete report.

The first scheduled run sends the leases. The task uses priority 8 and the reader runs at BelowNormal. Each run has ten
minutes and a new run skips its turn if one is still running.
The task only reads DHCP with `Get-DhcpServerv4Scope` and `Get-DhcpServerv4Lease`. The installer changes no groups,
DHCP settings, certificate trust or script policies. It keeps the scripts, encrypted key and status under
`Program Files\Panoptes-DHCP`, accessible to administrators and SYSTEM.

In the unpacked folder, run `.\Get-PanoptesDhcpLeases.ps1` to see the task status. Its last successful contact includes
the installation check. **Settings → DHCP servers** shows when the last complete list arrived.
To update, choose **Update the scripts** on the same page and run the new installer. Press Enter at the key prompt to
keep the current key when the address is unchanged. To remove the task and its files, run
`.\Remove-PanoptesDhcpLeases.ps1`. Delete the server in Settings to revoke its key. Delete the download and unpacked
folder when you no longer need them.

### Send once by hand

Run `Send-DhcpLeases.ps1` from the unpacked folder or from `tools/dhcp`. Use an account that can read scopes and leases.
To see just the counts without contacting Panoptes, run this in a separate Windows PowerShell window.

```powershell
.\Send-DhcpLeases.ps1 -Endpoint https://inventory.example.net/api/v1/dhcp-leases -CountOnly
```

Run it again without `-CountOnly` to send a list. It prompts for the key. The manual run writes no files.
The script ends its own PowerShell process after ten minutes, even if a command hangs or a prompt waits for input.
Use `-MostSeconds` to change that limit.

“Each part was accepted.” confirms receipt of the individual parts. If a part was discarded before the others arrived,
the previous complete list stays in use. If Panoptes answers 429 or 503, the script tries that part again after 5 and
after 30 seconds.

If a network can't be read on a regular run, Panoptes keeps what it knew of it. If none can be read, nothing is sent.
Names appear about a minute after a complete list. A lease stops competing with other names a day after it ends.
A lease without an end stops competing 30 days after the server last confirmed it. An unread network doesn't extend
that time. If there is no other name, the device keeps its last one.

## Other DHCP servers

Anything that can send JSON over HTTPS will do. Always send the whole list: what's missing has ended.

```
POST /api/v1/dhcp-leases
Authorization: Bearer dhcp_…
Content-Type: application/json
Content-Encoding: gzip

{"form": 1, "snapshot": "6f1c…", "part": 1, "parts": 1, "sent_at": "2026-12-25T08:00:00Z",
 "unread": ["198.51.100.0/24"],
 "leases": [
  {"mac": "00:00:5e:00:53:0a", "ip": "192.0.2.5", "name": "pc1.example.org", "state": "active", "until": "2026-12-25T16:00:00Z"},
  {"mac": "00:00:5e:00:53:0b", "ip": "192.0.2.6", "name": "printer", "state": "reserved_active"}]}
```

| Field | What it is |
|---|---|
| `snapshot` | Any text of up to 64 characters that's the same in all parts of a list, and another one for each list |
| `part`, `parts` | A long list can come in up to 1,000 parts. It counts once all of them are there, within an hour |
| `sent_at` | When the list was read. A list that's older than the last one is refused |
| `unread` | The networks that couldn't be read, up to 10,000 over all parts. Send them once in the first part. Don't leave them out without saying so, or their leases count as ended |
| `state` | `active`, `reserved_active`, or `reserved_inactive` for an address that's set aside and not in use. The name isn't used then |
| `until` | When the lease ends. Without it, it doesn't end |
| `network`, `client_id` | Can be there. Nothing goes by them yet |

A post can have 1 MiB, and 16 MiB unpacked. A list can have 100,000 leases. After a whole list, a server has to wait a
minute before the next one, and in an hour it can send 2,000,000 leases, also in lists that never get complete. The answer only says `{"accepted": true}` or `{"accepted": false}`, with one of these:

| Status | What it means |
|---|---|
| 200 | It's accepted |
| 400 | The post can't be read, or the list is empty |
| 401 | Nobody has this key, or not any more |
| 409 | There has been a newer list |
| 413 | It's too large |
| 429 | Another post of this server is being worked in, or came just now. Try again in a minute. Or it has sent too much in this hour |
| 503 | Panoptes couldn't take it in just now. Try again |

What couldn't be used is shown under **Settings, DHCP servers**.

## Deleting a server

Its key stops working at once. Within a minute, its leases go, and so do the names that only this server gave. They stay in
the history of the devices.
