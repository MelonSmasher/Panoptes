# Names and addresses from the leases of DHCP servers

A DHCP server can send Panoptes which address it has given to which device, and what the device calls itself. That names devices behind routers,
where no eye hears DHCP.

**It names devices that Panoptes knows already,** and their pages show the lease. It adds no devices, and a lease is no sign that a device is there.
A name that somebody has typed in comes first, then one that an eye has heard over DHCP, and then the one from a lease. If several servers name
the same device, the name that changed last counts.

**It also says how full each network is.** **Settings → DHCP servers** and the page of the range show how many of the addresses that DHCP can give
out are taken, and the most of each day for 400 days. There's an alert when 90% are taken, and another once it's below 85% again. Addresses
that are set aside count as taken. A failover pair is one network. Without failover, what each server gives out is added up.

**What's read and sent:** the address, its network, the MAC address, the name, until when the lease lasts, and whether the
address is reserved. That's for all leases, also those of visitors and strangers. Panoptes drops these on arrival, and only keeps how many
belong to nobody it knows. Of each network, it's the first and the last address that's given out, and how many are taken, free and
set aside. Descriptions, policies and DNS settings stay on the server. Nothing is changed there.

## Windows Server

### Send every 15 minutes

On each DHCP server, use 64-bit Windows PowerShell 5.1 as an administrator. The local computer must trust the HTTPS
certificate of your Panoptes installation.

1. In **Settings → DHCP servers**, choose **Add a server that sends leases**, pick the address space and create a separate
   key for each server. Keep that page open until you have pasted the key.
2. Download the scripts on the DHCP server. In the folder with the download, run the command on the page. It uses your
   version in place of `dev`. **Use a local folder that other users cannot change.**
3. Check the address that the installer shows, then paste the key at the hidden prompt.

```powershell
Unblock-File .\panoptes-leases-dev.zip -ErrorAction Stop; Expand-Archive .\panoptes-leases-dev.zip . -Force -ErrorAction Stop; .\panoptes-leases\Install-PanoptesDhcpLeases.ps1
```

The installer creates **Panoptes DHCP Leases**, a task that runs as SYSTEM. It stops before contacting Panoptes if it can't read the leases of
every IPv4 scope. Otherwise it checks the key and the address without sending leases. The first scheduled run sends them.
The task only reads DHCP, with `Get-DhcpServerv4Scope`, `Get-DhcpServerv4Lease`, `Get-DhcpServerv4ScopeStatistics` and
`Get-DhcpServerv4Failover`. The installer changes no groups,
DHCP settings, certificate trust or script policies. It keeps the scripts, encrypted key and status under
`Program Files\Panoptes-DHCP`, accessible to administrators and SYSTEM.

| To | Do this |
|---|---|
| see the task's status | run `.\Get-PanoptesDhcpLeases.ps1` in the unpacked folder. **Settings → DHCP servers** shows when the last complete list arrived. |
| update | choose **Update the scripts** on the same page and run the new installer. Press Enter at the key prompt to keep the key when the address is unchanged. |
| remove the task and its files | run `.\Remove-PanoptesDhcpLeases.ps1`, and delete the server in Settings to revoke its key |

### Send once by hand

Run `Send-DhcpLeases.ps1` from the unpacked folder or from `tools/dhcp`, with an account that can read scopes and leases. This only shows the
counts, without contacting Panoptes:

```powershell
.\Send-DhcpLeases.ps1 -Endpoint https://inventory.example.net/api/v1/dhcp-leases -CountOnly
```

Without `-CountOnly`, it asks for the key and sends the list. It writes no files, and ends its own PowerShell process after ten minutes, or after
`-MostSeconds`. “Each part was accepted.” only confirms the parts. **Settings → DHCP servers** shows whether the whole list has arrived.

- Names appear about a minute after a complete list.
- If a network can't be read, Panoptes keeps what it knew of it. If none can be read, nothing is sent.
- If the server takes longer than 20 seconds to say how full its networks are, the leases are sent without that.
- A lease stops competing with other names a day after it ends, and one without an end 30 days after the server last confirmed it. If there is
  no other name, the device keeps its last one.

## Other DHCP servers

Anything that can send JSON over HTTPS will do. **Always send the whole list: what's missing has ended.**

```
POST /api/v1/dhcp-leases
Authorization: Bearer dhcp_…
Content-Type: application/json
Content-Encoding: gzip

{"form": 1, "snapshot": "6f1c…", "part": 1, "parts": 1, "sent_at": "2026-12-25T08:00:00Z",
 "unread": ["198.51.100.0/24"],
 "scopes": [{"network": "192.0.2.0/24", "from": "192.0.2.10", "to": "192.0.2.250", "active": true, "failover": true, "in_use": 219, "free": 22, "reserved": 6}],
 "leases": [
  {"mac": "00:00:5e:00:53:0a", "ip": "192.0.2.5", "name": "pc1.example.org", "state": "active", "until": "2026-12-25T16:00:00Z"},
  {"mac": "00:00:5e:00:53:0b", "ip": "192.0.2.6", "name": "printer", "state": "reserved_active"}]}
```

| Field | What it is |
|---|---|
| `snapshot` | Any text of up to 64 characters that's the same in all parts of a list, and another one for each list |
| `part`, `parts` | A long list can come in up to 1,000 parts. It counts once all of them are there, within an hour |
| `sent_at` | When the list was read. A list that's older than the last one is refused |
| `unread` | The networks that couldn't be read, up to 10,000, in the first part. Without that, their leases count as ended |
| `scopes` | Can be there, in one of the parts: all networks that the server gives out addresses in, up to 10,000. One that's missing isn't given out any more |
| `failover` | Another server gives out the same network, and both count all of it |
| `in_use`, `free`, `reserved` | How many addresses are taken, can still be given out, and are set aside. Without them, what the server said before stays |
| `state` | `active`, `reserved_active`, or `reserved_inactive` for an address that's set aside and not in use. The name isn't used then |
| `until` | When the lease ends. Without it, it doesn't end |
| `network` and `client_id` of a lease, `counted` of a network | Can be there. Nothing goes by them yet |

A post can have 1 MiB, and 16 MiB unpacked. A list can have 100,000 leases. A server can send one list a minute, and 2,000,000 leases and networks an hour.
The answer only says `{"accepted": true}` or `{"accepted": false}`, with one of these:

| Status | What it means |
|---|---|
| 200 | It's accepted |
| 400 | The post can't be read, or the list is empty |
| 401 | Nobody has this key, or not any more |
| 409 | There has been a newer list |
| 413 | It's too large |
| 429 | Another post of this server came just now, or it has sent too much in this hour. Try again in a minute |
| 503 | Panoptes couldn't take it in just now. Try again |

What couldn't be used is shown under **Settings, DHCP servers**.

## Deleting a server

**Its key stops working at once. Within a minute, its leases go, and so do the names that only this server gave.** They stay in
the history of the devices.
