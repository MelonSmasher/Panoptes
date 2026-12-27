# Names and addresses from the leases of DHCP servers

A DHCP server can send Panoptes its leases. They name devices behind routers, and show how full each network is. Of leases of devices that Panoptes
doesn't know, it only keeps which addresses are reserved.

## Windows Server

1. Under **Settings > DHCP servers**, press **Add a server that sends leases**, and create a key for each server.
2. Download the scripts there, into a folder on the DHCP server that other users can't change.
3. In that folder, run the command that the page shows in 64-bit Windows PowerShell 5.1 as an administrator. It looks like this:

   ```powershell
   Unblock-File .\panoptes-leases-dev.zip -ErrorAction Stop; Expand-Archive .\panoptes-leases-dev.zip . -Force -ErrorAction Stop; .\panoptes-leases\Install-PanoptesDhcpLeases.ps1
   ```

4. Check the address that it shows, and paste the key.

It makes a task that sends the leases every 15 minutes, and once a day which DNS servers and gateways the devices of each network are given.

| To | Do this |
|---|---|
| see whether it works | Run `.\Get-PanoptesDhcpLeases.ps1` in the unpacked folder. |
| update it | Press **Update the scripts** on the same page, run the new installer, and press Enter when it asks for the key. |
| remove it | Run `.\Remove-PanoptesDhcpLeases.ps1`, and delete the server under **Settings > DHCP servers**. |

This only shows how many leases there are, and sends nothing:

```powershell
.\Send-DhcpLeases.ps1 -Endpoint https://inventory.example.net/api/v1/dhcp-leases -CountOnly
```

## Other DHCP servers

Anything that can send JSON over HTTPS will do. **Always send the whole list, because what's missing has ended.**

```
POST /api/v1/dhcp-leases
Authorization: Bearer dhcp_…
Content-Type: application/json
Content-Encoding: gzip

{"form": 1, "snapshot": "6f1c…", "part": 1, "parts": 1, "sent_at": "2026-12-25T08:00:00Z",
 "unread": ["198.51.100.0/24"],
 "scopes": [{"network": "192.0.2.0/24", "from": "192.0.2.10", "to": "192.0.2.250", "active": true, "failover": true, "in_use": 219, "free": 22, "reserved": 6,
              "given": {"dns": ["192.0.2.53", "192.0.2.54"], "gateways": ["192.0.2.1"], "some_differ": false},
              "excluded": [{"from": "192.0.2.100", "to": "192.0.2.119"}]}],
 "leases": [
  {"mac": "00:00:5e:00:53:0a", "ip": "192.0.2.5", "name": "pc1.example.org", "state": "active", "until": "2026-12-25T16:00:00Z"},
  {"mac": "00:00:5e:00:53:0b", "ip": "192.0.2.6", "name": "printer", "state": "reserved_active"}]}
```

| Field | What it is |
|---|---|
| `snapshot` | Any text of up to 64 characters, the same in all parts of a list and another one for each list |
| `part`, `parts` | Up to 1,000 parts, all within an hour |
| `sent_at` | When the list was read |
| `unread` | Networks that couldn't be read, in the first part. Without it, their leases count as ended |
| `scopes` | All networks that the server gives out addresses in, in one of the parts. It can be left out |
| `failover` | Another server gives out the same network, and both count all of it |
| `in_use`, `free`, `reserved` | How many addresses are taken, free and set aside |
| `given` | The DNS servers and gateways that devices in the network are given, and whether some get others. Once a day is enough. Without it, the last ones count for 7 days |
| `excluded` | What the server leaves out between `from` and `to`. Without it, all of them count as given out |
| `state` | `active`, `reserved_active`, or `reserved_inactive` for a reserved address that isn't in use |
| `until` | When the lease ends. Without it, it doesn't end |

A post can have 1 MiB, or 16 MiB unpacked, and a list 100,000 leases. A server can send one list a minute, and 2,000,000 leases and networks an hour.

| Status | What it means |
|---|---|
| 200 | It's accepted |
| 400 | The post can't be read, or the list is empty |
| 401 | Nobody has this key |
| 409 | There has been a newer list |
| 413 | It's too large |
| 429 | Too much at once. Try again in a minute |
| 503 | Try again |
