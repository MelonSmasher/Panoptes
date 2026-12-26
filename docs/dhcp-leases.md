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

`tools/dhcp/Send-DhcpLeases.ps1` runs on the DHCP server itself, in Windows PowerShell 5.1. It needs nothing installed. It
reads with `Get-DhcpServerv4Scope` and `Get-DhcpServerv4Lease`, sends the list once, and ends. It leaves nothing behind.

1. In Panoptes, open **Settings, DHCP servers** and choose **Add a server that sends leases**. Pick the address space that
   its networks are in, and copy the key. Each server has a key of its own.
2. Copy the script to a folder on the DHCP server that only administrators can change.
3. Look first, without sending anything:

   ```powershell
   .\Send-DhcpLeases.ps1 -Endpoint https://inventory.example.net/api/v1/dhcp-leases -CountOnly
   ```

4. Run it again without `-CountOnly`. It asks for the key.

The account has to be allowed to read the leases. The group **DHCP Users** is meant for looking only, so try it first. We
haven't confirmed yet that it's enough for both commands.

The script ends after 10 minutes at the latest, even if a command hangs or nobody types the key. `-MostSeconds` changes that.
It then ends its own PowerShell process, so start it in a window of its own. This matters over SSH: closing the connection
doesn't end a PowerShell process on the Windows server. The script writes no files. If you copied it there only to try it,
delete the copy yourself.

“Each part was accepted.” confirms receipt of the individual parts. Check the time of the last complete list in Settings.
If a part was discarded before the others arrived, the previous list stays in use.

If Panoptes answers 429 or 503, the script tries that part again after 5 and after 30 seconds.

If a network can't be read, the script names it, and what Panoptes knew of it stays. If none can be read, it sends nothing.
The names are there about a minute after the list. There's no scheduled task yet. A lease stops competing with
other names a day after it ends. A lease without an end stops competing 30 days after the server last confirmed it.
An unread network doesn't extend that time. If there is no other name, the device keeps its last one.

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
