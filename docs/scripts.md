# Asking Panoptes from a script

A script can search, count and export devices with the same words as people on the search page. It can't change anything.

- [Get a key](#get-a-key)
- [What there is to ask](#what-there-is-to-ask)
- [Going through all pages](#going-through-all-pages)
- [Everything in one file](#everything-in-one-file)
- [What a device looks like](#what-a-device-looks-like)
- [When something goes wrong](#when-something-goes-wrong)

## Get a key

Make one for each script under **Settings > Script keys**. **Whoever has it can find every device and what software it runs,** so put it into a file that only the
script's user can read.

```sh
curl -H "Authorization: Bearer $(cat ~/.panoptes-key)" 'https://panoptes.example.com/api/v1/count?q=port:22'
```

This keeps the key out of the list of processes, which others on the same computer can see:

```sh
printf 'header = "Authorization: Bearer %s"\n' "$(cat ~/.panoptes-key)" |
  curl --config - 'https://panoptes.example.com/api/v1/count?q=port:22'
```

If Panoptes has the certificate that `setup.sh` made, copy `deploy/compose/secrets/ca/ca.crt` from the server, and name it: `curl --cacert ca.crt`, or
`SSL_CERT_FILE=ca.crt` for Python.

## What there is to ask

| Address | Answer |
|---|---|
| `/api/v1/search?q=...` | The devices that a search finds, 50 at a time. `limit=` takes 1 to 100 |
| `/api/v1/count?q=...` | Only how many there are |
| `/api/v1/devices/{id}` | One device |
| `/api/v1/search/export?q=...` | A CSV file with a row for each device, or for each service with `per=service` |

- Encode the query: `curl --get --data-urlencode 'q=port:22 site:Office'` does it for you.
- A search only finds devices that were seen in the last 30 days. For all, add `status:active,stale,provisional`, and for visitors too `visitor:true,false`.
- Times are in UTC.
- A key can make 60 requests a minute.

## Going through all pages

If `more` is true, send the same query again with `cursor`:

```python
import json, os, time, urllib.error, urllib.parse, urllib.request

base = "https://panoptes.example.com"
key = open(os.path.expanduser("~/.panoptes-key")).read().strip()


def ask(path, **values):
    request = urllib.request.Request(f"{base}{path}?{urllib.parse.urlencode(values)}", headers={"Authorization": f"Bearer {key}"})
    while True:
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as error:
            # Too many requests, or the search isn't there for a moment.
            if error.code not in (429, 503):
                raise SystemExit(error.read().decode())
            time.sleep(int(error.headers.get("Retry-After", 30)))


def devices(query):
    values = {"q": query, "limit": 100}
    while True:
        page = ask("/api/v1/search", **values)
        yield from page["devices"]
        if not page["more"]:
            return
        values["cursor"] = page["cursor"]


for device in devices("port:22"):
    print(device["name"], *(a["ip"] for a in device["addresses"]))
```

## Everything in one file

```sh
curl --fail -H "Authorization: Bearer $(cat ~/.panoptes-key)" \
  -o devices.csv 'https://panoptes.example.com/api/v1/search/export?q=port:22&end=1'
```

With `end=1`, the last row has `end` in its first column. If it isn't there, the file isn't whole. An export has 50,000 devices at most. With `cut=1`, you get the
first ones of more.

Cells that a spreadsheet would take for a formula have a `'` in front.

## What a device looks like

```json
{
  "id": "0198c1a2-…",
  "name": "printer-front",
  "hostname": "printer-front",
  "status": "active",
  "type": "printer",
  "site": {"id": "…", "name": "Office"},
  "names": [{"name": "printer-front.example.com", "source": "dhcp"}],
  "addresses": [
    {"ip": "192.0.2.21", "address_space": {"id": "…", "name": "main"}, "current": true, "contested": false,
     "first_seen": "2026-03-01T09:12:00Z", "last_seen": "2026-12-23T16:40:00Z"}
  ],
  "macs": ["00:00:5e:00:53:21"],
  "vendors": ["Example Imaging"],
  "randomized": false,
  "known": true,
  "tags": ["finance"],
  "rule_tags": ["self-signed"],
  "first_seen": "2026-03-01T09:12:00Z",
  "last_seen": "2026-12-23T16:40:00Z",
  "switch_ports": [{"switch": {"id": "…", "name": "sw-office"}, "port": "Gi1/0/3", "vlan": 10, "speed": 1000, "duplex": "full", "description": "Room 2.114"}],
  "services": [{"port": 443, "transport": "tcp", "protocol": "http", "source": "active", "ip": "192.0.2.21"}],
  "incomplete": false
}
```

| Field | What it says |
|---|---|
| `name`, `hostname` | What Panoptes calls it. If several are called the same, `name` has the end of the MAC address behind it |
| `current` | False for the last address of something that's gone |
| `source` of a service | `active` if Panoptes connected to it, `passive` if the device only announced it |
| `passed_on` | True if a reverse proxy passed on the answer of another machine |
| `speed` | Mbit/s |
| `vulnerabilities`, `vulnerabilities_checked` | Only with the tick for vulnerabilities. If it wasn't checked, an empty list means nothing |
| `notes` | Only with the tick for notes |
| `incomplete` | The device has more to it than fits in the search |

What nobody knows isn't there, and new fields can come at any time. **Text from devices can be anything,** so escape it before you put it into a command or a page.

## When something goes wrong

```json
{"schema_version": 1, "error": {"code": "bad_query", "message": "…", "hint": "…", "at": [0, 7]}}
```

Go by `code`. A header `Retry-After` has the seconds to wait.

| Status | `code` | What it means |
|---|---|---|
| 400 | `bad_query` | There's a mistake in the query |
| 400 | `bad_limit`, `bad_per`, `bad_cut`, `bad_end` | One of the other settings isn't right |
| 400 | `bad_cursor` | It's from another query, or older than a day |
| 400 | `too_many` | More devices than an export has |
| 401 | `no_key` | There's no key, or it's wrong, revoked or past its end |
| 401 | `key_asleep` | Nothing has used it for 180 days. An administrator can wake it |
| 403 | `filter_not_allowed` | The key can't use this filter |
| 404 | `no_device` | It isn't there |
| 429 | `too_many_requests`, `busy` | Ask again later |
| 503 | `search_unavailable`, `took_too_long` | Ask again later |
| 500 | `internal` | Panoptes' log says what went wrong |
