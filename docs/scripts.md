# Asking Panoptes from a script

A script can search, count and export devices with the same words as people on the search page, such as
`port:22 site:Office`. It can't change anything.

If all you want to know is who has an address, use a lookup key instead (Settings, Lookup keys). It's made for firewalls and
log collectors that ask many times a second.

- [Get a key](#get-a-key)
- [What there is to ask](#what-there-is-to-ask)
- [Going through all pages](#going-through-all-pages)
- [Everything in one file](#everything-in-one-file)
- [What a device looks like](#what-a-device-looks-like)
- [When something goes wrong](#when-something-goes-wrong)
- [What stays the same](#what-stays-the-same)

## Get a key

An administrator makes one under Settings, Script keys. It's shown once.

- **Make one for each script.** Then you can revoke one without breaking the others, and see which one is still used.
- **Leave out what the script doesn't need.** Vulnerabilities and notes each take a tick. Without it, they aren't in the
  answers, and a search for them is refused.
- **Treat it like a password.** Whoever has it can find every device in every address space, and what software it runs. Put it
  in a file that only the script's user can read, not into the script. Use HTTPS, or others on the way can read it.
- **It falls asleep** if nothing uses it for 180 days. An administrator can wake it.

The key goes in a header:

```sh
curl -H "Authorization: Bearer $(cat ~/.panoptes-key)" 'https://panoptes.example.com/api/v1/count?q=port:22'
```

On a computer that others use too, they can see what's on a command line. This keeps the key off it:

```sh
printf 'header = "Authorization: Bearer %s"\n' "$(cat ~/.panoptes-key)" |
  curl --config - 'https://panoptes.example.com/api/v1/count?q=port:22'
```

If the certificate is the one that `setup.sh` made, scripts don't know its authority. Copy `deploy/compose/secrets/ca/ca.crt` from the
server to where the script runs, and name it: `curl --cacert ca.crt` or, for Python, `SSL_CERT_FILE=ca.crt`. Don't turn the
check off with `curl -k`: then anybody on the way can take the key.

## What there is to ask

| Address | Answer |
|---|---|
| `/api/v1/search?q=...` | The devices that a search finds, 50 at a time. `limit=` takes 1 to 100 |
| `/api/v1/count?q=...` | Only how many there are |
| `/api/v1/devices/{id}` | One device. If it was merged into another one, it's that one, with its own ID |
| `/api/v1/search/export?q=...` | A CSV file with a row for each device, or for each service with `per=service` |

- **Encode the query.** `port:22 site:Office` is `port:22%20site:Office` in an address. `curl --get --data-urlencode 'q=port:22 site:Office'` does it for you.
- **Use filters, not bare words.** A bare word such as `kitchen` may come to find more in a later version. `name:kitchen` and
  `service.text:kitchen` keep their meaning. The page `/filters` lists all of them.
- **Searches only find what was seen in the last 30 days,** as on the search page, unless your server is set up with another number. Every answer has the whole query in `query`, with what was
  added. For older devices too, add `status:active,stale,provisional`.
- **Visitors are left out,** if there are networks for them in the settings. Ask for them with `visitor:true`, or for everybody with
  `visitor:true,false`. A search for one address finds them too.
- **Times are in UTC.**

A key can make 60 requests a minute. All scripts together can run four searches at once, and one export.

## Going through all pages

If there are more devices, `more` is true, and `cursor` leads to the next page. Send it with the same query:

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

- **Go by `more`,** and not by how many devices there were. A page can end early if its devices have a lot to say.
- **Each device that the search finds all the time comes exactly once,** however long you take. One that it only begins or
  stops to find meanwhile may be there or not. For one moment's picture, take the export.
- **A cursor works for a day.**

## Everything in one file

```sh
curl --fail -H "Authorization: Bearer $(cat ~/.panoptes-key)" \
  -o devices.csv 'https://panoptes.example.com/api/v1/search/export?q=port:22&end=1'
```

- **`end=1` says at the end that everything came.** The last row then has `end` in its first column, how many rows came before it (without
  the header) in the second, and how many devices were found in the third. If that row isn't there, the file isn't whole, and curl fails too.
- **An export has 50,000 devices at most,** unless your server is set up with another number. If there are more, it's refused, so nobody takes a part for everything. With `cut=1` you get the
  first ones. The headers `Panoptes-Devices` and `Panoptes-Found` say how many came and how many there are.
- **Go by the names of the columns,** and not by their places.
- **Some cells have a `'` in front** that isn't a part of the text. That's where a spreadsheet would take it for a formula: at
  the start of a cell or a line, and after a semicolon, before `=`, `+`, `-` or `@`. A banner like `+OK ready` becomes `'+OK ready`.
- **Several values are in one cell,** with a comma and a space between them.
- **`incomplete` is `true`** if a device has more to it than fits in the search, and empty otherwise.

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
  "switch_ports": [{"switch": {"id": "…", "name": "sw-office"}, "port": "Gi1/0/3", "vlan": 10}],
  "services": [{"port": 443, "transport": "tcp", "protocol": "http", "source": "active", "ip": "192.0.2.21"}],
  "incomplete": false
}
```

- **`name` is what Panoptes calls it.** If several are called the same, it has the end of the MAC address behind it. `hostname` is without that.
- **`current` is false** for the last address of something that's gone.
- **`passed_on`** is true when a reverse proxy passed on the answer. The software may run on another machine. The service CSV says `yes` in that column. An empty or missing value means Panoptes found no sign of forwarding, or only knows the proxy's own software.
  Searches, tags and counts include services that answer through a proxy. A matching product or vulnerability can belong to the machine behind it. Panoptes leaves forwarded answers out of the device’s own `self.*` fields.
- **`source` is `active`** if Panoptes connected to a service, and `passive` if the device only announced it.
- **What nobody knows isn't there,** but lists are, even if they're empty.
- **The name of an address space or a switch can be empty,** if it isn't known. Its ID is always there.
- **With the tick for vulnerabilities,** each service has them in `vulnerabilities`. They're known for its version, and nobody has tested whether they
  work. If `vulnerabilities_checked` is false, an empty list means nothing: it isn't known which software that is.
- **With the tick for notes,** there's `notes`.
- **Text from devices can be anything.** Don't put it into a command or a page without escaping it.

## When something goes wrong

```json
{"schema_version": 1, "error": {"code": "bad_query", "message": "…", "hint": "…", "at": [0, 7]}}
```

Go by `code`. The words may change. `at` is where in the query it is, in bytes. If there's a header `Retry-After`, try again
after that many seconds.

| Status | `code` | What it means |
|---|---|---|
| 400 | `bad_query` | There's a mistake in the query |
| 400 | `bad_limit`, `bad_per`, `bad_cut`, `bad_end` | One of the other settings isn't right |
| 400 | `bad_cursor` | It's from another query, or older than a day. Begin again without it |
| 400 | `too_many` | More devices than an export has |
| 401 | `no_key` | There's no key, or it's wrong, revoked or past its end |
| 401 | `key_asleep` | Nothing has used it for 180 days. An administrator can wake it |
| 403 | `filter_not_allowed` | The key can't use this filter |
| 404 | `no_device` | It isn't there, or not any more |
| 429 | `too_many_requests` | This key has asked too often, or too many keys from this address don't work |
| 429 | `busy` | Other scripts are still at it |
| 503 | `search_unavailable`, `took_too_long` | The search isn't there for a moment, or took too long |
| 500 | `internal` | Something is wrong with Panoptes. Its log says what |

An answer can also have `warnings`, in the same form. The query worked then, but it may not mean what you think.

## What stays the same

What's described here stays. New fields come at the end, and so do new columns, so skip what you don't know. If something
else has to change, it gets a new address, `/api/v2`.

What each key has asked is kept for 90 days, with the address it came from.
