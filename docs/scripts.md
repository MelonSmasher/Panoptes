# Asking Panoptes from a script

The page **API** has the keys and every call, with its fields and errors, and tries them. `/api/v1/openapi.json` has the same for programs that make clients. This
guide has the rest.

- [Get a key](#get-a-key)
- [What to know](#what-to-know)
- [Going through all pages](#going-through-all-pages)
- [Everything in one file](#everything-in-one-file)

## Get a key

Make one for each script on the page **API**. **Whoever has it can find every device and what software it runs,** so put it into a file that only the script's user can
read.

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

## What to know

- A search only finds devices that were seen in the last 30 days. For all, add `status:active,stale,provisional`, and for visitors too `visitor:true,false`.
- Encode the query: `curl --get --data-urlencode 'q=port:22 site:Office'` does it for you.
- What nobody knows isn't there, and new fields can come at any time.
- If something goes wrong, go by its `code`. The header `Retry-After` has the seconds to wait.
- **Text from devices can be anything,** so escape it before you put it into a command or a page.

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
