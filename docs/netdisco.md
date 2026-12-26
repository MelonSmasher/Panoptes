# Coming from NetDisco

This takes over the switches and routers that NetDisco knows, with their names and SNMP logins. You need an [eye](install.md#8-add-the-eye) that has their network as a
range.

## 1. Get two files from NetDisco

As the user that NetDisco runs as:

```sh
umask 077
cp ~/environments/deployment.yml .
~/bin/netdisco-do psql --quiet -e "COPY (SELECT host(d.ip) AS ip, d.name, d.dns, d.layers, d.snmp_ver, d.is_pseudo, c.snmp_auth_tag_read AS credential, NULL AS number FROM device d LEFT JOIN community c ON c.ip = d.ip ORDER BY d.ip) TO STDOUT WITH (FORMAT csv, HEADER)" >netdisco-devices.csv
```

If NetDisco runs in containers, copy `netdisco/config/deployment.yml`, and put `docker compose exec -T netdisco-backend netdisco-do` in place of
`~/bin/netdisco-do`. If you've set `NETDISCO_RO_COMMUNITY`, add it to your copy: `community: ['...']`.

## 2. Look at what would happen

Copy both files to the central host. This lists what would be added, and changes nothing:

```sh
tar -c -C /path/to/the/files deployment.yml netdisco-devices.csv |
  docker compose -f deploy/compose/compose.yaml exec -T panoptes /app netdisco-import
```

An eye sends its login to each address in that list, so check those under **Look at these first**.

| To | Do this |
|---|---|
| leave out a device | Delete its line in `netdisco-devices.csv`. |
| add one that no eye reaches | Add a range with its address to an eye, or add `--eye "Name of the eye"` to the command. |
| say which credential a device takes | Put the credential's number from the preview into the last column, `number`, of its line. |

## 3. Do it

Run it again with the code from the end of the preview:

```sh
tar -c -C /path/to/the/files deployment.yml netdisco-devices.csv |
  docker compose -f deploy/compose/compose.yaml exec -T panoptes /app netdisco-import --apply CODE
```

Then **delete both files on both hosts,** because they have passwords in them, and [test the switches](first-switch.md#3-test-it).
