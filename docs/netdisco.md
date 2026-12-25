# Coming from NetDisco

Panoptes can take over the switches and routers that NetDisco knows, with their names, and what it
takes to read them over SNMP. It works from two files, and never connects to NetDisco. You see what
would happen before anything does.

> **Never tried with a real NetDisco.** The files that it has been tested with are made up, going by
> NetDisco's documentation and database schema (version 108). NetDisco isn't changed by any of this,
> so you can keep it running next to Panoptes.

You need [a running installation](install.md). An eye reads the switches whose addresses are in one of
its ranges, so give it the network that your switches are managed in.

## 1. Get two files from NetDisco

Both can have passwords in them. Keep them to yourself, and delete them when you're done. As the user
that NetDisco runs as:

```sh
umask 077
cp ~/environments/deployment.yml .
~/bin/netdisco-do psql --quiet -e "COPY (SELECT host(d.ip) AS ip, d.name, d.dns, d.layers, d.snmp_ver, d.is_pseudo, c.snmp_auth_tag_read AS credential, NULL AS number FROM device d LEFT JOIN community c ON c.ip = d.ip ORDER BY d.ip) TO STDOUT WITH (FORMAT csv, HEADER)" >netdisco-devices.csv
```

If NetDisco runs in containers, copy `netdisco/config/deployment.yml`, and put `docker compose exec -T
netdisco-backend netdisco-do` in place of `~/bin/netdisco-do`. If you've set
`NETDISCO_RO_COMMUNITY`, NetDisco takes that community string instead of the configuration's, so add
it to your copy: `community: ['...']`.

## 2. Look at what would happen

Copy both files to the central host, with `scp` for example. There, from the top of the repository:

```sh
tar -c -C /path/to/the/files deployment.yml netdisco-devices.csv |
  docker compose -f deploy/compose/compose.yaml exec -T panoptes /app netdisco-import
```

This changes nothing. It lists the credentials, without what's secret in them, and what would be added,
what's there already, and what can't be taken over and why.

**Look at these first** is a list of devices that something speaks against. An eye will sign in at each
address. If it isn't the switch that's there, somebody else learns the community string, or gets what it takes
to try out passwords for SNMPv3. A list can say anything about an address, and Panoptes goes by what its own
eyes have seen there. That's no proof either way: a device can also pretend to be a switch.

- **It looks like another kind of device**, such as a printer. The switch may have moved since NetDisco read it.
- **It's in none of the ranges**, and only added because of `--eye`.
- **Panoptes has never seen anybody there.** On a new installation that's true of most, and then it only
  says so once. If you can, wait until the eyes have looked around, and make the preview again.
- **This can't check the configuration's rule** about the credential that you've put into the list, because
  the rule isn't about addresses. If that's true of most, it only says so once, too.

If one of them is wrong, delete its line in `netdisco-devices.csv`.

What to do about some of the reasons why a device can't be taken over:

- **No eye reaches it:** add a range with its address to an eye. Or say which eye gets there, by adding
  `--eye "Name of the eye"` at the end of the command. That's for all of the devices that no range has.
- **It's on the internet:** if the address is yours, add its network to the owned networks.
- **NetDisco doesn't say which credential it takes:** a password is never sent on a guess, so it's for you
  to decide if several could be it, or if a rule like `only: vendor:cisco` says which. Put the credential's
  number from the preview, such as `2`, into the last column, `number`, of the device's line in
  `netdisco-devices.csv`. It's empty at first.
- **By the rules in the configuration, that one isn't for it:** the number in the list is of a credential that
  `only` or `no` keeps away from this address. The rules win, so that nobody can have a password sent elsewhere
  with a line in a list. If the credential is right, change the rule in your copy of `deployment.yml`.
- **There's already a device with that name**, at another address. If it's the same switch, you're done.

If you don't want one of the devices, delete its line in `netdisco-devices.csv`.

## 3. Do it

Run the same command again, with the code from the end of the preview:

```sh
tar -c -C /path/to/the/files deployment.yml netdisco-devices.csv |
  docker compose -f deploy/compose/compose.yaml exec -T panoptes /app netdisco-import --apply CODE
```

The code stands for everything that will be done: each address, its port, its password or community string,
the eye that reads it, its site and its address space. If any of that has changed since the preview, nothing
is added, and you get a new preview. Running it again later only adds what's new, and never touches a switch
that's there.

Then **delete both files**, on both hosts. Panoptes keeps no copy of them, only the credentials that it
needs, encrypted. Under **Settings > Network gear**, you can see whether the eyes can read the switches, and
[test each one](first-switch.md#3-test-it).

## What's taken over

| From NetDisco | In Panoptes |
|---|---|
| `device_auth`, `snmp_auth`, `community` | The SNMPv3 user or community string of each switch, as NetDisco used it last |
| `devices_no`, `devices_only`, `discover_no`, `discover_only` | What NetDisco leaves alone isn't added. Only addresses, networks, ranges and groups count, not patterns. |
| `snmp_remoteport`, `snmpforce_v2`, `snmpforce_v3` | The port, and which credential is right |
| The name of a device, or else its DNS name | The switch's name, unless you've given that device a name in Panoptes. If several have the same one, their addresses are added to it. |

What isn't: anything for writing, SNMPv1, SNMPv3 without authentication, logins for SSH, programs that
supply credentials, VRFs, schedules, users, and the history of where devices were.
