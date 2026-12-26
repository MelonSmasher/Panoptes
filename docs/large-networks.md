# Large networks

This reads 50 to 500 switches first, one after the other, and sends nothing to other devices until you say so.

## 1. A login that can only read

Make one [SNMPv3 user that can only read](first-switch.md#1-turn-on-snmp-on-the-switch) on all switches.

## 2. The center

Do [steps 1 to 5 of the installation](install.md). Leave out step 9, the worker.

## 3. An eye that only reads switches

Do [steps 6 to 8](install.md#6-get-what-an-eyes-host-needs), install the guard with `sudo ./install.sh --no-vlans`, and don't add a range.

To read more gently, put this into `.env` next to `eye.yaml`, and start the eye again. Without it, that's 25 rows at once, 2 seconds and 16 switches.

```sh
PANOPTES_SWITCH_ROWS=10
PANOPTES_SWITCH_TIMEOUT=4s
PANOPTES_SWITCHES_AT_ONCE=1
```

## 4. One switch after the other

Under **Settings > Network gear**, press **Add a single one**, and then **Test**. How often it's read is under **Site, intervals, VRFs and ports**. Go in this
order:

1. an access switch that few people depend on
2. the switch that it's connected to
3. the routers, which know the IP addresses
4. the other access switches
5. the cores

If a switch's CPU climbs, stop.

## 5. How to stop at once

| What | How |
|---|---|
| Everything | On the eye's host, in the directory `eye-host`: `docker compose -f eye.yaml --profile eye stop` |
| Everything, from the web UI | Add the switches' network under **Settings > Exclusions**. |
| One switch | Press **Edit** next to it under **Settings > Network gear**, and set **Read by** to *Nobody, for now*. |

## 6. Look for other devices

Add [ranges](install.md#8-add-the-eye), a few at a time. From then on, Panoptes also sends something to devices that aren't switches.
