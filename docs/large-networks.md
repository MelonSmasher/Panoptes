# Pan in a network with many switches

This is for somebody who looks after 50 to 500 switches and wants to be careful. Panoptes, or Pan for short,
**only reads**: over SNMP, with GET and GETBULK. Nothing in it can send a SET, and it doesn't sign in to a switch
in any other way. Here, it reads the switches that you name, and nothing else.

You need a [login on the switches](#1-a-login-that-can-only-read), a host for the
[center](#2-the-center), and one for an [eye](#3-an-eye-that-only-reads-switches). That can be the same host.

## 1. A login that can only read

Make a user of its own for Pan, the same on all switches: SNMPv3, with authentication and encryption, that can
only read. If a switch can do that, allow it only from the eye's address.
[Adding your first switch](first-switch.md#1-turn-on-snmp-on-the-switch) has commands for some makers. That's the
only thing that changes on a switch. If your switches have such a user already, use that.

With SNMPv2c, anybody on the way can read the community string. Pan can use it, and says so next to the switch.
If a switch that's read that way gets another address, Pan finds it there by its MAC address. An eye doesn't see that
behind a router, so there you change the address yourself.

## 2. The center

One virtual machine is enough, with x86-64 Linux, **6 GB of memory free, and 100 GB of disk for 5,000 devices**.
Without search, it's 3 GB less memory. [Installing Panoptes](install.md), steps 1 to 5, sets it up, and
[Disk](operations.md#disk) says how sure these numbers are. Leave out steps 9 and 10: without a worker, nothing
connects to your devices.

## 3. An eye that only reads switches

Do steps 6 to 8 of the installation, with these differences:

- **Install hostguard without VLANs:** `sudo ./install.sh --no-vlans`. The host only has to reach the switches'
  addresses, on UDP port 161. If it gets there through another card than the one with its default route, name both,
  as [step 7](install.md#7-prepare-the-eyes-host) says.
- **Before the first start, set how gently it reads,** see below.
- **Don't add a range.** An eye without one sweeps nothing, asks no device for its name and doesn't listen. Its page
  says that it's online, and lists nothing that it does.
- **Don't press Add a network under Settings > Network gear.** Its eyes ask every address in
  there once a day whether it answers over SNMP. Leave that for later, and use **Add a single one**.

If your switches have public addresses, add their network under **Settings > Ranges** as one that you own. That
sends nothing.

### How gently it reads

Three settings hold for all switches of an eye. They go into a file called `.env` next to `eye.yaml`, on the
eye's host:

```sh
PANOPTES_SWITCH_ROWS=10
PANOPTES_SWITCH_TIMEOUT=4s
PANOPTES_SWITCHES_AT_ONCE=1
```

| Setting | Without it | It can be | What it does |
|---|---|---|---|
| `PANOPTES_SWITCH_ROWS` | 25 | 1 to 100 | Rows of a table for each request. Fewer are easier on a switch, and take more requests. |
| `PANOPTES_SWITCH_TIMEOUT` | `2s` | `1s` to `30s` | How long it waits for an answer before it asks again. From the second time on, it waits twice as long. |
| `PANOPTES_SWITCHES_AT_ONCE` | 16 | 1 to 64 | How many switches it reads at the same time |

After a change, start the eye anew: `docker compose -f eye.yaml --profile eye up -d`.

How often is set for each switch, in its form under **Site, intervals, VRFs and ports**:

| In the form | Left alone | For a careful start |
|---|---|---|
| Read ports and VLANs, and with them the neighbors | every 15 minutes | every 30 minutes |
| Read what's plugged in | as often as the switch forgets, from every 5 to every 15 minutes | every 15 minutes |
| Read who has which address | every 5 minutes | every day for a switch that doesn't route, every hour for one that does |

What a switch is and its own addresses are read every hour, and that can't be changed. Many switches forget a quiet
device after 5 minutes, so with a longer interval, some of those are missed.

**It also takes care by itself:**

- A switch gets one question at a time, and the next one only after the answer.
- If an answer doesn't come, it asks up to five times, and for fewer rows from the third time on. It remembers what
  was too much.
- A table that takes long is read more rarely: reading it takes at most a tenth of the time.
- A switch that doesn't answer at all is left alone for a minute, then for two, and so on up to half an hour. If it refuses
  the login, that's 5 minutes, and up to an hour.

**One at a time has to be enough.** Compare **Last finished** under a switch's **Reading details** with how often that table is
read. If one round of all switches takes longer than the shortest interval, readings come late. Then go to 2 at once, and on.

## 4. One switch after the other

1. **A small access switch,** one that few people depend on. Add it under **Settings > Network gear**, choose the intervals, and
   press **Test**. Give it an hour, and [compare](#what-to-compare).
2. **Its neighbor,** the switch that it's connected to. Only now can Pan tell what's on the first one and what's
   [behind the link](#what-it-cant-know-yet).
3. **One of each kind:** each maker, model line and major software version that you have, a stack, and a pair that shares its
   links. Compare each.
4. **The other access switches,** a dozen first, and then more each day.
5. **Cores and the oldest software last,** one at a time, at a quiet hour, with somebody there who knows them.

**The routers are the exception.** Without them, devices have no IP addresses at all, so add them early in the evening of the
first day, one at a time, once the first two switches are right. Set **Read who has which address** to every hour to begin with.

Once two switches have the same user, Pan offers to share the login between them. For the next ones, you choose it in the form.

**Found on your networks** lists the neighbors that your switches have heard, and nobody reads yet. Pan sends them nothing
before you add them, so it's a good list of what's next.

### What to compare

Look at the switch itself, with its own commands, and at its page in Pan at the same time:

- [ ] **Under Settings > Network gear:** no error. **Reading details** says when each table was last
      read. If **Test** says "The device doesn't have it" about some tables, that's normal.
- [ ] **Ports:** all of them, with the same names, and the same ones up. With a stack, on the right member.
- [ ] **VLANs:** on five ports, the same ones. Look at one port that has several, too.
- [ ] **Neighbors:** the same as the switch's own list of LLDP neighbors, on the same ports.
- [ ] **MAC addresses:** on five ports with one device each, the same address in the same VLAN. The switch forgets and
      learns all the time, so compare within a few minutes.
- [ ] **Groups of ports:** a device behind one is on the group, not on one of its members.
- [ ] **Its CPU,** see below.

If something differs, stop at this switch, and tell us, with the model and its software version.

### What it costs a switch

Most switches need up to 5 seconds for a table. An older one can take 15, and a stack with old software 40. **That's slow,
and not strained,** so a slow answer is no reason to stop. **A CPU that climbs is.** Write down the CPU of the first switch
of each kind for an hour before you add it, and look again while it's read.

## 5. How to stop at once

| What | How |
|---|---|
| Everything | On the eye's host, in the directory `eye-host`: `docker compose -f eye.yaml --profile eye stop`. It works without the center too. |
| Everything, from the web UI | Add an exclusion for the switches' network, under **Settings > Exclusions**. The eye has to be connected for that. If you take it away later, Pan asks for your password. |
| One switch | Under **Settings > Network gear**, **Edit** it, and set **Read by** to *Nobody, for now*. Its login stays. |

Nothing is left on the switches, because nothing was ever changed there. `up -d` in place of `stop` starts the eye again. It then
reads every switch once, as many at a time as you've set.

## What it can't know yet

- **As long as a neighbor isn't read, everything behind it is on the port that leads there.** Pan says "On port", and that means
  somewhere behind this port. A switch sees the addresses that come in on a port, and not how far away they are. Once the neighbor is
  read too, they move to their own ports. In a simulation with two switches, that took less than half a minute.
- **A small switch that can't be read stays like that,** and so does an access point.
- **Devices have a MAC address and no IP address** until a router is read: it knows which address belongs to whom. Most
  names come later, with ranges.
- **In the first five minutes,** a device that turns up on another port isn't news.

## When it all works

You can have the routers tell who has which address more often, such as every 15 minutes. After that, you can give an eye
[ranges](install.md#8-add-the-eye), a few at a time. That's when Pan starts to send something to devices that aren't switches.
