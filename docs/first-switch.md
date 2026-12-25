# Adding your first switch

An eye finds the devices on a network. A switch knows which port each of them is on. Once an eye
reads your switches over SNMP, you can search for `switch:core-1 vlan:30`, see where a device is
plugged in, and get an alert when it moves.

You need a running installation with an eye that has at least one range. See
[Installing Panoptes](install.md).

> **Not every maker's switches have been tried.** So compare what you see with the switch itself the first time. The commands in step 1 come from the vendors'
> documentation and from others who run them. Start with one switch that isn't critical. Panoptes only
> ever reads.

## 1. Turn on SNMP on the switch

Make a user that can only read, with SNMPv3, authentication and encryption. Use two different
passphrases of at least 8 characters, and allow only the eye's address if your switch can do that.
Turn on LLDP as well: without it, Panoptes has to guess which ports lead to other switches.

**UniFi.** In UniFi Network, look for SNMP in the settings: under *CyberSecure > Traffic
Logging*, or in older versions under *System > Advanced*. Turn on SNMPv3, and enter a user name
and a password. UniFi uses that one password for both passphrases. It's for every device of the
site, and takes a few minutes to get there. Ubiquiti says that USW Flex and Ultra don't support
it.

**Cisco IOS and IOS-XE.** The line with `context` is for the forwarding tables, which are separate
for each VLAN. Some old versions don't know `match prefix`, and need that line once per VLAN, such
as `context vlan-30`.

```
snmp-server view PANOPTES iso included
snmp-server group PANOPTES v3 priv read PANOPTES
snmp-server group PANOPTES v3 priv context vlan- match prefix read PANOPTES
snmp-server user panoptes PANOPTES v3 auth sha AUTH-PASSPHRASE priv aes 128 PRIV-PASSPHRASE
lldp run
```

**Extreme EXOS.** Without a `write-view`, the group can't change anything.

```
configure snmpv3 add user panoptes authentication sha AUTH-PASSPHRASE privacy aes PRIV-PASSPHRASE
configure snmpv3 add group panoptes user panoptes sec-model usm
configure snmpv3 add access panoptes sec-model usm sec-level priv read-view defaultAdminView
enable snmp access
enable snmp access snmpv3
enable lldp ports all
```

## 2. Add it to Panoptes

In the web UI, open **Settings > Network gear** as an administrator. There are two ways, and no switch gets
a login before you add it yourself:

- **With a single switch, press Add a single one,** next to **In use**. If an eye has heard it over LLDP, CDP or EDP, it's under
  **Found on your networks** already. Press **Add** there, and its name and address are filled in.
- **With several, press Add a network.** Choose the network where you open their settings. At home, that's mostly the one that
  everything is in. Then choose the login that they take, or enter a new one. It has to be SNMPv3 with encryption, and Panoptes can
  make up the passphrases for you: keep a copy, because it never shows them again. Press **Look for gear there**. The eye
  sends each address in that network one packet a day, without the login, and asks nothing that's excluded. After some minutes, what
  it has found is in a list, with **Add** next to each. That fills in the name, the address and the login.

The form has these fields:

- **Address:** where the switch is managed. **Read by** is the eye that asks it, whose host has to
  reach that address.
- **What is it?** For UniFi, Cisco and Extreme, that sets what they call SHA and AES, which is **SHA-1**
  and **AES-128**. For UniFi, it asks for the one password only once.
- **SNMPv3** with the user from step 1, and the passphrases. They're kept encrypted, and nobody can read
  them again, not even you.
- **Login:** the next switch can take the same one. Panoptes offers to share it once two have the same user
  and passphrases, and under **Logins**, at the bottom of the page, you can add one that others take. Then a new passphrase is entered
  once. It asks for your password before a login goes to an address, a port or an eye that's new for it.

The rest is folded away, and the defaults are right for most switches.

## 3. Test it

Press **Test** next to the switch. Its eye takes a short look, for up to half a minute, and says what
it could read.

- **It doesn't answer:** SNMP is off, the switch doesn't allow the eye's address, or something on the
  way blocks UDP port 161. The eye also needs a way there through an interface that hostguard lists.
- **It refuses the login:** the user's name, a passphrase or a protocol is wrong. The
  message says what to check. If the passphrase is right, try SHA-1 as the protocol for authentication.
- **It can be read:** *Ports and VLANs*, *What's plugged in where* and *Neighbors that speak LLDP*
  should work on a switch. That the device doesn't have some of the others is normal.

Within a minute, devices are on their ports. Switches that the first one hears over LLDP, CDP or EDP are now
under **Found on your networks**. For the first five minutes, a device that moves isn't news: it's in the
events, and there's no alert.

## If its login isn't sent

A login goes to whoever has the address. So as long as it isn't clear that this is the right device, Panoptes
doesn't send it. **Settings > Network gear** says why, and what helps. This is what's behind it:

| It says | What Panoptes goes by |
|---|---|
| Two devices have its address | Two MAC addresses answer for it. Once a device has answered over encrypted SNMPv3, it's read all the while: another one can't answer in its place without the passphrase. For SNMPv2c, somebody can approve both MAC addresses of a pair, up to 8 for a stack. A pair is only read by an eye that's in the same network. |
| Two devices had its address when an eye went silent | It's clear again after three sweeps within 14 days that find one device there. If an eye sweeps less than every 7 days, that never happens, and somebody has to decide. |
| No MAC address has been approved, or another one is there | SNMPv2c sends its community string as it is, so it only goes to MAC addresses that somebody has approved. |
| It isn't seen at the moment | An eye is in the device's network, and doesn't see an approved MAC address there. The eye that reads the device is in another network, and couldn't tell who answers. |
| Its address is a virtual gateway's | It moves from one router to another, so nobody can say which one would get the login. |

People are told once a login hasn't been sent for 15 minutes. They aren't if somebody has excluded the address.

## 4. Send us a walk

A recording of everything that your switch says lets us test with it, and fix what doesn't work.
Install net-snmp's tools (`snmp` on Debian and Ubuntu, `net-snmp-utils` on Fedora), and run this on
a host that may ask the switch:

```sh
switch=192.0.2.3 user=panoptes
read -rsp 'Authentication passphrase: ' auth; echo; read -rsp 'Encryption passphrase: ' priv; echo
walk() { snmpbulkwalk -v3 -l authPriv -u "$user" -a SHA -A "$auth" -x AES -X "$priv" -m '' -On -Ox "$@"; }
walk "$switch" .1 >default.walk
```

On Cisco IOS, record each VLAN's forwarding table too:

```sh
for vlan in 1 30; do walk -n "vlan-$vlan" "$switch" .1.3.6.1.2.1.17 >"vlan-$vlan.walk"; done
```

It can take minutes on a large switch. The passphrases aren't in the files, but **the names, MAC and
IP addresses of your network are**, some of them in hexadecimal. Send them to us privately, and
never attach them to a public issue. Tell us the model and its software version.

## 5. What to check on real switches

> **None of this is confirmed.** It's where real switches may differ from the simulated ones. What
> has *(docs)* after it is in the vendors' documentation. The rest is from memory, and may be wrong.
> If you find out either way, tell us, with the model and its software version.

After the first day, look at **Settings > Network gear**: a switch there should have no errors, and each
of its ports the hosts that you know are on it.

**First, in this order**

- [ ] **UniFi gateway: a host that's gone.** Unplug a host for a day or two. It should go stale. If it
      comes back to life by itself, the gateway still lists it in its ARP table. This shows how long
      it does: `walk "$gateway" .1.3.6.1.2.1.4.22.1.2`
- [ ] **UniFi switch: complete readings, right VLANs.** After an hour, are there no timeouts? Is a host
      in VLAN 30 shown there, and not in VLAN 1?
- [ ] **Cisco: a table for each VLAN.** Are hosts in several VLANs on their right ports? Try it with
      and without the `context` line of step 1: without it, the switch should say what's missing, and
      nothing else should break. Is a host behind a port channel on the port channel?
- [ ] **EXOS: alone and in a stack.** Do the VLANs have the right ports, and not each one next to it? Is
      a host on a LAG on that LAG? With an MLAG pair, is it on one of the two switches, and stays there?
- [ ] **Everywhere: a phone with a PC behind it.** Both should be on the same port.

**Cisco IOS and IOS-XE**

- [ ] Bridge ports have other numbers in each VLAN's context, above all with trunks and port channels
      *(docs)*.
- [ ] Without the `context` line, the switch answers with *unknown context* or an authorization error
      *(docs)*. VRFs need a line of their own, and maybe `snmp-server context` as well.
- [ ] With 100 VLANs or more, reading the VLANs takes long and costs CPU *(docs)*. Look at `show
      processes cpu` for a while.
- [ ] Catalyst 9000: a host can be listed on a port channel, or on a port that the VLAN's own list of
      ports leaves out because it's down.
- [ ] A CDP neighbor may have no address, and calls its port `GigabitEthernet1/0/1` where the switch
      itself says `Gi1/0/1`. Is the link between the two switches found anyway?
- [ ] The newer ARP table (`ipNetToPhysicalTable`) can be empty where the old one isn't.

**Extreme EXOS**

- [ ] A switch that isn't in a stack calls itself slot 1 *(docs)*, and may number its interfaces 1, 2, 3
      or 1001, 1002, 1003.
- [ ] Its own forwarding table lists LAGs by their interface *(docs)*, and the address of an MLAG peer
      comes as an `IpAddress` *(docs)*.
- [ ] Older versions leave the standard forwarding table (`dot1qTpFdbTable`) empty.
- [ ] Ports are called `1:1` or just `1`, and LLDP numbers them like the bridge does.
- [ ] Old Summits may not answer when they're asked for many rows at once. Panoptes then asks for fewer
      by itself, so the first reading takes longer.

**UniFi switches**

- [ ] SNMPv3 is missing, or only knows SHA-1 and AES-128.
- [ ] The tables with VLANs (Q-BRIDGE) are missing, or have everything in VLAN 1, while the plain
      forwarding table works.
- [ ] The rows of the VLAN table start with an odd time.
- [ ] LLDP numbers the ports from 0, or by interface. Is each neighbor on its right port?
- [ ] An access point says that it's a bridge as well. Its port should still be one where hosts are.
- [ ] A slow CPU: are there timeouts, with a reading every five minutes?
