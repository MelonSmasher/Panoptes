# Adding your first switch

Once an eye reads your switches over SNMP, you can search for `switch:core-1 vlan:30`, see where a device is plugged in, and get an alert when it
moves. You need an eye that has at least one range: [Installing Panoptes](install.md).

> **Not every maker's switches have been tried.** Start with one switch that isn't critical, and compare what you see with the switch itself.
> Panoptes only ever reads.

## 1. Turn on SNMP on the switch

Make a user that can only read, with SNMPv3, authentication and encryption. Use two different
passphrases of at least 8 characters, and allow only the eye's address if your switch can do that.
Turn on LLDP as well, or Panoptes has to guess which ports lead to other switches.

**UniFi.** In UniFi Network, SNMP is in the settings under *CyberSecure > Traffic
Logging*, or in older versions under *System > Advanced*. Turn on SNMPv3, and enter a user name
and a password, which UniFi uses for both passphrases. It takes a few minutes to reach every device of the site. USW Flex and Ultra don't
support it.

**Cisco IOS and IOS-XE.** Some old versions don't know `match prefix`, and need the line with `context` once per VLAN, such
as `context vlan-30`.

```
snmp-server view PANOPTES iso included
snmp-server group PANOPTES v3 priv read PANOPTES
snmp-server group PANOPTES v3 priv context vlan- match prefix read PANOPTES
snmp-server user panoptes PANOPTES v3 auth sha AUTH-PASSPHRASE priv aes 128 PRIV-PASSPHRASE
lldp run
```

**Extreme EXOS.**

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
- **What is it?** For UniFi, Cisco and Extreme, that sets **SHA-1** and **AES-128**.
- **SNMPv3** with the user from step 1, and the passphrases. Nobody can read
  them again, not even you.
- **Login:** the next switch can take the same one. Panoptes offers to share it once two have the same user
  and passphrases, and under **Logins**, at the bottom of the page, you can add one that others take. Then a new passphrase is entered
  once. It asks for your password before a login goes to an address, a port or an eye that's new for it.

The rest is folded away, and the defaults are right for most switches.

## 3. Test it

Press **Test** next to the switch. Its eye says within half a minute what it could read:

| It says | What to do |
|---|---|
| It doesn't answer | SNMP is off, the switch doesn't allow the eye's address, or something blocks UDP port 161. hostguard on the eye's host has to list an interface that leads there. |
| It refuses the login | Check the user's name, the passphrases and the protocols. If the passphrase is right, try SHA-1 for authentication. |
| It can be read | *Ports and VLANs*, *What's plugged in where* and *Neighbors that speak LLDP* should work on a switch. |

Within a minute, devices are on their ports, and switches that the first one hears are under **Found on your networks**. For the first five
minutes, a device that moves sets off no alert.

## If its login isn't sent

A login goes to whoever has the address, so Panoptes doesn't send it while it isn't clear that this is the right device. **Settings > Network
gear** says why, and what helps:

| It says | What Panoptes goes by |
|---|---|
| Two devices have its address | Two MAC addresses answer for it. A device that has answered over encrypted SNMPv3 is still read. For SNMPv2c, somebody can approve both MAC addresses of a pair, up to 8 for a stack, and an eye in the same network has to read it. |
| Two devices had its address when an eye went silent | It's clear again after three sweeps within 14 days that find one device there. If an eye sweeps less than every 7 days, somebody has to decide. |
| No MAC address has been approved, or another one is there | SNMPv2c sends its community string as it is, so it only goes to MAC addresses that somebody has approved. |
| It isn't seen at the moment | An eye in the device's network doesn't see an approved MAC address there. |
| Its address is a virtual gateway's | Nobody can say which router would get the login. |

People are told once a login hasn't been sent for 15 minutes.

## 4. Send us a walk

With a recording of everything that your switch says, we can fix what doesn't work. Install net-snmp's tools (`snmp` on Debian and Ubuntu, `net-snmp-utils` on Fedora), and run this on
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

The passphrases aren't in the files, but **the names, MAC and
IP addresses of your network are**, some of them in hexadecimal. Send them to us privately, and
never attach them to a public issue. Tell us the model and its software version.

## 5. What to check on real switches

> **None of this is confirmed.** What has *(docs)* after it is in the vendors' documentation, and the rest may be wrong. If you find out
> either way, tell us, with the model and its software version.

After the first day, a switch under **Settings > Network gear** should have no errors, and each
of its ports the hosts that you know are on it.

**First, in this order**

- [ ] **UniFi gateway: a host that's gone.** Unplug a host for a day or two. It should go stale. If it
      comes back by itself, this shows how long the gateway lists it: `walk "$gateway" .1.3.6.1.2.1.4.22.1.2`
- [ ] **UniFi switch: complete readings, right VLANs.** After an hour, are there no timeouts? Is a host
      in VLAN 30 shown there, and not in VLAN 1?
- [ ] **Cisco: a table for each VLAN.** Are hosts in several VLANs on their right ports, and is a host behind
      a port channel on it? Without the `context` line of step 1, the switch should say what's missing, and nothing else should break.
- [ ] **EXOS: alone and in a stack.** Do the VLANs have the right ports, and not each one next to it? Is
      a host on a LAG on that LAG? With an MLAG pair, is it on one of the two switches, and stays there?
- [ ] **Everywhere: a phone with a PC behind it.** Both should be on the same port.

**Then, for each maker**

| Maker | What may differ |
|---|---|
| Cisco | Without the `context` line, it answers with *unknown context* or an authorization error *(docs)*. VRFs need a line of their own, and maybe `snmp-server context`. |
| | Bridge ports have other numbers in each VLAN's context, above all with trunks and port channels *(docs)*. |
| | With 100 VLANs or more, reading them takes long and costs CPU *(docs)*. Look at `show processes cpu` for a while. |
| | Catalyst 9000 can list a host on a port channel, or on a port that the VLAN's own list leaves out because it's down. |
| | A CDP neighbor may have no address, and call its port `GigabitEthernet1/0/1` where the switch says `Gi1/0/1`. The link should be found anyway. |
| | The newer ARP table (`ipNetToPhysicalTable`) can be empty where the old one isn't. |
| Extreme | A switch that isn't in a stack calls itself slot 1 *(docs)*, and may number its interfaces 1, 2, 3 or 1001, 1002, 1003. Ports are called `1:1` or `1`. |
| | Its own forwarding table lists LAGs by their interface *(docs)*, and the address of an MLAG peer as an `IpAddress` *(docs)*. |
| | Older versions leave the standard forwarding table (`dot1qTpFdbTable`) empty. Old Summits may need smaller requests, so the first reading takes longer. |
| UniFi | SNMPv3 is missing, or only knows SHA-1 and AES-128. |
| | The tables with VLANs (Q-BRIDGE) are missing, have everything in VLAN 1, or start with an odd time. |
| | LLDP numbers the ports from 0, or by interface. Each neighbor should be on its right port. |
| | An access point says that it's a bridge as well. Its port should still be one where hosts are. |
| | A slow CPU gives timeouts, with a reading every five minutes. |

## Changing the passphrase of a login

Enter the new one under **Logins**, with **Edit**, and set it on the switches in any order.

- Each switch is read with the old one until the new one works there. Panoptes tries that once an hour, and the page names the switches that
  don't have it yet.
- **Some switches lock a user out after a few wrong passphrases.** They see three an hour at most, or four if you change it in the middle of a
  reading. Each press of **Test** can add two, and a switch that gets another address in a network with gear meanwhile can see 15 more.
- A switch that restarts meanwhile, or loses two answers in a row, can go an hour without being read.
- Upgrade the eyes before you change a login, and finish one change before you start the next.
- From SNMPv3 to a community string, the new one counts at once.
