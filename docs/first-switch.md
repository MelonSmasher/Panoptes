# Adding your first switch

You need [an eye with a range](install.md#8-add-the-eye).

## 1. Turn on SNMP on the switch

Make an SNMPv3 user that can only read, with two different passphrases of at least 8 characters. Turn on LLDP too.

**UniFi.** In UniFi Network, turn on SNMPv3 under *CyberSecure > Traffic Logging*, or in older versions under *System > Advanced*. Enter a user name
and a password.

**Cisco IOS and IOS-XE.** If a switch doesn't know `match prefix`, enter that line once for each VLAN, with `context vlan-30`.

```
snmp-server view PANOPTES iso included
snmp-server group PANOPTES v3 priv read PANOPTES
snmp-server group PANOPTES v3 priv context vlan- match prefix read PANOPTES
snmp-server user panoptes PANOPTES v3 auth sha AUTH-PASSPHRASE priv aes 128 PRIV-PASSPHRASE
lldp run
```

**Cisco Nexus (NX-OS).**

```
feature lldp
snmp-server user panoptes network-operator auth sha AUTH-PASSPHRASE priv aes-128 PRIV-PASSPHRASE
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

In the web UI, open **Settings > Network gear** and press **Add a single one**, or **Add** next to a switch under **Found on your networks**. Choose
what it is, and enter the user and the passphrases.

For several at once, press **Add networks**, and enter the login that they share.

**One switch brings the others.** Once it's read, Panoptes looks for more gear in its network, with the same login. **Leave this network alone** ends
that. It needs `PANOPTES_GEAR_READS_ITSELF=1` in `.env`; without it, gear is only listed.

## 3. Test it

Press **Test** next to the switch.

| It says | What to do |
|---|---|
| It doesn't answer | Check that SNMP is on, that the switch allows the eye's address, and that UDP port 161 is open between them. |
| It refuses the login | Check the user, the passphrases and the protocols. If they're right, try SHA-1. |
| It can be read | Nothing. Devices are on their ports within a minute. |

## Changing the passphrase of a login

Under **Logins**, press **Edit** and enter the new one. Then set it on the switches, in any order: each is read with the old one until the new one
works there.
