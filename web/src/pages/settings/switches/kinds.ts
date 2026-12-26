import type { SwitchSuggestion } from "../data/types";

export type KindOfSwitch = "unifi" | "cisco" | "extreme" | "other";

interface About {
  name: string;
  /** The strongest that it's sure to know. */
  auth: string;
  priv: string;
  /** It has one password for both, and no choice of protocols. */
  onePassword?: boolean;
  /** Where to turn SNMP on there, a paragraph each, and what to enter if that's done with commands. */
  turnOn: string[];
  commands?: string;
}

/** The same as in docs/first-switch.md, and a test sees to that. */
const cisco = `snmp-server view PANOPTES iso included
snmp-server group PANOPTES v3 priv read PANOPTES
snmp-server group PANOPTES v3 priv context vlan- match prefix read PANOPTES
snmp-server user panoptes PANOPTES v3 auth sha AUTH-PASSPHRASE priv aes 128 PRIV-PASSPHRASE
lldp run`;

const extreme = `configure snmpv3 add user panoptes authentication sha AUTH-PASSPHRASE privacy aes PRIV-PASSPHRASE
configure snmpv3 add group panoptes user panoptes sec-model usm
configure snmpv3 add access panoptes sec-model usm sec-level priv read-view defaultAdminView
enable snmp access
enable snmp access snmpv3
enable lldp ports all`;

const enter = "with two passphrases of your own. The user can only read.";

export const kinds: Record<KindOfSwitch, About> = {
  unifi: {
    name: "UniFi",
    auth: "sha1",
    priv: "aes128",
    onePassword: true,
    turnOn: [
      "In UniFi Network, open Settings, CyberSecure, Traffic Logging. In older versions, it's in Settings, System, Advanced.",
      "Turn on SNMPv3 there, with a user name and a password.",
    ],
  },
  cisco: { name: "Cisco, with IOS or IOS-XE", auth: "sha1", priv: "aes128", turnOn: [`Enter this in the configuration mode, ${enter}`], commands: cisco },
  extreme: { name: "Extreme, with EXOS", auth: "sha1", priv: "aes128", turnOn: [`Enter this there, ${enter}`], commands: extreme },
  other: { name: "Something else", auth: "sha256", priv: "aes128", turnOn: ["Turn on SNMPv3 there, with a user that can only read. Turn on LLDP too, so that Panoptes knows which ports lead to other switches."] },
};

/** What most of those are that say so. */
export function guessMany(all: SwitchSuggestion[]): KindOfSwitch | undefined {
  const groups = [...Map.groupBy(all.flatMap((one) => guess(one) ?? []), (kind) => kind)];
  return groups.sort((a, b) => b[1].length - a[1].length)[0]?.[0];
}

/** What a suggestion says about itself, if that's clear. It's only filled in, and people can change it. */
export function guess(suggestion?: SwitchSuggestion): KindOfSwitch | undefined {
  const says = suggestion?.description ?? "";
  if (/\b(unifi|ubiquiti)\b/i.test(says)) return "unifi";
  if (/\bcisco\b/i.test(says)) return "cisco";
  if (/\bextremexos\b/i.test(says)) return "extreme";
}
