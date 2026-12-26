import { Code, ConnectError } from "@connectrpc/connect";
import { contains, parseAddress, parseNetwork } from "../../../search/data/sample/net";
import type { Gear, GearChoice, GearList, ManagementNetwork, Named, NotRead, V2cChoice } from "../types";

const minute = 60_000;

const one = (id: string, address: string, more: Partial<Gear> = {}): Gear => ({
  key: `key_${id}`, addresses: [address], name: "", kind: "switch", maker: "Northgate Networks", mac: `00:00:5e:00:53:${id}`, deviceId: "", state: "waits", why: "", help: "", marks: ["lldp"], group: "sure", ticked: true, bothAnswer: false, handOverKey: "", handOverProblem: "", ...more,
});
const perhaps: Partial<Gear> = { kind: "", group: "maybe", ticked: false, why: "only its maker says that it's network gear", help: "choose it if you know that it is" };
const notNow = (why: string, help: string): Partial<Gear> => ({ key: "", group: "not_now", ticked: false, state: "alone", why, help });

/** One that a controller manages, and that answers nobody else. */
const managed: Partial<Gear> = { ...notNow("it hasn't answered over SNMPv3, as is usual for an access point with a controller", ""), state: "known" };

/** Many of a kind, for a list that's longer than a window. */
const many = (n: number) => Array.from({ length: n }, (_, i) => one((0x10 + i).toString(16).padStart(2, "0"), `192.0.2.${30 + i}`, { key: `key_many-${i}`, name: `sw-floor-${Math.floor(i / 12) + 1}-${(i % 12) + 1}`, marks: i % 5 ? ["lldp"] : ["cdp", "classified"] }));

const manyManaged = (n: number) => Array.from({ length: n }, (_, i) => one((0xd0 + i).toString(16), `192.0.2.${222 + i}`, { ...managed, name: `ap-floor-${Math.floor(i / 7) + 1}-${(i % 7) + 1}`, kind: "access point" }));

const found = (): Gear[] => [
  one("d1", "192.0.2.2", { name: "gw-edge", kind: "router", marks: ["lldp", "classified"] }),
  one("c8", "192.0.2.9", { name: "sw-lab" }),
  one("d2", "192.0.2.11", { name: "sw-rack-2", marks: ["cdp"] }),
  one("d3", "192.0.2.12", { name: "sw-rack-3", marks: ["edp"] }),
  one("d4", "192.0.2.16", { name: "ap-east", kind: "access point", marks: ["classified"] }),
  one("d5", "192.0.2.17", { name: "<b>core</b>\u202e", kind: "router" }),
  one("cb", "192.0.2.14", { ...perhaps, marks: ["mac_maker"] }),
  one("d6", "192.0.2.18", { ...perhaps, name: "prn-copy-room", marks: ["mac_maker", "engine_maker"] }),
  one("d7", "192.0.2.19", { name: "sw-dock", ...notNow("it hasn't answered over SNMPv3", "turn on SNMPv3 on the device, and let the eye's address in if it only answers certain ones"), state: "unreachable" }),
  one("cc", "192.0.2.15", { name: "ap-hall", kind: "access point", ...notNow("two devices have its address, and nobody knows which of them would get the login", "find out which two have the address, and give one of them another") }),
  one("d8", "192.0.2.20", { name: "ap-stairs", kind: "access point", ...managed }),
];

const old = notNow("it hasn't answered over SNMPv3", "turn on SNMPv3 on the device, and let the eye's address in if it only answers certain ones");
const hex = (n: number) => n.toString(16).padStart(2, "0");

/** As at many companies: a hundred switches, and none of them can do better than SNMPv2c. Some are behind a router. */
const oldGear = (): Gear[] => [
  ...Array.from({ length: 84 }, (_, i) => one(hex(20 + i), `198.51.100.${20 + i}`, { name: `sw-f${1 + Math.floor(i / 12)}-${String(1 + (i % 12)).padStart(2, "0")}`, ...old, state: "unreachable" })),
  ...Array.from({ length: 12 }, (_, i) => one(hex(120 + i), `198.51.100.${120 + i}`, { name: `sw-yard-${String(1 + i).padStart(2, "0")}`, ...old, state: "unreachable" })),
  ...Array.from({ length: 4 }, (_, i) => one(hex(140 + i), `198.51.100.${140 + i}`, { name: `ap-gate-${1 + i}`, kind: "access point", mac: "", maker: "", ...old, state: "unreachable" })),
  one("a0", "198.51.100.160", { name: "cam-dock", ...old, kind: "", marks: ["mac_maker"], state: "unreachable" }),
  one("a1", "198.51.100.161", { ...old, kind: "", marks: ["mac_maker"], state: "unreachable" }),
  ...Array.from({ length: 5 }, (_, i) => one(hex(180 + i), `198.51.100.${180 + i}`, { name: `pc-dock-${1 + i}`, kind: "", maker: "Corvid Systems", firstSeen: new Date(Date.now() - (i + 1) * 90 * 24 * 60 * minute), ...old, marks: ["in_network"], state: "unreachable" })),
  one("a2", "198.51.100.162", { name: "sw-taken", ...old, state: "unreachable" }),
];

/** What can be said about reading each of them over SNMPv2c. */
function overV2c(g: Gear, logins: Named[], eye: Named): Gear["v2c"] {
  const [address = ""] = g.addresses;
  const there = { address, mac: g.mac, logins, eye, routed: false, forAddress: false, answersV3: g.key !== "", cannot: "", help: "" };
  if (g.name === "ap-hall") return { ...there, cannot: g.why, help: g.help };
  if (g.name === "ap-stairs") return { ...there, cannot: "nobody has seen yet which MAC address it has, and a community string is only for one device", help: "wait until the eye in its network has seen it" };
  if (g.name === "sw-taken") return { ...there, cannot: "it has answered over SNMPv3 before, with a signature", help: "look at its settings" };
  if (g.name.startsWith("sw-yard")) return { ...there, routed: true };
  return g.mac === "" ? { ...there, routed: true, forAddress: true } : there;
}

/** What a press comes to for those that it doesn't go well for. */
const trouble: Record<string, Partial<Gear>> = {
  key_d2: { state: "refused", why: "it answers, and doesn't know the login", help: "enter the login's user there with the same passphrases, or give it a login of its own" },
  key_d4: { state: "unreachable", why: "it doesn't answer", help: "see that SNMP is on there, and that it lets in the eye's host" },
  key_d5: { state: "unclear", why: "it says that it's made of the same parts as another one that answers now", help: "read it as a new one if they're two", looksLike: { id: "dev_sw_office", name: "sw-office" } },
};

/** What the server says about that. */
const needs = (g: Gear) => !g.scheduled && !g.nextTry && (["refused", "unreachable", "unclear"].includes(g.state) || (g.state === "alone" && g.key === "") || (g.state === "waits" && g.group !== "maybe" && g.key === ""));

interface World {
  /** Those that are read now. */
  read(): { id: string; deviceId: string; name: string; address: string; port: number }[];
  add(name: string, address: string, network: ManagementNetwork, loginId: string): Promise<Named>;
  isV2c(loginId: string): boolean;
}

/** The press for the sample's networks. What's read is among the switches from then on. */
export function sampleGear({ read, add, isV2c }: World, full = false, each = 0) {
  const all = [...found(), ...oldGear(), ...(full ? [...many(192), ...manyManaged(28)] : [])];
  const since = new Map<string, Date>();
  const paused = new Map<string, Date>();
  /** Those that somebody has had Panoptes look after. */
  const handed = new Set<string>();
  /** Those that are read because of the press. Nobody has set them by hand. */
  const ours = new Set<string>();
  const inside = ({ settings }: ManagementNetwork, ip: string) => contains(parseNetwork(settings.cidr)!, parseAddress(ip)!);
  function list(network: ManagementNetwork): GearList {
    const known = read().filter((s) => inside(network, s.address));
    const here = all.filter((g) => inside(network, g.addresses[0]!));
    const inTrouble = (ip: string) => here.some((g) => g.addresses[0] === ip && ["refused", "unreachable", "unclear"].includes(g.state) && g.triedAt !== undefined);
    const [encrypted, plain] = [network.logins.filter((l) => !isV2c(l.id)), network.logins.filter((l) => isV2c(l.id))];
    // Without a login for SNMPv3, the other press has nothing to offer.
    const v3 = encrypted.length > 0;
    return structuredClone({
      all: [
        ...known.filter((s) => !inTrouble(s.address)).map(({ id, deviceId, name, address, port }) => {
          const byHand = !handed.has(id) && !ours.has(id);
          return one("", address, {
            key: "", name, mac: "", deviceId, record: { id, name }, state: "read", group: undefined, ticked: false,
            handOverKey: byHand && port === 161 ? `hand_${id}` : "",
            handOverProblem: byHand && port !== 161 ? `it's read at port ${port}, and a network only looks after port 161` : "",
            why: handed.has(id) ? "it goes on being read with its own login until the network's has worked" : "",
          });
        }),
        ...here
          // Nothing says what these are. With a community string, they could be gear that's silent until it's asked.
          .filter((g) => plain.length > 0 || !g.marks.includes("in_network"))
          .filter((g) => inTrouble(g.addresses[0]!) || !known.some((s) => s.address === g.addresses[0]))
          .map((g): Gear => {
            const v2c = plain.length > 0 && g.state !== "unclear" ? overV2c(g, plain, network.eyes[0]!) : undefined;
            // With a community string, nobody knows before it was asked with that.
            if (v2c && g.state === "known") g = { ...g, ...old, state: "unreachable" };
            return v3 ? { ...g, v2c } : { ...g, v2c, key: "", ticked: false, group: "not_now" };
          }),
      ].map((g) => ({ ...g, needsPerson: needs(g) })),
      more: 0,
      canRead: v3,
      cannotRead: v3 ? "" : "None of the network's logins is for SNMPv3, so each device here takes a word from somebody",
      revision: network.settings.cidr,
      goesOn: { since: since.get(network.id), logins: encrypted, eyes: network.eyes },
      paused: network.logins.filter((l) => paused.has(`${network.id} ${l.id}`)).map((login) => ({ login, until: paused.get(`${network.id} ${login.id}`)!, refusedBy: 5 })),
      shortLogins: [],
      seesLittle: "",
    });
  }
  return {
    list,
    /** What's found is read one after the other, as it would be. */
    async goOn(network: ManagementNetwork) {
      if (!network.since || network.leftAloneAt) return;
      if (!since.has(network.id)) since.set(network.id, network.since);
      const sure = all.filter((g) => inside(network, g.addresses[0]!) && g.group === "sure" && g.key !== "");
      const due = sure.filter((g, i) => g.state === "waits" && Date.now() - network.since!.getTime() >= i * each);
      const plain = network.logins.find((l) => isV2c(l.id));
      if (network.logins.some((l) => !isV2c(l.id))) await this.press(network, network.settings.cidr, due.map(({ key }) => ({ key, read: true })), [], []);
      if (plain) {
        const old = list(network).all.filter((g) => g.v2c?.cannot === "" && !g.record && g.state !== "left" && !g.marks.includes("in_network"));
        await this.pressV2c(network, network.settings.cidr, plain.id, old.map((g) => ({ ...g.v2c!, eyeId: network.eyes[0]!.id })), []);
      }
      paused.clear();
    },
    async press(network: ManagementNetwork, revision: string, choices: GearChoice[], tryAgain: string[], handOver: string[]) {
      if (revision !== network.settings.cidr) throw new ConnectError("somebody has changed the network since; look at the list again", Code.Aborted);
      if (!since.has(network.id)) since.set(network.id, new Date());
      for (const id of tryAgain) paused.delete(`${network.id} ${id}`);
      for (const key of handOver) handed.add(key.replace("hand_", ""));
      let reading = 0;
      for (const { key, read: wanted } of choices) {
        const g = all.find((x) => x.key === key);
        if (!g || key === "") continue;
        if (!wanted) {
          Object.assign(g, { state: "left", ticked: false, why: "somebody has left it out", help: "" });
          continue;
        }
        reading++;
        const bad = g.state === "unclear" ? undefined : trouble[key];
        const name = g.name || g.addresses[0]!;
        if (!read().some((s) => s.address === g.addresses[0]) && bad?.state !== "unclear") {
          g.record = await add(name, g.addresses[0]!, network, network.logins.find((l) => !isV2c(l.id))!.id);
          ours.add(g.record.id);
        }
        Object.assign(g, { state: "read", why: "", help: "", looksLike: undefined }, bad, bad && { triedBy: network.eyes[0], triedAddress: g.addresses[0], triedAt: new Date(), nextTry: bad.state === "unreachable" ? new Date(Date.now() + 10 * minute) : undefined });
        if (bad?.state === "refused") paused.set(`${network.id} ${network.logins[0]!.id}`, new Date(Date.now() + 47 * minute));
      }
      return { reading, changed: [] };
    },
    async pressV2c(network: ManagementNetwork, revision: string, loginId: string, choices: V2cChoice[], leave: V2cChoice[]) {
      if (revision !== network.settings.cidr) throw new ConnectError("somebody has changed the network since; look at the list again", Code.Aborted);
      const at = ({ address }: V2cChoice) => all.find((g) => g.addresses[0] === address);
      const notRead: NotRead[] = [];
      for (const one of leave) Object.assign(at(one) ?? {}, { state: "left", ticked: false, why: "somebody has left it out", help: "" });
      for (const one of choices) {
        const g = at(one);
        // Somebody has swapped this one while the list was open.
        if (!g || g.name === "sw-f3-07") notRead.push({ address: one.address, why: "another device has its address now, with the MAC address 00:00:5e:00:53:fe", help: "look at the list again, and choose it if it belongs there" });
        else {
          const record = await add(g.name || one.address, one.address, network, loginId);
          ours.add(record.id);
          Object.assign(g, { state: "read", record });
        }
      }
      return { reading: choices.length - notRead.length, notRead };
    },
  };
}
