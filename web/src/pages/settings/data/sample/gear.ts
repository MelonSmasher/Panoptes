import { Code, ConnectError } from "@connectrpc/connect";
import { contains, parseAddress, parseNetwork } from "../../../search/data/sample/net";
import type { Gear, GearChoice, GearList, ManagementNetwork, Named } from "../types";

const minute = 60_000;

const one = (id: string, address: string, more: Partial<Gear> = {}): Gear => ({
  key: `key_${id}`, addresses: [address], name: "", kind: "switch", maker: "Northgate Networks", mac: `00:00:5e:00:53:${id}`, deviceId: "", state: "waits", why: "", help: "", marks: ["lldp"], group: "sure", ticked: true, bothAnswer: false, handOverKey: "", handOverProblem: "", ...more,
});
const perhaps: Partial<Gear> = { kind: "", group: "maybe", ticked: false, why: "only its maker says that it's network gear", help: "choose it if you know that it is" };
const notNow = (why: string, help: string): Partial<Gear> => ({ key: "", group: "not_now", ticked: false, state: "alone", why, help });

/** Many of a kind, for a list that's longer than a window. */
const many = (n: number) => Array.from({ length: n }, (_, i) => one((0x10 + i).toString(16).padStart(2, "0"), `192.0.2.${30 + i}`, { key: `key_many-${i}`, name: `sw-floor-${Math.floor(i / 12) + 1}-${(i % 12) + 1}`, marks: i % 5 ? ["lldp"] : ["cdp", "classified"] }));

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
  one("d8", "192.0.2.20", { name: "ap-stairs", kind: "access point", ...notNow("only the switch that it's plugged into knows it: it doesn't answer itself, as is usual with a controller", "") }),
];

/** What a press comes to for those that it doesn't go well for. */
const trouble: Record<string, Partial<Gear>> = {
  key_d2: { state: "refused", why: "it answers, and doesn't know the login", help: "enter the login's user there with the same passphrases, or give it a login of its own" },
  key_d4: { state: "unreachable", why: "it doesn't answer", help: "see that SNMP is on there, and that it lets in the eye's host" },
  key_d5: { state: "unclear", why: "it says that it's made of the same parts as another one that answers now", help: "read it as a new one if they're two", looksLike: { id: "dev_sw_office", name: "sw-office" } },
};

interface World {
  /** Those that are read now. */
  read(): { id: string; deviceId: string; name: string; address: string; port: number }[];
  add(name: string, address: string, network: ManagementNetwork): Promise<Named>;
}

/** The press for the sample's networks. What's read is among the switches from then on. */
export function sampleGear({ read, add }: World, full = false) {
  const all = full ? [...found(), ...many(192)] : found();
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
        ...here.filter((g) => inTrouble(g.addresses[0]!) || !known.some((s) => s.address === g.addresses[0])),
      ],
      more: 0,
      canRead: true,
      cannotRead: "",
      revision: network.settings.cidr,
      goesOn: { since: since.get(network.id), logins: network.logins, eyes: network.eyes },
      paused: network.logins.filter((l) => paused.has(`${network.id} ${l.id}`)).map((login) => ({ login, until: paused.get(`${network.id} ${login.id}`)!, refusedBy: 5 })),
      shortLogins: [],
    });
  }
  return {
    list,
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
          g.record = await add(name, g.addresses[0]!, network);
          ours.add(g.record.id);
        }
        Object.assign(g, { state: "read", why: "", help: "", looksLike: undefined }, bad, bad && { triedBy: network.eyes[0], triedAddress: g.addresses[0], triedAt: new Date(), nextTry: bad.state === "unreachable" ? new Date(Date.now() + 10 * minute) : undefined });
        if (bad?.state === "refused") paused.set(`${network.id} ${network.logins[0]!.id}`, new Date(Date.now() + 47 * minute));
      }
      return { reading, changed: [] };
    },
  };
}
