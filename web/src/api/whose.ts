import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { queryOptions } from "@tanstack/react-query";
import { sampled, sampleIsNew } from "../auth/sample";
import { GetDeviceWhoseResponse_Use as Use, Ownership as WireOwnership, WhoseService, type ByHand as WireByHand, type GetPersonResponse_Has, type SignInAccount } from "../gen/panoptes/api/v1/whose_pb";
import { defineSource } from "./source";
import { sampleDevices, samplePeople, sampleSaid, sampleSignIns } from "./whoseSample";

export type Ownership = "company" | "personal" | "unknown";
export type ByHand = { by: string; at: Date };
export type Named = { id: string; name: string };

/** Whose a device is, and who has it. */
export type Whose = {
  /** What people have said about it right now, to send back with something else. */
  revision?: string;
  ownership: Ownership;
  ownershipByHand?: ByHand;
  /** The owner of a personal device, the main user of any other, or nobody. */
  person: string;
  /** Their full name, if a directory has said it. */
  personFullName?: string;
  personByHand?: ByHand;
  use: "" | "main" | "shared" | "early" | "adapter";
  /** On how many of the last days with a sign-in it was that person, out of how many. */
  personDays: number;
  days: number;
  lastDay?: Date;
  computer: string;
  computerDay?: Date;
  /** How many computers have an adapter in turn. */
  computers: number;
  /** Then it may also be one computer that was set up again. */
  maybeSetUpAgain?: boolean;
  computersUnanswered: boolean;
  /** The sign-ins are being gone through for the first time, so an empty answer means nothing yet. */
  workingOut?: boolean;
  /** Something was taken away then, and only sign-ins after that count. */
  countsFrom?: Date;
  /** It would be personal, but for sign-ins that weren't stored. The last one was then. */
  notStored?: Date;
  /** It would be personal, but for a gap in a sign-in server's log, which ended then. */
  gapUntil?: Date;
  namesake?: Named;
  /** Accounts that signed in on it and don't count, because somebody has left them out. */
  leftOut: string[];
};

export type Policy = { serverId: string; server: string; name: string; personal: boolean; marked?: ByHand; devices: number; people: number; lastDay?: Date };
export type Account = { id: string; name: string; fullName?: string; devices: number; some: Named[]; person?: boolean; decided?: ByHand };
export type Preview = { devices: number; kinds: { type: string; devices: number }[] };
export type Introduced = { device: Named; computer: string; last: Date };
export type WhoseSettings = {
  policies: Policy[];
  onlyCompanyComputers?: boolean;
  answered?: ByHand;
  computers: number;
  accounts: Account[];
  introduced: Introduced[];
  introducedTotal: number;
};

const dayFormat = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", timeZone: "UTC" });
const oldDayFormat = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", year: "numeric", timeZone: "UTC" });

/** A day that the server counts, which goes by UTC. As a time of day here, it could be the day before. */
export function dayOf(date: Date): string {
  const ago = Math.floor(Date.now() / 86_400_000) - Math.floor(date.getTime() / 86_400_000);
  if (ago <= 0) return "today";
  if (ago === 1) return "yesterday";
  return `on ${(ago > 300 ? oldDayFormat : dayFormat).format(date)}`;
}

/** A device, and what a person has to do with it. */
export type HasDevice = {
  device: Named;
  type: string;
  site?: Named;
  hidden: boolean;
  ownership: Ownership;
  /** It's theirs, or they mainly use it. */
  theirs: boolean;
  since?: Date;
  /** Maybe for longer than since: what was before that is gone. */
  atLeast?: boolean;
  byHand?: ByHand;
  first?: Date;
  last?: Date;
  days: number;
};
/** An account, or a name that somebody has said by hand. Its devices come in pages: some of theirs, and then some of the others. */
export type Person = {
  name: string;
  /** What a directory says about them. */
  fullName?: string;
  department?: string;
  /** They aren't in the directory any more, and that's what it said last. */
  goneAt?: Date;
  accountId: string;
  counts?: boolean;
  decided?: ByHand;
  devices: HasDevice[];
  /** Over all pages: how many are theirs, and on how many others they've signed in. */
  total: number;
  totalOthers: number;
  /** Where they signed in last of all. */
  last?: HasDevice;
  /** Another account has had the name that was asked for as well. */
  othersHadIt?: boolean;
};

/** An account, or a name that somebody has said by hand. */
export type Found = { name: string; fullName?: string };

/** What somebody says by hand. What's left out stays as it is. "unknown" and "" leave it to the sign-ins again. */
export type Said = { ownership?: Ownership; person?: string };

interface Source {
  device(id: string, signal?: AbortSignal): Promise<Whose>;
  /** revision is for a single device. Fails with Aborted if somebody has said something else since. leftAlone counts those that are hidden or gone. */
  set(ids: string[], said: Said, revision?: string): Promise<{ changed: number; leftAlone?: number }>;
  /** Says that the computers' names that these devices gave mean nothing. */
  dismiss(ids: string[]): Promise<void>;
  people(search: string, signal?: AbortSignal): Promise<Found[]>;
  person(name: string, page?: number, signal?: AbortSignal): Promise<Person>;
  settings(signal?: AbortSignal): Promise<WhoseSettings>;
  markPolicy(serverId: string, policy: string, personal: boolean): Promise<void>;
  /** What that would change: how many devices, and the kinds with the most of them. */
  previewPolicy(serverId: string, policy: string, personal: boolean, signal?: AbortSignal): Promise<Preview>;
  /** Any account that has signed in, by a part of its name. */
  accounts(search: string, signal?: AbortSignal): Promise<Account[]>;
  answerComputers(onlyCompany?: boolean): Promise<void>;
  markAccount(id: string, person?: boolean): Promise<void>;
}

const uses = { [Use.UNSPECIFIED]: "", [Use.MAIN]: "main", [Use.SHARED]: "shared", [Use.TOO_EARLY]: "early", [Use.ADAPTER]: "adapter" } as const;
const ownerships = { [WireOwnership.UNSPECIFIED]: "unknown", [WireOwnership.COMPANY]: "company", [WireOwnership.PERSONAL]: "personal" } as const;
export const wireOwnership: Record<Ownership, WireOwnership> = { unknown: WireOwnership.UNSPECIFIED, company: WireOwnership.COMPANY, personal: WireOwnership.PERSONAL };

const date = (t?: Timestamp) => t && timestampDate(t);
const byHand = (h?: WireByHand): ByHand | undefined => h && { by: h.by, at: timestampDate(h.at!) };
const account = (a: SignInAccount): Account => ({ id: a.accountId, name: a.account, fullName: a.fullName || undefined, devices: a.devices, some: a.some.map(named), person: a.person, decided: byHand(a.decided) });
const named = (n: { id: string; name: string }): Named => ({ id: n.id, name: n.name });

export const [useWhose, WhoseSource] = defineSource<Source>((transport) => {
  if (import.meta.env.VITE_SAMPLE === "true") return sampled(sample());
  const client = createClient(WhoseService, transport);
  return {
    async device(deviceId, signal) {
      const w = await client.getDeviceWhose({ deviceId }, { signal });
      return {
        revision: w.revision || undefined, ownership: ownerships[w.ownership] ?? "unknown", ownershipByHand: byHand(w.ownershipByHand), person: w.person, personFullName: w.personFullName || undefined, personByHand: byHand(w.personByHand),
        use: uses[w.use] ?? "", personDays: w.personDays, days: w.days, lastDay: date(w.lastDay), computer: w.computer, computerDay: date(w.computerDay),
        computers: w.computers, maybeSetUpAgain: w.maybeSetUpAgain, leftOut: w.leftOut, computersUnanswered: w.computersUnanswered, workingOut: w.workingOut, countsFrom: date(w.countsFrom), notStored: date(w.notStored), gapUntil: date(w.gapUntil), namesake: w.namesake && named(w.namesake),
      };
    },
    async set(deviceIds, { ownership, person }, revision) {
      const { changed, leftAlone } = await client.setWhose({ deviceIds, person, ownership: ownership && wireOwnership[ownership], revision });
      return { changed, leftAlone: leftAlone?.total };
    },
    async people(search, signal) {
      const { accounts, fullNames } = await client.listPeople({ search }, { signal });
      return accounts.map((name, i) => ({ name, fullName: fullNames[i] || undefined }));
    },
    async person(name, page = 1, signal) {
      const p = await client.getPerson({ name, page }, { signal });
      const has = (d: GetPersonResponse_Has): HasDevice => ({
        device: named(d.device!), type: d.type, site: d.site && named(d.site), hidden: d.hidden, ownership: ownerships[d.ownership] ?? "unknown", theirs: d.theirs,
        since: date(d.since), atLeast: d.atLeast, byHand: byHand(d.byHand), first: date(d.first), last: date(d.last), days: d.days,
      });
      return {
        name: p.name, fullName: p.fullName || undefined, department: p.department || undefined, goneAt: date(p.goneAt), accountId: p.accountId, counts: p.counts, decided: byHand(p.decided), total: p.total, totalOthers: p.totalOthers,
        devices: p.devices.map(has), last: p.last && has(p.last), othersHadIt: p.othersHadIt,
      };
    },
    async settings(signal) {
      const s = await client.getWhoseSettings({}, { signal });
      return {
        policies: s.policies.map((p) => ({ serverId: p.serverId, server: p.serverName, name: p.policy, personal: p.personal, marked: byHand(p.marked), devices: p.devices, people: p.people, lastDay: date(p.lastDay) })),
        onlyCompanyComputers: s.onlyCompanyComputers, answered: byHand(s.computersAnswered), computers: s.computers,
        accounts: s.accounts.map(account),
        introduced: s.introduced.map((i) => ({ device: named(i.device!), computer: i.computer, last: timestampDate(i.last!) })), introducedTotal: s.introducedTotal,
      };
    },
    async dismiss(deviceIds) { await client.dismissNames({ deviceIds }); },
    async previewPolicy(serverId, policy, personal, signal) {
      const { devices, kinds } = await client.previewPolicy({ serverId, policy, personal }, { signal });
      return { devices, kinds: kinds.map((k) => ({ type: k.type, devices: k.devices })) };
    },
    async accounts(search, signal) { return (await client.findAccounts({ search }, { signal })).accounts.map(account); },
    async markPolicy(serverId, policy, personal) { await client.markPolicy({ serverId, policy, personal }); },
    async answerComputers(onlyCompany) { await client.answerComputers({ onlyCompany }); },
    async markAccount(accountId, person) { await client.markAccount({ accountId, person }); },
  };
});

/** People by a part of their name: 20 at most, in the order of the alphabet. */
export const peopleQuery = (api: Source, search: string) => queryOptions({ queryKey: ["network-signins", "people", search], queryFn: ({ signal }) => api.people(search, signal) });

function sample(): Source {
  const ago = (days: number) => new Date(Date.now() - days * 86_400_000);
  const me = () => ({ by: "sam", at: new Date() });
  const none: Whose = { ownership: "unknown", person: "", use: "", personDays: 0, days: 0, computer: "", computers: 0, computersUnanswered: false, leftOut: [] };
  const signIns = sampleIsNew() ? {} : sampleSignIns();
  const said = new Map<string, { ownership?: Ownership; person?: string; by: ByHand }>();
  if (!sampleIsNew()) said.set("dev_17", { ...sampleSaid.dev_17, by: { by: "alma", at: ago(9) } });
  const names: Record<string, string> = { dev_02: "tank", dev_03: "prn-front-desk", dev_41: "ws-birch" };
  const accounts: Account[] = sampleIsNew()
    ? []
    : [
        { id: "S-1", name: "EXAMPLE\\copier", devices: 14, some: [{ id: "dev_04", name: "prn-accounts" }, { id: "dev_05", name: "prn-labels" }] },
        { id: "S-2", name: "EXAMPLE\\help-desk", devices: 2, some: [{ id: "dev_16", name: "ws-cedar" }, { id: "dev_1f", name: "ws-willow" }], person: false, decided: { by: "sam", at: ago(30) } },
        ...["alma", "jo", "lee", "robin", "sam", "kim"].map((name, i) => ({ id: `S-${i + 3}`, name: `EXAMPLE\\${name}`, fullName: samplePeople[name]?.fullName, devices: i % 3 + 1, some: [] })),
      ];
  let settings: WhoseSettings = sampleIsNew()
    ? { policies: [], computers: 0, accounts: [], introduced: [], introducedTotal: 0 }
    : {
        policies: [
          { serverId: "example", server: "East", name: "Own devices", personal: true, marked: { by: "sam", at: ago(12) }, devices: 214, people: 187, lastDay: ago(0) },
          { serverId: "example", server: "East", name: "Staff", personal: false, devices: 96, people: 71, lastDay: ago(0) },
        ],
        onlyCompanyComputers: true,
        answered: { by: "sam", at: ago(12) },
        computers: 58,
        accounts: [],
        introduced: Object.entries(names).map(([id, name]) => {
          const hint = signIns[id]!.entries.find((e) => e.kind === "hint")!;
          return { device: { id, name }, computer: hint.account, last: hint.last };
        }),
        introducedTotal: 3,
      };
  const decide = (ids: string[]) => {
    const introduced = settings.introduced.filter((i) => !ids.includes(i.device.id));
    settings = { ...settings, introduced, introducedTotal: introduced.length };
  };
  return {
    async device(id) {
      const { ownership, person, by } = said.get(id) ?? {};
      const is = { ...none, ...signIns[id]?.whose };
      if (is.computer && settings.onlyCompanyComputers !== true) Object.assign(is, { ownership: "unknown", computersUnanswered: settings.onlyCompanyComputers === undefined });
      return { ...is, ...(ownership && ownership !== "unknown" && { ownership, ownershipByHand: by }), ...(person && { person, personFullName: undefined, personByHand: by }) };
    },
    async set(ids, what) {
      for (const id of ids) said.set(id, { ...said.get(id), ...what, by: me() });
      decide(ids);
      return { changed: ids.length };
    },
    async dismiss(ids) { decide(ids); },
    async people(search) {
      const all = ["alma", "help-desk", "jo", "kim", "lee", "robin", "sam"].map((n) => ({ name: `EXAMPLE\\${n}`, fullName: samplePeople[n]?.fullName }));
      return all.filter((p) => [p.name, p.fullName ?? ""].some((n) => n.toLowerCase().includes(search.toLowerCase())));
    },
    async person(name) {
      const same = (other: string) => other.toLowerCase() === name.toLowerCase();
      const has = await Promise.all(
        Object.entries(sampleDevices).map(async ([id, d]): Promise<HasDevice[]> => {
          const is = await this.device(id);
          const signedIn = signIns[id]?.entries.find((e) => e.kind === "person" && same(e.account));
          const theirs = same(is.person);
          if (!theirs && !signedIn) return [];
          return [{ device: { id, name: d.name }, type: d.type, site: { id: "office", name: d.site }, hidden: false, ownership: is.ownership, theirs, since: ago(80), atLeast: id === "dev_02", byHand: is.personByHand, first: signedIn && ago(85), last: signedIn?.last, days: signedIn?.days ?? 0 }];
        }),
      );
      const account = accounts.find((a) => same(a.name));
      const devices = has.flat().toSorted((a, b) => Number(b.theirs) - Number(a.theirs) || (b.last?.getTime() ?? 0) - (a.last?.getTime() ?? 0));
      if (!account && devices.length === 0) throw new ConnectError("nobody called that has signed in, or has a device", Code.NotFound);
      return { name: account?.name ?? name, ...samplePeople[(account?.name ?? "").replace("EXAMPLE\\", "")], accountId: account?.id ?? "", counts: account?.person, decided: account?.decided, devices, total: devices.filter((d) => d.theirs).length, totalOthers: devices.filter((d) => !d.theirs).length, last: devices.filter((d) => d.last).toSorted((a, b) => b.last!.getTime() - a.last!.getTime())[0], othersHadIt: same("EXAMPLE\\robin") };
    },
    async settings() { return { ...settings, accounts: accounts.filter((a) => a.devices > 10 || a.person !== undefined) }; },
    async previewPolicy(_, name) { return name === "Staff" ? { devices: 41, kinds: [{ type: "phone", devices: 28 }, { type: "general purpose", devices: 11 }, { type: "", devices: 2 }] } : { devices: 173, kinds: [{ type: "phone", devices: 149 }, { type: "PDA", devices: 24 }] }; },
    async accounts(search) { return accounts.filter((a) => [a.name, a.fullName ?? ""].some((n) => n.toLowerCase().includes(search.trim().toLowerCase()))); },
    async markPolicy(serverId, name, personal) { settings = { ...settings, policies: settings.policies.map((p) => (p.serverId === serverId && p.name === name ? { ...p, personal, marked: me() } : p)) }; },
    async answerComputers(onlyCompanyComputers) { settings = { ...settings, onlyCompanyComputers, answered: onlyCompanyComputers === undefined ? undefined : me() }; },
    async markAccount(id, person) {
      const i = accounts.findIndex((a) => a.id === id);
      accounts[i] = { ...accounts[i]!, person, decided: person === undefined ? undefined : me() };
    },
  };
}
