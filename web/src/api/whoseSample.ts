import type { Refusal, SignIn } from "./networkSignIns";
import type { Whose } from "./whose";

const minute = 60_000;
const day = 86_400_000;

/** What a made-up directory says about some of those who sign in. */
export const samplePeople: Record<string, { fullName: string; department?: string; goneAt?: Date }> = {
  alma: { fullName: "Alma Reyes", department: "Library" },
  jo: { fullName: "Jo Lindqvist", department: "Registrar's Office" },
  lee: { fullName: "Lee Novak", department: "Library" },
  robin: { fullName: "Robin Ahlberg", department: "Facilities" },
  // Somebody who has left, and whose computer nobody has seen since.
  kim: { fullName: "Kim Vale", department: "Library", goneAt: new Date(Date.now() - 12 * day) },
};

/** What the made-up sign-ins say about some of the sample's devices, and those sign-ins: the two have to fit each other. */
export function sampleSignIns(): Record<string, { whose: Partial<Whose>; entries: SignIn[] }> {
  const ago = (ms: number) => new Date(Date.now() - ms);
  const person = (name: string, days: number, last = 40 * minute): SignIn => ({ kind: "person", account: `EXAMPLE\\${name}`, fullName: samplePeople[name]?.fullName, last: ago(last), days });
  const computer = (name: string, days: number, last = 40 * minute): SignIn => ({ kind: "computer", account: `EXAMPLE\\${name}$`, last: ago(last), days });
  const hint = (name: string): SignIn => ({ kind: "hint", account: name, last: ago(2 * minute), days: 1 });
  const proof = (name: string) => ({ ownership: "company" as const, computer: `EXAMPLE\\${name}$`, computerDay: ago(0) });
  const main = (name: string, personDays: number, days: number, last = 0) => ({ person: `EXAMPLE\\${name}`, personFullName: samplePeople[name]?.fullName, use: "main" as const, personDays, days, lastDay: ago(last) });
  return {
    // tank: people sign in, and nothing says whose it is.
    dev_02: { whose: main("sam", 8, 9), entries: [person("sam", 8, minute), hint("PC-042"), person("lee", 2, 2 * day)] },
    // prn-front-desk
    dev_03: { whose: {}, entries: [hint("PC-043")] },
    // ws-alder, a laptop with its main user
    dev_14: { whose: { ...proof("WS-ALDER"), ...main("alma", 18, 20) }, entries: [person("alma", 41, 12 * minute), computer("WS-ALDER", 44), person("lee", 5, 6 * day)] },
    // ws-birch, a computer in a room
    dev_15: { whose: { ...proof("WS-BIRCH"), use: "shared", days: 20, lastDay: ago(0) }, entries: [person("sam", 22, 3 * minute), person("lee", 25, 95 * minute), person("robin", 19, day), computer("WS-BIRCH", 52)] },
    // ws-cedar: the help desk's account doesn't count here
    dev_16: { whose: { ...proof("WS-CEDAR"), ...main("robin", 15, 16), leftOut: ["EXAMPLE\\help-desk"] }, entries: [person("help-desk", 2, 25 * minute), person("robin", 15, 3 * 60 * minute), person("sam", 1, 9 * day), computer("WS-CEDAR", 17)] },
    // ws-elm: what somebody says by hand counts over this
    dev_17: { whose: { ...main("lee", 6, 7) }, entries: [person("lee", 6, 50 * minute), person("alma", 2, 4 * day)] },
    // ws-hazel has a new name since last week
    dev_18: { whose: { ownership: "company", use: "adapter", computers: 2, maybeSetUpAgain: true }, entries: [computer("WS-HAZEL-2", 5), person("jo", 31, 70 * minute), computer("WS-HAZEL", 26, 8 * day)] },
    // ws-larch, which is really a dock
    dev_1a: { whose: { ownership: "company", use: "adapter", computers: 2 }, entries: [computer("LT-7", 21), person("jo", 20, 30 * minute), computer("LT-9", 18, day), person("sam", 17, day)] },
    // ws-maple
    dev_1b: { whose: { ...main("kim", 9, 10, 16 * day) }, entries: [person("kim", 10, 16 * day)] },
    // ws-oak is new
    dev_1c: { whose: { ...proof("WS-OAK"), use: "early", days: 3, lastDay: ago(0) }, entries: [person("jo", 3, 35 * minute), computer("WS-OAK", 3)] },
    // ws-rowan is somebody's own
    dev_1e: { whose: { ownership: "personal", ...main("sam", 20, 20, 3 * day) }, entries: [person("sam", 33, 3 * day)] },
    // ws-willow was in a drawer for the summer
    dev_1f: { whose: { ...proof("WS-WILLOW"), ...main("robin", 0, 1) }, entries: [person("help-desk", 1, 60 * minute), computer("WS-WILLOW", 1)] },
    // The Wi-Fi of ws-birch
    dev_41: { whose: { namesake: { id: "dev_15", name: "ws-birch" } }, entries: [hint("WS-BIRCH")] },
  };
}

/** Those devices, as the rest of the sample has them. */
export const sampleDevices: Record<string, { name: string; type: string; site: string }> = {
  dev_02: { name: "tank", type: "storage-misc", site: "Office" },
  dev_14: { name: "ws-alder", type: "general purpose", site: "Office" },
  dev_15: { name: "ws-birch", type: "general purpose", site: "Office" },
  dev_16: { name: "ws-cedar", type: "general purpose", site: "Office" },
  dev_17: { name: "ws-elm", type: "general purpose", site: "Lab" },
  dev_18: { name: "ws-hazel", type: "general purpose", site: "Office" },
  dev_1a: { name: "ws-larch", type: "general purpose", site: "Office" },
  dev_1b: { name: "ws-maple", type: "general purpose", site: "Lab" },
  dev_1c: { name: "ws-oak", type: "general purpose", site: "Office" },
  dev_1e: { name: "ws-rowan", type: "general purpose", site: "Office" },
  dev_1f: { name: "ws-willow", type: "general purpose", site: "Lab" },
};

/** What somebody has said by hand from the beginning. */
export const sampleSaid = { dev_17: { ownership: "company" as const, person: "Laboratory of applied acoustics, second floor, room 2.114" } };

/** What the search knows of it. */
export function sampleWhose(id: string): { person?: string; personFullName?: string; personDepartment?: string; ownership?: Whose["ownership"]; use?: string } {
  const is = sampleSignIns()[id]?.whose;
  if (!is || (!is.ownership && !is.use)) return {};
  const said = id === "dev_17" ? sampleSaid.dev_17 : undefined;
  return { person: said?.person ?? is.person, personFullName: said ? undefined : is.personFullName, personDepartment: said ? undefined : Object.values(samplePeople).find((p) => p.fullName === is.personFullName)?.department, ownership: said?.ownership ?? is.ownership ?? "unknown", use: said ? "main" : is.use || undefined };
}

/** Who wasn't let into the network in the sample: what a help desk hears about, and somebody who tries names. */
export function sampleRefusals(): Refusal[] {
  const minute = 60_000;
  const ago = (minutes: number) => new Date(Date.now() - minutes * minute);
  const on = (id: string) => ({ device: { id, name: sampleDevices[id]!.name } });
  // As the rest of the sample has them.
  const by = (name: string) => ({ account: `EXAMPLE\\${name}`, fullName: samplePeople[name]?.fullName, accountId: `S-${["alma", "jo", "lee", "robin", "sam"].indexOf(name) + 3}` });
  const one = (id: string, last: number, about: Partial<Refusal>): Refusal => ({
    id, kind: "person", account: "", accountId: "", mac: "02:00:5e:00:53:01", vendor: "", reason: "wrong password", code: 0, port: "Wi-Fi", at: "ap-lobby", wifi: "Staff", portNumber: 0, policy: "", first: ago(last + 4), last: ago(last), times: 1, ...about,
  });
  return [
    one("1", 3, { ...by("sam"), ...on("dev_1e"), mac: "02:00:5e:00:53:1e", reason: "password expired", times: 14, first: ago(96) }),
    one("2", 9, { kind: "unknown", mac: "02:00:5e:00:53:c4", times: 212, first: ago(58), wifi: "Staff", at: "ap-parking" }),
    one("3", 17, { ...by("robin"), mac: "00:00:5e:00:53:7a", vendor: "Example Phones", reason: "not allowed", wifi: "Staff", at: "ap-library", policy: "Staff on Wi-Fi", times: 3 }),
    one("4", 41, { kind: "computer", account: "WS-BIRCH", ...on("dev_15"), mac: "02:00:5e:00:53:41", reason: "no policy fits", times: 25, first: ago(600) }),
    one("5", 64, { ...by("lee"), ...on("dev_17"), mac: "02:00:5e:00:53:17", times: 2 }),
    one("6", 130, { ...by("jo"), ...on("dev_1c"), mac: "02:00:5e:00:53:1c", reason: "account locked", at: "sw-attic", port: "Ethernet", wifi: "", portNumber: 12, times: 6 }),
    one("7", 60 * 25, { ...by("sam"), ...on("dev_1e"), mac: "02:00:5e:00:53:1e", reason: "password expired", port: "", at: "", wifi: "", times: 31, first: ago(60 * 33) }),
    one("8", 60 * 26, { ...by("sam"), ...on("dev_1e"), mac: "02:00:5e:00:53:1e", reason: "password expired", at: "ap-library", times: 8, first: ago(60 * 34) }),
    one("9", 60 * 27, { ...by("robin"), ...on("dev_16"), mac: "02:00:5e:00:53:16", reason: "certificate not accepted", at: "192.0.2.41" }),
    one("10", 60 * 50, { kind: "unknown", mac: "00:00:5e:00:53:31", vendor: "Example Phones", reason: "no such account", at: "ap-library", wifi: "Staff" }),
    one("11", 60 * 51, { ...by("alma"), ...on("dev_14"), mac: "02:00:5e:00:53:14", reason: "other", code: 23, times: 2 }),
  ];
}
