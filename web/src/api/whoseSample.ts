import type { SignIn } from "./networkSignIns";
import type { Whose } from "./whose";

const minute = 60_000;
const day = 86_400_000;

/** What the made-up sign-ins say about some of the sample's devices, and those sign-ins: the two have to fit each other. */
export function sampleSignIns(): Record<string, { whose: Partial<Whose>; entries: SignIn[] }> {
  const ago = (ms: number) => new Date(Date.now() - ms);
  const person = (name: string, days: number, last = 40 * minute): SignIn => ({ kind: "person", account: `EXAMPLE\\${name}`, last: ago(last), days });
  const computer = (name: string, days: number, last = 40 * minute): SignIn => ({ kind: "computer", account: `EXAMPLE\\${name}$`, last: ago(last), days });
  const hint = (name: string): SignIn => ({ kind: "hint", account: name, last: ago(2 * minute), days: 1 });
  const proof = (name: string) => ({ ownership: "company" as const, computer: `EXAMPLE\\${name}$`, computerDay: ago(0) });
  const main = (name: string, personDays: number, days: number, last = 0) => ({ person: `EXAMPLE\\${name}`, use: "main" as const, personDays, days, lastDay: ago(last) });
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
  dev_1c: { name: "ws-oak", type: "general purpose", site: "Office" },
  dev_1e: { name: "ws-rowan", type: "general purpose", site: "Office" },
  dev_1f: { name: "ws-willow", type: "general purpose", site: "Lab" },
};

/** What somebody has said by hand from the beginning. */
export const sampleSaid = { dev_17: { ownership: "company" as const, person: "Laboratory of applied acoustics, second floor, room 2.114" } };

/** What the search knows of it. */
export function sampleWhose(id: string): { person?: string; ownership?: Whose["ownership"]; use?: string } {
  const is = sampleSignIns()[id]?.whose;
  if (!is || (!is.ownership && !is.use)) return {};
  const said = id === "dev_17" ? sampleSaid.dev_17 : undefined;
  return { person: said?.person ?? is.person, ownership: said?.ownership ?? is.ownership ?? "unknown", use: said ? "main" : is.use || undefined };
}
