import { expect, test } from "vitest";
import { understood, filterOf, type Chosen } from "./choices";
import { allVlans, differWords, onlyItsWord, paceWords, sinceExactly, sinceWords, vlansApart, vlanWords } from "./words";

const now = Date.parse("2026-12-20T12:00:00Z");
const ago = (days: number) => new Date(now - days * 86_400_000);
const sw = (name: string) => ({ of: { id: name, name } });

test("how long a port has been like that, and that it can be longer if nobody saw it change", () => {
  expect(sinceWords({ after: ago(20.01), by: ago(20) }, now)).toBe("for 20 days");
  expect(sinceWords({ by: ago(20) }, now)).toBe("for at least 20 days");
  // Nobody was looking for a month.
  expect(sinceWords({ after: ago(50), by: ago(20) }, now)).toBe("for at least 20 days");
  expect(sinceExactly({ by: ago(20) })).toMatch(/^Since .+, or longer$/);
  // A switch is only read now and then. If it says when that was, the two are seconds apart.
  expect(sinceExactly({ after: ago(20.01), by: ago(20) })).toMatch(/^Between .+ and .+$/);
  expect(sinceExactly({ after: new Date(ago(20).getTime() - 1000), by: ago(20) })).toMatch(/^Since [^,]+$/);
});

test("free on the switch's word alone, for as long as somebody asks about", () => {
  const since = { after: ago(200.01), by: ago(200) };
  const port = (watched: number, more = {}) => ({ state: "down" as const, since, watchedSince: ago(watched), ...more });
  expect(onlyItsWord(port(30), 0, now)).toBe(" for 6 months, says the switch");
  // Somebody has watched it for all of the 90 days, and only what's before that is its word.
  expect(onlyItsWord(port(100), 90, now)).toBeUndefined();
  expect(onlyItsWord(port(80), 90, now)).toBe(" for 6 months, says the switch");
  expect(onlyItsWord(port(100), 0, now)).toBe(" for 6 months, says the switch");
  expect(onlyItsWord(port(300), 0, now)).toBeUndefined();
  // Seen since the first reading.
  expect(onlyItsWord(port(200, { since: { by: ago(200) } }), 0, now)).toBeUndefined();
  for (const more of [{ state: "up" as const }, { asOf: ago(3) }, { since: undefined }]) expect(onlyItsWord(port(30, more), 0, now)).toBeUndefined();
});

test("how a port runs", () => {
  expect(paceWords({ bitsPerSecond: 1e9, duplex: "full" })).toBe("1 Gbit/s full");
  expect(paceWords({ bitsPerSecond: 0, duplex: "half" })).toBe("half");
  expect(paceWords({ bitsPerSecond: 0, duplex: "" })).toBe("");
  expect(vlanWords({ untagged: [10], tagged: [1, 2, 3, 4, 5, 6] })).toEqual({ untagged: "10", tagged: "tagged 1, 2, 3, 4 +2" });
  expect(vlanWords({ untagged: [], tagged: [] })).toEqual({ untagged: "", tagged: "" });
  expect(allVlans({ untagged: [10], tagged: [20, 30] })).toBe("Untagged: 10. Tagged: 20 and 30");
});

test("what's different at the two ends of a cable", () => {
  expect(differWords(["vlan"])).toBe("VLANs differ");
  expect(differWords(["vlan", "speed", "duplex"])).toBe("VLANs, speeds, and duplex modes differ");
  const a = { ...sw("a"), untagged: [10], tagged: [20, 30, 40] };
  expect(vlansApart(a, { ...sw("b"), untagged: [10], tagged: [20] })).toBe("30 and 40 only on a");
  expect(vlansApart({ ...sw("b"), untagged: [10], tagged: [20, 50] }, a)).toBe("50 only on b, 30 and 40 only on a");
  // The same ones, but not the same without a tag. That's what mixes up two networks.
  expect(vlansApart(a, { ...sw("b"), untagged: [20], tagged: [10, 30, 40] })).toBe("10 untagged on a, 20 on b");
  expect(vlansApart(a, { ...sw("b"), untagged: [], tagged: [10, 20, 30, 40] })).toBe("10 untagged on a, none on b");
  expect(vlansApart({ ...sw("a"), untagged: [], tagged: [1, 2, 3, 4, 5, 6, 7, 8] }, { ...sw("b"), untagged: [], tagged: [] })).toBe("1, 2, 3, 4, 5, 6 and 2 more only on a");
});

test("what makes no sense in the address counts as not chosen", () => {
  const nothing: Chosen = { site: "", switch: "", text: "", vlan: "", neighbor: "", state: "", free: "", differ: "", errors: "" };
  expect(understood({ ...nothing, vlan: "abc", state: "sideways", free: "17", differ: "color", errors: "many" })).toEqual(nothing);
  expect(understood({ ...nothing, vlan: "4095" }).vlan).toBe("");
  expect(understood({ ...nothing, vlan: "4094", text: " rack " })).toMatchObject({ vlan: "4094", text: "rack" });
  expect(filterOf(nothing)).toEqual({});
  expect(filterOf({ ...nothing, differ: "any", free: "90", state: "up" })).toEqual({ mismatches: ["vlan", "speed", "duplex"], freeDays: 90, state: "up" });
  expect(filterOf({ ...nothing, differ: "speed" })).toEqual({ mismatches: ["speed"] });
  expect(filterOf({ ...nothing, errors: "yes" })).toEqual({ withErrors: true });
});
