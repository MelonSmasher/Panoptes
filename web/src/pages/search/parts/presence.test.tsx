import { expect, test } from "vitest";
import type { Status } from "../data/types";
import type { WhyNot } from "../data/watching";
import { absence, isHere, nobodyLooks } from "./presence";

const now = new Date(2026, 11, 22, 15, 42).getTime();
const hour = 3_600_000;
const seen = (status: Status, hours: number) => ({ status, lastSeen: new Date(now - hours * hour) });

test("a device is only here if somebody has just seen it", () => {
  expect(isHere(seen("active", 0.1), now)).toBe(true);
  expect(isHere(seen("provisional", 1.9), now)).toBe(true);
  // It still counts as here, because nobody could look since: its eye is offline.
  expect(isHere(seen("active", 3), now)).toBe(false);
  // It was seen a moment ago, and then it was looked for.
  expect(isHere(seen("stale", 0.1), now)).toBe(false);
});

test("nor is it here if nobody is looking any more, and that says why", () => {
  const watcher = (name: string, offline: boolean) => ({ who: { id: name, name }, offline });
  const missed = { since: new Date(now - 26 * hour), watchers: [watcher("eye-lab", true)] };
  expect(isHere({ ...seen("active", 0.1), notWatched: missed }, now)).toBe(false);
  expect(nobodyLooks(missed, new Date(now))).toMatch(/^Nobody has looked since yesterday at 1:42\sPM, because eye-lab is offline$/);
  expect(nobodyLooks({ ...missed, watchers: [watcher("a", true), watcher("b", true), watcher("core-1", false)] }, new Date(now))).toContain("because a and b are offline and core-1 can't look there");
  expect(nobodyLooks({ watchers: [watcher("a", false)] }, new Date(now))).toBe("Nobody has ever looked there, because a can't look there");
  const stuck = (name: string, why: WhyNot, address?: string) => ({ ...watcher(name, false), why, address });
  const router = "192.0.2.1";
  expect(nobodyLooks({ watchers: [stuck("a", "router", router), stuck("b", "router", router)] })).toBe("Nobody has ever looked there, because the router 192.0.2.1 doesn't answer a and b");
  expect(nobodyLooks({ watchers: [stuck("a", "guard"), stuck("b", "guard")] })).toContain("because the firewall guard on the host of a isn't in place and the firewall guard on the host of b isn't in place");
});

test("nor is it here if only a router still has its address, and then it was seen when somebody else saw it", () => {
  const remembered = new Date(now - 4 * hour);
  expect(isHere({ ...seen("active", 0.1), remembered }, now)).toBe(false);
  expect(absence({ ...seen("active", 0.1), remembered }, now)).toMatch(/^Last seen at 11:42\sAM$/);
  expect(absence({ ...seen("stale", 5), remembered }, now)).toBe("Not seen for 5 hours");
});

test("nobody says that one is gone because it wasn't seen for a while", () => {
  expect(absence(seen("active", 0.1), now)).toBeUndefined();
  expect(absence(seen("active", 3), now)).toMatch(/^Last seen at 12:42\sPM$/);
  expect(absence(seen("active", 26), now)).toMatch(/^Last seen yesterday at 1:42\sPM$/);
  expect(absence(seen("active", 9 * 24), now)).toBe("Last seen on December 13");
  expect(absence(seen("stale", 0.1), now)).toBe("Not seen for 6 minutes");
  expect(absence(seen("stale", 9 * 24), now)).toBe("Not seen for 9 days");
  expect(absence(seen("retired", 100 * 24), now)).toBe("Hidden, not seen for 3 months");
});
