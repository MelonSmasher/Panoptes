import { expect, test } from "vitest";
import type { Move } from "../data/network";
import type { TimelineEntry } from "../data/types";
import { sumUp, type Roaming } from "./roaming";

const [hall, attic, barn, loft] = ["hall", "attic", "barn", "loft"].map((name) => ({ id: `${name}-dev`, name })) as [Point, Point, Point, Point];
type Point = { id: string; name: string };

const at = (day: number, hour: number) => new Date(2026, 2, day, hour);
const port = (name: string) => ({ device: { id: "sw", name: "sw-1" }, port: name });
const moved = (when: Date, fromPoint: Point, toPoint: Point, more: Partial<Move> = {}): TimelineEntry => ({ kind: "moved", at: when, move: { from: port(fromPoint.name), to: port(toPoint.name), roamed: true, fromPoint, toPoint, ...more } });
const other = (when: Date): TimelineEntry => ({ kind: "went_stale", at: when, unwatchedBy: [] });

/** Each entry in a few words. */
const words = (list: (TimelineEntry | Roaming)[]) =>
  list.map((e) => (e.kind === "roaming" ? `${e.moves.length}${e.more ? "+" : ""} between ${e.points.map((p) => p.name).join(" ")} at ${e.at.getHours()}` : `${e.kind} at ${e.at.getHours()}`));

test("moves between access points are one entry for each day, where the last of them was", () => {
  const entries = [moved(at(3, 20), hall, attic), other(at(3, 15)), moved(at(3, 9), attic, hall), moved(at(2, 9), hall, attic), other(at(1, 1))];
  expect(words(sumUp(entries, false))).toEqual(["2 between hall attic at 20", "went_stale at 15", "moved at 9", "went_stale at 1"]);
});

test("the one where it ended up comes last", () => {
  const entries = [moved(at(3, 20), hall, barn), moved(at(3, 15), attic, hall), moved(at(3, 9), hall, attic)];
  expect(words(sumUp(entries, false))).toEqual(["3 between attic hall barn at 20"]);
});

test("a day that isn't loaded to its end can have more of them", () => {
  const entries = [moved(at(3, 20), hall, attic), moved(at(3, 9), attic, hall), moved(at(2, 9), hall, attic), moved(at(2, 8), attic, hall)];
  expect(words(sumUp(entries, true))).toEqual(["2 between hall attic at 20", "2+ between hall attic at 9"]);
});

test("being plugged in elsewhere stays an entry of its own, and so does an access point that was", () => {
  const plugged = moved(at(3, 12), hall, attic, { roamed: false, fromPoint: undefined, toPoint: undefined });
  const along = moved(at(3, 11), hall, hall);
  const unnamed = moved(at(3, 10), hall, attic, { toPoint: undefined }); // nobody can tell any more which one it was
  const entries = [moved(at(3, 20), hall, attic), plugged, along, unnamed, moved(at(3, 9), attic, hall)];
  expect(words(sumUp(entries, false))).toEqual(["2 between hall attic at 20", "moved at 12", "moved at 11", "moved at 10"]);
});

test("an access point that it hasn't been on before isn't news of its own", () => {
  const first = (when: Date, to: Point): TimelineEntry => ({ kind: "new_on_port", at: when, move: { to: port(to.name), roamed: false, toPoint: to } });
  const entries = [moved(at(3, 20), hall, loft), first(at(3, 20), loft), first(at(3, 5), hall)];
  expect(words(sumUp(entries, false))).toEqual(["moved at 20", "new_on_port at 5"]);
});
