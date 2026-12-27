import { expect, test } from "vitest";
import type { TimelineEntry } from "../data/types";
import { takeTurns } from "./turns";

const at = (minute: number) => new Date(2026, 2, 3, 12, minute);
const port = (minute: number, kind: "service_started" | "service_ended", more: { port?: number; label?: string; silent?: boolean } = {}): TimelineEntry => ({ kind, at: at(minute), protocol: "http", port: 8080, transport: "tcp", ...more });
const address = (minute: number, kind: "address_gained" | "address_lost", ip = "192.0.2.10"): TimelineEntry => ({ kind, at: at(minute), ip, space: { id: "main", name: "main" } });
const [opened, closed, got, gone] = ["service_started", "service_ended", "address_gained", "address_lost"] as const;

/** Each entry in a few words. */
const words = (entries: TimelineEntry[], more = false) =>
  takeTurns(entries, more).map((e) => (e.kind === "turns" ? `${e.entries.length}${e.more ? "+" : ""} from ${e.since.getMinutes()} to ${e.at.getMinutes()}` : `${e.kind} at ${e.at.getMinutes()}`));

test("a port that opens and closes is one entry, where the last of them was", () => {
  // Whether it says that it's closed or only goes silent, and what's on it, makes no difference.
  const all = [port(9, opened, { label: "nginx" }), port(8, closed, { silent: true }), port(7, opened), port(6, closed), port(5, opened)];
  expect(words([address(10, got), ...all, address(4, got)])).toEqual(["address_gained at 10", "5 from 5 to 9", "address_gained at 4"]);
});

test("so is an address that comes and goes", () => {
  expect(words([address(9, gone), address(8, got), address(7, gone), address(6, got)])).toEqual(["4 from 6 to 9"]);
});

test("three of them are still three", () => {
  expect(words([port(9, opened), port(8, closed), port(7, opened)])).toEqual(["service_started at 9", "service_ended at 8", "service_started at 7"]);
});

test("another port, another address or the same event twice ends it", () => {
  expect(words([port(9, opened), port(8, closed), port(7, opened, { port: 80 }), port(6, closed)])).toHaveLength(4);
  expect(words([address(9, got), address(8, gone), address(7, got, "192.0.2.11"), address(6, gone)])).toHaveLength(4);
  expect(words([port(9, opened), port(8, closed), port(7, closed), port(6, opened)])).toHaveLength(4);
});

test("there can be more of them if the oldest one that's loaded is one", () => {
  const all = [port(9, opened), port(8, closed), port(7, opened), port(6, closed)];
  expect(words(all, true)).toEqual(["4+ from 6 to 9"]);
  expect(words([...all, address(5, got)], true)).toEqual(["4 from 6 to 9", "address_gained at 5"]);
});
