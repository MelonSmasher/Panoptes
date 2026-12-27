import { timestampFromDate, timestampDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { AddressService, type ListAddressHoldersRequest, AddressStretch_Doubt as Doubt, AddressStretch_Holder as By, AddressStretch_State as State, ListRangeAddressesResponse_Lack as ApiLack, type ListRangeAddressesRequest } from "../../../gen/panoptes/api/v1/address_pb";
import { addressServer } from "./addressServer";

const [from, last, to] = [1, 2, 3].map((day) => new Date(Date.UTC(2026, 10, day)));

test("reads who had an address, with what isn't known left out", async () => {
  const asked: ListAddressHoldersRequest[] = [];
  const api = addressServer(createRouterTransport(({ service }) => service(AddressService, {
    listAddressHolders(request) {
      asked.push(request);
      const more = { from: timestampFromDate(from!), lastSeenAt: timestampFromDate(last!) };
      return {
        holders: [
          { ...more, device: { id: "a", name: "den" }, addressSpace: { id: "lan", name: "LAN" }, mac: "00:00:5e:00:53:01", contested: true, certain: true, rememberedSince: timestampFromDate(last!) },
          { ...more, device: { id: "b" }, addressSpace: { id: "lan", name: "LAN" }, to: timestampFromDate(to!), endedBecause: "absent", retired: true },
          { ...more, device: { id: "c" }, to: timestampFromDate(to!), endedBecause: "toString" },
        ],
        nextCursor: request.cursor ? "" : "100",
        others: [{ ...more, device: { id: "x" }, endedBecause: "contested", seenBefore: timestampFromDate(from!), seenAfter: timestampFromDate(last!) }],
        unwatched: [{ addressSpace: { id: "lan", name: "LAN" }, to: timestampFromDate(to!), eyes: [{ id: "e", name: "eye" }] }],
        watchingForgotten: true,
      };
    },
  })));
  const { holders, next, others, unwatched, forgotten } = await api.holders("192.0.2.7", { at: last });
  const lan = { id: "lan", name: "LAN" };
  expect(holders).toEqual([
    { device: { id: "a", name: "den" }, retired: false, space: lan, mac: "00:00:5e:00:53:01", from, lastSeen: last, to: undefined, ended: undefined, contested: true, certain: true, remembered: last },
    { device: { id: "b", name: "" }, retired: true, space: lan, mac: undefined, from, lastSeen: last, to, ended: "absent", contested: false, certain: false },
    { device: { id: "c", name: "" }, retired: false, space: { id: "", name: "" }, mac: undefined, from, lastSeen: last, to, ended: undefined, contested: false, certain: false },
  ]);
  expect(next).toBe("100");
  expect(others).toEqual([expect.objectContaining({ device: { id: "x", name: "" }, ended: "contested", seenBefore: from, seenAfter: last })]);
  expect([unwatched, forgotten]).toEqual([[{ space: lan, from: undefined, to, eyes: [{ id: "e", name: "eye" }] }], true]);
  expect((await api.holders("192.0.2.7", { cursor: "100" })).next).toBeUndefined();
  expect(asked.map((r) => [r.ip, r.at && timestampDate(r.at), r.cursor])).toEqual([["192.0.2.7", last, ""], ["192.0.2.7", undefined, "100"]]);
});

test("what's known of every address of a range, and nothing to rely on from a newer server", async () => {
  const seen = new Date("2026-12-23T12:00:00Z");
  const asked: ListRangeAddressesRequest[] = [];
  const api = addressServer(createRouterTransport(({ service }) => service(AddressService, {
    listRangeAddresses(request) {
      asked.push(request);
      return {
        cidr: "192.0.2.0/29", site: { id: "s", name: "Office" }, addressSpace: { id: "lan", name: "LAN" }, windowDays: 30, block: "192.0.2.0/29", blocks: [{ cidr: "192.0.2.0/29", inUse: 1, had: 2, unsure: 3, silent: 2, reserved: 4, dhcp: 5 }],
        dhcpPart: { spans: [{ first: "192.0.2.5", last: "192.0.2.6" }], by: { id: "u", name: "kim" }, at: timestampFromDate(seen) }, dhcpHeard: { first: "192.0.2.5", last: "192.0.2.5" },
        dhcpListed: { spans: [{ first: "192.0.2.4", last: "192.0.2.6" }], servers: [{ id: "one", name: "DHCP 1" }], others: ["192.0.2.9"] },
        lacks: [ApiLack.TOO_FEW_DAYS, 99 as ApiLack, ApiLack.DHCP_OTHER], daysLeft: 12,
        allReachable: { by: { id: "u", name: "kim" }, at: timestampFromDate(seen) }, reliedOnReach: true, routed: true,
        stretches: [
          { first: "192.0.2.5", last: "192.0.2.5", state: State.RESERVED, reservation: { reservationId: "k", first: "192.0.2.5", last: "192.0.2.6", purpose: "Rack 4", by: { id: "u", name: "kim" }, at: timestampFromDate(seen) } },
          { first: "192.0.2.0", last: "192.0.2.0", state: State.SILENT, since: "2026-11-03", daysLooked: 20, longestGap: 3, noHost: true },
          { first: "192.0.2.1", last: "192.0.2.1", state: State.SILENT, since: "2026-11-03", daysLooked: 30, longestGap: 0, looksFree: true, freeSince: "2026-11-10" },
          { first: "192.0.2.2", last: "192.0.2.2", state: State.IN_USE, holder: By.DEVICE, who: { id: "nas", name: "nas" }, mac: "00:00:5e:00:53:01", lastSeenAt: timestampFromDate(seen) },
          { first: "192.0.2.3", last: "192.0.2.3", state: State.UNSURE, doubt: Doubt.ASKED_FOR, on: "2026-12-22", who: { id: "nb", name: "nb" } },
          { first: "192.0.2.4", last: "192.0.2.4", state: 99 as State, doubt: 99 as Doubt, holder: 99 as By },
        ],
      };
    },
  })));
  const plain = { who: { id: "", name: "" }, daysLooked: 0, longestGap: 0 };
  expect(await api.rangeAddresses("r1", "192.0.2.0/29")).toEqual({
    cidr: "192.0.2.0/29", site: { id: "s", name: "Office" }, space: { id: "lan", name: "LAN" }, windowDays: 30, block: "192.0.2.0/29", blocks: [{ cidr: "192.0.2.0/29", in_use: 1, had: 2, unsure: 3, silent: 2, reserved: 4, dhcp: 5 }],
    dhcpPart: { spans: [{ first: "192.0.2.5", last: "192.0.2.6" }], by: { id: "u", name: "kim" }, at: seen }, dhcpHeard: { first: "192.0.2.5", last: "192.0.2.5" },
    dhcpListed: { spans: [{ first: "192.0.2.4", last: "192.0.2.6" }], servers: ["DHCP 1"], others: ["192.0.2.9"] },
    lacks: ["too_few_days", "dhcp_other"], daysLeft: 12,
    allReachable: { by: { id: "u", name: "kim" }, at: seen }, reliedOnReach: true, routed: true,
    stretches: [
      { ...plain, first: "192.0.2.5", last: "192.0.2.5", state: "reserved", reservation: { id: "k", first: "192.0.2.5", last: "192.0.2.6", purpose: "Rack 4", by: { id: "u", name: "kim" }, at: seen } },
      { ...plain, first: "192.0.2.0", last: "192.0.2.0", state: "silent", since: "2026-11-03", daysLooked: 20, longestGap: 3, noHost: true },
      { ...plain, first: "192.0.2.1", last: "192.0.2.1", state: "silent", since: "2026-11-03", daysLooked: 30, longestGap: 0, looksFree: true, freeSince: "2026-11-10" },
      { ...plain, first: "192.0.2.2", last: "192.0.2.2", state: "in_use", holder: "device", who: { id: "nas", name: "nas" }, mac: "00:00:5e:00:53:01", lastSeen: seen },
      { ...plain, first: "192.0.2.3", last: "192.0.2.3", state: "unsure", doubt: "asked_for", on: "2026-12-22", who: { id: "nb", name: "nb" } },
      { ...plain, first: "192.0.2.4", last: "192.0.2.4", state: "unsure" },
    ],
  });
  await api.rangeAddresses("r1");
  expect(asked.map((r) => [r.rangeId, r.block])).toEqual([["r1", "192.0.2.0/29"], ["r1", ""]]);
  expect(api.rangeFile("a b&c")).toBe("/api/v1/export/addresses?range_id=a+b%26c");
});

test("what people say about addresses", async () => {
  const seen: unknown[] = [];
  const at = new Date("2026-12-23T12:00:00Z");
  const api = addressServer(createRouterTransport(({ service }) => service(AddressService, {
    reserveAddresses({ rangeId, first, last, purpose }) {
      seen.push([rangeId, first, last, purpose]);
      return { reservation: { reservationId: "k", first, last, purpose, by: { id: "u", name: "kim" }, at: timestampFromDate(at) } };
    },
    cancelReservation({ reservationId }) {
      seen.push(reservationId);
      return {};
    },
    setDhcpPart({ rangeId, spans, unknown }) {
      seen.push([rangeId, spans.map((s) => `${s.first} ${s.last}`), unknown]);
      return {};
    },
    setAllReachable({ rangeId, reachable }) {
      seen.push([rangeId, reachable]);
      return {};
    },
    letGoOfAddress({ rangeId, ip }) {
      seen.push([rangeId, ip]);
      return {};
    },
    lookUpNames: ({ rangeId, ip }) => ({ names: [`${rangeId} ${ip}`], unanswered: true }),
  })));
  const which = { first: "192.0.2.5", last: "192.0.2.6" };
  expect(await api.reserve("r1", which, "Rack 4")).toEqual({ id: "k", ...which, purpose: "Rack 4", by: { id: "u", name: "kim" }, at });
  await api.cancelReservation("k");
  await api.setDhcpPart("r1", [which]);
  await api.setDhcpPart("r1", []);
  await api.setDhcpPart("r1");
  await api.setAllReachable("r1", true);
  await api.setAllReachable("r1", false);
  await api.letGo("r1", "192.0.2.7");
  expect(seen).toEqual([["r1", "192.0.2.5", "192.0.2.6", "Rack 4"], "k", ["r1", ["192.0.2.5 192.0.2.6"], false], ["r1", [], false], ["r1", [], true], ["r1", true], ["r1", false], ["r1", "192.0.2.7"]]);
  expect(await api.dnsNames("r1", "192.0.2.5")).toEqual({ names: ["r1 192.0.2.5"], unanswered: true, nobodyToAsk: false });
});
