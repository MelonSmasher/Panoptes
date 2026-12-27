import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { OccupancyService } from "../../../gen/panoptes/api/v1/occupancy_pb";
import { NotWatched_Reason } from "../../../gen/panoptes/api/v1/search_pb";
import { serverApi } from "./server";

test("how full the ranges are", async () => {
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(OccupancyService, {
        listOccupancy: () => ({
          moreRanges: 3,
          unwatched: [{ count: 60, since: { seconds: 60n }, ranges: [{ rangeId: "far", cidr: "203.0.113.0/24", site: { id: "s", name: "Office" }, notWatched: { watchers: [{ who: { id: "e", name: "eye-a" }, reason: NotWatched_Reason.ROUTER, address: "203.0.113.1" }] } }] }],
          ranges: [
            {
              rangeId: "r", cidr: "198.51.100.0/30", site: { id: "s", name: "Office" }, addressSpace: { id: "a", name: "main" }, inUse: 2, newToday: 1, wrong: 1, gone: 1, partPrefix: 32,
              partsInUse: [0, 1, 1, 0], partsNew: [0, 0, 1, 0], partsWrong: [0, 1, 0, 0], partsGone: [0, 0, 0, 1], partsOpenPorts: [0, 5, 0, 0],
              marks: [{ part: 1, ip: "198.51.100.1", device: { id: "d", name: "nas" }, wrong: true }, { part: 2, ip: "198.51.100.2", device: { id: "e" }, newToday: true }, { part: 9, ip: "198.51.100.9" }],
            },
            { rangeId: "six", cidr: "2001:db8::/64", inUse: 7 },
          ],
        }),
      });
    }),
  );
  const { ranges, more, unwatched } = (await api.occupancy())!;
  expect(more).toBe(3);
  expect(unwatched).toEqual([{
    count: 60, since: new Date(60_000),
    ranges: [{ id: "far", cidr: "203.0.113.0/24", site: { id: "s", name: "Office" }, notWatched: { since: undefined, watchers: [{ who: { id: "e", name: "eye-a" }, offline: false, why: "router", address: "203.0.113.1" }] } }],
  }]);
  const none = { inUse: 0, isNew: 0, wrong: 0, gone: 0, openPorts: 0 };
  expect(ranges[0]).toEqual({
    id: "r", cidr: "198.51.100.0/30", site: { id: "s", name: "Office" }, space: { id: "a", name: "main" }, inUse: 2, isNew: 1, wrong: 1, gone: 1, partPrefix: 32,
    parts: [none, { ...none, inUse: 1, wrong: 1, openPorts: 5 }, { ...none, inUse: 1, isNew: 1 }, { ...none, gone: 1 }],
    marks: [{ part: 1, ip: "198.51.100.1", device: { id: "d", name: "nas" }, wrong: true, isNew: false }, { part: 2, ip: "198.51.100.2", device: { id: "e", name: "" }, wrong: false, isNew: true }],
  });
  expect(ranges[1]).toMatchObject({ inUse: 7, parts: [], marks: [], site: { id: "", name: "" } });
});
