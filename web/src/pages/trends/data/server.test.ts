import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { TrendService } from "../../../gen/panoptes/api/v1/trend_pb";
import { serverApi } from "./server";

const at = new Date("2026-03-01T12:00:00Z");

test("a course has gaps for what nobody knows", async () => {
  const seen: unknown[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(TrendService, {
        listTrends: () => ({ trends: [{ trendId: "s1", name: "Mine", savedSearch: { id: "s1", name: "Mine" }, filters: ["site"], firstDay: "2026-03-01", lastDay: "2026-03-02", problem: "there's no filter called x" }, { trendId: "status", name: "By status" }], keptDays: 400 }),
        getTrend({ trendId, filter, period, compareWith }) {
          seen.push([trendId, filter, period?.from, period?.until, compareWith?.from]);
          return {
            period: {
              days: [{ day: "2026-03-01", countedAt: timestampFromDate(at), complete: true, outages: [{ eye: { id: "e1" }, site: { id: "s", name: "Office" }, minutes: 5 }] }, { day: "2026-03-02" }],
              lines: [{ value: "a", devices: [0, -1], average: 0 }, { value: "b", label: "B", query: "q", devices: [-1, -1] }],
            },
            queryChanges: [{ day: "2026-03-02", query: "port:22" }],
          };
        },
      });
    }),
  );
  expect(await api.trends()).toEqual({ keptDays: 400, trends: [{ id: "s1", name: "Mine", search: { id: "s1", name: "Mine" }, filters: ["site"], firstDay: "2026-03-01", lastDay: "2026-03-02", problem: "there's no filter called x" }, { id: "status", name: "By status", filters: [], firstDay: "", lastDay: "" }] });
  const course = await api.course({ trendId: "s1", filter: "site", period: { from: "2026-03-01", until: "2026-03-02" } });
  expect(course).toEqual({
    period: {
      days: [
        { day: "2026-03-01", counted: at, complete: true, outages: [{ eye: "e1", site: "Office", minutes: 5 }] },
        { day: "2026-03-02", counted: undefined, complete: false, outages: [] },
      ],
      lines: [
        { value: "a", label: "a", query: "", devices: [0, undefined], average: 0 },
        { value: "b", label: "B", query: "q", devices: [undefined, undefined], average: undefined },
      ],
    },
    compared: undefined,
    changes: [{ day: "2026-03-02", query: "port:22" }],
  });
  expect(seen).toEqual([["s1", "site", "2026-03-01", "2026-03-02", undefined]]);
});

test("what changed, and tracking a search", async () => {
  const seen: unknown[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(TrendService, {
        compareDays: ({ from, until }) => ({ from: { day: from }, until: { day: until }, differences: [{ trendId: "port", value: "22/tcp", before: 1, after: 3, query: "port:22", newQuery: "n" }], more: true, newQuery: "x", goneQuery: "y" }),
        trackSearch({ savedSearchId, filters, removeFilters }) {
          seen.push([savedSearchId, filters, removeFilters]);
          return {};
        },
        untrackSearch({ savedSearchId }) {
          seen.push(savedSearchId);
          return {};
        },
      });
    }),
  );
  expect(await api.compare("2026-03-01", "2026-03-02")).toMatchObject({
    from: { day: "2026-03-01" }, until: { day: "2026-03-02" }, more: true, newQuery: "x", goneQuery: "y",
    differences: [{ trendId: "port", filter: "", label: "22/tcp", before: 1, after: 3, query: "port:22", newQuery: "n" }],
  });
  await api.track("s1", ["site"]);
  await api.track("s1", ["vendor"], ["site"]);
  await api.untrack("s1");
  expect(seen).toEqual([["s1", ["site"], []], ["s1", ["vendor"], ["site"]], "s1"]);
});
