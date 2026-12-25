import { create } from "@bufbuild/protobuf";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { DeviceService, LeftAlone_Why, TimelineEntry_TogetherSchema, type UpdateDevicesRequest } from "../../../gen/panoptes/api/v1/device_pb";
import { Ownership, WhoseService } from "../../../gen/panoptes/api/v1/whose_pb";
import { SearchService } from "../../../gen/panoptes/api/v1/search_pb";
import { manyServer, together } from "./manyServer";

test("asks for a change to many devices, and reads who was left out", async () => {
  const asked: UpdateDevicesRequest["change"][] = [];
  const api = manyServer(
    createRouterTransport(({ service }) => {
      service(SearchService, { listFound: ({ query }) => ({ deviceIds: [query, "b"] }) });
      service(DeviceService, {
        updateDevices(request) {
          asked.push(request.change);
          return { batchId: "b1", changed: 2, unchanged: 1, leftAlone: { total: 3, devices: [{ device: { id: "x", name: "tank" }, why: LeftAlone_Why.HIDDEN }, { why: 99 as LeftAlone_Why }] } };
        },
        undoUpdateDevices: ({ batchId }) => ({ changed: batchId === "b1" ? 2 : 0 }),
      });
    }),
  );
  expect(await api.found("port:22")).toEqual(["port:22", "b"]);
  expect(await api.changeMany(["a"], { addTag: "voip" })).toEqual({
    batch: "b1", changed: 2, unchanged: 1, left: { total: 3, devices: [{ device: { id: "x", name: "tank" }, why: "hidden" }, { device: { id: "", name: "" }, why: "other" }] },
  });
  await api.changeMany(["a"], { removeTag: "voip" });
  await api.changeMany(["a"], { known: false });
  expect(asked).toEqual([{ case: "addTag", value: "voip" }, { case: "removeTag", value: "voip" }, { case: "known", value: false }]);
  expect(await api.undoMany("b1")).toEqual({ changed: 2, left: { total: 0, devices: [] } });
});

test("whose devices are says nothing about who has them", async () => {
  const asked: unknown[] = [];
  const api = manyServer(createRouterTransport(({ service }) => service(WhoseService, { setWhose({ deviceIds, ownership, person }) { asked.push([deviceIds, ownership, person]); return { batchId: "b2", changed: 1 }; } })));
  for (const whose of ["company", "unknown"] as const) await api.changeMany(["a"], { whose });
  expect(asked).toEqual([[["a"], Ownership.COMPANY, undefined], [["a"], Ownership.UNSPECIFIED, undefined]]);
});

test("reads what was done to a device together with others", () => {
  const read = (what: Parameters<typeof create<typeof TimelineEntry_TogetherSchema>>[1]) => together(create(TimelineEntry_TogetherSchema, what));
  expect(read({ others: 14, what: { case: "tagAdded", value: "voip" } })).toEqual({ others: 14, undone: false, change: { addTag: "voip" } });
  expect(read({ undone: true, what: { case: "tagRemoved", value: "voip" } })).toEqual({ others: 0, undone: true, change: { removeTag: "voip" } });
  expect(read({ what: { case: "known", value: false } })).toEqual({ others: 0, undone: false, change: { known: false } });
  expect(read({ others: 3 })).toBeUndefined();
  expect(together(undefined)).toBeUndefined();
});
