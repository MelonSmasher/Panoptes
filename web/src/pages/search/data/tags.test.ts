import { durationFromMs, timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createRouterTransport } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { DeviceService } from "../../../gen/panoptes/api/v1/device_pb";
import { TagRuleService, type SetTagRuleExceptionRequest } from "../../../gen/panoptes/api/v1/tag_rule_pb";
import { serverApi } from "./server";

test("reads which rules a device's tags are from, and says that one doesn't fit", async () => {
  const since = new Date(Date.UTC(2026, 11, 3));
  const asked: SetTagRuleExceptionRequest[] = [];
  const api = serverApi(
    createRouterTransport(({ service }) => {
      service(DeviceService, { getDevice: () => ({ device: { deviceId: "d1", ruleTags: ["plc"], automaticTags: [{ tag: "plc", tagRuleId: "r1", query: "port:502", since: timestampFromDate(since), missed: durationFromMs(7_200_000) }, { tag: "web", tagRuleId: "r2", declined: true }] } }) });
      service(TagRuleService, { setTagRuleException: (request) => { asked.push(request); return {}; } });
    }),
  );
  const { ruleTags, automaticTags } = await api.device("d1");
  expect(ruleTags).toEqual(["plc"]);
  expect(automaticTags).toEqual([{ tag: "plc", ruleId: "r1", query: "port:502", since, declined: false, missed: 7_200_000 }, { tag: "web", ruleId: "r2", query: "", since: new Date(0), declined: true, missed: 0 }]);
  await api.declineTag("r1", "d1", true);
  expect(asked).toMatchObject([{ tagRuleId: "r1", deviceId: "d1", excepted: true }]);
});
