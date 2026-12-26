import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { ShutOut, TagRuleService, type PreviewTagRuleResponse_Devices, type TagRule as ApiRule } from "../../../gen/panoptes/api/v1/tag_rule_pb";
import type { Some, TagRule, TagRuleApi, TagRulePreview } from "./tagRules";

const named = (from?: { id: string; name: string }) => ({ id: from?.id ?? "", name: from?.name ?? "" });
const some = (from?: PreviewTagRuleResponse_Devices): Some => ({ total: from?.total ?? 0, devices: (from?.devices ?? []).map(named) });
const shutOuts: Partial<Record<ShutOut, TagRulePreview["shutOut"][number]>> = {
  [ShutOut.WITHOUT_VULNERABILITIES]: "vulnerabilities",
  [ShutOut.WITHOUT_NOTES]: "notes",
  [ShutOut.EVERY_KEY]: "all",
};
const date = (at?: Timestamp) => at && timestampDate(at);

const rule = ({ tagRuleId, settings, devices, exceptions, checkedAt, problem, underway, revision }: ApiRule): TagRule => ({
  revision: revision || undefined,
  id: tagRuleId,
  settings: { tag: settings?.tag ?? "", query: settings?.query ?? "", enabled: settings?.enabled ?? false },
  devices,
  exceptions,
  checked: date(checkedAt),
  problem,
  underway,
});

export function tagRulesServer(transport: Transport): TagRuleApi {
  const rules = createClient(TagRuleService, transport);
  return {
    tagRules: async (signal) => (await rules.listTagRules({}, { signal })).rules.map(rule),
    async tagRuleDevices(tagRuleId, exceptions, page, signal) {
      const { total, devices } = await rules.listTagRuleDevices({ tagRuleId, exceptions, page }, { signal });
      return { total, devices: devices.map(({ device, since }) => ({ device: named(device), since: date(since) ?? new Date(0) })) };
    },
    async previewTagRule(tagRuleId, settings, signal) {
      const { finds, gain, lose, shutOut } = await rules.previewTagRule({ tagRuleId, settings }, { signal });
      return { finds, gain: some(gain), lose: some(lose), shutOut: shutOut.flatMap((one) => shutOuts[one] ?? []) };
    },
    async createTagRule(settings) {
      await rules.createTagRule({ settings });
    },
    async updateTagRule(tagRuleId, settings, revision) {
      await rules.updateTagRule({ tagRuleId, settings, revision });
    },
    async deleteTagRule(tagRuleId) {
      await rules.deleteTagRule({ tagRuleId });
    },
    async declineTag(tagRuleId, deviceId, excepted) {
      await rules.setTagRuleException({ tagRuleId, deviceId, excepted });
    },
  };
}
