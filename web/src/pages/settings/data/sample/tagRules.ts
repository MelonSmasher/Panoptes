import { Code, ConnectError } from "@connectrpc/connect";
import { tagRulePage, type Some, type TagRule, type TagRuleApi, type TagRuleSettings } from "../tagRules";
import type { Named } from "../types";

/** What some searches find among made-up devices. A made-up search for anything else finds nothing. */
const finds: Record<string, string[]> = {
  "port:5025": ["scope-1", "scope-2", "psu-3"],
  "vuln.kev:true": ["nas", "print-server"],
  "port:502": ["plc-press", "plc-oven", "plc-conveyor"],
  "device.type:webcam": Array.from({ length: 64 }, (_, i) => `cam-${i + 1}`),
};
const devices = (query: string): Named[] => (finds[query.trim()] ?? []).map((name) => ({ id: `dev_${name}`, name }));

/** Gives made-up devices tags, in the words of the server where it refuses something. */
export function sampleTagRules({ now, empty }: { now: number; empty: boolean }): TagRuleApi {
  const day = 24 * 3_600_000;
  const rules: (Omit<TagRule, "devices" | "exceptions"> & { except: Map<string, Date>; since: Date })[] = empty
    ? []
    : [
        { id: "tag_rule_1", settings: { tag: "instrument", query: "port:5025", enabled: true }, checked: new Date(now - 4 * 60_000), problem: "", underway: false, except: new Map([["dev_psu-3", new Date(now - 3 * day)]]), since: new Date(now - 20 * day) },
        { id: "tag_rule_2", settings: { tag: "camera", query: "device.type:webcam", enabled: true }, checked: new Date(now - 2 * 60_000), problem: "", underway: false, except: new Map(), since: new Date(now - 9 * day) },
        { id: "tag_rule_3", settings: { tag: "old printer", query: "vendor:brightleaf last_seen:>30d", enabled: false }, problem: "", underway: false, except: new Map(), since: new Date(now - 9 * day) },
      ];
  let next = rules.length;
  const find = (id: string) => {
    const rule = rules.find((r) => r.id === id);
    if (!rule) throw new ConnectError("there's no such automatic tag", Code.NotFound);
    return rule;
  };
  const having = ({ settings, except }: (typeof rules)[number]) => (settings.enabled ? devices(settings.query).filter((d) => !except.has(d.id)) : []);
  const some = (all: Named[]): Some => ({ total: all.length, devices: all.slice(0, tagRulePage) });
  function check({ tag, query }: TagRuleSettings) {
    const refuse = (message: string) => new ConnectError(message, Code.InvalidArgument);
    if (!tag.trim()) throw refuse("a tag has from 1 to 100 characters");
    if (/^(self-signed|cert-expiring|cert-expired|database)$/i.test(tag.trim())) throw refuse(`Panoptes gives the tag ${tag.trim()} itself, so nobody could tell where it's from; choose another one`);
    if (!query.trim()) throw refuse("it takes a search, or every device would have the tag");
    const word = query.split(/\s+/).find((one) => !one.includes(":") && one !== "OR");
    if (word) throw refuse(`write name:${word} for what a device is called, or service.text:${word} for what a service says. A plain word also finds notes, and the tags that people give`);
  }
  return {
    tagRules: async () => rules.map(({ except, since: _, ...rule }) => ({ ...structuredClone(rule), devices: having({ ...rule, except, since: _ }).length, exceptions: except.size })).toSorted((a, b) => a.settings.tag.localeCompare(b.settings.tag)),
    async tagRuleDevices(id, exceptions, page) {
      const rule = find(id);
      const all = exceptions ? devices(rule.settings.query).flatMap((device) => (rule.except.has(device.id) ? [{ device, since: rule.except.get(device.id)! }] : [])) : having(rule).map((device) => ({ device, since: rule.since }));
      return { total: all.length, devices: all.slice((page - 1) * tagRulePage, page * tagRulePage) };
    },
    async previewTagRule(id, settings) {
      if (settings) check(settings);
      const old = id === undefined ? undefined : find(id);
      const before = old ? having(old) : [];
      const after = settings?.enabled ? devices(settings.query).filter((d) => !old?.except.has(d.id)) : [];
      const same = old?.settings.tag.toLowerCase() === settings?.tag.trim().toLowerCase();
      const without = (all: Named[], those: Named[]) => (same ? all.filter((d) => !those.some((t) => t.id === d.id)) : all);
      return { finds: after.length, gain: some(without(after, before)), lose: some(without(before, after)), shutOut: settings?.enabled && /\b(has_)?vuln\b/.test(settings.query) ? ["vulnerabilities"] : [] };
    },
    async createTagRule(settings) {
      check(settings);
      rules.push({ id: `tag_rule_${++next}`, settings: { ...settings, tag: settings.tag.trim() }, checked: new Date(), problem: "", underway: false, except: new Map(), since: new Date() });
    },
    async updateTagRule(id, settings) {
      check(settings);
      Object.assign(find(id), { settings: { ...settings, tag: settings.tag.trim() }, checked: new Date() });
    },
    async deleteTagRule(id) {
      rules.splice(rules.indexOf(find(id)), 1);
    },
    async declineTag(id, deviceId, declined) {
      const { except } = find(id);
      if (declined) except.set(deviceId, new Date());
      else except.delete(deviceId);
    },
  };
}
