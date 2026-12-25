import { Code, ConnectError } from "@connectrpc/connect";
import type { SearchApi } from "../../../search/data/types";
import type { Ignored, MonitorApi, Preview, Rule, RuleMatch, RuleSettings, Trigger } from "../types";

type RuleCalls = Pick<MonitorApi, "rules" | "createRule" | "updateRule" | "deleteRule" | "previewRule">;

interface Options {
  now: number;
  empty: boolean;
  search: SearchApi;
  /** The triggers of the installation. Each rule adds its own. */
  triggers: Trigger[];
}

const minute = 60_000;

/** Alert rules that go by the sample's saved searches. */
export function sampleRules({ now, empty, search, triggers }: Options): RuleCalls {
  const ago = (ms: number) => new Date(now - ms);
  const refuse = (message: string, code = Code.InvalidArgument) => new ConnectError(message, code);
  let made = 0;

  async function searchOf(id: string) {
    const found = (await search.saved()).find((s) => s.id === id);
    if (!found) throw refuse("there's no such search", Code.NotFound);
    if (!found.settings.shared) throw refuse("a rule can only go by a shared search. Share this one first");
    return found;
  }

  async function preview(searchId: string, ignored: Ignored[]): Promise<Preview> {
    const { normalized } = await searchOf(searchId);
    const { parsed, hits } = await search.search({ query: normalized, facets: [], page: 1, pageSize: 1000 });
    const services = parsed.alternatives.some((way) => way.present.some((o) => o.subject === "service"));
    const all = hits.flatMap((hit): RuleMatch[] => {
      const device = { id: hit.id, name: hit.name ?? "" };
      const { ip = "", space } = hit.addresses[0] ?? {};
      if (!services) return [{ device, ip, space }];
      return hit.services
        .filter((s) => s.matched)
        .map(({ service: { ip: at, port, transport, protocol } }) => ({ device, ip: at ?? ip, space, service: { port, transport, protocol } }));
    });
    const left = all.filter((m) => !ignored.some((i) => i.ip === m.ip && (!i.space || i.space.id === m.space?.id) && (i.port === 0 || i.port === m.service?.port)));
    return { services, matches: left.length, ignored: all.length - left.length, examples: left.slice(0, 50), incomplete: 0 };
  }

  async function build(id: string, settings: RuleSettings): Promise<Rule> {
    const { name } = settings;
    if (rules.some((r) => r.id !== id && r.settings.name.toLowerCase() === name.toLowerCase())) {
      throw refuse(`there's already a rule called ${name}`, Code.AlreadyExists);
    }
    const found = await searchOf(settings.searchId);
    const { matches } = await preview(settings.searchId, settings.ignored);
    return {
      id,
      settings: structuredClone(settings),
      search: { id: found.id, name: found.settings.name },
      trigger: `rule_${id}`,
      checked: new Date(),
      matches,
      incomplete: 0,
    };
  }

  const rules: Rule[] = empty
    ? []
    : [
        {
          id: "rule_cameras",
          settings: { name: "Cameras at the warehouse", searchId: "saved_cameras", mode: "new", repeatHours: 0, enabled: true, ignored: [] },
          search: { id: "saved_cameras", name: "Cameras at the warehouse" },
          trigger: "rule_cameras",
          checked: ago(2 * minute),
          matches: 3,
          incomplete: 0,
        },
        {
          id: "rule_expiring",
          settings: {
            name: "Certificates to renew",
            searchId: "saved_expiring",
            mode: "every_time",
            repeatHours: 168,
            enabled: true,
            ignored: [{ ip: "192.0.2.1", port: 443, space: { id: "aspace_main", name: "main" }, note: "The gateway makes its own, and nobody checks it" }],
          },
          search: { id: "saved_expiring", name: "Certificates that expire soon" },
          trigger: "rule_expiring",
          checked: ago(2 * minute),
          matches: 3,
          incomplete: 0,
          lastMatched: ago(3 * 24 * 60 * minute),
        },
      ];
  for (const { id, settings, trigger } of rules) triggers.push({ id: trigger, name: settings.name, ruleId: id, perDevice: false, to: [] });

  function find(id: string): Rule {
    const rule = rules.find((r) => r.id === id);
    if (!rule) throw refuse("there's no such rule", Code.NotFound);
    return rule;
  }

  return {
    rules: async () => structuredClone(rules.toSorted((a, b) => a.settings.name.localeCompare(b.settings.name))),
    async createRule(settings) {
      const rule = await build(`new-${++made}`, settings);
      rules.push(rule);
      triggers.push({ id: rule.trigger, name: settings.name, ruleId: rule.id, perDevice: false, to: [] });
      return structuredClone(rule);
    },
    async updateRule(id, settings) {
      const rule = find(id);
      const { trigger, lastMatched } = rule;
      Object.assign(rule, await build(id, settings), { trigger, lastMatched });
      triggers.find((t) => t.id === trigger)!.name = settings.name;
      return structuredClone(rule);
    },
    async deleteRule(id) {
      const rule = find(id);
      rules.splice(rules.indexOf(rule), 1);
      triggers.splice(triggers.findIndex((t) => t.id === rule.trigger), 1);
    },
    previewRule: preview,
  };
}
