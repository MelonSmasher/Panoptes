import { Code, ConnectError } from "@connectrpc/connect";
import type { SavedSearch, SavedSettings, SearchApi } from "../types";
import { parseQuery } from "./parse";

type SavedCalls = Pick<SearchApi, "saved" | "save" | "updateSaved" | "deleteSaved">;

const sam = { id: "user_sam", name: "sam" };

/** Searches that every installation starts out with, and some that somebody added. */
function searches(): SavedSearch[] {
  const one = (id: string, name: string, query: string, description: string, more: Partial<SavedSearch> & { tile?: boolean; shared?: boolean } = {}): SavedSearch => {
    const { tile = false, shared = true, ...rest } = more;
    return {
      id: `saved_${id}`,
      settings: { name, description, query, shared, tile },
      normalized: parseQuery(query).parsed.normalized,
      editable: true,
      alertRules: 0,
      ...rest,
    };
  };
  return [
    one("new", "New in 24 hours", "new:true", "Devices that turned up since yesterday", { tile: true }),
    one("gone", "Not seen lately", "status:stale", "Devices that nobody has seen for a while", { tile: true }),
    one("expiring", "Certificates that expire soon", "ssl.cert.expires:<30d", "Within 30 days, or already", { tile: true, alertRules: 1 }),
    one("remote", "Remote desktops", "port:3389", "Windows hosts that people can sign in to from afar", { tile: true }),
    one("printers", "Printers", "mdns.service:_ipp._tcp OR port:9100", ""),
    one("random", "Randomized MAC addresses", "randomized:true", "Phones and laptops with a different MAC address in each network"),
    one("cameras", "Cameras at the warehouse", "tag:camera site:Warehouse", "Should be three", { owner: sam, tile: true, alertRules: 1 }),
    one("grafana", "Dashboards", "product:grafana", "", { owner: sam, shared: false }),
  ];
}

export function sampleSaved(empty: boolean): SavedCalls {
  const all = empty ? searches().filter((s) => !s.owner) : searches();
  const byName = () => all.sort((a, b) => a.settings.name.localeCompare(b.settings.name));
  let made = 0;

  function find(id: string): SavedSearch {
    const found = all.find((s) => s.id === id);
    if (!found) throw new ConnectError("there's no such search", Code.NotFound);
    return found;
  }

  /** What the settings come to, or the reason that they won't do. */
  function read(settings: SavedSettings, id?: string): Pick<SavedSearch, "settings" | "normalized"> {
    const { parsed } = parseQuery(settings.query);
    const [mistake] = parsed.errors;
    if (mistake) throw new ConnectError(`the query needs fixing: ${mistake.message}`, Code.InvalidArgument);
    const { name, shared } = settings;
    if (all.some((s) => s.id !== id && s.settings.shared === shared && s.settings.name.toLowerCase() === name.toLowerCase())) {
      throw new ConnectError(`there's already a search called ${name}`, Code.AlreadyExists);
    }
    return { settings: { ...settings }, normalized: parsed.normalized };
  }

  return {
    saved: async () => structuredClone(byName()),
    async save(settings) {
      const search: SavedSearch = { id: `saved_new-${++made}`, ...read(settings), owner: sam, editable: true, alertRules: 0 };
      all.push(search);
      return structuredClone(search);
    },
    async updateSaved(id, settings) {
      return structuredClone(Object.assign(find(id), read(settings, id)));
    },
    async deleteSaved(id) {
      const search = find(id);
      if (search.alertRules > 0) throw new ConnectError("an alert rule uses this search. Change or delete the rule first", Code.FailedPrecondition);
      all.splice(all.indexOf(search), 1);
    },
  };
}
