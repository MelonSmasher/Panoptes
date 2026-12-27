import { Code, ConnectError } from "@connectrpc/connect";
import { infiniteQueryOptions, queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import type { GearInShort, GearList, ManagementNetwork } from "./types";
import { defineSource } from "../../../api/source";
import { refreshed } from "../../../api/refreshed";
import { sampled, sampleIsByHand, sampleIsFull, sampleIsNew, sampleTriesEveryPort } from "../../../auth/sample";
import type { VisitorCheck, VisitorNetwork } from "./types";
import { createSampleSettings } from "./sample";
import { serverApi } from "./server";
import type { ChangeFilter, EnrollmentToken, EveryPort, OldDevices, Eye, Logins, LookupKey, ScriptKey, SingleLogin, Network, RangeCheck, RangeOffers, RangeSettings, SettingsApi, SiteScans, Switch, SwitchSuggestion, User, Worker, WaitingPerson, WifiPlace } from "./types";
import type { SignInSettings } from "./signIn";
import type { TagRule, TagRuleSettings } from "./tagRules";

const [useSettingsApi, Source] = defineSource<SettingsApi>((transport) =>
  import.meta.env.VITE_SAMPLE === "true" ? sampled(createSampleSettings({ empty: sampleIsNew(), full: sampleIsFull(), byHand: sampleIsByHand(), findsEach: 1500, everyPort: sampleTriesEveryPort() })) : serverApi(transport),
);

export { useSettingsApi };

/** Supplies another source of data, for tests. */
export const SettingsApiProvider = Source.Provider;

/** The parts of the settings that are asked for as a whole. */
interface Parts {
  signIn: SignInSettings;
  users: User[];
  waiting: WaitingPerson[];
  keys: LookupKey[];
  scriptKeys: ScriptKey[];
  network: Network;
  wifi: WifiPlace[];
  rangeOffers: RangeOffers;
  dhcp: Awaited<ReturnType<SettingsApi["dhcp"]>>;
  eyes: Eye[];
  tokens: EnrollmentToken[];
  workers: Worker[];
  scansBySite: SiteScans[];
  managementNetworks: ManagementNetwork[];
  readsGear: boolean;
  switches: Switch[];
  outOfService: Switch[];
  suggestions: { open: SwitchSuggestion[]; dismissed: SwitchSuggestion[] };
  logins: Logins;
  singleLogins: SingleLogin[];
  tagRules: TagRule[];
  visitors: VisitorNetwork[];
  oldDevices: OldDevices;
  canMarkVisitors: boolean;
}

export const partQuery = <P extends keyof Parts>(api: SettingsApi, part: P) =>
  queryOptions<Parts[P]>({
    queryKey: ["settings", part],
    refetchInterval: part === "managementNetworks" ? eyesRefresh : false,
    queryFn: ({ signal }) => api[part](signal) as Promise<Parts[P]>,
  });

/** How often a page that shows how eyes are doing asks again. They report every few seconds. */
export const eyesRefresh = 10_000;

export const switchesQuery = (api: SettingsApi) => ({ ...partQuery(api, "switches"), refetchInterval: eyesRefresh });

/** While one of them is being changed, the page says how far each device is, and that changes by itself. */
export const loginsQuery = (api: SettingsApi) => ({
  ...partQuery(api, "logins"),
  refetchInterval: ({ state: { data } }: { state: { data?: Logins } }) => (data?.all.some((l) => l.switches.some((s) => s.waiting)) ? eyesRefresh : (false as const)),
});

/** The two side by side. Whether they can be one changes with every switch that comes or goes. */
export const pairQuery = (api: SettingsApi, deviceId: string, otherDeviceId: string) =>
  queryOptions({ queryKey: ["settings", "pair", deviceId, otherDeviceId], queryFn: ({ signal }) => api.compareSwitches(deviceId, otherDeviceId, signal), retry: false });

export const switchDecisionsQuery = (api: SettingsApi, deviceId: string) =>
  queryOptions({ queryKey: ["settings", "switch-decisions", deviceId], queryFn: ({ signal }) => api.switchDecisions(deviceId, signal), enabled: deviceId !== "", retry: false });

/** It changes with what's found on the network, and with every switch that somebody adds. */
export const gearQuery = (api: SettingsApi, id: string) =>
  queryOptions<GearList>({
    queryKey: ["settings", "gear", id],
    queryFn: ({ signal }) => api.gear(id, signal),
    // Somebody who has just added a network wants to see what's found.
    refetchInterval: ({ state: { data } }) => (data?.canRead && (data.all.some((g) => g.state === "trying") || Date.now() - (data.goesOn.since?.getTime() ?? 0) < 15 * 60_000) ? eyesRefresh : 60_000),
  });

/** All networks at a glance. It's asked for more often while something is going on. */
export const allGearQuery = (api: SettingsApi) =>
  queryOptions<Record<string, GearInShort>>({
    queryKey: ["settings", "all-gear"],
    queryFn: ({ signal }) => api.allGear(signal),
    refetchInterval: ({ state: { data } }) => (Object.values(data ?? {}).some(({ all }) => all.some((g) => g.state === "trying" || g.scheduled)) ? eyesRefresh : 60_000),
  });

/** How one printer, battery backup or storage box is read. */
export const singleQuery = (api: SettingsApi, deviceId: string) =>
  queryOptions({ queryKey: ["settings", "single", deviceId], queryFn: ({ signal }) => api.single(deviceId, signal), refetchInterval: 30_000 });

export const workersQuery = (api: SettingsApi) => ({ ...partQuery(api, "workers"), refetchInterval: eyesRefresh });

/** Every worker's work, site by site. */
export const scansBySiteQuery = (api: SettingsApi) => ({ ...partQuery(api, "scansBySite"), refetchInterval: 30_000 });

export const camerasQuery = (api: SettingsApi) => queryOptions({ queryKey: ["settings", "cameras"], queryFn: ({ signal }) => api.cameraPictures(signal) });

/** In short, it only says whether there's such a thing, and whether somebody has decided. */
export const everyPortQuery = (api: SettingsApi, brief = false) =>
  queryOptions<EveryPort>({ queryKey: ["settings", "everyPort", brief], queryFn: ({ signal }) => api.everyPort(brief, signal), retry: false });

export const eyesQuery = (api: SettingsApi) => ({ ...partQuery(api, "eyes"), refetchInterval: eyesRefresh });

/** Which switches an exclusion would stop. While somebody types, it's asked about what isn't a network yet, and that's no news. */
export const exclusionPreviewQuery = (api: SettingsApi, cidr: string, spaceId: string) =>
  queryOptions({ queryKey: ["check", "exclusion", cidr, spaceId], queryFn: ({ signal }) => api.previewExclusion(cidr, spaceId, signal), enabled: cidr !== "", retry: false, staleTime: 0 });

/** Whether a range will do, how long it takes to sweep, and whether its devices are scanned. */
export const checkQuery = (api: SettingsApi, range: RangeSettings | undefined, id?: string) =>
  queryOptions<RangeCheck>({
    queryKey: ["check", range, id],
    queryFn: ({ signal }) => api.checkRange(range!, id, signal),
    enabled: range !== undefined,
    retry: false,
  });

/** What would change if a rule for a tag were like that, or weren't there. It isn't asked for again after a change: a rule can be gone then. */
export const tagRulePreviewQuery = (api: SettingsApi, id: string | undefined, settings: TagRuleSettings | undefined, revision?: string) =>
  queryOptions({ queryKey: ["tagRulePreview", id, settings, revision], queryFn: ({ signal }) => api.previewTagRule(id, settings, signal), retry: false, staleTime: 0 });

export const tagRuleDevicesQuery = (api: SettingsApi, id: string, exceptions: boolean, page: number) =>
  queryOptions({ queryKey: ["settings", "tagRuleDevices", id, exceptions, page], queryFn: ({ signal }) => api.tagRuleDevices(id, exceptions, page, signal) });

/** What marking a network would do. It fails if that network can't be marked. */
export const visitorsCheckQuery = (api: SettingsApi, spaceId: string, cidr: string) =>
  queryOptions<VisitorCheck>({
    queryKey: ["check", "visitors", spaceId, cidr],
    queryFn: ({ signal }) => api.checkVisitors(spaceId, cidr, signal),
    enabled: cidr !== "",
    retry: false,
    staleTime: 0,
  });

export const eyeQuery = (api: SettingsApi, id: string) =>
  queryOptions<Eye>({
    queryKey: ["settings", "eye", id],
    queryFn: ({ signal }) => api.eye(id, signal),
    refetchInterval: eyesRefresh,
  });

/** The log of changes. Whoever has gone back in time is reading, and shouldn't have the page move. */
export const changesQuery = (api: SettingsApi, filter: ChangeFilter) =>
  infiniteQueryOptions({
    queryKey: ["settings", "changes", filter],
    queryFn: ({ pageParam, signal }) => api.changes(filter, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next,
    refetchInterval: (query) => ((query.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
  });

/** What somebody made that still works. It can change at any moment, so it's asked for each time. */
export const accessQuery = (api: SettingsApi, id: string) => queryOptions({ queryKey: ["settings", "access", id], queryFn: ({ signal }) => api.userAccess(id, signal), staleTime: 0, gcTime: 0 });

/** What somebody's groups give them right now. The directory is asked each time. */
export const byGroupQuery = (api: SettingsApi, id: string) => queryOptions({ queryKey: ["settings", "byGroup", id], queryFn: ({ signal }) => api.roleByGroup(id, signal), staleTime: 0, gcTime: 0, retry: false });

/** A function that makes a change, and then brings everything in the settings up to date. */
export function useChange<Args extends unknown[], Result>(change: (api: SettingsApi, ...args: Args) => Promise<Result>) {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const { mutateAsync } = useMutation({
    mutationFn: (args: Args) => change(api, ...args),
    gcTime: 0, // what comes back can be a secret, and nobody asks for it twice
    onSuccess: () => queries.invalidateQueries({ queryKey: ["settings"] }),
    // Somebody was faster, and it's about something that isn't so any more. The next try is about what there is now, also for whoever
    // presses Cancel and Edit right after another.
    onError: (err) => (ConnectError.from(err).code === Code.Aborted ? refreshed(queries.invalidateQueries({ queryKey: ["settings"] })) : undefined),
  });
  return (...args: Args): Promise<Result> => mutateAsync(args);
}
