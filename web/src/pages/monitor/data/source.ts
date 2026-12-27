import { infiniteQueryOptions, keepPreviousData, queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import { isChanged } from "../../../api/errors";
import { defineSource } from "../../../api/source";
import { refreshed } from "../../../api/refreshed";
import { sampled, sampleIsFull, sampleIsNew, sampleTriesEveryPort } from "../../../auth/sample";
import { searchApiFor } from "../../search/data/context";
import { createSampleMonitor } from "./sample";
import { serverApi } from "./server";
import type { DeliveryFilter, EventFilter, Ignored, MonitorApi, Notifications, Rule, Steps } from "./types";

const [useMonitorApi, Source] = defineSource<MonitorApi>((transport) =>
  import.meta.env.VITE_SAMPLE === "true" ? sampled(createSampleMonitor({ empty: sampleIsNew(), full: sampleIsFull(), everyPort: sampleTriesEveryPort(), search: searchApiFor(transport) })) : serverApi(transport),
);

export { useMonitorApi };

/** Supplies another source of data, for tests. */
export const MonitorApiProvider = Source.Provider;

export const eventsQuery = (api: MonitorApi, filter: EventFilter) =>
  infiniteQueryOptions({
    queryKey: ["monitor", "events", filter],
    queryFn: ({ pageParam, signal }) => api.events(filter, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next,
    // Whoever has gone back in time is reading, and shouldn't have the page move.
    refetchInterval: (query) => ((query.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
  });

export const countQuery = (api: MonitorApi, filter: EventFilter, steps: Steps) =>
  queryOptions({ queryKey: ["monitor", "events", "count", filter, steps], queryFn: ({ signal }) => api.countEvents(filter, steps, signal), refetchInterval: 30_000, placeholderData: keepPreviousData });

/** The urgent ones are few, so the first page has all of them that matter. */
export const urgentQuery = (api: MonitorApi, filter: EventFilter) =>
  queryOptions({ queryKey: ["monitor", "events", "urgent", filter], queryFn: ({ signal }) => api.events(filter, undefined, signal), refetchInterval: 30_000, placeholderData: keepPreviousData });

export const notificationsQuery = (api: MonitorApi) =>
  queryOptions<Notifications>({ queryKey: ["monitor", "notifications"], queryFn: ({ signal }) => api.notifications(signal) });

export const rulesQuery = (api: MonitorApi) =>
  queryOptions<Rule[]>({ queryKey: ["monitor", "rules"], queryFn: ({ signal }) => api.rules(signal) });

export const previewQuery = (api: MonitorApi, searchId: string, ignored: Ignored[]) =>
  queryOptions({
    // The notes make no difference to what matches.
    queryKey: ["monitor", "preview", searchId, ignored.map(({ ip, port, space }) => [ip, port, space?.id])],
    queryFn: ({ signal }) => api.previewRule(searchId, ignored, signal),
    placeholderData: keepPreviousData,
  });

export const deliveriesQuery = (api: MonitorApi, filter: DeliveryFilter) =>
  infiniteQueryOptions({
    queryKey: ["monitor", "deliveries", filter],
    queryFn: ({ pageParam, signal }) => api.deliveries(filter, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next,
  });

/** A function that makes a change, and then brings what administrators see up to date. */
export function useMonitorChange<Args extends unknown[], Result>(change: (api: MonitorApi, ...args: Args) => Promise<Result>) {
  const api = useMonitorApi();
  const queries = useQueryClient();
  const { mutateAsync } = useMutation({
    mutationFn: (args: Args) => change(api, ...args),
    onSuccess: () => queries.invalidateQueries({ predicate: ({ queryKey: [area, part] }) => area === "monitor" && part !== "events" }),
    // Refresh so pressing Cancel and Edit opens the other person's version.
    onError: (err) => (isChanged(err) ? refreshed(queries.invalidateQueries({ predicate: ({ queryKey: [area, part] }) => area === "monitor" && part !== "events" })) : undefined),
  });
  return (...args: Args): Promise<Result> => mutateAsync(args);
}
