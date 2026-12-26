import { infiniteQueryOptions, keepPreviousData, queryOptions } from "@tanstack/react-query";
import { defineSource } from "../../../api/source";
import { sampled, sampleIsFull, sampleIsNew } from "../../../auth/sample";
import type { MapApi } from "../../map/data/types";
import { createSamplePorts } from "./sample";
import { serverApi } from "./server";
import type { PortAt, PortFilter, PortsApi } from "./types";

const [usePortsApi, Source] = defineSource<PortsApi>((transport) =>
  import.meta.env.VITE_SAMPLE === "true" ? sampled(createSamplePorts({ empty: sampleIsNew(), full: sampleIsFull() })) : serverApi(transport),
);

export { usePortsApi };

/** Supplies another source of data, for tests. */
export const PortsApiProvider = Source.Provider;

const [first, next] = [undefined as string | undefined, (last: { next?: string }) => last.next];

export const portsQuery = (api: PortsApi, filter: PortFilter) =>
  infiniteQueryOptions({
    queryKey: ["ports", "list", filter],
    queryFn: ({ pageParam: cursor, signal }) => api.ports(filter, { cursor }, signal),
    initialPageParam: first,
    getNextPageParam: next,
    placeholderData: keepPreviousData,
    // All that somebody has gone through would come again.
    refetchOnWindowFocus: false,
  });

/** Only how many there are. The server wants to send at least one. While that isn't known, no other number takes its place. */
export const portCountQuery = (api: PortsApi, filter: PortFilter) =>
  queryOptions({ queryKey: ["ports", "count", filter], queryFn: ({ signal }) => api.ports(filter, { size: 1 }, signal), refetchOnWindowFocus: false });

export const portHostsQuery = (api: PortsApi, at: PortAt) =>
  infiniteQueryOptions({ queryKey: ["ports", "hosts", at], queryFn: ({ pageParam, signal }) => api.hosts(at, pageParam, signal), initialPageParam: first, getNextPageParam: next });

export const portChangesQuery = (api: PortsApi, at: PortAt) =>
  infiniteQueryOptions({ queryKey: ["ports", "changes", at], queryFn: ({ pageParam, signal }) => api.changes(at, pageParam, signal), initialPageParam: first, getNextPageParam: next });

export const vlansQuery = (api: PortsApi, siteId: string) =>
  queryOptions({ queryKey: ["ports", "vlans", siteId], queryFn: ({ signal }) => api.vlans(siteId, signal), placeholderData: keepPreviousData });

/** The switches of a site that are read, by name. The map has them, and everybody may see it. */
export const switchesQuery = (api: MapApi, siteId: string) =>
  queryOptions({
    queryKey: ["ports", "switches", siteId],
    queryFn: async ({ signal }) => {
      const { nodes } = await api.map(siteId, signal);
      return nodes.flatMap(({ polled, otherSite, device }) => (polled && !otherSite && device ? [device] : [])).toSorted((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
    },
    staleTime: 5 * 60_000,
  });
