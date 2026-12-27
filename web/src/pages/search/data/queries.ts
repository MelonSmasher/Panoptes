import { keepPreviousData, queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { isChanged } from "../../../api/errors";
import { refreshed } from "../../../api/refreshed";
import { termFor } from "../query/build";
import { indexFilters, type FilterIndex } from "../query/Highlighted";
import { useSearchApi } from "./context";
import type { WaitingFilter } from "./network";
import type { CountRequest, FacetRequest, ReportRequest, Scan, SearchApi } from "./types";

export const pageSize = 50;

/** The facets in the sidebar, in order. A server without one of them can't answer any search. */
export const sidebar = [
  { filter: "site", title: "Sites" },
  { filter: "device.type", title: "Types" },
  { filter: "maker", title: "Makers" },
  { filter: "vendor", title: "Vendors" },
  { filter: "switch", title: "Switches" },
  { filter: "ap", title: "Access points" },
  { filter: "port.speed", title: "Switch port speeds" },
  { filter: "port", title: "Ports" },
  { filter: "product", title: "Products" },
  { filter: "http.component", title: "Web technologies" },
  { filter: "os", title: "Operating systems" },
  { filter: "status", title: "Status" },
  { filter: "tag", title: "Tags" },
];

export const shownValues = 5;

/** One more than is shown, to know whether there are more. */
export const sidebarFacets: FacetRequest[] = sidebar.map(({ filter }) => ({ filter, size: shownValues + 1 }));

export const filtersQuery = (api: SearchApi) =>
  queryOptions({ queryKey: ["filters"], queryFn: ({ signal }) => api.filters(signal), staleTime: Infinity });

export const systemsQuery = (api: SearchApi) =>
  queryOptions({ queryKey: ["systems"], queryFn: ({ signal }) => api.systems(signal), staleTime: Infinity });

export const countQuery = (api: SearchApi, request: CountRequest) =>
  queryOptions({ queryKey: ["count", request], queryFn: ({ signal }) => api.count(request, signal) });

export const parseQuery = (api: SearchApi, query: string) =>
  queryOptions({ queryKey: ["parse", query], queryFn: ({ signal }) => api.parse(query, signal), staleTime: Infinity });

export const searchQuery = (api: SearchApi, query: string, page: number) =>
  queryOptions({
    queryKey: ["search", query, page],
    queryFn: ({ signal }) => api.search({ query, page, pageSize, facets: sidebarFacets }, signal),
    placeholderData: keepPreviousData,
  });

export const deviceQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["device", id], queryFn: ({ signal }) => api.device(id, signal) });

export const hiddenQuery = (api: SearchApi, search: string, page: number, visitors: boolean) =>
  queryOptions({
    queryKey: ["hidden", search, page, visitors],
    queryFn: ({ signal }) => api.hidden({ search, page, pageSize, visitors }, signal),
    placeholderData: keepPreviousData,
  });

export const waitingQuery = (api: SearchApi, filter: WaitingFilter = {}) =>
  queryOptions({ queryKey: ["waiting", filter], queryFn: ({ signal }) => api.waiting(filter, signal), refetchInterval: 60_000 });

export const portsQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["ports", id], queryFn: ({ signal }) => api.switchPorts(id, signal), refetchInterval: 60_000 });

export const connectedQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["connected", id], queryFn: ({ signal }) => api.connected(id, signal), refetchInterval: 60_000 });

export const occupancyQuery = (api: SearchApi) =>
  queryOptions({ queryKey: ["occupancy"], queryFn: ({ signal }) => api.occupancy(signal), refetchInterval: 60_000 });

/** The device at an address, if there's one. */
export const holderQuery = (api: SearchApi, ip: string, space: string) =>
  queryOptions({
    queryKey: ["holder", ip, space],
    queryFn: async ({ signal }) => {
      const query = `${termFor("ip", ip)} ${termFor("aspace", space)} status:active,stale,provisional`;
      const [hit] = (await api.search({ query, page: 1, pageSize: 1, facets: [] }, signal)).hits;
      return hit ? { id: hit.id, name: hit.name ?? "" } : null;
    },
    staleTime: 60_000,
  });

export const daysQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["days", id], queryFn: ({ signal }) => api.days(id, signal) });

/** Asks again and again while there's a scan to wait for. */
export const scansQuery = (api: SearchApi, id: string) =>
  queryOptions({
    queryKey: ["scans", id],
    queryFn: ({ signal }) => api.scans(id, signal),
    refetchInterval: ({ state: { data } }) => (data?.scans.some(isSoon) ? 5000 : false),
  });

const isSoon = ({ state, due, blocks }: Scan) => blocks?.manualRunning || state === "underway" || (state === "planned" && due !== undefined && due.getTime() <= Date.now());

export const vulnerabilitiesQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["vulnerabilities", id], queryFn: ({ signal }) => api.vulnerabilities(id, signal) });

/** What nobody can tell about the device's software. It takes longer than the others, so only who looks at it asks. */
export const vulnerabilitiesByNameQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["vulnerabilities", id, "by-name"], queryFn: ({ signal }) => api.vulnerabilitiesByName(id, signal) });

/** Which of some devices are probably the same as another one. It's only a hint, so nobody waits for it, or hears that it failed. */
export const likelySameQuery = (api: SearchApi, ids: string[]) =>
  queryOptions({ queryKey: ["likely-same", ids], queryFn: ({ signal }) => api.likelySame(ids, signal), enabled: ids.length > 0, retry: false });

export const decisionsQuery = (api: SearchApi, id: string) =>
  queryOptions({ queryKey: ["decisions", id], queryFn: ({ signal }) => api.decisions(id, signal) });

/** Recommended updates across the organization, in priority order. */
export const updatesQuery = (api: SearchApi) =>
  queryOptions({ queryKey: ["updates"], queryFn: ({ signal }) => api.updates(signal), refetchInterval: 5 * 60_000 });

/** A fresh summary can have the same count but different devices. Keep the first page only when expanding this same summary. */
export const updateDevicesQuery = (api: SearchApi, id: string, all: boolean, summaryAt: number) =>
  queryOptions({
    queryKey: ["updates", id, all, summaryAt],
    queryFn: ({ signal }) => api.updateDevices(id, all, signal),
    placeholderData: (previous, query) => query?.queryKey[3] === summaryAt ? previous : undefined,
  });

/** Where the data about vulnerabilities is from, and how old it is. */
export const vulnerabilityDataQuery = (api: SearchApi) =>
  queryOptions({ queryKey: ["vulnerability-data"], queryFn: ({ signal }) => api.vulnerabilityData(signal), staleTime: 60_000 });

export const savedQuery = (api: SearchApi) =>
  queryOptions({ queryKey: ["saved"], queryFn: ({ signal }) => api.saved(signal) });

export const reportQuery = (api: SearchApi, request: ReportRequest) =>
  queryOptions({
    queryKey: ["report", request],
    queryFn: ({ signal }) => api.report(request, signal),
    placeholderData: keepPreviousData,
  });

/** A function that changes the saved searches, and then brings the list up to date. */
export function useSavedChange<Args extends unknown[], Result>(change: (api: SearchApi, ...args: Args) => Promise<Result>) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const { mutateAsync } = useMutation({
    mutationFn: (args: Args) => change(api, ...args),
    onSuccess: () => queries.invalidateQueries({ queryKey: ["saved"] }),
    onError: (err) => (isChanged(err) ? refreshed(queries.invalidateQueries({ queryKey: ["saved"] })) : undefined),
  });
  return (...args: Args): Promise<Result> => mutateAsync(args);
}

const none: FilterIndex = new Map();

/** The filters by name. Empty until they have loaded, which only leaves queries uncolored. */
export function useFilterIndex(): FilterIndex {
  const { data } = useQuery(filtersQuery(useSearchApi()));
  return useMemo(() => (data ? indexFilters(data) : none), [data]);
}
