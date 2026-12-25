import { queryOptions } from "@tanstack/react-query";
import { defineSource } from "../../../api/source";
import { sampled, sampleIsFull, sampleIsNew } from "../../../auth/sample";
import { createSampleMap } from "./sample";
import { serverApi } from "./server";
import type { MapApi, Pick } from "./types";

const [useMapApi, Source] = defineSource<MapApi>((transport) =>
  import.meta.env.VITE_SAMPLE === "true" ? sampled(createSampleMap({ empty: sampleIsNew(), full: sampleIsFull() })) : serverApi(transport),
);

export { useMapApi };

/** Supplies another source of data, for tests. */
export const MapApiProvider = Source.Provider;

export const sitesQuery = (api: MapApi) => queryOptions({ queryKey: ["map", "sites"], queryFn: ({ signal }) => api.sites(signal) });

export const mapQuery = (api: MapApi, siteId: string) =>
  queryOptions({ queryKey: ["map", siteId], queryFn: ({ signal }) => api.map(siteId, signal), refetchInterval: 60_000 });

/** It isn't asked for again by itself: somebody is reading it, and may be about to act on it. */
export const pullQuery = (api: MapApi, pick: Pick) =>
  queryOptions({ queryKey: ["map", "pull", pick], queryFn: ({ signal }) => api.pull(pick, signal), staleTime: 60_000, retry: false });
