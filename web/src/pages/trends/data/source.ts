import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import { defineSource } from "../../../api/source";
import { sampled, sampleIsNew } from "../../../auth/sample";
import { kindName } from "../../search/parts/names";
import { createSampleTrends } from "./sample";
import { serverApi } from "./server";
import type { CourseRequest, Stretch, TrendsApi } from "./types";

const [useTrendsApi, Source] = defineSource<TrendsApi>((transport) =>
  import.meta.env.VITE_SAMPLE === "true" ? sampled(createSampleTrends({ empty: sampleIsNew() })) : serverApi(transport),
);

export { useTrendsApi };

/** Supplies another source of data, for tests. */
export const TrendsApiProvider = Source.Provider;

export const trendsQuery = (api: TrendsApi) => queryOptions({ queryKey: ["trends"], queryFn: ({ signal }) => api.trends(signal) });

/** Types of devices go by the names that people have for them, here as on every page. */
const said = <T extends { label: string }>(one: T, trendId: string, filter: string): T => (trendId === "type" || filter === "device.type" ? { ...one, label: kindName(one.label) } : one);

export const courseQuery = (api: TrendsApi, request: CourseRequest) =>
  queryOptions({
    queryKey: ["trends", "course", request],
    async queryFn({ signal }) {
      const { period, compared, ...rest } = await api.course(request, signal);
      const named = ({ days, lines }: Stretch): Stretch => ({ days, lines: lines.map((line) => said(line, request.trendId, request.filter)) });
      return { ...rest, period: named(period), compared: compared && named(compared) };
    },
    // Another time of the same trend can stay up while its own numbers load: it has its own dates. Another trend's would be under a wrong name.
    placeholderData: (before, query) => {
      const was = query?.queryKey[2] as CourseRequest | undefined;
      return was?.trendId === request.trendId && was.filter === request.filter ? before : undefined;
    },
  });

export const compareQuery = (api: TrendsApi, from: string, until: string) =>
  // It names the two days, so other days' numbers would be wrong.
  queryOptions({
    queryKey: ["trends", "compare", from, until],
    async queryFn({ signal }) {
      const found = await api.compare(from, until, signal);
      return { ...found, differences: found.differences.map((d) => said(d, d.trendId, d.filter)) };
    },
  });

/** A function that changes which searches are tracked, and then brings the page up to date. */
export function useTrendsChange<Args extends unknown[]>(change: (api: TrendsApi, ...args: Args) => Promise<void>) {
  const api = useTrendsApi();
  const queries = useQueryClient();
  const { mutateAsync } = useMutation({
    mutationFn: (args: Args) => change(api, ...args),
    onSuccess: () => queries.invalidateQueries({ queryKey: ["trends"] }),
  });
  return (...args: Args): Promise<void> => mutateAsync(args);
}
