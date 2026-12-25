import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { TrendService, type TrendDay, type TrendPeriod } from "../../../gen/panoptes/api/v1/trend_pb";
import type * as t from "./types";

/** Asks the server. This is the only place that knows the messages it speaks in. */
export function serverApi(transport: Transport): t.TrendsApi {
  const api = createClient(TrendService, transport);
  return {
    async trends(signal) {
      const { trends, keptDays } = await api.listTrends({}, { signal });
      return {
        keptDays,
        trends: trends.map(({ trendId, name, savedSearch, filters, firstDay, lastDay, problem }) => ({
          id: trendId,
          name: name || trendId,
          search: savedSearch && { id: savedSearch.id, name: savedSearch.name },
          filters,
          firstDay,
          lastDay,
          problem: problem || undefined,
        })),
      };
    },
    async course({ trendId, filter, period, compareWith }, signal) {
      const found = await api.getTrend({ trendId, filter, period, compareWith }, { signal });
      return {
        period: stretch(found.period),
        compared: found.compared && stretch(found.compared),
        changes: found.queryChanges.map(({ day, query }) => ({ day, query })),
      };
    },
    async compare(from, until, signal) {
      const found = await api.compareDays({ from, until }, { signal });
      return {
        from: found.from && day(found.from),
        until: found.until && day(found.until),
        differences: found.differences.map(({ trendId, filter, value, label, before, after, query, newQuery }) => ({
          trendId, filter, value, label: label || value, before, after, query, newQuery,
        })),
        more: found.more,
        newQuery: found.newQuery,
        goneQuery: found.goneQuery,
      };
    },
    async track(savedSearchId, filters, removeFilters = []) {
      await api.trackSearch({ savedSearchId, filters, removeFilters });
    },
    async untrack(savedSearchId) {
      await api.untrackSearch({ savedSearchId });
    },
  };
}

const stretch = (from?: TrendPeriod): t.Stretch => ({
  days: (from?.days ?? []).map(day),
  lines: (from?.lines ?? []).map(({ value, label, query, devices, average }) => ({
    value,
    label: label || value,
    query,
    devices: devices.map((n) => (n < 0 ? undefined : n)),
    average,
  })),
});

const day = ({ day: name, countedAt, complete, outages }: TrendDay): t.Day => ({
  day: name,
  counted: countedAt && timestampDate(countedAt),
  complete,
  outages: outages.map(({ eye, site, minutes }) => ({ eye: eye?.name || eye?.id || "", site: site?.name ?? "", minutes })),
});
