import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { trendsQuery, useTrendsApi } from "../../trends/data/source";
import type { Trend } from "../../trends/data/types";
import "./trendof.css";

const Spark = lazy(() => import("../../trends/Spark"));

/** The saved searches that are counted every day, by their IDs. Empty until it's known, and if that fails: charts are an extra. */
export function useTracked(): Map<string, Trend> {
  const { data } = useQuery(trendsQuery(useTrendsApi()));
  return new Map(data?.trends.flatMap((t) => (t.search ? [[t.search.id, t]] : [])));
}

/**
 * A small chart of a tracked search. It keeps its place while it loads, so that nothing moves. A page
 * can have a hundred of them, so each is only asked for once it's about to be seen.
 */
export function TrendOf({ trend }: { trend?: Trend }) {
  const place = useRef<HTMLDivElement>(null);
  const [seen, setSeen] = useState(typeof IntersectionObserver === "undefined");
  const has = Boolean(trend?.firstDay);
  useEffect(() => {
    if (seen || !place.current) return;
    const observer = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && setSeen(true), { rootMargin: "200px" });
    observer.observe(place.current);
    return () => observer.disconnect();
  }, [seen, has]);
  if (!trend || !has) return null;
  return (
    <div ref={place} className="trendof">
      {seen && (
        <Suspense>
          <Spark trend={trend} />
        </Suspense>
      )}
    </div>
  );
}
