import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { visible } from "../../text/untrusted";
import { courseQuery, useTrendsApi } from "./data/source";
import type { Trend } from "./data/types";
import { addDays, today } from "./days";
import { Bars } from "./Bars";
import { summary } from "./plot";
import "./spark.css";

const length = 30;

/** How many devices a tracked search found each day of the last month, small enough for a tile. It leads to the whole chart. */
export default function Spark({ trend }: { trend: Trend }) {
  const until = today();
  const { data: course, error } = useQuery(courseQuery(useTrendsApi(), { trendId: trend.id, filter: "", period: { from: addDays(until, 1 - length), until } }));
  const line = course?.period.lines[0];
  // It's an extra, so a failure doesn't get in the way of what it's next to.
  if (error || (course && !line)) return null;
  const words = `${length} days, up to ${line ? Math.max(...line.devices.map((n) => n ?? 0)).toLocaleString("en") : "…"}`;
  return (
    <Link
      className="spark"
      to={`/trends?${new URLSearchParams({ of: trend.id })}`}
      aria-label={`${words}: ${visible(trend.name)}${line ? `, ${summary(line, course!.period.days)}` : ""}`}
    >
      {line && <Bars line={line} days={course!.period.days} height={28} />}
      <span className="spark__days">{words}</span>
    </Link>
  );
}
