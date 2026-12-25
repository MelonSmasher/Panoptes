import type { CSSProperties } from "react";
import { counted } from "../../../parts/words";
import type { Steps } from "../data/types";
import { nameOf } from "./period";

/** In pixels: how high the bars get, and how high one event is as long as there's room. */
const [tallest, one] = [62, 16];

interface Props {
  steps: Steps;
  /** How many events there were in each step, and how many of them are urgent. */
  counts: number[];
  urgent: number[];
  labelEvery: number;
  now: Date;
}

/** When it happened: a bar for each hour or day, nothing for an empty one, and red for what's urgent. */
export function Hours({ steps, counts, urgent, labelEvery, now }: Props) {
  const height = Math.min(one, tallest / Math.max(1, ...counts));
  const said = counts.flatMap((n, i) => (n > 0 ? [`${nameOf(steps, i)}: ${n.toLocaleString("en")}${urgent[i] ? `, ${urgent[i]} urgent` : ""}`] : []));
  const bar = (n: number) => ({ "--height": `${Math.max(2, Math.round(n * height))}px` }) as CSSProperties;
  return (
    <div className="hours" role="img" aria-label={said.length > 0 ? `When it was. ${said.join(". ")}` : `${counted(0, "event")} in this time`}>
      {counts.map((n, i) => {
        const red = Math.min(urgent[i] ?? 0, n);
        const later = steps.from.getTime() + i * steps.seconds * 1000 > now.getTime();
        return (
          <div key={i} className={later ? "hours__later" : undefined}>
            {red > 0 && <i className="hours__urgent" style={bar(red)} />}
            {n - red > 0 && <i style={bar(n - red)} />}
            <span>{i % labelEvery === 0 && nameOf(steps, i)}</span>
          </div>
        );
      })}
    </div>
  );
}
