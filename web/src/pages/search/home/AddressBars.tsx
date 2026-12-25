import type { CSSProperties } from "react";
import type { RangeOccupancy } from "../data/occupancy";
import { barAt, heightOf, look, wasUsed } from "./bars";

interface Props {
  range: RangeOccupancy;
  /** How wide all of it is, in pixels. */
  width: number;
  /** The one that somebody is on. */
  at?: number;
  /** For a strip that isn't as high as the others. */
  scale?: number;
}

/** A bar for everything in a range that isn't free. */
export function AddressBars({ range, width, at, scale = 1 }: Props) {
  const { parts } = range;
  return parts.map((part, i) => {
    const shape = look(part);
    if (shape === "free") return null;
    const style = { ...barAt(range, i, width), "--at": i / parts.length, "--height": `${heightOf(range, part) * scale}px` } as CSSProperties;
    return <i key={i} className={`bars__${shape}${wasUsed(range, part) ? " bars__was" : ""}${i === at ? " bars__at" : ""}`} style={style} />;
  });
}
