import type { CSSProperties } from "react";
import { useWidth } from "../../../parts/useWidth";
import { visible } from "../../../text/untrusted";
import type { Gear } from "../data/types";
import { byDoing, doing, needsLook, placeOf, titleOf } from "./networks";

/** Solid is read, red isn't as it should be, and the rest is hollow. Nothing stands there for what was left out, or might be anything. */
export const lookOf = (g: Gear) => (doing(g) === "read" ? "solid" : ["unread", "partly", "refused"].includes(doing(g)) ? "wrong" : ["left", "away", "excluded", "maybe"].includes(doing(g)) ? undefined : "hollow");

/** The addresses of a network from left to right, with a bar for each device that's network gear. */
export function GearBars({ cidr, all, was = false }: { cidr: string; all: Gear[]; was?: boolean }) {
  const [box, width] = useWidth<HTMLDivElement>(1020);
  const said = byDoing(all).map(({ what, gear }) => titleOf(what, gear.length));
  // As wide as an address of a /24. A hollow one and a red one have to be made out as such, also on a phone.
  const wideOf = (look: string) => Math.max(look === "solid" ? 1 : 4, Math.min(10, Math.floor(width / 256)));
  return (
    <div ref={box} className={was ? "gearbars gearbars--was" : "gearbars"} role="img" aria-label={`${visible(cidr)}: ${said.join(", ") || "nothing found yet"}`}>
      {all
        .toSorted((a, b) => Number(needsLook(a)) - Number(needsLook(b)))
        .map((g) => {
          const [look, at] = [lookOf(g), placeOf(cidr, g.addresses[0]!)];
          if (!look || at === undefined) return null;
          const wide = wideOf(look);
          return <i key={g.addresses[0]} className={`gearbars__${look}`} style={{ left: Math.min(Math.round(at * width), width - wide), width: wide } as CSSProperties} />;
        })}
    </div>
  );
}
