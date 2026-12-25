import { useQuery } from "@tanstack/react-query";
import { useSession } from "../../../auth/SessionGate";
import { whenWords } from "../../../parts/dates";
import { called, counted } from "../../../parts/words";
import { useSearchApi } from "../data/context";
import type { Hit } from "../data/types";
import { termFor } from "../query/build";
import { flagOf } from "../results/flag";
import { isHere } from "./presence";

/** As many as a search returns at once, and how many times it's asked for more. */
const mostHits = 100;
const mostPages = 10;

/**
 * The devices of a switch, for what's new or wrong on its ports. And what to say if that isn't all of it, or a port without a
 * mark would look fine: nobody has looked yet, or what's marked is from before.
 */
export function useDevicesOn(id?: string): { hits: Hit[]; missing?: string; looking: boolean } {
  const search = useSearchApi();
  const { searchOff } = useSession().session;
  const here = id && termFor("switch", id);
  const { data, error, dataUpdatedAt, isLoading } = useQuery({
    queryKey: ["map", "trouble", here],
    async queryFn({ signal }) {
      const ask = (query: string, page: number) => search.search({ query, page, pageSize: mostHits, facets: [] }, signal);
      // Those with the worst come first, in case there are more than anybody asks for.
      const [urgent, first] = await Promise.all([ask(`${here} vuln.kev:true vuln.confidence:likely`, 1), ask(here!, 1)]);
      const rest = await Promise.all(Array.from({ length: Math.min(first.lastPage, mostPages) - 1 }, (_, i) => ask(here!, i + 2)));
      const all = [first, ...rest].flatMap((r) => r.hits);
      return { hits: [...new Map([...urgent.hits, ...all].map((h) => [h.id, h])).values()], unasked: Math.max(0, first.devices - all.length) };
    },
    enabled: Boolean(here) && !searchOff,
    retry: false,
    refetchInterval: 60_000,
  });
  const missing = searchOff
    ? "What's new or wrong isn't marked, because it takes a search to find that, and search is off."
    : error && !data
      ? "What's new or wrong isn't marked, because the search doesn't answer."
      : [
          error && `What's new or wrong is as of ${whenWords(new Date(dataUpdatedAt)).replace(/^(at|on) /, "")}, because the search doesn't answer any more.`,
          data && data.unasked > 0 && `What's new or wrong may be missing for ${counted(data.unasked, "device")}: there are too many on this switch to look at all of them.`,
        ]
          .filter(Boolean)
          .join(" ") || undefined;
  return { hits: data?.hits ?? [], missing, looking: isLoading };
}

/** What's new or wrong on a port, by the port's name. */
export interface Trouble {
  /** Whom it's about, the worst one first. */
  names: string[];
  why: string;
}

/** Where on this switch something is new or wrong, going by the devices there. */
export function troubleOn(id: string | undefined, hits: Hit[]): Map<string, Trouble> {
  const found = new Map<string, Trouble>();
  // What's wrong comes before what's new. Whoever isn't there doesn't make a port red.
  const flagged = hits.flatMap((hit) => {
    const flag = flagOf(hit);
    return flag && isHere(hit) ? [{ hit, flag }] : [];
  });
  for (const { hit, flag } of flagged.toSorted((a, b) => Number(a.flag.kind === "new") - Number(b.flag.kind === "new"))) {
    const name = hit.name ?? hit.addresses[0]?.ip ?? hit.macs[0] ?? called({});
    for (const { switch: at, port } of hit.locations) {
      if (at.id !== id) continue;
      const before = found.get(port);
      if (before) before.names.push(name);
      else found.set(port, { names: [name], why: flag.text });
    }
  }
  return found;
}

/** Whom it's about: "tank and 3 more". */
export const namesOf = ({ names }: Trouble): string => `${names[0]}${names.length > 1 ? ` and ${names.length - 1} more` : ""}`;
