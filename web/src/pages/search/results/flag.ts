import type { Hit } from "../data/types";
import { likelyAffected } from "../parts/affected";

export interface Flag {
  kind: "wrong" | "new";
  text: string;
  /** Which one, if there's room for that too. */
  which?: string;
}

/**
 * The one thing to know about a result, if there's something: what's wrong, and then what's new. Whether the
 * device is there at all is said next to it, by Absence. Neither may hide the other. A vulnerability that was
 * searched for has a place of its own too, so the flag is about something else then.
 */
export function flagOf(hit: Hit, told: { id: string; likely: number }[] = []): Flag | undefined {
  const worst = hit.worstVulnerability;
  if (worst?.exploited && !told.some((v) => v.id === worst.id && v.likely > 0)) return { kind: "wrong", text: likelyAffected, which: worst.id };
  if (hit.services.some((s) => s.service.noLogin) || hit.open.some((p) => p.wrong === "login")) return { kind: "wrong", text: "No password" };
  if (hit.addresses.some((a) => a.contested)) return { kind: "wrong", text: "Address used twice" };
  return hit.isNew ? { kind: "new", text: "New in 24 hours" } : undefined;
}
