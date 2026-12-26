import { counted, list } from "../../../parts/words";
import type { Event } from "../data/types";

type Trouble = Extract<NonNullable<Event["detail"]>, { kind: "search_trouble" }>;

const were = (n: number, what: string) => n > 0 && `${n.toLocaleString("en")} ${n === 1 ? "was" : "were"} ${what}`;

/** Says that searches don't work, or what the index had wrong. */
export function searchTrouble({ problem, devices, missing, old, extra, again }: Trouble) {
  if (problem) return { who: "Searches", what: `Don't work, because ${problem}. Alert rules that go by a search find nothing meanwhile` };
  const wrong = list([were(missing, "missing"), were(old, "out of date"), were(extra, "in it although they're gone")].filter((s) => s !== false));
  return {
    who: "The search",
    what: `Had devices wrong, and is being put right. Of ${counted(devices, "device")}, ${wrong}${again > 0 ? `. ${again.toLocaleString("en")} of them had been put right a day before` : ""}`,
  };
}
