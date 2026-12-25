import { Fragment } from "react";
import { Pivot } from "../pages/search/parts/Pivot";
import { called } from "./words";

const joins = new Intl.ListFormat("en");
/** What to call one without a name, by its filter. */
const kinds: Record<string, string> = { eye: "eye", aspace: "address space", switch: "switch" };

/** Several of something in a sentence, each of which finds the devices that share it. */
export function Pivots({ filter, of }: { filter: string; of: (string | { id: string; name: string })[] }) {
  let at = 0;
  return joins.formatToParts(of.map(() => "x")).map((part, i) => {
    if (part.type !== "element") return <Fragment key={i}>{part.value}</Fragment>;
    const one = of[at++]!;
    if (typeof one === "string") return <Pivot key={i} filter={filter} value={one} />;
    return <Pivot key={i} filter={filter} value={one.name || one.id} label={called(one, kinds[filter])} />;
  });
}
