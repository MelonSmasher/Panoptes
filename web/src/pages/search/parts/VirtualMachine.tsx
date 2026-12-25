import { capital } from "../../../parts/words";
import type { HitFacts } from "../data/types";
import { Pivot } from "./Pivot";

/** Says that it's a virtual machine, and on what, with links to all others and to all on the same. */
export function VirtualMachine({ of, starts = false }: { of: NonNullable<HitFacts["virtual"]>; /** It begins a line. */ starts?: boolean }) {
  const { key, value, probably, onProbably } = of;
  const before = probably ? "probably a " : "";
  return (
    <>
      {before && <span className="facts__plain">{starts ? capital(before) : before}</span>}
      <Pivot filter="virtual" value="yes" label={starts && !before ? "Virtual machine" : "virtual machine"} />
      {value && (
        <>
          <span className="facts__plain">{probably ? ", on " : onProbably ? ", probably on " : " on "}</span>
          <Pivot filter="virtual" value={key} label={value} />
        </>
      )}
    </>
  );
}
