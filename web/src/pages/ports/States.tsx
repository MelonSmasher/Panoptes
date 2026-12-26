import { Bar, type BarPart } from "./Bar";
import { states } from "./choices";
import type { PortPage, PortState } from "./data/types";
import { stateWords } from "./words";

interface Props {
  counts?: Pick<PortPage, "total" | "states">;
  chosen?: PortState;
  pressed?: PortState;
  onChoose(state: PortState): void;
}

const looks: Record<PortState, BarPart["look"]> = { up: "solid", down: "hollow", switched_off: "faint" };

/** How many ports are up, down, and switched off. */
export function States({ counts, chosen, pressed, onChoose }: Props) {
  const silent = counts ? counts.total - states.reduce((sum, state) => sum + counts.states[state], 0) : 0;
  const parts = counts && [
    ...states.map((state): BarPart => ({ name: state, count: counts.states[state], words: stateWords[state].toLowerCase(), look: looks[state] })),
    { name: "silent", count: silent, words: "don't say", look: "faint" as const, still: true },
  ];
  return <Bar label="Ports by state" parts={parts} chosen={chosen} pressed={pressed} onPress={(state) => onChoose(state as PortState)} />;
}
