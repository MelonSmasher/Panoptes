import { Untrusted } from "../../../text/Untrusted";
import type { BreakdownRow } from "../data/types";
import { nameFor } from "../parts/names";
import { nameOf } from "./values";

interface Props {
  rows: readonly Pick<BreakdownRow, "value" | "until">[];
  /** Which of them. */
  i: number;
  time: boolean;
  /** What they're values of. */
  filter: string;
}

/** One of the values. It can be from a device, so it's shown as text whatever it says. */
export function Name({ rows, i, time, filter }: Props) {
  return time ? nameOf(rows, i, true) : <Untrusted text={nameFor(filter, rows[i]!.value)} />;
}
