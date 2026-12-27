import { Eye as EyeIcon, type EyeState as Look } from "../../../shell/Eye";
import type { Eye, EyeState } from "../data/types";

const looks: Record<EyeState, { eye: Look; words: string }> = {
  online: { eye: "open", words: "Online" },
  degraded: { eye: "half", words: "Something's wrong" },
  waiting: { eye: "half", words: "Enrolled, not heard from yet" },
  offline: { eye: "closed", words: "Offline" },
  revoked: { eye: "closed", words: "Revoked" },
};

/** How an eye is doing, as an eye: open while it reports, and closed once it doesn't. Say it in words too. */
export function EyeStatusMark({ state }: { state: EyeState }) {
  return (
    <span className={state === "degraded" || state === "offline" ? "eyemark eyemark--alarm" : "eyemark"} title={looks[state].words} aria-hidden="true">
      <EyeIcon state={looks[state].eye} />
    </span>
  );
}

export function eyeWords(state: EyeState): string {
  return looks[state].words;
}

/** Whether its state or its problems say already when it was heard last. */
export const saysWhen = ({ state, problems }: Eye): boolean => state !== "revoked" && (state !== "offline" || problems.length > 0);
