// What a port of a switch says about itself, for its front and for the table below.

import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import type { SwitchPort } from "../data/network";
import { otherEnds } from "../parts/otherEnds";
import { namesOf, type Trouble } from "../parts/trouble";

export type Look = "up" | "down" | "off" | "unknown";

export function look({ admin, status }: Pick<SwitchPort, "admin" | "status">): Look {
  if (admin === "down") return "off";
  if (status === "up") return "up";
  return status === "" || status === "unknown" ? "unknown" : "down";
}

export const looks: Record<Look, string> = { up: "Up", down: "Down", off: "Switched off", unknown: "It doesn't say" };

export const state = (port: SwitchPort): string => looks[look(port)];

/** The VLANs of frames without a tag. */
export const untaggedOn = ({ untagged, pvid }: Pick<SwitchPort, "untagged" | "pvid">): number[] => (untagged.length > 0 ? untagged : pvid === undefined ? [] : [pvid]);

/** The switch on a port that nobody reads, by its name if there's only one. */
export function unreadOn(port: SwitchPort): string {
  const [end, ...others] = otherEnds(port).filter((e) => !e.read);
  return end && others.length === 0 ? `${visible(end.name)}, which no eye reads` : "a switch that no eye reads";
}

/** What's new or wrong on a port, and with whom if there's more than one. */
export function InTrouble({ trouble, alone = false }: { trouble: Trouble; alone?: boolean }) {
  return (
    <span className="faceplate__trouble">
      <span className="flag">{trouble.why}</span>
      {!alone && <Untrusted text={namesOf(trouble)} />}
    </span>
  );
}
