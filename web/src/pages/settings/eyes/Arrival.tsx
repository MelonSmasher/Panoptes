import type { ReactNode } from "react";
import { Untrusted } from "../../../text/Untrusted";

interface Props {
  what: "eye" | "worker";
  /** The one that has used the token. */
  one?: { name: string; state: string; problems?: string[] };
  /** When the token stops working. */
  expires: Date;
  /** Makes another token, if that one wasn't used in time. */
  again: ReactNode;
  /** What to do once it's up. */
  next: ReactNode;
}

/** Waits for something that enrolls on another host, and says how far it has got. */
export function Arrival({ what, one, expires, again, next }: Props) {
  const expired = !one && expires.getTime() < Date.now();
  const here = one !== undefined && one.state !== "waiting" && one.state !== "offline";
  return (
    <section className={here ? "arrival arrival--here" : "arrival"} aria-label="Whether it has worked">
      <span className="arrival__mark" aria-hidden="true" />
      <div className="arrival__words">
        <div role="status">
          {expired ? (
            <p>The token has expired, and no {what} used it.</p>
          ) : !one ? (
            <p>Waiting for the {what} to enroll…</p>
          ) : !here ? (
            <p>
              <Untrusted text={one.name} /> has enrolled. Waiting for it to start…
            </p>
          ) : (
            <p>
              <strong>
                <Untrusted text={one.name} /> is up.
              </strong>
            </p>
          )}
        </div>
        {here &&
          one.problems?.map((problem) => (
            <p key={problem} className="entry__alarm">
              <Untrusted text={problem} />
            </p>
          ))}
        {here && next}
        {expired && again}
      </div>
    </section>
  );
}
