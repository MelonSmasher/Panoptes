import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../parts/Pivot";
import { titleOf, whatItEnds, type Software } from "./bySoftware";

/** The head of some software with vulnerabilities: what to do about it, how many that ends, and where it is. */
export function WhatToUpdate({ software, caveats = [] }: { software: Software; caveats?: string[] }) {
  const { update, ports, vulnerabilities, parts = [] } = software;
  return (
    <div className="software__head">
      <h3>
        <Untrusted text={titleOf(software)} />
      </h3>
      {(update || ports.length > 0) && (
        <p>
          {update && <span className={update.exploited > 0 ? "entry__alarm" : undefined}>{whatItEnds(update, vulnerabilities, parts.length > 1)} </span>}
          <OnPorts ports={ports} />
        </p>
      )}
      {update?.oldestCounted && (
        <p>
          The maker only looks at versions from <Untrusted text={update.oldestCounted} /> on.
        </p>
      )}
      {caveats.map((caveat) => (
        <p key={caveat}>
          <Untrusted text={caveat} />
        </p>
      ))}
    </div>
  );
}

/** Nothing for what the device runs itself, which is on no port. */
export function OnPorts({ ports }: { ports: number[] }) {
  if (ports.length === 0) return null;
  return (
    <span>
      On {ports.length > 1 ? "ports" : "port"}{" "}
      {ports.map((port, i, all) => (
        <span key={port}>
          {i > 0 && (i === all.length - 1 ? " and " : ", ")}
          <Pivot filter="port" value={String(port)} />
        </span>
      ))}
      .
    </span>
  );
}
