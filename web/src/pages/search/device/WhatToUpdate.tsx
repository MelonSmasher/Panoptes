import { Entries, Entry, Part } from "../../../parts/Section";
import { Untrusted } from "../../../text/Untrusted";
import type { Update } from "../data/vulnerabilities";
import { Pivot } from "../parts/Pivot";

/** One line for each piece of software: nobody repairs hundreds of vulnerabilities, they install one update. */
export function WhatToUpdate({ updates }: { updates: Update[] }) {
  if (updates.length === 0) return null;
  return (
    <Part
      title="What to update"
      intro="To the lowest version that has nothing likely, as far as anybody knows today."
    >
      <Entries>
        {updates.map((u) => (
          <Entry key={`${u.product} ${u.version} ${u.ports.join()}`} name={sentence(u)}>
            {u.exploited > 0 && (
              <p className="entry__alarm">
                {u.vulnerabilities === 1 ? "It has one that's" : `${u.exploited === 1 ? "One" : u.exploited.toLocaleString("en")} of its vulnerabilities ${u.exploited === 1 ? "is" : "are"}`} known to be exploited elsewhere.
              </p>
            )}
            <p>
              {ends(u)} It's on {u.ports.length > 1 ? "ports" : "port"}{" "}
              {u.ports.map((port, i, all) => (
                <span key={port}>
                  {i > 0 && (i === all.length - 1 ? " and " : ", ")}
                  <Pivot filter="port" value={String(port)} />
                </span>
              ))}
              .
            </p>
            {u.oldestCounted && (
              <p>
                The maker only looks at versions from <Untrusted text={u.oldestCounted} /> on, so this one can have more than what's listed here.
              </p>
            )}
          </Entry>
        ))}
      </Entries>
      <p className="entry__aside vulnerabilities__how">What's part of a device comes with its maker's next firmware.</p>
    </Part>
  );
}

function ends({ atLeast, vulnerabilities, critical, unrepaired }: Update): string {
  const many = vulnerabilities.toLocaleString("en");
  if (atLeast && unrepaired > 0) {
    const others = unrepaired === 1 ? "the other one, which attackers use" : `the other ${unrepaired.toLocaleString("en")}, which attackers use`;
    return `That ends ${(vulnerabilities - unrepaired).toLocaleString("en")} of its ${many} likely vulnerabilities. No repair is known for ${others}.`;
  }
  if (vulnerabilities === 1) return `${atLeast ? "That ends its only" : "It has one"} likely vulnerability${critical ? ", which is critical" : ""}.`;
  return `${atLeast ? `That ends all ${many} of its` : `It has ${many}`} likely vulnerabilities${critical ? `, ${critical === 1 ? "one" : critical.toLocaleString("en")} of them critical` : ""}.`;
}

function sentence({ product, version, atLeast, later }: Update): string {
  const software = `${product || "the software"} ${version}`.trim();
  if (!atLeast) return `There's no known repair for ${software}`;
  return later ? `Update ${software} to a version after ${atLeast}` : `Update ${software} to at least ${atLeast}`;
}
