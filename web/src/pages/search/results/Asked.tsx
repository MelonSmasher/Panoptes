import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { countQuery, vulnerabilityDataQuery } from "../data/queries";
import type { AskedVulnerability, Hit } from "../data/types";
import { likelyOnly } from "../parts/asked";
import { hasData } from "../parts/Sources";
import { addTerm, searchPath } from "../query/build";

/** Where on a device's page a vulnerability is. */
const pathOf = (hit: Hit, { id }: AskedVulnerability) => `/device/${encodeURIComponent(hit.id)}/vulnerabilities#${encodeURIComponent(id)}`;

/** Red is for what's known to be exploited, as everywhere, and only if the device has it as far as its version tells. */
const isUrgent = (v: AskedVulnerability) => v.exploited && v.likely > 0;

const software = ({ places: [first] }: AskedVulnerability): string => (first && `${first.product} ${first.version}`.trim()) || "Something";
const others = ({ likely, possible }: AskedVulnerability): string => (likely + possible > 1 ? ` and ${likely + possible - 1} more` : "");

/** The software that has it: "OpenSSH 9.2p1 on port 22, and 2 more". */
const where = (v: AskedVulnerability): string => (v.places[0] ? `${software(v)} on port ${v.places[0].port}${others(v) && `,${others(v)}`}` : "");

/** What a result says about the vulnerabilities that were searched for: how sure that is, and why. */
export function Asked({ hit }: { hit: Hit }) {
  if (hit.asked.length === 0) return null;
  return (
    <ul className="result__asked">
      {hit.asked.map((v) => (
        <li key={v.id}>
          <Link className={isUrgent(v) ? "flag" : undefined} to={pathOf(hit, v)}>
            {v.likely > 0 ? "Likely affected by" : "May have"} {v.id}
          </Link>
          <span className="quiet">
            <Untrusted text={where(v)} />
          </span>
        </li>
      ))}
    </ul>
  );
}

/** The same in one line. All of them have what was searched for, so it only says how sure that is, and at which port. */
export function AskedLine({ hit }: { hit: Hit }) {
  const [v] = hit.asked;
  if (!v) return null;
  const [first] = v.places;
  return (
    <Link className={isUrgent(v) ? "flag row__asked" : "row__asked"} to={pathOf(hit, v)}>
      {v.likely > 0 ? "Likely" : "Possible"}
      {first && ` on port ${first.port}${others(v)}`}
      {first && (
        <span className="row__which">
          : <Untrusted text={software(v)} />
        </span>
      )}
    </Link>
  );
}

/** How sure a search for a CVE is, below the number of devices that it finds. */
export function HowSure({ query, devices, likely }: { query: string; devices: number; likely: number }): ReactNode {
  const only = <Link to={searchPath(addTerm(query, likelyOnly))}>{likely.toLocaleString("en")}</Link>;
  if (likely >= devices) return "Likely, going by the versions that they give. Nobody has tested them.";
  if (likely === 0) return `Only possible for ${devices === 1 ? "it" : "each of them"}: something speaks against it, often a distribution that repairs old versions.`;
  return (
    <>
      Likely for {only} of them, going by their versions, and only possible for the other {(devices - likely).toLocaleString("en")}.
    </>
  );
}

const uncheckedQuery = "vuln.unchecked:true";

/** Nobody has it, as far as anybody knows. That isn't the same as that nobody has it. */
export function NobodyKnown({ cve, more }: { cve: string; more: ReactNode }) {
  const api = useSearchApi();
  const { data } = useQuery(vulnerabilityDataQuery(api));
  const unchecked = useQuery(countQuery(api, { query: uncheckedQuery, facets: [] })).data?.devices;
  if (data && !hasData(data)) {
    return (
      <Notice title={`Nobody can say who has ${cve}`}>
        <p>
          There's nothing to compare the versions of your software with yet. That data comes from the internet, so it's only fetched once
          whoever runs this installation turns it on: <code>setup.sh --vulnerabilities</code>
        </p>
      </Notice>
    );
  }
  return (
    <Notice title={`No device is known to have ${cve}`} actions={more}>
      {unchecked !== undefined && unchecked > 0 ? (
        <p>
          <Link to={searchPath(uncheckedQuery)}>
            {unchecked.toLocaleString("en")} {unchecked === 1 ? "device" : "devices"}
          </Link>{" "}
          {unchecked === 1 ? "has" : "have"} software that doesn't say its version, so nobody can say whether {unchecked === 1 ? "it has" : "they have"} it.
        </p>
      ) : (
        <p>None of your devices gives a version that has it, or that may have it.</p>
      )}
    </Notice>
  );
}
