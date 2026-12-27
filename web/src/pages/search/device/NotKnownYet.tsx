import { useQuery } from "@tanstack/react-query";
import { useContext, type ReactNode } from "react";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { useKeptItems } from "../../../parts/Kept";
import { usePanels } from "../../../parts/Panels";
import { Part } from "../../../parts/Section";
import { FactList } from "../../../parts/Table";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { vulnerabilitiesByNameQuery } from "../data/queries";
import type { SoftwareByName, VulnerabilityByName } from "../data/vulnerabilities";
import { AtTheNVD, Change, Suppress } from "./Vulnerabilities";
import { VulnerabilityTable } from "./VulnerabilityTable";
import { OnPorts } from "./WhatToUpdate";

/**
 * What vulnerabilities name, while nobody can tell whether the device has them: because nobody can compare the
 * versions that they give, or because the software doesn't say its own. One line for each piece of software,
 * so that dozens of maybes don't bury what's likely.
 */
export function NotKnownYet({ deviceId }: { deviceId: string }) {
  const { data: software, error, refetch } = useQuery(vulnerabilitiesByNameQuery(useSearchApi(), deviceId));
  if (error && !software) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  if (!software || software.length === 0) return null;
  return (
    <Part
      title={`Not known yet (${software.reduce((n, s) => n + s.total, 0).toLocaleString("en")})`}
      intro="It isn't clear whether the versions on this device have these."
    >
      <Kept>
        {software.map((s) => (
          <section className="software" key={`${s.product} ${s.version ?? ""}`}>
            <div className="software__head">
              <h3>
                <Untrusted text={nameOf(s)} />
              </h3>
              <p>
                {sentence(s)} <OnPorts ports={s.ports} />
              </p>
              {s.exploited > 0 && (
                <p className="entry__alarm">
                  {s.total === 1 ? "It's" : s.exploited === 1 ? "One of them is" : `${s.exploited.toLocaleString("en")} of them are`} known to be exploited elsewhere.
                </p>
              )}
            </div>
            <details className="more">
              <summary>{s.total === 1 ? "Show it" : `Show all ${s.total.toLocaleString("en")}`}</summary>
              <VulnerabilityTable label={nameOf(s)} vulnerabilities={s.vulnerabilities} unnamed={s.total - s.vulnerabilities.length} open={(v) => <Details vulnerability={v} deviceId={deviceId} />} />
            </details>
          </section>
        ))}
      </Kept>
    </Part>
  );
}

/** Whatever is in here stays for as long as somebody has a form open in it. */
const Kept = ({ children }: { children: ReactNode }) => useKeptItems(children);

const nameOf = ({ product, version = "" }: SoftwareByName) => `${product} ${version}`.trim();

function sentence({ version, total }: SoftwareByName): string {
  const one = total === 1;
  const many = one ? "One vulnerability" : `${total.toLocaleString("en")} vulnerabilities`;
  if (version === undefined) {
    return `It doesn't tell its version. ${many} in it became known in the last 90 days.`;
  }
  return `${many} ${one ? "has" : "have"} been reported in it without clear versions.`;
}

function Details({ vulnerability: v, deviceId }: { vulnerability: VulnerabilityByName; deviceId: string }) {
  const api = useSearchApi();
  const change = useContext(Change);
  const edits = mayEdit(useSession().session);
  const { buttons, panel } = usePanels(
    [
      {
        name: "Suppress",
        panel: (close) => (
          // Whoever decides now doesn't know yet whether it's there. So it comes back by itself, unless they choose otherwise.
          <Suppress
            ports={v.openPorts}
            days={90}
            close={close}
            save={(settings) => change(api.suppress({ ...settings, deviceId, vulnerability: v.id }), `${v.id} is suppressed.`)}
          />
        ),
      },
    ],
    v.id,
  );
  const facts: [string, ReactNode][] = [["More about it", <AtTheNVD key="nvd" id={v.id} published={v.published} />]];
  if (v.says) facts.unshift(["Versions, says the vendor", <Untrusted key="says" text={v.says} />]);
  return (
    <>
      <p className="opened__text">
        <Untrusted text={v.description} />
      </p>
      <FactList facts={facts} />
      {edits && <div className="opened__do">{buttons}</div>}
      {edits && panel}
    </>
  );
}
