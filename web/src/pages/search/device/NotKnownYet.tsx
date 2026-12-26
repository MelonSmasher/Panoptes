import { useQuery } from "@tanstack/react-query";
import { useContext, useState } from "react";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { usePanels } from "../../../parts/Panels";
import { Entries, Entry, Part } from "../../../parts/Section";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { vulnerabilitiesByNameQuery } from "../data/queries";
import type { SoftwareByName, VulnerabilityByName } from "../data/vulnerabilities";
import { Pivot } from "../parts/Pivot";
import { AtTheNVD, Change, HowBad, shown, Suppress } from "./Vulnerabilities";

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
      intro="It isn't clear whether the versions on this device have these, so they only cause an alert if attackers use one."
    >
      <Entries>
        {software.map((s) => (
          <Entry key={`${s.product} ${s.version ?? ""}`} name={`${s.product} ${s.version ?? ""}`.trim()}>
            <p>
              {sentence(s)} {s.ports.length === 0 ? "It's what the device runs itself" : `It's on ${s.ports.length > 1 ? "ports" : "port"} `}
              {s.ports.map((port, i, all) => (
                <span key={port}>
                  {i > 0 && (i === all.length - 1 ? " and " : ", ")}
                  <Pivot filter="port" value={String(port)} />
                </span>
              ))}
              .
            </p>
            {s.exploited > 0 && (
              <p className="entry__alarm">
                {s.total === 1 ? "It's" : s.exploited === 1 ? "One of them is" : `${s.exploited.toLocaleString("en")} of them are`} known to be exploited elsewhere.
              </p>
            )}
            <details className="more">
              <summary>{s.total === 1 ? "Show it" : `Show all ${s.total.toLocaleString("en")}`}</summary>
              <List deviceId={deviceId} software={s} />
            </details>
          </Entry>
        ))}
      </Entries>
    </Part>
  );
}

function sentence({ version, total }: SoftwareByName): string {
  const one = total === 1;
  const many = one ? "One vulnerability" : `${total.toLocaleString("en")} vulnerabilities`;
  if (version === undefined) {
    return `It doesn't tell its version. ${many} in it became known in the last 90 days.`;
  }
  return `${many} ${one ? "has" : "have"} been reported in it without clear versions.`;
}

function List({ deviceId, software }: { deviceId: string; software: SoftwareByName }) {
  const [all, setAll] = useState(false);
  const { vulnerabilities, total } = software;
  const some = all ? vulnerabilities : vulnerabilities.slice(0, shown);
  return (
    <>
      <ul className="by-name">
        {some.map((v) => (
          <One key={v.id} vulnerability={v} deviceId={deviceId} />
        ))}
      </ul>
      {some.length < vulnerabilities.length && (
        <button className="button button--quiet vulnerabilities__more" type="button" onClick={() => setAll(true)}>
          Show the other {(vulnerabilities.length - some.length).toLocaleString("en")}
        </button>
      )}
      {some.length === vulnerabilities.length && total > vulnerabilities.length && (
        <p className="entry__aside">These are the worst. {(total - vulnerabilities.length).toLocaleString("en")} more aren't listed here.</p>
      )}
    </>
  );
}

function One({ vulnerability: v, deviceId }: { vulnerability: VulnerabilityByName; deviceId: string }) {
  const api = useSearchApi();
  const change = useContext(Change);
  const edits = mayEdit(useSession().session);
  const { buttons, panel } = usePanels(
    edits
      ? [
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
        ]
      : [],
    v.id,
  );
  return (
    <li>
      <div className="by-name__head">
        <h4>
          <Untrusted text={v.id} />
        </h4>
        {buttons}
      </div>
      <HowBad vulnerability={v} />
      {v.says && (
        <p>
          About the versions, the vendor writes: <Untrusted text={v.says} />
        </p>
      )}
      <p className="vulnerabilities__description">
        <Untrusted text={v.description} />
      </p>
      <AtTheNVD id={v.id} published={v.published} />
      {panel}
    </li>
  );
}
