import { useState, type ReactNode } from "react";
import { counted } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { DataSource, VulnerabilityData } from "../data/vulnerabilities";
import { Ago } from "./Ago";
import { Pivot } from "./Pivot";
import "./sources.css";

/** Each is a sentence with how old it is. */
const short: Record<string, string> = { endoflife: "Support dates from endoflife.date are", nvd: "The NVD's records are", kev: "CISA's list of exploited ones is", epss: "EPSS's odds for the others are" };

const names: Record<string, string> = { endoflife: "Support dates from endoflife.date", nvd: "Known vulnerabilities, from the NVD", kev: "Exploited ones, from CISA's catalog", epss: "How likely the others are to be exploited, from EPSS" };

/** Whether there's anything to compare devices with. */
export const hasData = (data: VulnerabilityData): boolean => data.sources.some((s) => s.name === "nvd" && s.asOf !== undefined);

const days = 86_400_000;
/** All three have something new every day, so anything older means that updates have stopped. */
const tooOld = 3 * days;

/** What's wrong with one of them, if something is. An update that failed is no trouble yet while the data is fresh. */
function trouble({ asOf, problem }: DataSource, now: number): ReactNode {
  const why = problem && (
    <>
      . The last update failed: <Untrusted text={problem} />
    </>
  );
  if (!asOf) return <>nobody has loaded this yet{why}</>;
  if (now - asOf.getTime() > tooOld) return <>this is from <Ago date={asOf} />, so what came after that is missing{why}</>;
  return problem ? <>the last update failed: <Untrusted text={problem} /></> : undefined;
}

const listed = (sources: DataSource[]): DataSource[] => [...Object.keys(names).filter((name) => name !== "endoflife" || sources.some((s) => s.name === name)).map((name) => sources.find((s) => s.name === name) ?? { name }), ...sources.filter((s) => !(s.name in names))];

function Problems({ sources, now }: { sources: DataSource[]; now: number }) {
  return listed(sources).map((source) => {
    const wrong = trouble(source, now);
    return (
      wrong && (
        <p className="sources__problem" key={source.name}>
          {names[source.name] ?? <Untrusted text={source.name} />}: {wrong}
        </p>
      )
    );
  });
}

/** Only what's wrong with the data, for pages that are about something else. Nothing if all of it is fresh, or if there has never been any. */
export function Outdated({ data }: { data: VulnerabilityData }) {
  const [now] = useState(() => Date.now());
  if (!hasData(data) || !listed(data.sources).some((s) => trouble(s, now))) return null;
  return (
    <div className="sources">
      <Problems sources={data.sources} now={now} />
    </div>
  );
}

/** How old the data about vulnerabilities is, what it can't say, and what its sources ask for. It's at the end of each list of vulnerabilities. */
export function Sources({ data: { sources, attributions, exploitedWithoutSoftware, supportEnded = 0, supportEnding = 0, supportPaid = 0 } }: { data: VulnerabilityData }) {
  const [now] = useState(() => Date.now());
  const fresh = listed(sources).filter((s) => s.name in names).filter((s) => s.asOf && !trouble(s, now));
  const unread = sources.find((s) => s.name === "nvd")?.unread;
  return (
    <div className="sources">
      <Problems sources={sources} now={now} />
      {supportEnded > 0 && <p>Across your inventory, support has ended for <Pivot filter="support" value="ended" label={counted(supportEnded, "device", "devices")} />.</p>}
      {supportEnding > 0 && <p>Across your inventory, regular support ends in the next six months for <Pivot filter="support" value="ending" label={counted(supportEnding, "device", "devices")} />.</p>}
      {supportPaid > 0 && <p>Across your inventory, regular support has ended and paid updates for businesses remain for <Pivot filter="support" value="paid" label={counted(supportPaid, "device", "devices")} />.</p>}
      {exploitedWithoutSoftware > 0 && (
        <p>
          {counted(exploitedWithoutSoftware, "more exploited vulnerability", "more exploited vulnerabilities")} can't be compared with your devices yet, because nobody has published which
          versions have them.
        </p>
      )}
      <p>
        {fresh.length > 0 && (
          <>
            {fresh.map(({ name, asOf }, i) => (
              <span key={name}>
                {i > 0 && (i < fresh.length - 1 ? ", " : fresh.length > 2 ? ", and " : " and ")}
                {short[name]} from <Ago date={asOf!} />
              </span>
            ))}
            .{" "}
          </>
        )}
        {unread && `${unread.toLocaleString("en")} of the NVD's records can't be read, so ${unread === 1 ? "it" : "they"} may be missing here, or out of date. `}
        <Untrusted text={attributions.map((text) => (/[.!?]$/.test(text) ? text : `${text}.`)).join(" ")} />
      </p>
    </div>
  );
}
