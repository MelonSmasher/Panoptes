import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { OpeningRow } from "../../../parts/OpeningRow";
import { Section } from "../../../parts/Section";
import { FactList, Table } from "../../../parts/Table";
import { useMoreRows } from "../../../parts/useMoreRows";
import { called, counted } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { countQuery, updateDevicesQuery, updatesQuery, vulnerabilityDataQuery } from "../../search/data/queries";
import type { NetworkUpdate } from "../../search/data/vulnerabilities";
import { hasData, NothingToCompare, Outdated } from "../../search/parts/Sources";
import { searchPath } from "../../search/query/build";
import { onlyPossible, whatIsThere, whatItHas, whatStays, whatToUpdate } from "./words";
import "./updates.css";

/** How many are there from the start. */
const shown = 10;
/** ListUpdateDevices returns at most this many when all is requested. */
const maxDevices = 1_000;

/** Everything that somebody can update against known vulnerabilities, one line for each thing to do, the worst first. */
export function Updates() {
  return (
    <Section title="Updates">
      <List />
    </Section>
  );
}

function List() {
  const api = useSearchApi();
  const { searchOff = false } = useSession().session;
  const { data, error, refetch, dataUpdatedAt } = useQuery(updatesQuery(api));
  const about = useQuery(vulnerabilityDataQuery(api));
  const possible = useQuery({ ...countQuery(api, { query: onlyPossible, facets: [] }), enabled: !searchOff });
  const [all, setAll] = useState(false);
  const showMore = useMoreRows(all ? data?.length ?? 0 : shown, false, () => setAll(true));
  const failure = error ?? about.error;
  if (!data || !about.data) {
    if (failure) return <ErrorNotice error={failure} onRetry={() => void Promise.all([refetch(), about.refetch()])} />;
    return <p role="status">Loading the updates…</p>;
  }
  if (!hasData(about.data)) return <NothingToCompare />;
  const rest = all ? 0 : Math.max(0, data.length - shown);
  const maybe = possible.data?.devices ?? 0;
  return (
    <div className="updates">
      {data.length === 0 ? (
        <p>No updates marked as likely.</p>
      ) : (
        <Table label="Updates" columns={["What to update", "Devices", "Vulnerabilities", "Critical", "High", "Exploited", "First seen"]}>
          {(all ? data : data.slice(0, shown)).map((update) => (
            <Line key={update.id} update={update} summaryAt={dataUpdatedAt} />
          ))}
        </Table>
      )}
      {rest > 0 && (
        <button className="button button--quiet updates__more" type="button" onClick={showMore}>
          Show {rest.toLocaleString("en")} more
        </button>
      )}
      {maybe > 0 && (
        <p>
          <Link to={searchPath(onlyPossible)}>{counted(maybe, data.length ? "more device" : "device")}</Link> may need an update.
        </p>
      )}
      <Outdated data={about.data} />
    </div>
  );
}

const number = (n: number) => (n > 0 ? n.toLocaleString("en") : "");

interface Details {
  update: NetworkUpdate;
  summaryAt: number;
}

function Line({ update, summaryAt }: Details) {
  const { kind, devices, probably, vulnerabilities, critical, high, exploited, open, openExploited, since, maker = "", parts } = update;
  return (
    <OpeningRow
      columns={7}
      name={<Untrusted text={whatToUpdate(update)} />}
      cells={
        <>
          <td data-after={devices === 1 ? "device" : "devices"}>{number(devices)}</td>
          <td data-after={vulnerabilities === 1 ? "vulnerability" : "vulnerabilities"}>{number(vulnerabilities)}</td>
          <td data-after="critical" className={critical > 0 ? "updates__critical" : undefined}>
            {number(critical)}
          </td>
          <td data-after="high">{number(high)}</td>
          <td data-label="Exploited">
            {exploited > 0 && <span className="flag">{number(exploited)}{openExploited > 0 && " fixed"}</span>}
            {openExploited > 0 && <span className="flag">{exploited > 0 ? `${number(openExploited)} still open` : "Stays open"}</span>}
          </td>
          <td data-label="First seen">{since && <time dateTime={since.toISOString()}>{dayWords(since)}</time>}</td>
        </>
      }
    >
      {open > 0 && <p className={openExploited > 0 ? "entry__alarm" : undefined}>{whatStays(update)}</p>}
      {kind === "firmware" && maker && probably > 0 && (
        <p>
          For {counted(probably, "device")}, the likely manufacturer is <Untrusted text={maker} />.
        </p>
      )}
      {parts.length > 1 && <FactList facts={parts.map((p) => [whatIsThere(p), counted(p.devices, "device")])} />}
      <Devices update={update} summaryAt={summaryAt} />
    </OpeningRow>
  );
}

/** Exactly the devices that a line counts. They're only asked for once somebody opens it. */
function Devices({ update, summaryAt }: Details) {
  const [all, setAll] = useState(false);
  const { data, error, refetch, isPlaceholderData } = useQuery(updateDevicesQuery(useSearchApi(), update.id, all, summaryAt));
  const showMore = useMoreRows(data?.devices.length ?? 0, isPlaceholderData, () => setAll(true));
  if (!data) return error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : <p role="status">Loading the devices…</p>;
  const rest = data.total - data.devices.length;
  return (
    <div className="updates__devices">
      <Table label={`Devices, ${visible(whatToUpdate(update))}`} columns={["Device", "Address", "Version"]}>
        {data.devices.map(({ id, name, ip, lastKnownIp, parts }) => (
          <tr key={id}>
            <th scope="row">
              <Link to={`/device/${encodeURIComponent(id)}/vulnerabilities`}>
                <Untrusted text={called({ name: name || ip })} />
              </Link>
            </th>
            <td className="mono">{ip || (lastKnownIp && <>Last known <Untrusted text={lastKnownIp} /></>)}</td>
            <td>
              <Untrusted text={whatItHas(parts)} />
            </td>
          </tr>
        ))}
      </Table>
      {rest > 0 &&
        (isPlaceholderData ? (
          <p role="status">Loading more devices…</p>
        ) : all ? (
          <p>And {rest.toLocaleString("en")} more</p>
        ) : (
          <button className="button button--quiet updates__more" type="button" onClick={showMore}>
            {data.total > maxDevices ? `Show the first ${number(maxDevices)} of ${number(data.total)}` : `Show all ${number(data.total)}`}
          </button>
        ))}
    </div>
  );
}
