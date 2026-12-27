import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import type { ConnectedAt, Connection, Connections } from "../../../api/connections";
import { DeviceName } from "../../../parts/DeviceName";
import { PersonLink } from "../../../parts/PersonLink";
import { Table } from "../../../parts/Table";
import { counted } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { Point } from "./accessPoints";
import { momentWords } from "../../../parts/dates";
import { Pivot } from "./Pivot";
import { Port } from "./ports";
import "./on-the-network.css";

const clock = new Intl.DateTimeFormat("en", { timeStyle: "short" });
const minute = 60_000;

/** A length of time by its two largest units: "3 days 4 hours". */
export function lasted(ms: number): string {
  const minutes = Math.round(ms / minute);
  if (minutes < 5) return "a few minutes";
  const [d, h, m] = [Math.floor(minutes / 1440), Math.floor((minutes % 1440) / 60), minutes % 60];
  return [d && counted(d, "day"), h && counted(h, "hour"), !d && m && counted(m, "minute")].filter((x) => x).join(" ");
}

/** The end needs no day if it's the same one. */
const endWords = ({ from, to }: { from: Date; to: Date }) => (from.toDateString() === to.toDateString() ? clock.format(to) : momentWords(to));

/** The site where most of the times ended, or the newest of those. Only the others have to be named. */
function usualSite(list: Connection[]): string | undefined {
  const times = new Map<string, number>();
  for (const { places: [last] } of list) if (last) times.set(last.site.id, (times.get(last.site.id) ?? 0) + 1);
  return [...times].toSorted((a, b) => b[1] - a[1])[0]?.[0];
}

/** When a device or a person's devices were connected, the newest first. */
export function OnTheNetwork({ of: { list, more, within }, devices, waits, onMore }: { of: Connections; devices?: boolean; waits: boolean; onMore(): void }) {
  const id = useId();
  if (list.length === 0) return null;
  const people = !devices && list.some((c) => c.people.length > 0);
  const usual = usualSite(list);
  // As exact as the switches are read often.
  const at = (name: string) => (within > 0 ? { name, title: `To within about ${counted(Math.max(1, Math.round(within)), "minute")}` } : name);
  return (
    <section className="onnet" aria-labelledby={id}>
      <h2 id={id}>On the network</h2>
      <Table label="On the network" columns={[at("From"), at("To"), "How long", ...(devices ? ["Device"] : []), "Where", ...(people ? ["Signed in"] : [])]}>
        {list.map((c) => (
          <Row key={`${c.device.id} ${c.from.getTime()} ${c.to?.getTime()}`} of={c} devices={devices} people={people} usual={usual} />
        ))}
      </Table>
      {more && (
        <p>
          <button className="word" type="button" disabled={waits} onClick={onMore}>Show more</button>
        </p>
      )}
    </section>
  );
}

function Row({ of: c, devices, people, usual }: { of: Connection; devices?: boolean; people: boolean; usual?: string }) {
  const atLeast = c.orEarlier || (c.orLater && !c.pluggedIn);
  return (
    <tr>
      <th scope="row">
        <time dateTime={c.from.toISOString()}>{momentWords(c.from)}</time>
        {c.orEarlier && " or earlier"}
      </th>
      <td className={c.to ? "onnet__to" : "onnet__to onnet__to--here"}>
        {c.to ? <time dateTime={c.to.toISOString()}>{endWords({ from: c.from, to: c.to })}</time> : <strong>Still here</strong>}
        {c.to && c.orLater && !c.pluggedIn && " or later"}
        {/* It says nothing about a person, so it's only on the device's own page. */}
        {c.to && c.pluggedIn && !devices && (
          <span className="onnet__plugged quiet">
            {c.pluggedIn === "still" ? "still plugged in" : <>plugged in until <time dateTime={c.pluggedIn.toISOString()}>{endWords({ from: c.to, to: c.pluggedIn })}</time>{c.orLater && " or later"}</>}
          </span>
        )}
      </td>
      <td>
        {atLeast && "at least "}
        {lasted((c.to?.getTime() ?? Date.now()) - c.from.getTime())}
      </td>
      {devices && (
        <td data-label="On">
          <Link to={`/device/${encodeURIComponent(c.device.id)}`}>
            <DeviceName text={c.device.name || "A device without a name"} />
          </Link>
        </td>
      )}
      <td>
        <Places of={c} usual={usual} />
      </td>
      {people && (
        <td {...(c.people.length > 0 && { "data-label": "Signed in" })}>
          {c.people.map((p, i) => (
            <span key={p.account}>
              {i > 0 && ", "}
              <PersonLink name={p.account} fullName={p.fullName} short />
            </span>
          ))}
        </td>
      )}
    </tr>
  );
}

/** The last place, and the others once somebody asks for them. */
function Places({ of: { places: [last, ...others], placeCount }, usual }: { of: Connection; usual?: string }): ReactNode {
  const [open, setOpen] = useState(false);
  if (!last) return "Not known any more";
  const unlisted = placeCount - 1 - others.length;
  return (
    <>
      <Place of={last} usual={usual} />
      {others.length > 0 && (
        <>
          {" "}
          <button className="word" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "Show less" : `and ${placeCount - 1} more`}
          </button>
        </>
      )}
      {open && (
        <ul className="onnet__places">
          {others.map((p, i) => (
            <li key={i}>
              <Place of={p} usual={usual} />
            </li>
          ))}
          {unlisted > 0 && <li className="quiet">{counted(unlisted, "more place")}</li>}
        </ul>
      )}
    </>
  );
}

function Place({ of: { port, accessPoint, wifi, site }, usual }: { of: ConnectedAt; usual?: string }): ReactNode {
  if (!port && !accessPoint) return <>Somewhere at <Untrusted text={site.name || "a site without a name"} /></>;
  return (
    <>
      {accessPoint ? <Point of={accessPoint} /> : port && <Port at={port} />}
      {accessPoint && wifi && <>, Wi-Fi <Pivot filter="wifi" value={wifi} /></>}
      {site.id !== usual && site.name && <>, at <Untrusted text={site.name} /></>}
    </>
  );
}
