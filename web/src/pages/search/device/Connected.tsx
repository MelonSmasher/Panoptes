import { useQuery } from "@tanstack/react-query";
import { Fragment, type ReactNode } from "react";
import { Link } from "react-router";
import { Table } from "../../../parts/Table";
import { called, counted, list } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { Connected, ConnectedDevice } from "../data/network";
import { connectedQuery } from "../data/queries";
import type { Device } from "../data/types";
import { Point } from "../parts/accessPoints";
import { Ago, shortTime } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";
import { onPort, Port } from "../parts/ports";
import { searchPath, termFor } from "../query/build";

/** The same place can be there with each of its ports. */
const readTimes = ({ places }: Connected) => places.flatMap((p) => p.read ?? []).sort((a, b) => a.getTime() - b.getTime());

/** How many devices are connected through an access point, for its first page. */
export function ConnectedInShort({ id }: { id: string }) {
  const { data } = useQuery({ ...connectedQuery(useSearchApi(), id), retry: false });
  if (!data) return null;
  const [read] = readTimes(data);
  return (
    <section aria-labelledby="connected">
      <h2 id="connected">Connected through it</h2>
      <p className="overview__at">
        <Link to={`/device/${encodeURIComponent(id)}/network`}>{data.places.length === 0 ? "Nobody knows" : data.nowCount === 0 ? "No device" : counted(data.nowCount, "device")}</Link>
      </p>
      <p className="quiet">
        {data.places.length === 0 ? "No switch that's read hears it" : read && <>Read <Ago date={read} /></>}
        {data.latelyCount > 0 && `, and ${counted(data.latelyCount, "more device")} in the last 7 days`}
      </p>
    </section>
  );
}

/** Who is connected through an access point, and who was lately. */
export function ConnectedDevices({ device }: { device: Device }) {
  const { data, error, refetch } = useQuery(connectedQuery(useSearchApi(), device.id));
  if (!data) return error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : <p role="status">Loading who's connected through it…</p>;
  if (data.places.length === 0) return <NoPlace device={device} />;
  const { now, nowCount, lately, latelyCount } = data;
  return (
    <>
      <section className="network">
        <h2>{nowCount === 0 ? "No device is connected through it" : `${counted(nowCount, "device")} connected through it`}</h2>
        <HowKnown data={data} />
        {now.length > 0 && (
          <Table label="Connected through it now" columns={["Device", "VLAN", "MAC address", "Since"]}>
            {now.map((d) => (
              <Row key={`${d.mac} ${d.vlan}`} device={d}>
                <td data-label="Since">
                  <time dateTime={d.since.toISOString()}>{shortTime(d.since)}</time>
                  {d.onRadio && ", on Wi-Fi"}
                </td>
              </Row>
            ))}
          </Table>
        )}
        <Missing shown={now.length} of={nowCount}>
          <Everybody data={data} id={device.id} />
        </Missing>
      </section>
      {lately.length > 0 && (
        <section className="network">
          <h2>{nowCount > 0 ? `${latelyCount.toLocaleString("en")} more` : counted(latelyCount, "device")} in the last 7 days</h2>
          <Table label="Connected through it in the last 7 days" columns={["Device", "VLAN", "MAC address", "Last there", "Now"]}>
            {lately.map((d) => (
              <Row key={`${d.mac} ${d.vlan}`} device={d}>
                <td data-label="Last there">
                  <Ago date={d.lastSeen} />
                </td>
                <td data-label="Now">{d.nowBehind ? <>Through <Point of={d.nowBehind.device} /></> : d.nowAt ? <>On <Port at={d.nowAt} /></> : "On no port that anybody reads"}</td>
              </Row>
            ))}
          </Table>
          <Missing shown={lately.length} of={latelyCount} />
        </section>
      )}
    </>
  );
}

function Row({ device: { device, mac, vlan, vlanName }, children }: { device: ConnectedDevice; children: ReactNode }) {
  return (
    <tr>
      <th scope="row">
        {device.id ? (
          <Link to={`/device/${encodeURIComponent(device.id)}`}>
            <Untrusted text={called(device)} />
          </Link>
        ) : (
          "Not in the inventory yet"
        )}
      </th>
      <td data-label="VLAN">
        {vlan === undefined ? "Not known" : <Pivot filter="vlan" value={String(vlan)} />}
        {vlanName && <Untrusted text={` ${vlanName}`} />}
      </td>
      <td>
        <Pivot filter="mac" value={mac} />
      </td>
      {children}
    </tr>
  );
}

/** Where all of this is from, how old it is, and what it doesn't say. */
function HowKnown({ data }: { data: Connected }) {
  const own = data.places.filter((p) => p.own);
  const ports = data.places.filter((p) => !p.own);
  const others = [...new Map(ports.flatMap((p) => p.others).map((o) => [o.id, o])).values()];
  const [read] = readTimes(data);
  const byVlan = new Map(data.now.flatMap(({ vlan, wifiNames = [] }) => (vlan !== undefined && wifiNames.length > 0 ? [[vlan, wifiNames] as const] : [])));
  const wifi = [...byVlan].sort(([a], [b]) => a - b).map(([vlan, names]) => `${list(names)} in VLAN ${vlan}`);
  return (
    <p className="network__aside">
      {own.length > 0 && "The access point has them in its own table"}
      {ports.length > 0 && (own.length > 0 ? ", and some are on port " : "On port ")}
      {ports.map((p, i) => (
        <Fragment key={`${p.at.device.id} ${p.at.port}`}>
          {i > 0 && (i === ports.length - 1 ? " and " : ", ")}
          <Port at={p.at} />
        </Fragment>
      ))}
      {read && <>, read <Ago date={read} /></>}.
      {data.nowCount > 0 && ` A device stays in ${ports.length > 0 ? "the switch's" : "that"} table for some minutes after it has left.${ports.length > 0 ? " The switch can't tell Wi-Fi from a cable." : ""}`}
      {data.nowCount > 0 && others.length > 0 && (
        <>
          {" "}
          <Untrusted text={list(others.map((o) => called(o, "access point")))} /> {others.length > 1 ? "are" : "is"} on that port too, so some of these can be connected to {others.length > 1 ? "those" : "that one"}.
        </>
      )}
      {wifi.length > 0 && <Untrusted text={` By the names that somebody entered, the Wi-Fi is ${wifi.join(", ")}.`} />}
    </p>
  );
}

function NoPlace({ device: { locations } }: { device: Device }) {
  const through = locations.find((l) => !l.to && l.behind?.accessPoint)?.behind;
  return through ? (
    <section className="network">
      <h2>Its devices show up on another access point</h2>
      <p>
        This one is connected through <Point of={through.device} />, so a switch has its devices on the same port as those of that one. Nobody can tell them apart.
      </p>
    </section>
  ) : (
    <Notice title="Nobody knows who's connected through it">
      <p>No switch that's read hears this access point on one of its ports. Once an eye reads the switch that it's plugged into, and the access point announces itself there over LLDP or CDP, its devices show up here.</p>
    </Notice>
  );
}

/** A search for everybody on it, for those that aren't listed. It's by its port if that's the only one. */
function Everybody({ data: { places }, id }: { data: Connected; id: string }) {
  const [only, ...more] = places;
  const query = more.length === 0 && only ? onPort(only.at.device.id, only.at.port) : termFor("ap", id);
  return <Link to={searchPath(query)}>Find all of them</Link>;
}

function Missing({ shown, of, children }: { shown: number; of: number; children?: ReactNode }) {
  if (shown >= of) return null;
  return (
    <p>
      {(of - shown).toLocaleString("en")} more aren't listed. {children}
    </p>
  );
}
