import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Fragment, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { allTimes, deviceConnectionsQuery, fewTimes, useConnections } from "../../../api/connections";
import { powerSaid } from "../../../parts/portHealth";
import { Table } from "../../../parts/Table";
import { called, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { Location, Neighbor, OwnWifi } from "../data/network";
import { waitingQuery } from "../data/queries";
import type { Device, Named } from "../data/types";
import { howSure, isSure, Point, pointOf, SawItThere, SignedIn, Vlan } from "../parts/accessPoints";
import { At } from "../parts/Ago";
import { OnTheNetwork } from "../parts/OnTheNetwork";
import { Pivot } from "../parts/Pivot";
import { Port, Runs } from "../parts/ports";
import { WaitingAddresses } from "../parts/WaitingAddresses";
import { ConnectedDevices } from "./Connected";
import { Faceplate } from "./Faceplate";
import "./network.css";

/** Where the device is plugged in, and for a switch, what's plugged into it. */
export function Network({ device }: { device: Device }) {
  const { locations, polled } = device;
  const here = locations.filter((l) => !l.to);
  const [limit, setLimit] = useState(fewTimes);
  const { data: times, isPlaceholderData } = useQuery({ ...deviceConnectionsQuery(useConnections(), device.id, limit), placeholderData: keepPreviousData });
  // The times say where it was as well, only not from before anybody noted them.
  const oldest = times?.list.at(-1)?.from;
  const before = locations.filter((l) => l.to && (!oldest || (!times?.more && l.to < oldest)));
  return (
    <>
      {device.accessPoint && <ConnectedDevices device={device} />}
      {polled && <WaitingForIt id={device.id} />}
      {polled && <Faceplate id={device.id} />}
      {here.length > 0 && (
        <section className="network">
          <h2>{here.every((l) => l.behind || l.several || l.onAccessPoint || l.at.somewhereBehind) ? "Where it's connected" : "Where it's plugged in"}</h2>
          {here.map((l) => (
            <Here key={keyOf(l)} location={l} own={device.ownWifi} />
          ))}
        </section>
      )}
      {times && <OnTheNetwork of={times} waits={isPlaceholderData} onMore={() => setLimit(allTimes)} />}
      {before.length > 0 && (
        <section className="network">
          <h2>Where it was before</h2>
          <Table label="Where it was before" columns={["Port", "VLAN", "MAC address", "When"]}>
            {before.map((l) => (
              <tr key={keyOf(l)}>
                <th scope="row">
                  {l.at.somewhereBehind && "Somewhere behind "}
                  <Port at={l.at} />
                </th>
                <td data-label="VLAN">{l.vlan === undefined ? "Not known" : <Vlan id={l.vlan} name={l.vlanName} />}</td>
                <td>
                  <Pivot filter="mac" value={l.mac} />
                </td>
                <td>
                  <At date={l.from} /> to <At date={l.to!} />
                </td>
              </tr>
            ))}
          </Table>
        </section>
      )}
      {!polled && !device.accessPoint && locations.length === 0 && (
        <Notice title="No switch has it on a port">
          <p>Once an eye reads the switch that this device is plugged into, its port and VLAN show up here.</p>
        </Notice>
      )}
    </>
  );
}

/** Hosts behind a router that nobody knows more about until it's read again. */
function WaitingForIt({ id }: { id: string }) {
  const { data } = useQuery(waitingQuery(useSearchApi(), { deviceId: id }));
  if (!data || data.total === 0) return null;
  return (
    <WaitingAddresses filter={{ deviceId: id }} count={data.total}>
      this router
    </WaitingAddresses>
  );
}

const keyOf = (l: Location) => `${l.at.device.id} ${l.at.port} ${l.vlan} ${l.mac} ${l.from.getTime()}`;

function Here({ location: l, own }: { location: Location; own?: OwnWifi }) {
  const sure = howSure(l, own);
  const wifi = isSure(l, own) ? own : undefined;
  const point = pointOf(l, own);
  const power = l.power && powerSaid(l.power);
  const port = (
    <>
      {" "}
      <Port at={l.at} />
    </>
  );
  return (
    <div className="network__here">
      <p>
        {point ? (
          <>
            {l.current ? "Connected through " : "Last connected through "}
            <Point of={point} />, {l.behind ? "which is on port" : "somewhere behind port"}
            {port}
          </>
        ) : l.several || l.at.somewhereBehind ? (
          <>
            {l.current ? "Somewhere behind port" : "Last somewhere behind port"}
            {port}
          </>
        ) : (
          <>
            {l.current ? "On port" : "Last on port"}
            {port}
            {l.written && (
              <>
                {" "}
                (<Pivot filter="port.description" value={l.written} />)
              </>
            )}
          </>
        )}
        {(l.bitsPerSecond || l.duplex) && (
          <>
            , at <Runs of={l} />
          </>
        )}
        {l.vlan !== undefined && !wifi && (
          <>
            , in VLAN <Vlan id={l.vlan} name={l.vlanName} />
          </>
        )}
        , with <Pivot filter="mac" value={l.mac} />
      </p>
      {wifi && (
        <p>
          On the Wi-Fi <Pivot filter="wifi" value={wifi.name} />
          {l.vlan !== undefined && (
            <>
              , in VLAN <Vlan id={l.vlan} name={l.vlanName} />
            </>
          )}
          . <SignedIn own={wifi} place={l} />
        </p>
      )}
      <p className="network__aside">
        Since <At date={l.from} />. <SawItThere location={l} />
        {power && ` ${power}.`}
        {sure && (
          <>
            {" "}
            <Untrusted text={sure} />
          </>
        )}
      </p>
      {l.neighbors.length > 0 && <Neighbors neighbors={l.neighbors} />}
    </div>
  );
}

const kinds: Record<string, string> = {
  bridge: "a switch",
  router: "a router",
  telephone: "a phone",
  wlan_access_point: "an access point",
  station_only: "an ordinary host",
};

/** What it says it is. Phones and access points say that they're a switch too, which isn't what they're there for. */
function kindsOf({ capabilities: said, med }: Neighbor): string[] {
  const capabilities = med?.phone && !said.includes("telephone") && !said.includes("wlan_access_point") ? [...said, "telephone"] : said;
  const special = capabilities.includes("telephone") || capabilities.includes("wlan_access_point");
  return capabilities.flatMap((c) => (special && c === "bridge" ? [] : (kinds[c] ?? [])));
}

/** Who announces themselves on a port, in their own words. */
export function Neighbors({ neighbors }: { neighbors: Neighbor[] }) {
  return (
    <ul className="network__neighbors" aria-label="Who announces themselves there">
      {neighbors.map((n, i) => (
        <li key={i}>
          {n.device ? <Pivot filter="switch" value={n.device.device.id} label={called(n.device.device, "switch")} /> : n.known ? <Known neighbor={n} known={n.known} /> : <Untrusted text={n.name || n.mac || "Something"} />}{" "}
          announces itself there over {n.protocol.toUpperCase()}
          <Extra when={kindsOf(n).length > 0}> as {list(kindsOf(n))}</Extra>
          <Extra when={n.port}>
            , from its port <Untrusted text={n.port} />
          </Extra>
          <Extra when={n.description}>
            . It says that it's: <Untrusted text={n.description} multiline />
          </Extra>
          <Extra when={toldOf(n)}>
            . {n.known && !n.med?.itsOwn ? "Something at this port, such as a dock," : "It"} told the switch: <Untrusted text={toldOf(n)} />
          </Extra>
        </li>
      ))}
    </ul>
  );
}

/**
 * What it says over LLDP-MED, in the order in which people ask for it. If those are its own facts, its page has the most of them. Many say
 * the maker's name again in the model.
 */
function toldOf({ med, known }: Neighbor): string {
  if (!med) return "";
  const { maker, model, hardware, firmware, software, serial, asset } = med;
  const called = model.toLowerCase().startsWith(`${maker.toLowerCase()} `) ? model : `${maker} ${model}`.trim();
  const rest = [hardware && `hardware ${hardware}`, asset && `asset ID ${asset}`];
  const all = [called, software && `software ${software}`, firmware && firmware !== software && `firmware ${firmware}`, rest[0], serial && `serial number ${serial}`, rest[1]];
  return (known && med.itsOwn ? rest : all).filter((x) => x).join(", ");
}

/** A neighbor that's in the inventory, and what it calls itself if that's something else. */
function Known({ neighbor, known }: { neighbor: Neighbor; known: Named }) {
  return (
    <>
      <Link to={`/device/${encodeURIComponent(known.id)}`}>
        <Untrusted text={called(known)} />
      </Link>
      <Extra when={neighbor.name && neighbor.name !== known.name}>
        {" "}
        (<Untrusted text={neighbor.name} />)
      </Extra>
    </>
  );
}

const Extra = ({ when, children }: { when: unknown; children: ReactNode }) => (when ? <Fragment>{children}</Fragment> : null);
