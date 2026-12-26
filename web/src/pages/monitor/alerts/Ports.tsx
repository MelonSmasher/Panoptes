import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useKeptOptions } from "../../../parts/Kept";
import { Link } from "react-router";
import { SelectField } from "../../../parts/fields";
import { called } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import type { SwitchPort } from "../../search/data/network";
import { portsQuery } from "../../search/data/queries";
import { switchesQuery, useSettingsApi } from "../../settings/data/source";
import type { SubscriptionPort } from "../data/types";

const same = (a: SubscriptionPort, b: SubscriptionPort) => (a.infrastructureDeviceId && b.infrastructureDeviceId ? a.infrastructureDeviceId === b.infrastructureDeviceId : a.switchId === b.switchId) && a.port === b.port;

/** The switches that have been read, by their IDs as devices. */
function useSwitches() {
  const { data } = useQuery(switchesQuery(useSettingsApi()));
  return data?.map(({ id, deviceId, settings }) => ({ id: deviceId, infrastructureDeviceId: id, name: settings.name }));
}

/** Formats a watched port using the given switch names. */
export function formatPortName(switches?: { id: string; infrastructureDeviceId?: string; name: string }[]): (port: SubscriptionPort) => string {
  return ({ switchId, infrastructureDeviceId, port }) => {
    const name = called(switches?.find((s) => infrastructureDeviceId ? s.infrastructureDeviceId === infrastructureDeviceId : s.id === switchId) ?? {}, "switch");
    return port ? `${port} of ${name}` : `all of ${name}`;
  };
}

/** What to call a port that somebody is told about. */
export function usePortNames(): (port: SubscriptionPort) => string {
  return formatPortName(useSwitches());
}

/** Says which ports they are, such as "Gi1/0/1 of sw-office and all of sw-lab". */
export function PortNames({ ports }: { ports: SubscriptionPort[] }) {
  const nameOf = usePortNames();
  return <Untrusted text={new Intl.ListFormat("en").format(ports.map(nameOf))} />;
}

/** The ports that somebody is told about: single ones, or whole switches. */
export function PortsField({ ports, onChange }: { ports: SubscriptionPort[]; onChange(ports: SubscriptionPort[]): void }) {
  // By their own IDs. Which device a switch is can change while this is open.
  const switches = useKeptOptions(useSwitches()?.filter((s) => s.id).map(({ id, infrastructureDeviceId, name }) => ({ id: infrastructureDeviceId, deviceId: id, name })) ?? []);
  const [picked, setPicked] = useState<string>();
  const [port, setPort] = useState("");
  const infrastructureDeviceId = picked ?? switches[0]?.id ?? "";
  const switchId = switches.find((s) => s.id === infrastructureDeviceId)?.deviceId ?? "";
  const { data } = useQuery({ ...portsQuery(useSearchApi(), switchId), enabled: switchId !== "" });
  const next = { switchId, infrastructureDeviceId, port };
  return (
    <fieldset className="field choices">
      <legend>Which ports</legend>
      {ports.length > 0 && (
        <ul className="alerts__ports">
          {ports.map((one) => (
            <li key={`${one.infrastructureDeviceId || one.switchId} ${one.port}`}>
              <PortNames ports={[one]} />
              <button className="button button--quiet" type="button" onClick={() => onChange(ports.filter((p) => !same(p, one)))}>
                Remove <span className="visually-hidden">{visible(one.port) || "the switch"}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {switches?.length === 0 ? (
        <p>
          No switch has been read yet. <Link to="/settings/switches/find">Add a network with switches</Link>
        </p>
      ) : (
        <div className="alerts__pick">
          <SelectField
            label="Switch"
            name="switch"
            value={infrastructureDeviceId}
            onChange={(event) => {
              setPicked(event.target.value);
              setPort("");
            }}
          >
            {switches?.map((s) => (
              <option key={s.id} value={s.id}>
                {visible(s.name)}
              </option>
            ))}
          </SelectField>
          <SelectField label="Port" name="port" value={port} onChange={(event) => setPort(event.target.value)}>
            <option value="">All of them</option>
            {port && !data?.ports.some((p) => p.name === port && hostsAreOn(p)) && <option value={port}>{visible(port)}</option>}
            {data?.ports.filter(hostsAreOn).map((p) => (
              <option key={p.name} value={p.name}>
                {visible(p.name)}
                {p.leadsOn && (p.crowded ? ", many devices" : ", to a switch")}
                {p.alias && `, ${visible(p.alias)}`}
              </option>
            ))}
          </SelectField>
          <button className="button button--quiet" type="button" disabled={!switchId || ports.some((p) => same(p, next))} onClick={() => onChange([...ports, next])}>
            Add <span className="visually-hidden">the port</span>
          </button>
        </div>
      )}
    </fieldset>
  );
}

/** Whether devices can be seen on a port. Those on a member of a LAG are seen on the LAG. */
const hostsAreOn = ({ physical, lag, role, attachedCount }: SwitchPort) => role !== "uplink" && (physical ? lag === "" : attachedCount > 0);
