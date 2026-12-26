import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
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

const same = (a: SubscriptionPort, b: SubscriptionPort) => a.switchId === b.switchId && a.port === b.port;

/** The switches that have been read, by their IDs as devices. */
function useSwitches() {
  const { data } = useQuery(switchesQuery(useSettingsApi()));
  return data?.flatMap(({ deviceId, settings }) => (deviceId ? [{ id: deviceId, name: settings.name }] : []));
}

/** Says which ports they are, such as "Gi1/0/1 of sw-office and all of sw-lab". */
export function PortNames({ ports }: { ports: SubscriptionPort[] }) {
  const switches = useSwitches();
  const name = (id: string) => called(switches?.find((s) => s.id === id) ?? {}, "switch");
  return <Untrusted text={new Intl.ListFormat("en").format(ports.map(({ switchId, port }) => (port ? `${port} of ${name(switchId)}` : `all of ${name(switchId)}`)))} />;
}

/** The ports that somebody is told about: single ones, or whole switches. */
export function PortsField({ ports, onChange }: { ports: SubscriptionPort[]; onChange(ports: SubscriptionPort[]): void }) {
  const switches = useSwitches();
  const [picked, setPicked] = useState<string>();
  const [port, setPort] = useState("");
  const switchId = picked ?? switches?.[0]?.id ?? "";
  const { data } = useQuery({ ...portsQuery(useSearchApi(), switchId), enabled: switchId !== "" });
  const next = { switchId, port };
  return (
    <fieldset className="field choices">
      <legend>Which ports</legend>
      {ports.length > 0 && (
        <ul className="alerts__ports">
          {ports.map((one) => (
            <li key={`${one.switchId} ${one.port}`}>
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
            value={switchId}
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
      <small>Only a device that has never been on that port before counts, and a switch counts once with all that's behind it.</small>
    </fieldset>
  );
}

/** Whether devices can be seen on a port. Those on a member of a LAG are seen on the LAG. */
const hostsAreOn = ({ physical, lag, role, attachedCount }: SwitchPort) => role !== "uplink" && (physical ? lag === "" : attachedCount > 0);
