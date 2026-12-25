import { useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { CheckField, Checks, Choice, CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useDone } from "../../../parts/Section";
import { useSettled } from "../../../parts/useSettled";
import { explainFailure, Mistake, type Fields } from "../../../parts/useSubmit";
import { capital, duration, every, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { checkQuery, eyeQuery, eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Attached, Eye, Network, Range, RangeSettings, Routed } from "../data/types";
import { methodName, protocols } from "../methods";
import { Loaded } from "../parts";
import { EyeGuard, PortScans } from "./PortScans";
import "./ranges.css";

/** Asks for a new range, once there's an eye for it. An offer has it filled in. */
export function AddRange({ eyeId = "", offer, close }: { eyeId?: string; offer?: RangeSettings; close: () => void }) {
  const create = useChange((api, settings: RangeSettings) => api.createRange(settings));
  const done = useDone();
  return (
    <WithEyes>
      {(network, eyes) => (
        <RangeForm
          action="Add the range"
          busyAction="Adding it…"
          network={network}
          eyes={eyes}
          eyeId={eyeId}
          settings={offer}
          onCancel={close}
          save={async (settings) => {
            const { settings: saved, eye } = await create(settings);
            done(`${eye.name} starts to scan ${saved.cidr} within seconds. What it finds shows up in the search.`);
            close();
          }}
        />
      )}
    </WithEyes>
  );
}

export function EditRange({ range, network, close }: { range: Range; network: Network; close: () => void }) {
  const update = useChange((api, id: string, settings: RangeSettings) => api.updateRange(id, settings));
  const done = useDone();
  return (
    <WithEyes>
      {(_, eyes) => (
        <RangeForm
          action="Save the range"
          busyAction="Saving it…"
          network={network}
          eyes={eyes}
          settings={range.settings}
          rangeId={range.id}
          onCancel={close}
          save={async (settings) => {
            const { settings: saved } = await update(range.id, settings);
            done(`Saved ${saved.cidr}. The eye hears about it within seconds.`);
            close();
          }}
        />
      )}
    </WithEyes>
  );
}

function WithEyes({ children }: { children(network: Network, eyes: Eye[]): ReactNode }) {
  const api = useSettingsApi();
  return (
    <Loaded query={partQuery(api, "network")} what="the networks">
      {(network) => (
        <Loaded query={eyesQuery(api)} what="the eyes">
          {(all) => {
            const eyes = all.filter((eye) => eye.state !== "revoked");
            if (eyes.length > 0) return children(network, eyes);
            return (
              <p>
                A range needs an eye that scans it. <Link to="/settings/eyes/add">Add an eye</Link>
              </p>
            );
          }}
        </Loaded>
      )}
    </Loaded>
  );
}

interface Props {
  action: string;
  busyAction: string;
  network: Network;
  eyes: Eye[];
  /** What it's set to now, or what's filled in for a new one. Only one that's there has an ID. */
  settings?: RangeSettings;
  rangeId?: string;
  /** Which eye to start with. */
  eyeId?: string;
  onCancel?: () => void;
  save(settings: RangeSettings): Promise<unknown>;
}

/** Everything that can be chosen about a range. What few people change is folded away. */
export function RangeForm({ action, busyAction, network, eyes, settings, rangeId, eyeId, onCancel, save }: Props) {
  const [eye, setEye] = useState(settings?.eyeId ?? (eyes.find((e) => e.id === eyeId) ?? eyes[0]!).id);
  const [kind, setKind] = useState<"attached" | "routed">(settings?.reach.kind ?? "attached");
  const defaults = network.defaults;
  const attached = settings?.reach.kind === "attached" ? settings.reach : (defaults.attached.reach as Attached);
  const routed = settings?.reach.kind === "routed" ? settings.reach : (defaults.routed.reach as Routed);
  const [listen, setListen] = useState(attached.listen);
  const rest = settings ?? defaults[kind];
  const [draft, setDraft] = useState<RangeSettings>();

  const read = (field: Fields, reach = kind, listening = listen): RangeSettings => ({
    eyeId: field("eye") || eye,
    cidr: field("cidr").trim(),
    siteId: field("site"),
    spaceId: field("space"),
    reach: reach === "attached" ? readAttached(field, listening) : readRouted(field),
    reverseDns: field("reverseDns") === "on",
    resolvers: words(field("resolvers")),
    packetsPerSecond: Number(field("rate")) || 0,
    portScan: field("portScan") === "on",
  });
  /** What can be checked so far, if anything can. */
  function check(field: Fields) {
    // Straight from the form, because the state only follows after this.
    const reach = field("reach") === "routed" ? "routed" : "attached";
    const enough = field("cidr").trim() && field(reach === "routed" ? "anchor" : "interface").trim();
    try {
      setDraft(enough ? read(field, reach, field.all("listen")) : undefined);
    } catch {
      setDraft(undefined); // a mistake, which saving points out
    }
  }
  return (
    <Form
      action={action}
      busyAction={busyAction}
      onCancel={onCancel}
      onInput={check}
      submit={(field) => save(read(field))}
    >
      {eyes.length > 1 && (
        <SelectField label="Eye" name="eye" value={eye} onChange={(event) => setEye(event.target.value)}>
          {eyes.map((e) => (
            <option key={e.id} value={e.id}>
              {visible(e.name)} at {visible(e.site.name)}
            </option>
          ))}
        </SelectField>
      )}
      <CodeField
        label="Network"
        name="cidr"
        placeholder={kind === "attached" ? "192.0.2.0/24" : "198.51.100.0/24"}
        defaultValue={settings?.cidr}
        required
        autoFocus
      />
      <Choice
        label="How the eye gets there"
        name="reach"
        value={kind}
        onChange={(next) => setKind(next as "attached" | "routed")}
        options={[
          { value: "attached", label: "Its host is on that network", hint: "Finds everything there, even what doesn't answer pings" },
          { value: "routed", label: "Through a router", hint: "Finds what answers pings or connections. IPv4 only" },
        ]}
      />
      {kind === "attached" ? <InterfaceField eyeId={eye} value={attached.interface} /> : <AnchorField value={routed.anchor} />}
      <CheckField
        label="Port-scan the devices here"
        name="portScan"
        defaultChecked={settings?.portScan ?? true}
        hint="A worker connects to their ports and finds out what they run. Some old printers and industrial controllers don't take that well."
      />
      <details className="more ranges__more">
        <summary>How often, and what else</summary>
        <div className="ranges__details">
          {/* A new kind has other defaults, so these start over. */}
          {kind === "attached" ? (
            <AttachedFields key="attached" reach={attached} listen={listen} setListen={setListen} overruled={(what) => overrulers(network, what, draft ?? settings, rangeId)} />
          ) : (
            <RoutedFields key="routed" reach={routed} />
          )}
          <div className="form__pair">
            <SelectField label="Devices found there are at" name="site" defaultValue={settings?.siteId ?? ""}>
              {!rangeId && <option value="">The eye's site</option>}
              {network.sites.map((site) => (
                <option key={site.id} value={site.id}>
                  {visible(site.name)}
                </option>
              ))}
            </SelectField>
            {network.spaces.length > 1 && (
              <SelectField label="Address space" name="space" defaultValue={settings?.spaceId ?? ""} key={kind}>
                {!rangeId && <option value="">{kind === "attached" ? "The site's" : "The eye's"}</option>}
                {network.spaces.map((space) => (
                  <option key={space.id} value={space.id}>
                    {visible(space.name)}
                  </option>
                ))}
              </SelectField>
            )}
          </div>
          <label className="ranges__check">
            <input type="checkbox" name="reverseDns" defaultChecked={rest.reverseDns} />
            Look up the names of addresses in DNS
          </label>
          <div className="form__pair">
            <CodeField
              label="DNS servers that know them"
              name="resolvers"
              defaultValue={rest.resolvers.join(", ")}
              hint="Empty means the ones that the host uses."
            />
            <TextField
              label="Packets a second"
              name="rate"
              type="number"
              min={0}
              max={10_000}
              defaultValue={rest.packetsPerSecond || ""}
              hint="At most. Empty leaves it to the eye."
            />
          </div>
        </div>
      </details>
      <Check draft={draft} rangeId={rangeId} eye={eyes.find((e) => e.id === eye)} />
    </Form>
  );
}

/** Says how long a sweep will take, whether the devices are scanned, and what's in the way, before the range is saved. */
function Check({ draft, rangeId, eye }: { draft?: RangeSettings; rangeId?: string; eye?: Eye }) {
  const settled = useSettled(draft, 500);
  const { data: check, error } = useQuery(checkQuery(useSettingsApi(), settled, rangeId));
  // Whatever was found out isn't about what's in the form by now.
  if (!draft || draft !== settled) return <div role="status" />;
  return (
    <div role="status" className="ranges__check-result">
      {error ? (
        <p className="entry__alarm">
          <Untrusted text={explainFailure(error).message} />
        </p>
      ) : (
        check && (
          <>
            <p className="entry__aside">{check.sweepSeconds === 0 ? "It's never swept like this." : `A sweep takes up to ${duration(check.sweepSeconds)}, if nothing answers.`}</p>
            {check.visitorNetwork && (
              <p className="entry__aside">
                It's in {check.visitorNetwork}, which is for <Link to="/settings/visitors">visitors</Link>. So new devices there are visitors, and nobody hears of them.
              </p>
            )}
            {check.guardLacks && eye && <EyeGuard eye={eye} change={check.guardLacks} />}
            <PortScans scans={check.scans} />
          </>
        )
      )}
    </div>
  );
}

/** The interface, with those that the eye says its host has as suggestions. */
function InterfaceField({ eyeId, value }: { eyeId: string; value: string }) {
  const { data: eye } = useQuery(eyeQuery(useSettingsApi(), eyeId));
  const id = useId();
  const guard = eye?.status?.guard;
  const known = guard ? [...guard.vlanInterfaces, ...guard.managementInterfaces] : [];
  return (
    <>
      <CodeField
        label="The host's interface on it"
        name="interface"
        placeholder={visible(known[0] ?? "vlan10")}
        defaultValue={value}
        maxLength={15}
        list={id}
        hint={
          known.length > 0 ? (
            <>
              This host has <Untrusted text={list(known)} />.
            </>
          ) : (
            "As the host calls it, such as eth0.30 or vlan10."
          )
        }
        required
      />
      <datalist id={id}>
        {known.map((name) => (
          <option key={name} value={visible(name)} />
        ))}
      </datalist>
    </>
  );
}

function AnchorField({ value }: { value: string }) {
  return (
    <CodeField
      label="An address that always answers"
      name="anchor"
      placeholder="198.51.100.1"
      defaultValue={value}
      hint="The network's gateway, mostly. If it doesn't answer, the network can't be reached, and nothing there counts as gone."
      required
    />
  );
}

/** What an eye does on a whole interface, as often as any of the ranges there says. */
type Shared = "askMinutes" | "ipv6ProbeMinutes";

/** The other ranges on a range's interface that have the eye do something there that this one says never to do. */
function overrulers(network: Network, what: Shared, range?: RangeSettings, rangeId?: string): string[] {
  if (range?.reach.kind !== "attached" || range.reach[what] > 0) return [];
  const { interface: name } = range.reach;
  return network.ranges
    .filter(({ id, settings: { eyeId, reach } }) => id !== rangeId && eyeId === range.eyeId && reach.kind === "attached" && reach.interface === name && reach[what] > 0)
    .map(({ settings }) => settings.cidr);
}

function AttachedFields({ reach, listen, setListen, overruled }: { reach: Attached; listen: string[]; setListen(listen: string[]): void; overruled(what: Shared): string[] }) {
  /** Says so if never won't hold. Otherwise nobody would find out. */
  const hintOf = (what: Shared, hint?: string) => {
    const by = overruled(what);
    return by.length === 0 ? hint : `${list(by)} on the same interface still ${by.length === 1 ? "asks" : "ask"}, so the eye does too. Set ${by.length === 1 ? "it" : "them"} to never as well.`;
  };
  return (
    <>
      <div className="form__pair">
        <IntervalField label="Sweep every address" name="sweep" minutes={reach.sweepMinutes} />
        <IntervalField label="Check known hosts" name="refresh" minutes={reach.refreshMinutes} />
        <IntervalField label="Ask IPv6 hosts to answer" name="ipv6" minutes={reach.ipv6ProbeMinutes} hint={hintOf("ipv6ProbeMinutes")} />
        <IntervalField label="Read the host's neighbor table" name="neighbors" minutes={reach.neighborTableMinutes} />
      </div>
      <Checks
        label="Listen for"
        name="listen"
        value={listen}
        onChange={setListen}
        options={protocols.map(({ value, about }) => ({ value, label: methodName(value), hint: capital(about) }))}
      />
      <IntervalField
        label="Ask for services and names"
        name="ask"
        minutes={reach.askMinutes}
        hint={hintOf(
          "askMinutes",
          "Over mDNS, SSDP and NetBIOS, of those that it listens for. With never, it doesn't ask whether a service is still there either, so that one goes when its last announcement runs out, often after an hour.",
        )}
      />
    </>
  );
}

function RoutedFields({ reach }: { reach: Routed }) {
  return (
    <div className="form__pair">
      <IntervalField label="Sweep every address" name="sweep" minutes={reach.sweepMinutes} />
      <CodeField
        label="Ports to try"
        name="ports"
        defaultValue={reach.tcpPorts.join(", ")}
        hint="On addresses that don't answer pings, one by one until one does."
      />
    </div>
  );
}

const usualIntervals = [0, 5, 15, 30, 60, 360, 720, 1440];

function IntervalField({ label, name, minutes, hint }: { label: string; name: string; minutes: number; hint?: string }) {
  const options = [...new Set([...usualIntervals, minutes])].sort((a, b) => a - b);
  return (
    <SelectField label={label} name={name} defaultValue={minutes} hint={hint}>
      {options.map((m) => (
        <option key={m} value={m}>
          {capital(every(m))}
        </option>
      ))}
    </SelectField>
  );
}

function readAttached(field: Fields, listen: string[]): Attached {
  return {
    kind: "attached",
    interface: field("interface").trim(),
    sweepMinutes: Number(field("sweep")),
    refreshMinutes: Number(field("refresh")),
    ipv6ProbeMinutes: Number(field("ipv6")),
    neighborTableMinutes: Number(field("neighbors")),
    listen,
    askMinutes: Number(field("ask")),
  };
}

const mostPorts = 32;

function readRouted(field: Fields): Routed {
  const ports = words(field("ports"));
  const wrong = ports.find((port) => !/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535);
  if (wrong) throw new Mistake(`“${wrong}” isn't a port. Ports are numbers from 1 to 65535.`, "ports");
  if (ports.length > mostPorts) throw new Mistake(`An eye tries up to ${mostPorts} ports, and these are ${ports.length}.`, "ports");
  return {
    kind: "routed",
    anchor: field("anchor").trim(),
    sweepMinutes: Number(field("sweep")),
    tcpPorts: ports.map(Number),
  };
}

const words = (text: string): string[] => text.split(/[\s,]+/).filter(Boolean);
