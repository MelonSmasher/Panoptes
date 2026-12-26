import { useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { CheckField, Checks, Choice, CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Keep, useForms, useKeptOptions } from "../../../parts/Kept";
import { useDone } from "../../../parts/Section";
import { useSettled } from "../../../parts/useSettled";
import { explainFailure, Mistake, type Fields } from "../../../parts/useSubmit";
import { capital, duration, every, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { checkQuery, eyeQuery, eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Attached, Eye, Named, Network, Range, RangeSettings, Routed } from "../data/types";
import { methodName, protocols } from "../methods";
import { Loaded } from "../parts";
import { EyeGuard, PortScans } from "./PortScans";
import { useOpened, type Opened } from "../../../parts/useOpened";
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
            done(`${eye.name} starts to scan ${saved.cidr} within seconds.`);
            close();
          }}
        />
      )}
    </WithEyes>
  );
}

/** How an eye gets to a range and how often it looks, in plain text. */
function way(reach: RangeSettings["reach"]): string {
  const often = (what: string, minutes: number) => (minutes ? `${what} ${every(minutes)}` : `never ${what}`);
  if (reach.kind === "routed") return [`Through ${reach.anchor}`, often("sweeps", reach.sweepMinutes), `TCP ports ${reach.tcpPorts.join(", ") || "none"}`].join("\n");
  return [
    `On ${reach.interface}`, often("sweeps", reach.sweepMinutes), often("asks known devices", reach.refreshMinutes), often("looks for IPv6", reach.ipv6ProbeMinutes),
    often("reads its neighbor table", reach.neighborTableMinutes), often("asks for names", reach.askMinutes), `listens to ${reach.listen.join(", ") || "nothing"}`,
  ].join("\n");
}

export function EditRange({ range, network, close }: { range: Range; network: Network; close: () => void }) {
  const update = useChange((api, id: string, settings: RangeSettings, revision?: string) => api.updateRange(id, settings, revision));
  const api = useSettingsApi();
  const done = useDone();
  const opened = useOpened(range, async () => (await api.network()).ranges.find(({ id }) => id === range.id), ({ eye, site, space, settings: s }) => [
    { label: "Network", value: s.cidr }, { label: "Eye", value: eye.name }, { label: "Site", value: site.name }, { label: "Address space", value: space.name },
    { label: "How the eye gets there", value: way(s.reach) },
    { label: "Names from DNS", value: s.reverseDns ? `Yes${s.resolvers.length > 0 ? `, from ${s.resolvers.join(", ")}` : ""}` : "No" },
    { label: "Packets a second", value: s.packetsPerSecond ? `At most ${s.packetsPerSecond}` : "No limit of its own" },
    { label: "Devices are scanned", value: s.portScan ? "Yes" : "No" },
  ]);
  return (
    <WithEyes>
      {(_, eyes) => (
        <RangeForm
          action="Save the range"
          busyAction="Saving it…"
          network={network}
          eyes={eyes}
          settings={opened.first.settings}
          present={opened.first}
          opened={opened}
          rangeId={range.id}
          onCancel={close}
          save={async (settings) => {
            const { settings: saved } = await update(range.id, settings, opened.revision());
            done(`Saved ${saved.cidr}.`);
            close();
          }}
        />
      )}
    </WithEyes>
  );
}

function WithEyes({ children }: { children(network: Network, eyes: Eye[]): ReactNode }) {
  const api = useSettingsApi();
  const [forms, onForms] = useForms();
  return (
    <Loaded query={partQuery(api, "network")} what="the networks">
      {(network) => (
        <Loaded query={eyesQuery(api)} what="the eyes">
          {(all) => {
            const eyes = all.filter((eye) => eye.state !== "revoked");
            // Somebody can revoke the last one while a form is open.
            if (eyes.length > 0 || forms > 0) return <Keep onForms={onForms} gone={false}>{children(network, eyes)}</Keep>;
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
  /** What the settings of one that's there are called. */
  present?: Pick<Range, "eye" | "site" | "space">;
  rangeId?: string;
  /** Which eye to start with. */
  eyeId?: string;
  opened?: Opened;
  /** Whether a new one is port-scanned, unless somebody unticks it. */
  portScan?: boolean;
  onCancel?: () => void;
  save(settings: RangeSettings): Promise<unknown>;
}

/** Everything that can be chosen about a range. What few people change is folded away. */
export function RangeForm({ action, busyAction, network, eyes: there, settings, present, rangeId, eyeId, portScan = true, opened, onCancel, save }: Props) {
  const eyes = useKeptOptions<Named & { site?: Named }>(there, present && [present.eye]);
  const sites = useKeptOptions<Named>(network.sites, present && [present.site]);
  const spaces = useKeptOptions<Named>(network.spaces, present && [present.space]);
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
      opened={opened}
      onInput={check}
      submit={(field) => save(read(field))}
    >
      {eyes.length > 1 && (
        <SelectField label="Eye" name="eye" value={eye} onChange={(event) => setEye(event.target.value)}>
          {eyes.map((e) => (
            <option key={e.id} value={e.id}>
              {visible(e.name)}{e.site && ` at ${visible(e.site.name)}`}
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
          { value: "attached", label: "Its host is on that network" },
          { value: "routed", label: "Through a router" },
        ]}
      />
      {kind === "attached" ? <InterfaceField eyeId={eye} value={attached.interface} /> : <AnchorField value={routed.anchor} />}
      <CheckField
        label="Port-scan the devices here"
        name="portScan"
        defaultChecked={settings?.portScan ?? portScan}
        hint="This can stop some old controllers."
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
              {sites.map((site) => (
                <option key={site.id} value={site.id}>
                  {visible(site.name)}
                </option>
              ))}
            </SelectField>
            {spaces.length > 1 && (
              <SelectField label="Address space" name="space" defaultValue={settings?.spaceId ?? ""} key={kind}>
                {!rangeId && <option value="">{kind === "attached" ? "The site's" : "The eye's"}</option>}
                {spaces.map((space) => (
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
              hint="Empty leaves it to the eye."
            />
          </div>
        </div>
      </details>
      <Check draft={draft} rangeId={rangeId} eye={there.find((e) => e.id === eye)} />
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
            <p className="entry__aside">{check.sweepSeconds === 0 ? "It's never swept like this." : `A sweep takes up to ${duration(check.sweepSeconds)}.`}</p>
            {check.visitorNetwork && (
              <p className="entry__aside">
                It's in {check.visitorNetwork}, so new devices there are <Link to="/settings/visitors">visitors</Link>.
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
          known.length > 0 && (
            <>
              This host has <Untrusted text={list(known)} />.
            </>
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
      hint="Mostly the network's gateway."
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
    return by.length === 0 ? hint : `${list(by)} on the same interface still ${by.length === 1 ? "asks" : "ask"}, so the eye does too.`;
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
        hint={hintOf("askMinutes")}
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
