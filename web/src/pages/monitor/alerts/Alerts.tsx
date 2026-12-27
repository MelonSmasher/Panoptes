import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useEffectEvent, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { CheckField, Checks, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Keep, useKeptOptions } from "../../../parts/Kept";
import { useOpeningRow } from "../../../parts/OpeningRow";
import { Part, Section, useDone } from "../../../parts/Section";
import { called, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Loaded } from "../../settings/parts";
import { partQuery, switchesQuery, useSettingsApi } from "../../settings/data/source";
import { notificationsQuery, useMonitorApi, useMonitorChange } from "../data/source";
import type { Channel, Named, Randomized, Subscription, SubscriptionPort, Trigger } from "../data/types";
import { about } from "./about";
import { formatPortName, PortNames, PortsField } from "./Ports";
import { useOpened } from "../../../parts/useOpened";
import "../../../parts/table.css";
import "./alerts.css";

/** Who's told about what. */
export function Alerts() {
  const { data: network } = useQuery(partQuery(useSettingsApi(), "network"));
  return (
    <Section title="Alerts">
      <Loaded query={notificationsQuery(useMonitorApi())} what="the alerts">
        {({ channels, triggers }) =>
          channels.length === 0 ? (
            <Notice
              title="There's nowhere to send alerts yet"
              actions={
                <Link className="button" to="/monitor/channels/add">
                  Add a channel
                </Link>
              }
            >
              <p>A channel is a chat, a mailbox or a program of yours.</p>
            </Notice>
          ) : (
            <All triggers={triggers} channels={channels} sites={network?.sites} />
          )
        }
      </Loaded>
    </Section>
  );
}

interface Known {
  channels: Channel[];
  /** Not set until they're loaded. */
  sites?: Named[];
}

interface RowProps extends Known {
  trigger: Trigger;
  /** Says that it's open, or not any more. */
  onOpen(trigger: Trigger, open: boolean): void;
}

/** More channels than that have no room beside each other. */
const mostColumns = 5;

const noForms = () => {};

const reaches = ({ to }: Trigger, channels: Channel[]) => to.some((s) => channels.some((c) => c.id === s.channelId));

/** Those that somebody is told about, with a column for each channel, and then the others. */
function All({ triggers, channels, sites }: Known & { triggers: Trigger[] }) {
  // One that's open stays where it is, whatever somebody else does to it meanwhile. Otherwise, its form would be gone.
  const [open, setOpen] = useState(new Map<string, { trigger: Trigger; told: boolean }>());
  const onOpen = useCallback(
    (trigger: Trigger, is: boolean) =>
      setOpen((before) => {
        const next = new Map(before);
        if (is) next.set(trigger.id, { trigger, told: reaches(trigger, channels) });
        else next.delete(trigger.id);
        return next;
      }),
    [channels],
  );
  const all = [...triggers, ...[...open.values()].map((o) => o.trigger).filter((t) => !triggers.some(({ id }) => id === t.id))];
  const isTold = (t: Trigger) => open.get(t.id)?.told ?? reaches(t, channels);
  const [told, nobody] = [all.filter(isTold), all.filter((t) => !isTold(t))];
  const used = channels.filter((c) => told.some(({ to }) => to.some((s) => s.channelId === c.id)));
  const several = used.length <= mostColumns;
  // A form that's open says so if somebody has deleted what it's about.
  const kept = (trigger: Trigger, row: ReactNode) => (
    <Keep key={trigger.id} gone={!triggers.some(({ id }) => id === trigger.id)} onForms={noForms}>
      {row}
    </Keep>
  );
  return (
    <>
      {told.length > 0 && (
        <table className="table alerts" aria-label="Who's told">
          <thead>
            <tr>
              <th scope="col">Alert</th>
              {several ? (
                used.map((c) => (
                  <th key={c.id} scope="col">
                    <Untrusted text={c.settings.name} /> <State of={c} />
                  </th>
                ))
              ) : (
                <th scope="col">Who's told</th>
              )}
            </tr>
          </thead>
          <tbody>
            {told.map((trigger) => kept(trigger, <Told trigger={trigger} channels={channels} used={several ? used : undefined} sites={sites} onOpen={onOpen} />))}
          </tbody>
        </table>
      )}
      {nobody.length > 0 && (
        <Part title="Nobody is told">
          <ul className="alerts__nobody">
            {nobody.map((trigger) => kept(trigger, <Untold trigger={trigger} channels={channels} sites={sites} onOpen={onOpen} />))}
          </ul>
        </Part>
      )}
      <p className="alerts__add">
        <Link to="/monitor/rules/add">Add a rule for a saved search</Link>
      </p>
    </>
  );
}

const broken = ({ settings, failingSince }: Channel) => (!settings.enabled ? "Turned off" : failingSince ? "Nothing gets through" : "");

/** What's in the way of a channel. */
const State = ({ of }: { of: Channel }) => (broken(of) ? <span className="flag">{broken(of)}</span> : null);

/** An alert that opens, and tells the list so. */
function useAlert(trigger: Trigger, onOpen: RowProps["onOpen"]) {
  const row = useOpeningRow();
  const button = useRef<HTMLButtonElement>(null);
  const tell = useEffectEvent((open: boolean) => onOpen(trigger, open));
  useEffect(() => {
    if (!row.open) return;
    tell(true);
    return () => tell(false);
  }, [row.open]);
  const close = () => {
    row.button.onClick();
    button.current?.focus();
  };
  // Right after it has opened, the focus is still here, and not in what opened.
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape" && row.open) close();
  };
  return { ...row, button: { ...row.button, ref: button, className: "opening__name", onKeyDown }, close };
}

/** One line of the table: a mark for each channel that's told, and what for if that isn't all. */
function Told({ trigger, channels, used, sites, onOpen }: RowProps & { /** Those with a column. Not set if there are too many. */ used?: Channel[] }) {
  const { open, id, button, onRow, close } = useAlert(trigger, onOpen);
  const of = (channel: Channel) => trigger.to.find((s) => s.channelId === channel.id);
  return (
    <>
      <tr className={open ? "opening opening--open" : "opening"} onClick={onRow}>
        <th scope="row">
          <button {...button}>
            <Untrusted text={trigger.name} name />
          </button>
        </th>
        {used ? (
          used.map((channel) => {
            const subscription = of(channel);
            return (
              <td key={channel.id} className="alerts__channel" data-label={subscription && visible(channel.settings.name)}>
                {subscription && (
                  <div>
                    <span className={broken(channel) ? "alerts__mark alerts__mark--broken" : "alerts__mark"}>
                      <span className="visually-hidden">Told</span>
                    </span>
                    <OnlyFor subscription={subscription} sites={sites} />
                    <span className="alerts__state">
                      <State of={channel} />
                    </span>
                  </div>
                )}
              </td>
            );
          })
        ) : (
          <td>
            <ul>
              {channels.map((channel) => {
                const subscription = of(channel);
                return (
                  subscription && (
                    <li key={channel.id}>
                      <strong>
                        <Untrusted text={channel.settings.name} />
                      </strong>{" "}
                      <State of={channel} /> <OnlyFor subscription={subscription} sites={sites} />
                    </li>
                  )
                );
              })}
            </ul>
          </td>
        )}
      </tr>
      {open && (
        <tr className="opened" id={id}>
          <td colSpan={1 + (used?.length ?? 1)}>
            <Opened trigger={trigger} channels={channels} sites={sites} close={close} />
          </td>
        </tr>
      )}
    </>
  );
}

/** One of those that nobody is told about: only its name, until somebody opens it. */
function Untold({ trigger, channels, sites, onOpen }: RowProps) {
  const { open, id, button, close } = useAlert(trigger, onOpen);
  return (
    <li className={open ? "opening opening--open" : "opening"}>
      <button {...button}>
        <Untrusted text={trigger.name} name />
      </button>
      {open && (
        <div id={id}>
          <Opened trigger={trigger} channels={channels} sites={sites} close={close} />
        </div>
      )}
    </li>
  );
}

/** When it goes off, and the choice of who's told. */
function Opened({ trigger, channels, sites, close }: Known & { trigger: Trigger; close(): void }) {
  const { when, event } = about[trigger.id] ?? {};
  const shown = useRef<HTMLDivElement>(null);
  // On a phone, the row is often at the lower edge, and nobody would see that something has opened below it.
  useEffect(() => shown.current?.scrollIntoView?.({ block: "nearest" }), []);
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== "Escape") return;
    event.stopPropagation();
    close();
  };
  return (
    <div ref={shown} className="opened__rest alerts__open" role="group" aria-label={visible(trigger.name)} onKeyDown={onKeyDown}>
      {trigger.ruleId && (
        <p>
          Something matches the <Link to="/monitor/rules">rule of that name</Link>.
        </p>
      )}
      {when && (
        <p>
          {when}.{" "}
          <Link className="alerts__log" to={`/monitor/events?type=${event}`}>
            See events
          </Link>
        </p>
      )}
      {sites && <ChangeTrigger trigger={trigger} channels={channels} sites={sites} close={close} />}
    </div>
  );
}

const randomizedWords: Record<Randomized, string> = {
  digest: "",
  alert: "each randomized device by itself",
  ignore: "without randomized devices",
};

/** What a channel is told if that isn't all, in a few words. */
function OnlyFor({ subscription: { siteIds, ports, roaming, randomized }, sites }: { subscription: Subscription; sites?: Named[] }) {
  const names = siteIds?.map((id) => called(sites?.find((site) => site.id === id) ?? {}, "site"));
  if (names?.length === 0) return <span className="flag">Its sites are gone</span>;
  if (ports?.length === 0) return <span className="flag">Its switches aren't read any more</span>;
  const said: ReactNode[] = [
    names && <>only <Untrusted text={list(names)} /></>,
    ports && <>only <PortNames ports={ports} /></>,
    roaming && "also between access points",
    randomizedWords[randomized],
  ].filter(Boolean);
  return (
    <span className="quiet">
      {said.map((one, i) => (
        <Fragment key={i}>
          {i > 0 && ", "}
          {one}
        </Fragment>
      ))}
    </span>
  );
}

function ChangeTrigger({ trigger, channels: available, sites: places, close }: Required<Known> & { trigger: Trigger; close: () => void }) {
  const channels = useKeptOptions(available);
  const sites = useKeptOptions(places, trigger.to.flatMap((s) => s.siteIds ?? []).map((id) => ({ id, name: called({}, "site") })));
  const subscribe = useMonitorChange((api, trigger: string, to: Subscription[], revision?: string) => api.subscribe(trigger, to, revision));
  const api = useMonitorApi();
  const settings = useSettingsApi();
  const done = useDone();
  const { data: allSwitches } = useQuery({ ...switchesQuery(settings), enabled: trigger.hasPorts === true });
  const namedSwitches = (list?: { id: string; deviceId: string; settings: { name: string } }[]) =>
    list?.map(({ id, deviceId, settings: s }) => ({ id: deviceId, infrastructureDeviceId: id, name: s.name }));
  const initialSwitches = namedSwitches(allSwitches);
  const opened = useOpened(
    { ...trigger, channels, sites, switches: initialSwitches },
    async () => {
      const [now, net, freshSwitches] = await Promise.all([
        api.notifications(),
        settings.network().catch(() => undefined),
        trigger.hasPorts ? settings.switches().catch(() => undefined) : undefined,
      ]);
      const found = now.triggers.find((t) => t.id === trigger.id);
      return found && { ...found, channels: now.channels, sites: net?.sites ?? sites, switches: namedSwitches(freshSwitches) ?? initialSwitches };
    },
    (now) => [{ label: "Who's told", value: now.to.map((s) => told(s, now.channels, now.sites, formatPortName(now.switches))).join("\n") || "Nobody" }],
  );
  const { id, name, perDevice, hasPorts = false, hasRoaming = false } = trigger;
  const [to, setTo] = useState(trigger.to);
  const [incomplete] = to.filter((s) => s.siteIds?.length === 0 || (hasPorts && !s.ports?.length));
  return (
    <Form
      action="Save"
      busyAction="Saving…"
      onCancel={close}
      opened={opened}
      disabled={incomplete !== undefined}
      submit={async () => {
        await subscribe(id, to, opened.revision());
        const names = to.map((s) => channels.find((c) => c.id === s.channelId)?.settings.name ?? s.channelId);
        done(to.length > 0 ? `${name}: alerts go to ${list(names)}.` : `${name}: nobody is told.`);
        close();
      }}
    >
      <Checks
        label="Who's told"
        name="channels"
        value={to.map((s) => s.channelId)}
        onChange={(ids) => setTo(ids.map((id) => to.find((s) => s.channelId === id) ?? fresh(id, hasPorts)))}
        options={channels.map(({ id, settings }) => ({ value: id, label: <Untrusted text={settings.name} /> }))}
      />
      {channels
        .flatMap((channel) => to.filter((s) => s.channelId === channel.id).map((subscription) => ({ channel, subscription })))
        .map(({ channel, subscription }, i) => (
          <Details
            key={channel.id}
            channel={channel}
            subscription={subscription}
            sites={sites}
            perDevice={perDevice}
            hasPorts={hasPorts}
            hasRoaming={hasRoaming}
            explain={i === 0}
            onChange={(next) => setTo(to.map((s) => (s.channelId === next.channelId ? next : s)))}
          />
        ))}
    </Form>
  );
}

/** One subscription in plain text. */
function told({ channelId, siteIds, ports, roaming, randomized }: Subscription, channels: Channel[], sites: Named[], portName: (port: SubscriptionPort) => string): string {
  const name = channels.find(({ id }) => id === channelId)?.settings.name ?? channelId;
  const where = siteIds ? `at ${list(siteIds.map((id) => sites.find((s) => s.id === id)?.name ?? id)) || "no site"}` : "at every site";
  const more = [ports?.length && `on ${list(ports.map(portName))}`, roaming && "also when a device goes from one access point to another", randomized !== "digest" && (randomized === "ignore" ? "but not about random addresses" : "also about random addresses")];
  return [`${name} ${where}`, ...more.filter(Boolean)].join(", ");
}

/** Whoever watches a port wants to know who's there, and not in a digest. */
const fresh = (channelId: string, hasPorts: boolean): Subscription =>
  hasPorts ? { channelId, randomized: "alert", ports: [] } : { channelId, randomized: "digest" };

interface DetailsProps {
  channel: Channel;
  subscription: Subscription;
  sites: Named[];
  perDevice: boolean;
  hasPorts: boolean;
  hasRoaming: boolean;
  /** Says what randomized addresses are. Once is enough. */
  explain: boolean;
  onChange(subscription: Subscription): void;
}

/** What one channel is told about. */
function Details({ channel, subscription, sites, perDevice, hasPorts, hasRoaming, explain, onChange }: DetailsProps) {
  const { siteIds, randomized } = subscription;
  // With one site, there's nothing to choose, unless it was chosen already.
  if (sites.length < 2 && siteIds === undefined && !perDevice && !hasPorts && !hasRoaming) return null;
  return (
    <fieldset className="alerts__details">
      <legend>
        <Untrusted text={channel.settings.name} />
      </legend>
      {hasPorts && <PortsField ports={subscription.ports ?? []} onChange={(ports) => onChange({ ...subscription, ports })} />}
      {(sites.length > 1 || siteIds !== undefined) && (
        <SelectField
          label="Where"
          name="where"
          value={siteIds ? "some" : "all"}
          onChange={(event) => onChange({ ...subscription, siteIds: event.target.value === "some" ? [] : undefined })}
        >
          <option value="all">At every site, and at those to come</option>
          <option value="some">Only at some sites</option>
        </SelectField>
      )}
      {siteIds && (
        <Checks
          label="Which ones"
          name="sites"
          value={siteIds}
          onChange={(next) => onChange({ ...subscription, siteIds: next })}
          options={sites.map(({ id, name }) => ({ value: id, label: <Untrusted text={name} /> }))}
        />
      )}
      {hasRoaming && (
        <CheckField
          label="Also when a device goes from one access point to another"
          name="roaming"
          checked={subscription.roaming ?? false}
          onChange={(event) => onChange({ ...subscription, roaming: event.target.checked })}
        />
      )}
      {perDevice && (
        <SelectField
          label="Devices with randomized addresses"
          name="randomized"
          value={randomized}
          onChange={(event) => onChange({ ...subscription, randomized: event.target.value as Randomized })}
          hint={explain && "Phones use another address in each network."}
        >
          <option value="digest">Sum them up in a digest</option>
          <option value="alert">Alert about each one</option>
          <option value="ignore">Leave them out</option>
        </SelectField>
      )}
    </fieldset>
  );
}
