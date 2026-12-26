import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { CheckField, Checks, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useKeptOptions } from "../../../parts/Kept";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { called, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Loaded } from "../../settings/parts";
import { partQuery, switchesQuery, useSettingsApi } from "../../settings/data/source";
import { notificationsQuery, useMonitorApi, useMonitorChange } from "../data/source";
import type { Channel, Named, Randomized, Subscription, SubscriptionPort, Trigger } from "../data/types";
import { about } from "./about";
import { formatPortName, PortNames, PortsField } from "./Ports";
import { useOpened } from "../../../parts/useOpened";
import "./alerts.css";

/** Who's told about what. */
export function Alerts() {
  const { data: network } = useQuery(partQuery(useSettingsApi(), "network"));
  return (
    <Section title="Alerts" intro="What somebody is told about right away, and how.">
      <Loaded query={notificationsQuery(useMonitorApi())} what="the alerts">
        {({ channels, triggers }) => (
          <>
            <Entries
              empty={
                channels.length === 0 && (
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
                )
              }
            >
              {channels.length > 0 && triggers.map((trigger) => <TriggerEntry key={trigger.id} trigger={trigger} channels={channels} sites={network?.sites} />)}
            </Entries>
            {channels.length > 0 && (
              <p>
                <Link to="/monitor/rules/add">Add a rule for a saved search</Link>
              </p>
            )}
          </>
        )}
      </Loaded>
    </Section>
  );
}

interface TriggerProps {
  trigger: Trigger;
  channels: Channel[];
  /** Not set until they're loaded. */
  sites?: Named[];
}

function TriggerEntry({ trigger, channels, sites }: TriggerProps) {
  const { when, event } = about[trigger.id] ?? {};
  return (
    <Entry
      name={trigger.name}
      actions={
        sites
          ? [{ name: "Change", panel: (close) => <ChangeTrigger trigger={trigger} channels={channels} sites={sites} close={close} /> }]
          : []
      }
    >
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
      {trigger.to.length === 0 ? (
        <p className="entry__aside">Nobody is told</p>
      ) : (
        <ul>
          {trigger.to.map((s) => (
            <li key={s.channelId}>
              <Goes subscription={s} channel={channels.find((c) => c.id === s.channelId)} sites={sites} />
            </li>
          ))}
        </ul>
      )}
    </Entry>
  );
}

const randomizedWords: Record<Randomized, string> = {
  digest: "",
  alert: ", one by one for randomized devices too",
  ignore: ", without randomized devices",
};

/** Where alerts go, in a line. */
function Goes({ subscription, channel, sites }: { subscription: Subscription; channel?: Channel; sites?: Named[] }) {
  const { siteIds, randomized } = subscription;
  const names = siteIds?.map((id) => called(sites?.find((site) => site.id === id) ?? {}, "site"));
  return (
    <>
      To{" "}
      <strong>
        <Untrusted text={channel?.settings.name ?? subscription.channelId} />
      </strong>
      {names && names.length > 0 && (
        <>
          , only for <Untrusted text={list(names)} />
        </>
      )}
      {subscription.ports && subscription.ports.length > 0 && (
        <>
          , only on <PortNames ports={subscription.ports} />
        </>
      )}
      {subscription.roaming && ", also when a device goes from one access point to another"}
      {randomizedWords[randomized]}
      {subscription.ports?.length === 0 && <strong className="alerts__broken">, but the switches that it was for aren't read any more</strong>}
      {names?.length === 0 && <strong className="alerts__broken">, but the sites that it was for are gone</strong>}
      {channel && !channel.settings.enabled && <strong className="alerts__broken">, which is turned off</strong>}
      {channel?.settings.enabled && channel.failingSince && <strong className="alerts__broken">, where nothing gets through</strong>}
    </>
  );
}

function ChangeTrigger({ trigger, channels: available, sites: places, close }: Required<TriggerProps> & { close: () => void }) {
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
