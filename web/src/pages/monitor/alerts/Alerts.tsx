import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { CheckField, Checks, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { called, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Loaded } from "../../settings/parts";
import { partQuery, useSettingsApi } from "../../settings/data/source";
import { notificationsQuery, useMonitorApi, useMonitorChange } from "../data/source";
import type { Channel, Named, Randomized, Subscription, Trigger } from "../data/types";
import { about } from "./about";
import { PortNames, PortsField } from "./Ports";
import "./alerts.css";

/** Who's told about what. */
export function Alerts() {
  const { data: network } = useQuery(partQuery(useSettingsApi(), "network"));
  return (
    <Section title="Alerts" intro="Everything that happens is under Events. Here you choose what somebody is told about right away, and how.">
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
              <p>A channel is a chat, a mailbox or a program of yours. Once there's one, you can choose what goes there.</p>
            </Notice>
          ) : (
            <>
              <Entries>
                {triggers.map((trigger) => (
                  <TriggerEntry key={trigger.id} trigger={trigger} channels={channels} sites={network?.sites} />
                ))}
              </Entries>
              <p>
                Any saved search can be a reason for an alert too: <Link to="/monitor/rules/add">add a rule for one</Link>
              </p>
            </>
          )
        }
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

function ChangeTrigger({ trigger, channels, sites, close }: Required<TriggerProps> & { close: () => void }) {
  const subscribe = useMonitorChange((api, trigger: string, to: Subscription[]) => api.subscribe(trigger, to));
  const done = useDone();
  const { id, name, perDevice, hasPorts = false, hasRoaming = false } = trigger;
  const [to, setTo] = useState(trigger.to);
  const [incomplete] = to.filter((s) => s.siteIds?.length === 0 || (hasPorts && !s.ports?.length));
  return (
    <Form
      action="Save"
      busyAction="Saving…"
      onCancel={close}
      disabled={incomplete !== undefined}
      submit={async () => {
        await subscribe(id, to);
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
          hint="Phones do that all day."
        />
      )}
      {perDevice && (
        <SelectField
          label="Devices with randomized addresses"
          name="randomized"
          value={randomized}
          onChange={(event) => onChange({ ...subscription, randomized: event.target.value as Randomized })}
          hint={explain && "Phones and laptops use a different, randomized MAC address in each network, so they look new more often than they are."}
        >
          <option value="digest">Sum them up in a digest</option>
          <option value="alert">Alert about each one</option>
          <option value="ignore">Leave them out</option>
        </SelectField>
      )}
    </fieldset>
  );
}
