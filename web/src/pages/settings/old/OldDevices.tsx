import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { DeviceName } from "../../../parts/DeviceName";
import { dayWords, utcDayWords, whenWords } from "../../../parts/dates";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePanels, type Action } from "../../../parts/Panels";
import { Section, useDone } from "../../../parts/Section";
import { called, capital, counted } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { notificationsQuery, useMonitorApi } from "../../monitor/data/source";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { DeletionForecast, DoubtedClock, OldDevices as Old, SettingsApi } from "../data/types";
import { eyePath } from "../eyes/Eyes";
import "./old.css";

/** What would be deleted if devices didn't stay for good, and the switches for that. People see first what it would mean. */
export function OldDevices() {
  const api = useSettingsApi();
  const { data, error, isFetching, refetch } = useQuery({ ...partQuery(api, "oldDevices"), staleTime: 0, refetchOnMount: "always", retry: false });
  return (
    <Section title="Old devices" intro="Devices that nobody has seen for a very long time.">
      {isFetching ? (
        <p role="status">Checking how old the devices are…</p>
      ) : error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : data && (
        <>
          {data.clock && <Doubt clock={data.clock} />}
          <State of={data} />
          {data.devices === 0 ? (
            <Notice title="There are no devices yet" actions={<Link className="button" to="/settings/eyes/add">Add an eye</Link>} />
          ) : (
            <ol className="old">
              {data.forecasts.map((f, n) => (
                <Then key={n} when={whens[n]!} of={f} all={data.devices} />
              ))}
            </ol>
          )}
          <Rules of={data} />
          <ByHand on={data.byHand} />
        </>
      )}
    </Section>
  );
}

const whens = ["Today", "In a year", "In three years"];

/** Whether it's on, when the first ones go, what has gone already, and what holds it up. */
function State({ of: { byAge, first, incomplete, waiting, ran, deleted, paused, devices, keptDays, randomizedDays } }: { of: Old }) {
  return (
    <div className="old__state">
      <h2>Automatic deletion is {byAge ? "on" : "off"}</h2>
      {devices > 0 && (first || !incomplete) && <p>{when(byAge, first)}</p>}
      {incomplete && <p>There are too many devices to look at all of them right now.</p>}
      <Switch on={byAge} name="automatic deletion" action="Turn on automatic deletion" set={(api, on) => api.setDeletion({ byAge: on })}>
        Devices that nobody has seen for {keptDays} days{randomizedDays < keptDays && `, or ${randomizedDays} with a randomized MAC address`}, are deleted for good.
      </Switch>
      {byAge && <ChannelWarning />}
      {ran && (
        <p>
          The last run was {whenWords(ran.at)} and deleted {ran.deleted === 0 ? "nothing" : counted(ran.deleted, "device")} ({deleted.toLocaleString("en")} in total).
        </p>
      )}
      {paused.length > 0 && (
        <ul className="old__paused">
          {paused.map(({ site, eye, since }) => (
            <li key={`${site.id} ${eye.id}`}>
              <strong>
                Paused at <Untrusted text={called(site, "site")} />:
              </strong>{" "}
              the eye{" "}
              <Link to={eyePath(eye.id)}>
                <Untrusted text={called(eye, "eye")} />
              </Link>{" "}
              {since ? `hasn't been heard since ${dayWords(since)}` : "was never heard"}.
            </li>
          ))}
        </ul>
      )}
      {waiting > 0 && (
        <p>
          {counted(waiting, "old device")} {waiting === 1 ? "stays" : "stay"} because nobody is looking at {waiting === 1 ? "its" : "their"} network now.
        </p>
      )}
    </div>
  );
}

/** The other way in which devices go: somebody deletes one on its page. */
function ByHand({ on }: { on: boolean }) {
  return (
    <div className="old__state old__state--hand">
      <h2>Deleting by hand is {on ? "on" : "off"}</h2>
      <Switch on={on} name="deleting by hand" action="Turn on deleting by hand" set={(api, on) => api.setDeletion({ byHand: on })}>
        Every administrator can delete a device for good, on its page.
      </Switch>
    </div>
  );
}

interface SwitchProps {
  on: boolean;
  /** What it's about, for whoever only hears the button's name. */
  name: string;
  /** What the button says that turns it on. */
  action: string;
  set(api: SettingsApi, on: boolean): Promise<void>;
  /** What it means, for whoever is about to turn it on. */
  children: ReactNode;
}

/** Only the owner can turn one on. Any administrator turns it off, without another question. */
function Switch({ on, name, action, set, children }: SwitchProps) {
  const { owner } = useSession().session;
  const change = useChange(set);
  const done = useDone();
  const say = (on: boolean) => done(`${capital(name)} is ${on ? "on" : "off"}.`);
  const actions: Action[] = on
    ? [{ name: "Turn it off", run: async () => { await change(false); say(false); } }]
    : [{
        name: "Turn it on",
        panel: (close) => (
          <Form action={action} busyAction="Turning it on…" danger onCancel={close} submit={async () => { await change(true); say(true); close(); }}>
            <p>{children}</p>
          </Form>
        ),
      }];
  const { buttons, panel } = usePanels(on || owner ? actions : [], name);
  if (!on && !owner) return <p>Only the owner can turn it on.</p>;
  return (
    <>
      <div className="form__buttons">{buttons}</div>
      {panel}
    </>
  );
}

/** The notices go to the same channels as a silent eye, but have no site of their own. */
function ChannelWarning() {
  const { data, error } = useQuery({ ...notificationsQuery(useMonitorApi()), staleTime: 0, refetchOnMount: "always", retry: false });
  if (error) return <p role="alert">Panoptes couldn't check who gets <Link to="/monitor/alerts">deletion notices</Link>.</p>;
  if (!data) return <p role="status">Checking who gets deletion notices…</p>;
  const enabled = data.channels.filter((c) => c.settings.enabled);
  const to = data.triggers.find((t) => t.id === "eye_offline")?.to;
  if (to?.some((s) => !s.siteIds && enabled.some((c) => c.id === s.channelId))) return null;
  return (
    <p role="alert">
      Nobody will get a deletion notice because{" "}
      {data.channels.length === 0 ? (
        <Link to="/monitor/channels/add">no channel is set up</Link>
      ) : enabled.length === 0 ? (
        <Link to="/monitor/channels">all channels are off</Link>
      ) : (
        <Link to="/monitor/alerts">no channel gets “Eye offline” alerts for all sites</Link>
      )}.
    </p>
  );
}

/** The server's date seems to have jumped, or nobody has watched it for long enough yet. */
function Doubt({ clock: { day, trusted, days, person } }: { clock: DoubtedClock }) {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const until = trusted
    ? `Only history already too old on ${utcDayWords(new Date(`${trusted}T00:00Z`), new Date(0))} can be deleted.`
    : "No history can be deleted yet.";
  if (!person) {
    const today = utcDayWords(new Date(`${day}T00:00Z`), new Date(0));
    return (
      <div className="old__clock">
        <p>Panoptes needs {counted(days, "more day")} to check the server's date ({today} UTC).</p>
        <p>{until}</p>
      </div>
    );
  }
  return (
    <section className="old__clock" aria-labelledby="clock">
      <h2 id="clock">What's today's date?</h2>
      <p>{until}</p>
      <Form
        action="Confirm the date"
        busyAction="Confirming it…"
        submit={async (fields) => {
          await api.confirmClock(fields("today"));
          await queries.invalidateQueries({ queryKey: partQuery(api, "oldDevices").queryKey });
        }}
      >
        <TextField label="Today's date" name="today" type="date" required />
        <p><strong>Confirming the wrong date can permanently delete history.</strong></p>
      </Form>
    </section>
  );
}

/** When the first ones go, in a sentence. */
function when(on: boolean, first?: Date): string {
  if (!first) return "None of the devices that are away can go.";
  if (!on) return `If it were on, nothing would go before ${dayWords(first)}.`;
  return first.getTime() <= Date.now() ? "Old devices are going now." : `Nothing goes before ${dayWords(first)}.`;
}

function Rules({ of: { keptDays, randomizedDays } }: { of: Old }) {
  return (
    <details className="more old__rules">
      <summary>When a device could go</summary>
      <p>A device has to be unseen for {keptDays} days{randomizedDays < keptDays && `, or ${randomizedDays} with a randomized MAC address`}.</p>
      <p>A day only counts if every eye at its site was watching.</p>
      <p>One with a name, a tag or a note, or marked as known, stays.</p>
      <p>A notice goes out a week before the first ones go.</p>
    </details>
  );
}

/** One point in time: how many would be gone by then, and all devices as one plate. What would go is hollow, as everywhere. */
function Then({ when, of, all }: { when: string; of: DeletionForecast; all: number }) {
  const { at, goes, first, kept, alerted } = of;
  const rest = goes - first.length;
  const stay = kept + alerted;
  return (
    <li className="old__then">
      <h2>
        {when}
        {when !== whens[0] && <span className="old__date">{dayWords(at)}</span>}
      </h2>
      <p className="old__count">
        <b>{goes.toLocaleString("en")}</b> of {counted(all, "device")} would go
      </p>
      <div className="old__plate" aria-hidden="true">
        <span style={{ flexGrow: all - goes }} />
        {goes > 0 && <i style={{ flexGrow: goes }} />}
      </div>
      {first.length > 0 && (
        <p className="old__names">
          {first.map((d, n) => (
            <span key={d.id}>
              {n > 0 && ", "}
              <Link to={`/device/${encodeURIComponent(d.id)}`}>{d.name ? <DeviceName text={d.name} name /> : "a device without a name"}</Link>
            </span>
          ))}
          {rest > 0 && ` and ${rest.toLocaleString("en")} more`}
        </p>
      )}
      {stay > 0 && <p className="old__stays">{stay.toLocaleString("en")} {stay === 1 ? "is" : "are"} as old and would stay</p>}
    </li>
  );
}
