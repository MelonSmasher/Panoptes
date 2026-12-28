import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Keep, useForms, useKeptOptions } from "../../../parts/Kept";
import type { Action } from "../../../parts/Panels";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { FactList, Table } from "../../../parts/Table";
import { bytes, called, capital, counted, duration, every, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { eyeQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Collector, CreatedToken, Eye, EyeSettings, EyeStatus, Named, Network, SpeaksForOthers } from "../data/types";
import { methodName } from "../methods";
import { Loaded } from "../parts";
import { RangeList } from "../ranges/Ranges";
import { Enrollment } from "./AddEye";
import { eyeWords, EyeStatusMark, saysWhen } from "./EyeStatusMark";
import { Problems, Report } from "./Problems";
import { useOpened } from "../../../parts/useOpened";
import "./eyes.css";

/** One eye: how it's doing, and what it does. */
export function EyePage() {
  const { id = "" } = useParams();
  const api = useSettingsApi();
  return (
    <Loaded query={eyeQuery(api, id)} what="the eye">
      {(eye) => <Details eye={eye} />}
    </Loaded>
  );
}

function Details({ eye }: { eye: Eye }) {
  const network = useQuery(partQuery(useSettingsApi(), "network"));
  const ranges = network.data?.ranges.filter((r) => r.eye.id === eye.id) ?? [];
  const [rangeForms, onRangeForms] = useForms();
  const revoked = eye.state === "revoked";
  const offline = eye.state === "offline";
  // It can still be at work, if it's only the way here that's broken.
  const asOf = offline && eye.lastHeard && (
    <p>
      This, and what's below, is what it said <Ago date={eye.lastHeard} />.
    </p>
  );
  return (
    <Section
      title={eye.name}
      mark={<EyeStatusMark state={eye.state} />}
      intro={
        <p>
          {eyeWords(eye.state)} at <Untrusted text={eye.site.name} />.{" "}
          {revoked && eye.revoked ? (
            <>
              Shut out <Ago date={eye.revoked} />.
            </>
          ) : eye.lastHeard && !saysWhen(eye) ? (
            <>
              Heard from <Ago date={eye.lastHeard} />.
            </>
          ) : null}{" "}
          <Link to="/settings/eyes">All eyes</Link>
        </p>
      }
    >
      {!revoked && <Problems problems={eye.problems} name={eye.name} banner />}
      <Manage eye={eye} network={network.data} />
      {(!revoked || rangeForms > 0) && (
        <Keep onForms={onRangeForms} gone={revoked}>
          <Part
            title="What it scans"
            intro={ranges.length === 0 && network.data ? "Nothing yet, so it finds nothing." : undefined}
            add={revoked ? undefined : { name: "Add a range", to: `/settings/ranges/add?eye=${encodeURIComponent(eye.id)}` }}
          >
            <RangeList ranges={ranges} network={network.data!} own={{ site: eye.site, table: (eye.status?.collectors.length ?? 0) > 0 }} />
          </Part>
        </Keep>
      )}
      {!revoked && eye.status && (
        <>
          {eye.status.collectors.length > 0 && (
            <Part title={offline ? "How that went" : "How that's going"} intro={asOf}>
              <Collectors collectors={eye.status.collectors} past={offline} />
            </Part>
          )}
          {eye.speaksForOthers.length > 0 && (
            <Part
              title="Who speaks for others there"
              intro="A device that only they answer for isn't in the inventory."
            >
              <Speakers speakers={eye.speaksForOthers} />
            </Part>
          )}
          <Part title="Its host" intro={eye.status.collectors.length === 0 ? asOf : undefined}>
            <Host eye={eye} status={eye.status} />
          </Part>
        </>
      )}
    </Section>
  );
}

/** What can be done to the eye as a whole. */
function Manage({ eye, network }: { eye: Eye; network?: Network }) {
  const collect = useChange((api, id: string) => api.collectNow(id));
  const done = useDone();
  const [forms, onForms] = useForms();
  const revoked = eye.state === "revoked";
  const edit: Action | undefined = network && {
    name: "Edit",
    // Only this form is kept. Others are about an eye that's revoked.
    panel: (close) => (
      <Keep onForms={onForms} gone={revoked}>
        <EditEye eye={eye} network={network} close={close} />
      </Keep>
    ),
  };
  const newKeys: Action = {
    name: revoked ? "Let it back in" : "Give it new keys",
    panel: (close) => <NewKeys eye={eye} close={close} />,
  };
  const actions: Action[] = revoked
    ? [...(forms > 0 && edit ? [edit] : []), newKeys]
    : [
        {
          name: "Collect now",
          run: async () => {
            const { started, running } = await collect(eye.id);
            done(`${eye.name} started ${counted(started, "run")}${running > 0 ? `, and ${running} were going on already` : ""}.`);
          },
        },
        ...(edit ? [edit] : []),
        newKeys,
        { name: "Revoke", panel: (close) => <RevokeEye eye={eye} close={close} /> },
      ];
  return (
    <Entries>
      <Entry name={eye.name} title="Manage it" actions={actions}>
        <p className="entry__aside">
          {eye.enrolled && (
            <>
              Enrolled <Ago date={eye.enrolled} />.{" "}
            </>
          )}
          {eye.version && (
            <>
              Runs version <Untrusted text={eye.version} />
              {eye.started && !revoked && eye.state !== "offline" && (
                <>
                  , started <Ago date={eye.started} />
                </>
              )}
              .
            </>
          )}
        </p>
      </Entry>
    </Entries>
  );
}

function EditEye({ eye, network, close }: { eye: Eye; network: Network; close: () => void }) {
  const update = useChange((api, id: string, settings: EyeSettings, revision?: string) => api.updateEye(id, settings, revision));
  const api = useSettingsApi();
  const done = useDone();
  const opened = useOpened(eye, async () => api.eye(eye.id), (now) => [
    { label: "Name", value: now.name }, { label: "Site", value: now.site.name }, { label: "Address space behind its router", value: now.routedSpace.name },
    { label: "Packets a second", value: String(now.routedPacketsPerSecond) },
  ]);
  const sites = useKeptOptions<Named>(network.sites, [opened.first.site]);
  const spaces = useKeptOptions<Named>(network.spaces, [opened.first.routedSpace]);
  const options = (all: { id: string; name: string }[]) =>
    all.map(({ id, name }) => (
      <option key={id} value={id}>
        {visible(name)}
      </option>
    ));
  return (
    <Form
      action="Save the eye"
      busyAction="Saving it…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        const { name } = await update(eye.id, {
          name: field("name").trim(),
          siteId: field("site"),
          routedSpaceId: field("space"),
          routedPacketsPerSecond: Number(field("rate")),
        }, opened.revision());
        done(`Saved ${name}.`);
        close();
      }}
    >
      <TextField label="Name" name="name" defaultValue={opened.first.name} maxLength={100} required autoFocus />
      <SelectField label="Site" name="site" defaultValue={opened.first.site.id}>
        {options(sites)}
      </SelectField>
      <div className="form__pair">
        <SelectField
          label="Address space behind its router"
          name="space"
          defaultValue={opened.first.routedSpace.id}
        >
          {options(spaces)}
        </SelectField>
        <TextField
          label="Packets a second to those networks"
          name="rate"
          type="number"
          min={1}
          max={10_000}
          defaultValue={opened.first.routedPacketsPerSecond}
          required
        />
      </div>
    </Form>
  );
}

function NewKeys({ eye, close }: { eye: Eye; close: () => void }) {
  const create = useChange((api, eyeId: string) => api.createToken({ eyeId }));
  const [created, setCreated] = useState<CreatedToken>();
  if (created) {
    return (
      <Enrollment
        created={created}
        isIt={(one) => one.id === eye.id && one.enrolled !== undefined && one.enrolled > created.token.created}
        again={() => setCreated(undefined)}
        Heading="h3"
        next={() => (
          <button className="button" type="button" onClick={close}>
            Done
          </button>
        )}
      />
    );
  }
  return (
    <Form
      action="Make a token"
      busyAction="Making it…"
      onCancel={close}
      submit={async () => setCreated(await create(eye.id))}
    >
      <p>
        {eye.state === "revoked"
          ? "The eye gets new keys."
          : "Its old keys stop working once the new ones are in use."}
      </p>
    </Form>
  );
}

function RevokeEye({ eye, close }: { eye: Eye; close: () => void }) {
  const logins = eye.switchLogins ?? 0;
  const revoke = useChange((api, id: string) => api.revokeEye(id));
  const done = useDone();
  return (
    <Form
      action="Revoke the eye"
      busyAction="Revoking it…"
      danger
      onCancel={close}
      submit={async () => {
        await revoke(eye.id);
        done(`${eye.name} is shut out.`);
        close();
      }}
    >
      <p>
        Within seconds, <Untrusted text={eye.name} /> is shut out{eye.ranges > 0 && <>, and nothing looks at its {counted(eye.ranges, "range")} any more</>}.
        {logins > 0 && ` It had the ${logins === 1 ? "login of one switch" : `logins of ${counted(logins, "switch", "switches")}`}.`}
      </p>
    </Form>
  );
}

const states: Record<Collector["state"], string> = { ok: "Fine", warning: "Needs a look", error: "Doesn't work", disabled: "Off" };

/** Listening for something, and nothing to say about it. There are many of those. */
const quiet = (c: Collector) => c.intervalMinutes === 0 && c.state === "ok" && !c.message && !c.range && !c.device && !!c.interface;

function target(c: Collector): string {
  if (c.device) return c.device.name && c.device.name !== c.device.id ? c.device.name : "A device without a name";
  return c.range?.name || c.interface || "Unknown";
}

function collectorKey(c: Collector, index: number): string {
  // Old servers could send several rows with no target at all.
  const target = c.range?.id || c.device?.id || c.interface;
  return JSON.stringify([c.method, c.range?.id, c.device?.id, c.interface, target ? null : index]);
}

function Collectors({ collectors, past }: { collectors: Collector[]; past: boolean }) {
  const listening = Map.groupBy(collectors.filter(quiet), (c) => c.interface);
  return (
    <Table label="What it collects" columns={["What it does", "Where", "How often", "Last finished", past ? "How it went" : "How it's going"]}>
      {[...listening].map(([on, protocols]) => (
        <tr key={on}>
          <th scope="row">Listening for {list(protocols.map((c) => methodName(c.method)))}</th>
          <td>
            <Untrusted text={on} />
          </td>
          <td>All the time</td>
          <td />
          <td>{states.ok}</td>
        </tr>
      ))}
      {collectors.filter((c) => !quiet(c)).map((c, index) => (
        <tr key={collectorKey(c, index)}>
          <th scope="row">{capital(methodName(c.method))}</th>
          <td>
            {c.range ? <span className="collector__range"><Pivot filter="net" value={c.range.name} /></span> : <Untrusted text={target(c)} name />}
            {c.egress && (
              <>
                {" through "}
                <Untrusted text={c.egress} />
              </>
            )}
          </td>
          <td className="collector__time">{c.intervalMinutes > 0 ? capital(every(c.intervalMinutes)) : c.state === "disabled" ? "Never" : "All the time"}</td>
          <td className="collector__time" data-label={c.lastFinished && !c.running ? "Last finished" : undefined}>
            {c.running ? "Running now" : c.lastFinished && <Ago date={c.lastFinished} />}
          </td>
          <td>
            <span className={c.state === "error" || c.state === "warning" ? "entry__alarm" : undefined}>
              {c.state === "ok" && c.intervalMinutes > 0 && !c.lastFinished && !c.message ? "No result yet" : states[c.state]}
            </span>
            {c.message && ": "}
            <Report text={c.message} name={target(c)}>
              {c.state !== "ok" && c.since && (
                <span className="entry__aside">
                  {" "}
                  since <Ago date={c.since} />
                </span>
              )}
            </Report>
          </td>
        </tr>
      ))}
    </Table>
  );
}

function Speakers({ speakers }: { speakers: SpeaksForOthers[] }) {
  return (
    <Table label="Who speaks for others" columns={["Device", "What it does", "Last noticed"]}>
      {speakers.map(({ how, device, mac, where, addresses, last }) => (
        <tr key={`${how} ${mac} ${where}`}>
          <th scope="row">
            {device ? (
              <Link to={`/device/${encodeURIComponent(device.id)}`}>
                <Untrusted text={called(device)} />
              </Link>
            ) : (
              mac
            )}
          </th>
          <td>
            {how === "answers" ? `Answers for ${counted(addresses, "address", "addresses")}` : "Repeats what others announce"}
            {where && (
              <>
                {how === "answers" ? " in " : " on "}
                {how === "answers" ? <Pivot filter="net" value={where} /> : <Untrusted text={where} />}
              </>
            )}
          </td>
          <td data-label="Last noticed">
            <Ago date={last} />
          </td>
        </tr>
      ))}
    </Table>
  );
}

const guards: Record<string, string> = {
  ok: "In place",
  missing: "Missing. Nothing is collected without it: run the install script on the host",
  stale: "Not checked lately, so nothing is collected. See if panoptes-hostguard is running on the host",
  failed: "Not in place, so nothing is collected",
};

/** More than this is worth fixing: a clock that's off spoils what's known about when. */
const clockTolerance = 1;

function Host({ eye, status: { guard, backlog, conntrack } }: { eye: Eye; status: EyeStatus }) {
  const off = Math.abs(eye.clockAheadSeconds);
  const alarm = (wrong: boolean) => (wrong ? "entry__alarm" : undefined);
  return (
    <FactList
      facts={[
        [
          "Firewall guard",
          <span className={alarm(guard.state !== "ok")}>
            {guards[guard.state] ?? <Untrusted text={guard.state} />}
            {guard.problem && (
              <>
                : <Untrusted text={guard.problem} />
              </>
            )}
          </span>,
        ],
        [
          "Interfaces",
          <>
            {guard.vlanInterfaces.length > 0 ? (
              <>
                Collects on <Untrusted text={list(guard.vlanInterfaces)} />, and is reached through{" "}
              </>
            ) : (
              "Is reached through "
            )}
            <Untrusted text={list(guard.managementInterfaces)} />
          </>,
        ],
        [
          "Clock",
          <span className={alarm(off > clockTolerance)}>
            {off > clockTolerance ? `${duration(off)} ${eye.clockAheadSeconds > 0 ? "ahead of" : "behind"} the server's` : "Right"}
          </span>,
        ],
        ["Settings", eye.upToDate ? "Goes by the newest" : "Hasn't got the newest yet"],
        [
          "Not delivered yet",
          <>
            {backlog.messages === 0 ? "Nothing" : `${counted(backlog.messages, "report")}, ${bytes(backlog.bytes)} of the ${bytes(backlog.maxBytes)} that it keeps`}
            {backlog.oldest && backlog.messages > 0 && (
              <>
                , from <Ago date={backlog.oldest} /> on
              </>
            )}
            {backlog.dropped > 0 && <span className="entry__alarm">. {counted(backlog.dropped, "older one")} had to be thrown away</span>}
            {backlog.problem && (
              <span className="entry__alarm">
                : <Untrusted text={backlog.problem} />
              </span>
            )}
          </>,
        ],
        ...(conntrack
          ? [
              [
                "Tracked connections",
                <span className={alarm(conntrack.entries > 0.8 * conntrack.max)}>
                  {conntrack.entries.toLocaleString("en")} of at most {conntrack.max.toLocaleString("en")}
                </span>,
              ] as [string, React.ReactNode],
            ]
          : []),
      ]}
    />
  );
}
