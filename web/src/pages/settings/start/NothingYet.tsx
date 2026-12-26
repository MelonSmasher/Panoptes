import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { CopyText } from "../../../parts/CopyText";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { counted, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import { allPorts } from "../everyport/EveryPort";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { everyPortQuery, eyesQuery, partQuery, useChange, useSettingsApi, workersQuery } from "../data/source";
import type { CreatedWorker, EveryPort, Eye, Network, RangeSettings, SiteSettings, Worker, WorkerSettings } from "../data/types";
import { EnrollEye } from "../eyes/AddEye";
import { startCommand } from "../eyes/commands";
import { Loaded } from "../parts";
import { RangeForm } from "../ranges/RangeForm";
import { SiteFields } from "../sites/Sites";
import { findPath } from "../switches/FindGear";
import { useReadsGear } from "../switches/GearStates";
import { startCommand as startWorker, type Place } from "../workers/commands";
import { Setup, WhereItRuns } from "../workers/Setup";
import { Step, Steps as StepList } from "./Step";
import "./start.css";

/** What there is to see before the first device has been found. */
export function NothingYet() {
  const { role } = useSession().session;
  useTitle();
  if (role === "admin") return <FirstSteps />;
  return (
    <Notice title="No devices yet">
      <p>They'll appear here as soon as an eye reports what it sees.</p>
    </Notice>
  );
}

/** Leads an administrator from an empty installation to a network that's being scanned. */
function FirstSteps() {
  const api = useSettingsApi();
  // The question is only there if this version can do it. Without an answer, the other steps are as good.
  const { data: everyPort, isPending } = useQuery(everyPortQuery(api, true));
  if (isPending) return <p role="status">Loading your settings…</p>;
  return (
    <Loaded query={partQuery(api, "network")} what="your settings">
      {(network) => (
        <Loaded query={eyesQuery(api)} what="your eyes">
          {(eyes) => (
            <Loaded query={workersQuery(api)} what="your workers">
              {(workers) => (
                <Steps network={network} eyes={eyes.filter((eye) => eye.state !== "revoked")} workers={workers.filter((worker) => worker.state !== "revoked")} everyPort={everyPort} />
              )}
            </Loaded>
          )}
        </Loaded>
      )}
    </Loaded>
  );
}

function Steps({ network, eyes, workers, everyPort }: { network: Network; eyes: Eye[]; workers: Worker[]; everyPort?: EveryPort }) {
  const { searchOff } = useSession().session;
  const { sites, ranges } = network;
  const running = eyes.filter((eye) => eye.state !== "waiting");
  const waiting = eyes.find((eye) => eye.state === "waiting");
  const scanning = workers.filter((worker) => worker.state === "online" || worker.state === "offline");
  const [leftOut, setLeftOut] = useState(false);
  const withoutWorker = scanning.length === 0 && (leftOut || ranges.length > 0);
  const steps = [
    {
      title: "Name the place",
      done: sites.length > 0,
      summary: <Untrusted text={list(sites.map((site) => site.name))} />,
      page: <FirstSite />,
    },
    {
      title: "Put an eye there",
      done: running.length > 0,
      summary: (
        <Link to="/settings/eyes">
          <Untrusted text={list(running.map((eye) => eye.name))} />
        </Link>
      ),
      page: waiting ? <StartEye eye={waiting} /> : <EnrollEye sites={sites} next={() => null} Heading="h3" />,
    },
    // These come before the last step, because devices turn up within seconds of that, and then this page is gone.
    {
      title: "Add a worker",
      done: scanning.length > 0 || withoutWorker,
      summary:
        workers.length === 0 ? (
          <>
            Left out. <Link to="/settings/workers/add">Add one</Link>
          </>
        ) : (
          <>
            <Link to="/settings/workers">
              <Untrusted text={list((withoutWorker ? workers : scanning).map((worker) => worker.name))} />
            </Link>
            {withoutWorker && " hasn't started yet"}
          </>
        ),
      page: <FirstWorker network={network} worker={workers[0]} leaveOut={() => setLeftOut(true)} />,
    },
    ...(everyPort?.available && !withoutWorker
      ? [
          {
            title: "Decide which ports are scanned",
            done: everyPort.answered,
            summary: <Link to="/settings/every-port">{everyPort.enabled ? "All of them, a seventh a day" : "The usual ones"}</Link>,
            page: <WhichPorts />,
          },
        ]
      : []),
    {
      title: "Choose what it looks at",
      done: ranges.length > 0,
      summary: <Link to="/settings/ranges">{ranges.length > 3 ? counted(ranges.length, "range") : list(ranges.map((r) => r.settings.cidr))}</Link>,
      page: <FirstRange network={network} eyes={running} portScan={!withoutWorker} />,
    },
  ];
  const now = steps.findIndex((step) => !step.done);
  // Devices show up without it, so it's never in the way of the heading.
  const gear = useGearStep(steps.length + 1, now === -1);
  return (
    <section className="start" aria-labelledby="start-title">
      <header className="start__head bleed">
        <h1 id="start-title" className="loud">
          {now === -1 ? "Looking around" : searchOff ? "Nothing to see yet" : "Nothing to search yet"}
        </h1>
        <p>
          {now === -1
            ? "The first devices show up here by themselves, usually within minutes."
            : "Panoptes finds devices through eyes, which run inside your networks."}
        </p>
        <span className="start__none loud num" aria-hidden="true">
          0
        </span>
      </header>
      <StepList>
        {steps.map(({ title, done, summary, page }, i) => (
          <Step key={title} title={title} number={i + 1} state={done ? "done" : i === now ? "now" : "later"}>
            {done ? <p>{summary}</p> : i === now && page}
          </Step>
        ))}
        {gear}
      </StepList>
      {now === -1 && <Progress eyes={running} network={network} />}
    </section>
  );
}

/** It has a page of its own: this one goes away as soon as the first device shows up, and nobody should lose a form with it. */
function useGearStep(number: number, ready: boolean) {
  const api = useSettingsApi();
  const managed = useQuery(partQuery(api, "managementNetworks")).data ?? [];
  const reads = useReadsGear();
  const switches = useQuery(partQuery(api, "switches")).data ?? [];
  const done = switches.length > 0;
  const named = managed[0];
  return (
    <Step title="Read your switches" number={number} state={done ? "done" : ready ? "now" : "later"}>
      {done ? (
        <p>
          <Link to="/settings/switches">{switches.length > 3 ? counted(switches.length, "device") : <Untrusted text={list(switches.map((s) => s.settings.name))} />}</Link>
        </p>
      ) : (
        ready && (
          <>
            <p>{reads ? "Then" : "Add the network they're managed in, then each device from its list, and"} you see which port each device is plugged into. Routers and access points help too. If you have none that can be managed, leave this out: everything else works without it.</p>
            <p>
              <Link className="button start__go" to={findPath(named)}>
                {!named ? "Add a network" : reads ? "Choose which to read" : "See what's there"}
              </Link>
            </p>
          </>
        )
      )}
    </Step>
  );
}

function FirstSite() {
  const create = useChange((api, site: SiteSettings) => api.createSite(site));
  return (
    <>
      <p>A site is a place with networks of its own, such as home or an office.</p>
      <div className="panel">
        <Form action="Add the site" busyAction="Adding it…" submit={(field) => create({ name: field("name").trim(), spaceId: "" })}>
          <SiteFields spaces={[]} />
        </Form>
      </div>
    </>
  );
}

function StartEye({ eye }: { eye: Eye }) {
  return (
    <>
      <p>
        <Untrusted text={eye.name} /> hasn't started yet. Start it in the directory <code>eye-host</code> on its host:
      </p>
      <CopyText label="The command that starts the eye" text={startCommand} />
    </>
  );
}

/** The one thing here that nobody has to have. */
function FirstWorker({ network, worker, leaveOut }: { network: Network; /** One that hasn't been heard from yet. */ worker?: Worker; leaveOut(): void }) {
  const create = useChange((api, settings: WorkerSettings) => api.createWorker(settings));
  const renew = useChange((api, id: string) => api.createWorkerToken(id));
  const [created, setCreated] = useState<CreatedWorker>();
  if (created) return <Setup first={created} Heading="h3" />;
  if (worker?.state === "waiting") return <StartWorker worker={worker} />;
  return (
    <>
      <p>A worker connects to the ports of your devices, to see what runs on them.</p>
      <div className="panel">
        <Form
          action="Show me the commands"
          busyAction="Making a token…"
          cancel="Leave it out"
          onCancel={leaveOut}
          submit={async (field) => setCreated(await (worker ? renew(worker.id) : create({ name: field("name").trim(), spaceIds: network.spaces.map((space) => space.id), siteIds: [] })))}
        >
          {worker ? (
            <p>
              <Untrusted text={worker.name} /> hasn't enrolled yet.
            </p>
          ) : (
            <TextField label="What to call the worker" name="name" placeholder="worker-office" maxLength={100} spellCheck={false} autoCapitalize="off" required />
          )}
        </Form>
      </div>
    </>
  );
}

function StartWorker({ worker }: { worker: Worker }) {
  const [place, setPlace] = useState<Place>("central");
  return (
    <>
      <p>
        <Untrusted text={worker.name} /> has enrolled, and hasn't started yet.
      </p>
      <WhereItRuns place={place} onChange={setPlace} />
      <CopyText label="The command that starts the worker" text={startWorker(place)} />
    </>
  );
}

/** Whether every port is to be tried. Nothing is chosen beforehand, because it's up to whoever runs the network. */
function WhichPorts() {
  const [choice, setChoice] = useState<"usual" | "all">();
  const decide = useChange((api, on: boolean) => api.setEveryPort(on));
  const options = [
    { value: "usual", label: "The usual ones", hint: "About 1,300 ports of each device, once a day." },
    {
      value: "all",
      label: "All of them",
      hint: `All ${allPorts.toLocaleString("en")} TCP ports, a seventh of them a day.`,
    },
  ] as const;
  return (
    <>
      <div className="panel">
        <Form action="Save the answer" busyAction="Saving it…" disabled={choice === undefined} submit={() => decide(choice === "all")}>
          <fieldset className="field choices">
            <legend>Which ports are scanned</legend>
            {options.map(({ value, label, hint }) => (
              <div className="choices__option" key={value}>
                <input id={`ports-${value}`} type="radio" name="ports" value={value} required checked={choice === value} aria-describedby={`ports-${value}-hint`} onChange={() => setChoice(value)} />
                <label htmlFor={`ports-${value}`}>{label}</label>
                <small id={`ports-${value}-hint`}>{hint}</small>
              </div>
            ))}
          </fieldset>
        </Form>
      </div>
    </>
  );
}

function FirstRange({ network, eyes, portScan }: { network: Network; eyes: Eye[]; portScan: boolean }) {
  const create = useChange((api, settings: RangeSettings) => api.createRange(settings));
  return (
    <>
      <p>
        <strong>Must an old printer or an industrial controller be left alone?</strong> <Link to="/settings/exclusions">Exclude it first</Link>, because the eye begins within seconds.
      </p>
      <div className="panel">
        <RangeForm action="Start looking" busyAction="Telling the eye…" network={network} eyes={eyes} portScan={portScan} save={create} />
      </div>
    </>
  );
}

/** What could be in the way, if nothing shows up. */
function Progress({ eyes, network }: { eyes: Eye[]; network: Network }) {
  const problems = [
    ...eyes.flatMap((eye) => eye.problems.map((problem) => `${eye.name}: ${problem}`)),
    ...network.ranges.flatMap((r) => (r.lastSweep?.problem ? [`${r.settings.cidr}: ${r.lastSweep.problem}`] : [])),
  ];
  if (problems.length === 0) return null;
  return (
    <div className="start__trouble">
      <h2>This may be in the way</h2>
      <ul className="problems">
        {problems.map((problem) => (
          <li key={visible(problem)}>
            <Untrusted text={problem} />
          </li>
        ))}
      </ul>
    </div>
  );
}
