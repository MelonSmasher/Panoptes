import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router";
import { describeError } from "../../../api/errors";
import { CopyText } from "../../../parts/CopyText";
import { Checks, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Action } from "../../../parts/Panels";
import { Pivots } from "../../../parts/Pivots";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { counted } from "../../../parts/words";
import { Eye, type EyeState } from "../../../shell/Eye";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { partQuery, useChange, useSettingsApi, workersQuery } from "../data/source";
import type { CreatedWorker, Named, SiteScans, Worker, WorkerSettings, WorkerState } from "../data/types";
import { Arrival } from "../eyes/Arrival";
import { usualServer } from "../eyes/commands";
import { Until } from "../eyes/Until";
import { Loaded } from "../parts";
import { BySite, Done, useScansBySite } from "./BySite";
import { Cameras } from "./Cameras";
import { GuardSection } from "./GuardSection";
import { enrollCommand, startCommand, stopCommand } from "./commands";
import "../eyes/eyes.css";

/** The programs that connect to devices, and what they're for. */
export function Workers() {
  const adding = useParams()["*"] === "add";
  const bySite = useScansBySite();
  return (
    <Section
      title="Workers"
      intro="Workers connect to the devices that the eyes have found, to see what runs on them."
      add={{ name: "Add a worker", panel: (close) => <AddWorker close={close} /> }}
      adding={adding}
    >
      <Loaded query={workersQuery(useSettingsApi())} what="the workers">
        {(workers) => {
          const [working, revoked] = [workers.filter((w) => w.state !== "revoked"), workers.filter((w) => w.state === "revoked")];
          return (
            <>
              {working.length > 0 ? (
                <>
                  <Gaps workers={working} />
                  <Entries>
                    {working.map((worker) => (
                      <WorkerEntry key={worker.id} worker={worker} bySite={bySite} />
                    ))}
                  </Entries>
                  <BySite sites={bySite} workers={working} />
                </>
              ) : (
                <Notice title="Nobody looks at what runs on your devices">
                  <p>Open ports, software and certificates appear once a worker has started.</p>
                </Notice>
              )}
              {revoked.length > 0 && (
                <details className="more">
                  <summary>Revoked workers ({revoked.length})</summary>
                  <Entries>
                    {revoked.map((worker) => (
                      <WorkerEntry key={worker.id} worker={worker} />
                    ))}
                  </Entries>
                </details>
              )}
            </>
          );
        }}
      </Loaded>
      <Cameras />
    </Section>
  );
}

/** Address spaces that no worker is for. Nothing else would say why their devices have no services. */
function Gaps({ workers }: { workers: Worker[] }) {
  const { data: network } = useQuery(partQuery(useSettingsApi(), "network"));
  const missing = network?.spaces.filter(({ id }) => !workers.some((w) => w.spaces.some((s) => s.id === id))) ?? [];
  if (missing.length === 0) return null;
  return (
    <p>
      No worker is for <Pivots filter="aspace" of={missing} />, so nobody scans the devices there.
    </p>
  );
}

const looks: Record<WorkerState, EyeState> = { online: "open", waiting: "half", not_enrolled: "half", offline: "closed", revoked: "closed" };

function WorkerEntry({ worker, bySite = [] }: { worker: Worker; bySite?: SiteScans[] }) {
  const { name, state, spaces, sites, ignoresSites, siteByItself, onlyReaches, waitsForGuard, tokenExpires, lastHeard, version, revoked, suspended, tooOld, unguarded } = worker;
  const isNew = state === "not_enrolled";
  const actions: Action[] = [
    { name: "Edit", panel: (close) => <EditWorker worker={worker} close={close} /> },
    {
      name: state === "revoked" ? "Let it back in" : isNew ? "Make a token" : "Give it new keys",
      panel: (close) => <NewKeys worker={worker} close={close} />,
    },
    ...(sites.length > 0 ? [{ name: "Firewall guard", panel: (close: () => void) => <GuardSection worker={worker} close={close} /> }] : []),
    { name: "Revoke", panel: (close) => <RevokeWorker worker={worker} close={close} /> },
  ];
  return (
    <Entry
      name={name}
      past={state === "revoked"}
      mark={
        <span className={state === "offline" ? "eyemark eyemark--alarm" : "eyemark"} aria-hidden="true">
          <Eye state={looks[state]} />
        </span>
      }
      // One that nobody can enroll as has nothing to revoke.
      actions={actions.filter(({ name }) => (state === "revoked" ? name === "Let it back in" : name !== "Revoke" || !isNew || tokenExpires))}
    >
      <p className={state === "offline" || suspended ? "entry__alarm" : undefined}>{standing(worker)}</p>
      {tooOld && state !== "revoked" && (
        <p className="entry__alarm">Its version is too old for this one of the central services, so what it finds gets lost. Upgrade it</p>
      )}
      {spaces.length > 0 ? (
        <p>
          For the devices in <Pivots filter="aspace" of={spaces} />
          {sites.length > 0 && <>, only at <Pivots filter="site" of={sites} /></>}
        </p>
      ) : (
        state !== "revoked" && <p className="entry__alarm">It isn't for any address space, so it does nothing</p>
      )}
      {siteByItself && state !== "revoked" && (
        <p>
          {sites.some((s) => s.id === onlyReaches?.id) ? (
            <>
              It only gets into networks at <Pivots filter="site" of={sites} />, so it scans that site
            </>
          ) : (
            "Panoptes chose its site when it was new"
          )}
        </p>
      )}
      {onlyReaches && sites.length === 0 && <OnlyThere worker={worker} site={onlyReaches} />}
      {ignoresSites && state !== "revoked" && <p className="entry__alarm">Its version doesn't know about sites yet, so it scans at all of them. Upgrade it</p>}
      <Done worker={worker} sites={bySite} />
      {waitsForGuard && (
        <p className="entry__alarm">
          It waits until the firewall guard on its host limits where it may go: <Untrusted text={waitsForGuard} />
        </p>
      )}
      {unguarded && (
        <p className="entry__alarm">
          It may reach every network that its host does, because <Untrusted text={unguarded} />
        </p>
      )}
      {!isNew && tokenExpires && (
        <p>
          Whoever has its unused token can take its place, until <Until date={tokenExpires} />
        </p>
      )}
      {!isNew && (
        <p className="entry__aside">
          {revoked ? (
            <>
              Shut out <Ago date={revoked} />
            </>
          ) : lastHeard ? (
            <>
              Heard from <Ago date={lastHeard} />
            </>
          ) : (
            "Never heard from"
          )}
          {version && (
            <>
              . Runs version <Untrusted text={version} />
            </>
          )}
        </p>
      )}
    </Entry>
  );
}

/** What it costs that it has no site, although it only gets to one. Panoptes only decides that by itself for a worker that's new. */
function OnlyThere({ worker, site }: { worker: Worker; site: Named }) {
  const update = useChange((api, id: string, settings: WorkerSettings) => api.updateWorker(id, settings));
  const done = useDone();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<unknown>();
  const choose = async () => {
    setBusy(true);
    setFailed(undefined);
    try {
      const { name } = await update(worker.id, { name: worker.name, spaceIds: worker.spaces.map((s) => s.id), siteIds: [site.id] });
      done(`${name} only scans at ${visible(site.name)} now. It knows within a minute.`);
    } catch (error) {
      setFailed(error);
      setBusy(false);
    }
  };
  return (
    <>
      <p className="entry__alarm">
        It only gets into networks at <Untrusted text={site.name} />, and refuses jobs for other sites
      </p>
      <div className="form__buttons">
        <button className="button button--quiet" type="button" disabled={busy} onClick={() => void choose()}>
          {`Only for ${visible(site.name)}`}
        </button>
      </div>
      {failed !== undefined && (
        <p role="alert">
          That wasn't saved. {describeError(failed).title}. {visible(describeError(failed).detail)}
        </p>
      )}
    </>
  );
}

function standing({ waitsForGuard, state, scanning, tokenExpires, suspended, otherName }: Worker): ReactNode {
  if (suspended && state !== "revoked") {
    return (
      <>
        Shut out until <Until date={suspended} />, because it{" "}
        {otherName
          ? "logged in to the message bus under another name. An honest worker never does that, so revoke it, unless you know who did it"
          : "flooded the message bus. If somebody else may be using its host, revoke it"}
      </>
    );
  }
  switch (state) {
    case "online":
      if (waitsForGuard) return "Online, but it scans nothing";
      return scanning > 0 ? `Online, and scanning ${counted(scanning, "device")}` : "Online, with nothing to scan right now";
    case "waiting":
      return "Enrolled, not heard from yet";
    case "offline":
      return "Offline, so it scans nothing";
    case "revoked":
      return "Revoked";
    case "not_enrolled":
      return tokenExpires ? (
        <>
          Not enrolled yet. Its token works until <Until date={tokenExpires} />
        </>
      ) : (
        "Never enrolled, and its token doesn't work any more"
      );
  }
}

/** The name, the address spaces, and the sites if there's a choice. */
function WorkerFields({ worker, spaces, chosen, onChoose, sites, at, onSites }: { worker?: Worker; spaces: Named[]; chosen: string[]; onChoose(ids: string[]): void; sites: Named[]; at: string[]; onSites(ids: string[]): void }) {
  return (
    <>
      <TextField label="Name" name="name" defaultValue={worker?.name} placeholder="worker-office" maxLength={100} spellCheck={false} autoCapitalize="off" required autoFocus />
      <Checks
        label="Whose devices it scans"
        name="spaces"
        value={chosen}
        onChange={onChoose}
        options={spaces.map(({ id, name }) => ({ value: id, label: <Untrusted text={name} /> }))}
        hint="The address spaces that its host can reach."
      />
      {(sites.length > 1 || at.length > 0) && (
        <Checks label="Only at these sites" name="sites" value={at} onChange={onSites} options={sites.map(({ id, name }) => ({ value: id, label: <Untrusted text={name} /> }))} hint="Without any, it scans at every site that no other worker is for." />
      )}
    </>
  );
}

function AddWorker({ close }: { close: () => void }) {
  const create = useChange((api, settings: WorkerSettings) => api.createWorker(settings));
  const [created, setCreated] = useState<CreatedWorker>();
  const [picked, setPicked] = useState<string[]>();
  const [at, setAt] = useState<string[]>([]);
  if (created) return <Setup first={created} close={close} Heading="h2" />;
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the address spaces">
      {({ spaces, sites }) => {
        if (spaces.length === 0) {
          return (
            <p>
              There's nothing to scan yet. <Link to="/settings/sites/add">Add a site</Link> first.
            </p>
          );
        }
        const chosen = picked ?? (spaces.length === 1 ? [spaces[0]!.id] : []);
        return (
          <Form
            action="Add the worker"
            busyAction="Adding it…"
            onCancel={close}
            submit={async (field) => setCreated(await create({ name: field("name").trim(), spaceIds: chosen, siteIds: at }))}
          >
            <WorkerFields spaces={spaces} chosen={chosen} onChoose={setPicked} sites={sites} at={at} onSites={setAt} />
          </Form>
        );
      }}
    </Loaded>
  );
}

function EditWorker({ worker, close }: { worker: Worker; close: () => void }) {
  const update = useChange((api, id: string, settings: WorkerSettings) => api.updateWorker(id, settings));
  const done = useDone();
  const [chosen, setChosen] = useState(worker.spaces.map((s) => s.id));
  const [at, setAt] = useState(worker.sites.map((s) => s.id));
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the address spaces">
      {({ spaces, sites }) => (
        <Form
          action="Save the worker"
          busyAction="Saving it…"
          onCancel={close}
          submit={async (field) => {
            const { name } = await update(worker.id, { name: field("name").trim(), spaceIds: chosen, siteIds: at });
            done(`Saved ${name}. It knows within a minute.`);
            close();
          }}
        >
          <WorkerFields worker={worker} spaces={spaces} chosen={chosen} onChoose={setChosen} sites={sites} at={at} onSites={setAt} />
        </Form>
      )}
    </Loaded>
  );
}

function NewKeys({ worker, close }: { worker: Worker; close: () => void }) {
  const create = useChange((api, id: string) => api.createWorkerToken(id));
  const [created, setCreated] = useState<CreatedWorker>();
  if (created) return <Setup first={created} close={close} Heading="h3" />;
  return (
    <Form action="Make a token" busyAction="Making it…" onCancel={close} submit={async () => setCreated(await create(worker.id))}>
      <p>
        {worker.state === "revoked"
          ? "The worker gets new keys, and keeps its address spaces."
          : worker.state === "not_enrolled"
            ? "The worker enrolls with it, once."
            : "Its old keys stop working once the new ones are in use."}
      </p>
    </Form>
  );
}

/** What to run on the worker's host, and whether it has worked. */
function Setup({ first, close, Heading }: { first: CreatedWorker; close: () => void; Heading: "h2" | "h3" }) {
  const renew = useChange((api, id: string) => api.createWorkerToken(id));
  const [{ worker, secret, serverUrl, expires }, setCreated] = useState(first);
  // It's worth asking often while somebody is waiting for it.
  const { data: workers } = useQuery({ ...partQuery(useSettingsApi(), "workers"), refetchInterval: 3000 });
  const now = workers?.find((w) => w.id === worker.id);
  const enrolled = now?.enrolled && now.enrolled.getTime() !== worker.enrolled?.getTime() ? now : undefined;
  const replace = worker.enrolled !== undefined;
  return (
    <div className="addeye">
      {!enrolled && (
        <>
          <p>
            Run these on a Linux host with Docker, in the directory <code>eye-host</code> that step 6 of the installation guide gets there. Some controllers stop working when a worker connects to them: <Link to="/settings/exclusions">exclude those first</Link>.
          </p>
          <ol className="addeye__steps">
            {replace && (
              <li>
                <Heading>Stop it, if it runs there now</Heading>
                <CopyText label="The command that stops the worker" text={stopCommand} />
              </li>
            )}
            <li>
              <Heading>Enroll the worker</Heading>
              <p className="addeye__aside">
                The token in it works once, until <Until date={expires} />, and isn't shown again.
              </p>
              {!serverUrl && (
                <p>
                  Panoptes doesn't know its own address. Put the server's in place of <code>{usualServer}</code>.
                </p>
              )}
              <CopyText label="The command that enrolls the worker" text={enrollCommand({ serverUrl, secret, replace })} />
            </li>
            <li>
              <Heading>Start it</Heading>
              <CopyText label="The command that starts the worker" text={startCommand} />
            </li>
          </ol>
        </>
      )}
      <Arrival
        what="worker"
        one={enrolled}
        expires={expires}
        again={<Form action="Make another token" busyAction="Making it…" submit={async () => setCreated(await renew(worker.id))} />}
        next={<p>What it finds out shows up on the pages of the devices.</p>}
      />
      <div className="form__buttons">
        <button className={enrolled ? "button" : "button button--quiet"} type="button" onClick={close}>
          {enrolled ? "Done" : "Close"}
        </button>
      </div>
    </div>
  );
}

function RevokeWorker({ worker, close }: { worker: Worker; close: () => void }) {
  const revoke = useChange((api, id: string) => api.revokeWorker(id));
  const done = useDone();
  const isNew = worker.state === "not_enrolled";
  return (
    <Form
      action={isNew ? "Revoke the token" : "Revoke the worker"}
      busyAction="Revoking it…"
      danger
      onCancel={close}
      submit={async () => {
        await revoke(worker.id);
        done(isNew ? `Nobody can enroll as ${worker.name} any more.` : `${worker.name} is shut out.`);
        close();
      }}
    >
      <p>
        {isNew
          ? "Its token stops working."
          : "Within seconds, it's shut out and connects to nothing any more."}
      </p>
    </Form>
  );
}
