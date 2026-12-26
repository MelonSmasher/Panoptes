import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { CopyText } from "../../../parts/CopyText";
import { Choice } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CreatedWorker } from "../data/types";
import { Arrival } from "../eyes/Arrival";
import { getFiles, usualServer } from "../eyes/commands";
import { Until } from "../eyes/Until";
import { enrollCommand, startCommand, stopCommand, type Place } from "./commands";
import "../eyes/eyes.css";

interface SetupProps {
  first: CreatedWorker;
  Heading: "h2" | "h3";
  /** Hides it again. Without this, it goes by itself. */
  close?: () => void;
  /** What to know before the commands. */
  children?: ReactNode;
}

/** What to run on the worker's host, and whether it has worked. */
export function Setup({ first, close, Heading, children }: SetupProps) {
  const renew = useChange((api, id: string) => api.createWorkerToken(id));
  const [{ worker, secret, serverUrl, expires }, setCreated] = useState(first);
  const [place, setPlace] = useState<Place>("central");
  // It's worth asking often while somebody is waiting for it.
  const { data: workers } = useQuery({ ...partQuery(useSettingsApi(), "workers"), refetchInterval: 3000 });
  const now = workers?.find((w) => w.id === worker.id);
  const enrolled = now?.enrolled && now.enrolled.getTime() !== worker.enrolled?.getTime() ? now : undefined;
  const replace = worker.enrolled !== undefined;
  return (
    <div className="addeye">
      {(!enrolled || enrolled.state === "waiting") && (
        <>
          {!enrolled && children}
          <WhereItRuns place={place} onChange={setPlace} getsFiles={!enrolled && !replace} />
          <ol className="addeye__steps">
            {enrolled ? null : replace ? (
              <li>
                <Heading>Stop it, if it runs there now</Heading>
                <CopyText label="The command that stops the worker" text={stopCommand(place)} />
              </li>
            ) : (
              place === "other" && (
                <li>
                  <Heading>Get its files</Heading>
                  <CopyText label="The commands that get the files" text={getFiles} />
                </li>
              )
            )}
            {!enrolled && (
              <li>
                <Heading>Enroll the worker</Heading>
                <p className="addeye__aside">
                  Works once, until <Until date={expires} />.
                </p>
                {!serverUrl && (
                  <p>
                    Put the server's address in place of <code>{usualServer}</code>.
                  </p>
                )}
                <CopyText label="The command that enrolls the worker" text={enrollCommand(place, { serverUrl, secret, replace })} />
              </li>
            )}
            <li>
              <Heading>Start it</Heading>
              <CopyText label="The command that starts the worker" text={startCommand(place)} />
            </li>
          </ol>
        </>
      )}
      <Arrival
        what="worker"
        one={enrolled}
        expires={expires}
        again={<Form action="Make another token" busyAction="Making it…" submit={async () => setCreated(await renew(worker.id))} />}
        next={null}
      />
      {close && (
        <div className="form__buttons">
          <button className={enrolled ? "button" : "button button--quiet"} type="button" onClick={close}>
            {enrolled ? "Done" : "Close"}
          </button>
        </div>
      )}
    </div>
  );
}

interface WhereProps {
  place: Place;
  onChange(place: Place): void;
  /** Whether the first command makes the directory on another host, and goes there. */
  getsFiles?: boolean;
}

/** The one thing that decides which commands they are. */
export function WhereItRuns({ place, onChange, getsFiles }: WhereProps) {
  return (
    <>
      <Choice
        label="Where it runs"
        name="place"
        value={place}
        onChange={(next) => onChange(next as Place)}
        options={[
          { value: "central", label: "On Panoptes' host" },
          { value: "other", label: "On another host" },
        ]}
      />
      {(place === "central" || !getsFiles) && (
        <p>
          In the directory <code>{place === "central" ? "panoptes" : "eye-host"}</code> there:
        </p>
      )}
    </>
  );
}
