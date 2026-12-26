import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { CopyText } from "../../../parts/CopyText";
import { CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { KeptOptions } from "../../../parts/Kept";
import { Section } from "../../../parts/Section";
import { Mistake } from "../../../parts/useSubmit";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CreatedToken, Eye, Site } from "../data/types";
import { Loaded } from "../parts";
import { Arrival } from "./Arrival";
import { enrollCommand, getFiles, guardCommand, isInterface, startCommand, stopCommand, usualServer } from "./commands";
import { Until } from "./Until";
import "./eyes.css";

/** The page that leads from nothing to an eye that reports. */
export function AddEye() {
  const api = useSettingsApi();
  const [params] = useSearchParams();
  return (
    <Section title="Add an eye">
      <Loaded query={partQuery(api, "network")} what="the sites">
        {({ sites }) => (
          <KeptOptions options={sites}>
            {(sites) =>
              sites.length > 0 ? (
                <EnrollEye
                  sites={sites}
                  at={params.get("site") ?? undefined}
                  Heading="h2"
                  next={(eye) => (
                    <Link className="button" to={`/settings/ranges/add?eye=${encodeURIComponent(eye.id)}`}>
                      Tell it what to scan
                    </Link>
                  )}
                />
              ) : (
                <Notice
                  title="An eye is at a site, and there isn't one yet"
                  actions={
                    <Link className="button" to="/settings/sites/add">
                      Add a site
                    </Link>
                  }
                >
                  <p>A site is a place, such as home or an office.</p>
                </Notice>
              )
            }
          </KeptOptions>
        )}
      </Loaded>
    </Section>
  );
}

interface Request {
  created: CreatedToken;
  name: string;
  interfaces: string[];
  /** The eyes that were there before. */
  before: string[];
}

/** Asks where the eye will be, shows what to run there, and waits until it has enrolled. */
export function EnrollEye({ sites, at, next, Heading }: { sites: Site[]; /** The site that's chosen at first. */ at?: string } & Pick<EnrollmentProps, "next" | "Heading">) {
  const api = useSettingsApi();
  const create = useChange((api, siteId: string) => api.createToken({ siteId }));
  const [request, setRequest] = useState<Request>();
  if (request) {
    return (
      <Enrollment
        key={request.created.token.id}
        created={request.created}
        name={request.name}
        interfaces={request.interfaces}
        isIt={(eye) => !request.before.includes(eye.id) && eye.site.id === request.created.token.site.id && eye.state !== "revoked"}
        again={() => setRequest(undefined)}
        next={next}
        Heading={Heading}
      />
    );
  }
  return (
    <div className="panel">
      <Form
        action="Show me the commands"
        busyAction="Making a token…"
        submit={async (field) => {
          const interfaces = field("interfaces").split(/[\s,]+/).filter(Boolean);
          const wrong = interfaces.find((one) => !isInterface(one));
          if (wrong) throw new Mistake(`“${wrong}” can't be the name of an interface.`, "interfaces");
          const before = (await api.eyes()).map((eye) => eye.id);
          const name = field("name").trim();
          setRequest({ created: await create(field("site") || sites[0]!.id), name, interfaces, before });
        }}
      >
        {sites.length > 1 && (
          <SelectField label="Where the host is" name="site" defaultValue={at}>
            {sites.map((site) => (
              <option key={site.id} value={site.id}>
                {visible(site.name)}
              </option>
            ))}
          </SelectField>
        )}
        <TextField
          label="What to call the eye"
          name="name"
          placeholder="eye-office"
          maxLength={100}
          spellCheck={false}
          autoCapitalize="off"
          required
          autoFocus={sites.length === 1}
        />
        <CodeField
          label="VLAN interfaces to look at"
          name="interfaces"
          placeholder="vlan10 vlan20"
        />
      </Form>
    </div>
  );
}

interface EnrollmentProps {
  created: CreatedToken;
  name?: string;
  /** Leaves out setting up the host if it isn't given, because that has been done. */
  interfaces?: string[];
  /** Tells the eye that has used the token. */
  isIt(eye: Eye): boolean;
  /** Starts over with another token. */
  again(): void;
  next(eye: Eye): ReactNode;
  /** One level below the heading that it's under. */
  Heading: "h2" | "h3";
}

const InEyeHost = () => (
  <p>
    In the directory <code>eye-host</code> on its host:
  </p>
);

/** What to run on the host, and whether it has worked. */
export function Enrollment({ created, name, interfaces, isIt, again, next, Heading }: EnrollmentProps) {
  const api = useSettingsApi();
  // It's worth asking often while somebody is waiting for it.
  const { data: eyes } = useQuery({ ...partQuery(api, "eyes"), refetchInterval: 3000 });
  const eye = eyes?.find(isIt);
  const { token, secret, serverUrl } = created;
  return (
    <div className="addeye">
      {eye?.state === "waiting" && (
        <>
          <InEyeHost />
          <CopyText label="The command that starts the eye" text={startCommand} />
        </>
      )}
      {!eye && (
        <>
          {!interfaces && <InEyeHost />}
          <ol className="addeye__steps">
            {interfaces ? (
              <li>
                <Heading>Get its files</Heading>
                <CopyText label="The commands that get the files" text={getFiles} />
              </li>
            ) : (
              <li>
                <Heading>Stop it, if it runs there now</Heading>
                <CopyText label="The command that stops the eye" text={stopCommand} />
              </li>
            )}
            {interfaces && (
              <li>
                <Heading>Put up the guard</Heading>
                <CopyText label="The command that installs the guard" text={guardCommand(interfaces)} />
              </li>
            )}
            <li>
              <Heading>Enroll the eye</Heading>
              <p className="addeye__aside">
                Works once, until <Until date={token.expires} />.
              </p>
              {!serverUrl && (
                <p>
                  Put the server's address in place of <code>{usualServer}</code>.
                </p>
              )}
              <CopyText label="The command that enrolls the eye" text={enrollCommand({ serverUrl, secret, name })} />
            </li>
            <li>
              <Heading>Start it</Heading>
              <CopyText label="The command that starts the eye" text={startCommand} />
            </li>
          </ol>
        </>
      )}
      <Arrival
        what="eye"
        one={eye}
        expires={token.expires}
        again={
          <button className="button" type="button" onClick={again}>
            Make another token
          </button>
        }
        next={eye && next(eye)}
      />
    </div>
  );
}
