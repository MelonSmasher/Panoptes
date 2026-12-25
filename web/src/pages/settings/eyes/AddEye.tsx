import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { CopyText } from "../../../parts/CopyText";
import { CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Section } from "../../../parts/Section";
import { Mistake } from "../../../parts/useSubmit";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CreatedToken, Eye, Site } from "../data/types";
import { Loaded } from "../parts";
import { Arrival } from "./Arrival";
import { enrollCommand, guardCommand, startCommand, stopCommand, usualServer } from "./commands";
import { Until } from "./Until";
import "./eyes.css";

/** The page that leads from nothing to an eye that reports. */
export function AddEye() {
  const api = useSettingsApi();
  const [params] = useSearchParams();
  return (
    <Section
      title="Add an eye"
      intro="An eye runs on any x86-64 Linux host with Docker and systemd. It looks at the networks that the host is on, and at those that it can reach through a router."
    >
      <Loaded query={partQuery(api, "network")} what="the sites">
        {({ sites }) =>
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
          const wrong = interfaces.find((one) => !/^[A-Za-z0-9_.-]{1,15}$/.test(one));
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
          hint="You'll see it next to everything that it reports."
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
          hint="Their names on the host, with spaces between them. Leave this empty if the host only has the interface that you reach it through."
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

/** What to run on the host, and whether it has worked. */
export function Enrollment({ created, name, interfaces, isIt, again, next, Heading }: EnrollmentProps) {
  const api = useSettingsApi();
  // It's worth asking often while somebody is waiting for it.
  const { data: eyes } = useQuery({ ...partQuery(api, "eyes"), refetchInterval: 3000 });
  const eye = eyes?.find(isIt);
  const { token, secret, serverUrl } = created;
  return (
    <div className="addeye">
      {!eye && (
        <>
          <p>
            The host needs the directory <code>eye-host</code> and the image <code>panoptes-eye</code>. Step 6 of the installation guide makes them and copies them there
            {interfaces && (
              <>
                , and step 7 says what to look out for <strong>before you put up the guard</strong>
              </>
            )}
            . Then run these in that directory.
          </p>
          <ol className="addeye__steps">
            {!interfaces && (
              <li>
                <Heading>Stop it, if it runs there now</Heading>
                <CopyText label="The command that stops the eye" text={stopCommand} />
              </li>
            )}
            {interfaces && (
              <li>
                <Heading>Put up the guard</Heading>
                <p className="addeye__aside">
                  A firewall that keeps the networks you scan from reaching the host, or each other through it. An eye collects
                  nothing without it.
                </p>
                <CopyText label="The command that installs the guard" text={guardCommand(interfaces)} />
              </li>
            )}
            <li>
              <Heading>Enroll the eye</Heading>
              <p className="addeye__aside">
                The token in it works once, until <Until date={token.expires} />. It isn't shown again after you leave this page.
              </p>
              {!serverUrl && (
                <p>
                  Panoptes doesn't know its own address. Put the server's in place of <code>{usualServer}</code>.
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
