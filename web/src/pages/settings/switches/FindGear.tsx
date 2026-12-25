import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams, useSearchParams } from "react-router";
import { Checks, CodeField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Section, useDone } from "../../../parts/Section";
import { Mistake } from "../../../parts/useSubmit";
import { counted, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { eyesQuery, gearQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Eye, GearList, Login, ManagementNetwork, ManagementNetworkSettings, Network, SnmpCredentials } from "../data/types";
import { Step, Steps } from "../start/Step";
import { inNetwork, isAddress } from "./addresses";
import { useCredentials } from "./Credentials";
import { askedSooner, GearStates, useReadsGear } from "./GearStates";
import { canChoose, Press } from "./Press";
import "./find.css";

export const findPath = (network?: ManagementNetwork) => `/settings/switches/find${network ? `/${encodeURIComponent(network.id)}` : ""}`;

const titlesOf = (reads: boolean) => ["Where are they managed?", "Which login do they take?", reads ? "Which ones may be read?" : "What was found"] as const;

/** From nothing to switches that are read, in three steps. No login goes out before the last one. */
export function FindGear() {
  const { id } = useParams();
  const api = useSettingsApi();
  const network = useQuery(partQuery(api, "network")).data;
  const eyes = useQuery(eyesQuery(api)).data?.filter((eye) => eye.state !== "revoked");
  const logins = useQuery(partQuery(api, "logins")).data?.all;
  const managed = useQuery(partQuery(api, "managementNetworks")).data;
  const ready = network && eyes && logins && managed;
  const one = managed?.find((m) => m.id === id);
  const reads = useReadsGear();
  const intro = one
    ? reads ? "What Panoptes found there, and how reading it goes. Nothing gets the login before you say so." : "What Panoptes found there. Add each device from the list, and it's read."
    : `The one that your switches, routers and access points are in. They know which device is plugged in where, and who has which address. ${reads ? "None of them gets a login before the last step." : "You see what's found there, and add each device from the list."}`;
  return (
    <Section
      title={one ? `Gear in ${one.settings.cidr}` : id ? "Network gear" : "Add a network"}
      intro={
        <>
          <p>{intro}</p>
          <p>
            <Link to="/settings/switches">Back to the network gear</Link>, or <Link to="/settings/switches/add">add a single one</Link>
          </p>
        </>
      }
    >
      {!ready ? (
        <p role="status">Loading your networks…</p>
      ) : id && !one ? (
        <Notice title="This network isn't here any more">
          <p>Somebody has deleted it since. What was read because of it is still in the list, with its history, and doesn't get the login any more.</p>
          <p>
            <Link to="/settings/switches">Look at the list</Link>, or <Link to={findPath()}>add a network</Link>
          </p>
        </Notice>
      ) : one ? (
        <Named one={one} />
      ) : eyes.length === 0 ? (
        <Notice title="There's no eye yet">
          <p>
            An eye finds and reads the gear. <Link to="/settings/eyes/add">Add an eye</Link>
          </p>
        </Notice>
      ) : (
        <Name network={network} eyes={eyes} logins={logins} managed={managed} />
      )}
    </Section>
  );
}

/**
 * What had the focus goes with its step, so the next one gets it, and is read out. moved says that there was a step before
 * on another page. Whoever opens the page keeps the focus where it is.
 */
function useNextStep(at: string, moved = false) {
  const steps = useRef<HTMLOListElement>(null);
  const before = useRef(moved ? undefined : at);
  useEffect(() => {
    if (before.current === at) return;
    before.current = at;
    if (document.activeElement !== document.body) return;
    const all = [...(steps.current?.children ?? [])];
    (all.find((s) => s.getAttribute("aria-current") === "step") ?? all.at(-1))?.querySelector("h2")?.focus();
  }, [at]);
  return steps;
}

/** Nobody has said yet what may be read there. With SNMPv2c only, nothing ever goes on by itself, so that's so until somebody has left something out. */
export const isFirst = ({ canRead, goesOn, all }: GearList) => (canRead ? goesOn.since === undefined : !all.some((g) => g.state === "left"));

/** The last step, for a network that has a name. */
function Named({ one }: { one: ManagementNetwork }) {
  const { data, error, isFetching } = useQuery(gearQuery(useSettingsApi(), one.id));
  const [search] = useSearchParams();
  // Once the list is open, it stays until somebody is done with it: it may have to say that something wasn't read.
  const [choosing, setChoosing] = useState<boolean>();
  // What's remembered can be from before the press that led here.
  if (choosing === undefined && data && !isFetching) setChoosing(canChoose(data) && (search.has("choose") || isFirst(data)));
  const [moved] = useState((useLocation().state as { moved?: boolean } | null)?.moved === true);
  const steps = useNextStep(choosing === false ? "list" : "choose", moved);
  const done = useDone();
  const navigate = useNavigate();
  const { cidr } = one.settings;
  const reads = useReadsGear();
  const titles = titlesOf(reads);
  useEffect(() => {
    if (!moved) return;
    done(`Added ${cidr}. Its addresses are asked within a minute, without a login.`);
    // Whoever loads the page again hasn't added it again.
    void navigate(".", { replace: true, state: null });
  }, [moved, cidr, done, navigate]);
  return (
    <Steps ref={steps}>
      <Step number={1} title={titles[0]} state="done">
        <p className="mono">{visible(one.settings.cidr)}</p>
      </Step>
      <Step number={2} title={titles[1]} state="done">
        <p>
          <Untrusted text={list(one.logins.map((l) => l.name))} name />{reads ? ", sent by " : ", and asked there by "}<Untrusted text={list(one.eyes.map((e) => e.name))} name />
        </p>
      </Step>
      <Step number={3} title={titles[2]} state={choosing === false ? "done" : "now"}>
        {choosing === false ? <GearStates network={one} choose={() => setChoosing(true)} /> : choosing === undefined && !error ? <p role="status">Loading what was found…</p> : <Press network={one} done={() => setChoosing(false)} />}
      </Step>
    </Steps>
  );
}

/** Networks with more gear in them that's known of come first. None is chosen: anybody can say that they're a switch. */
function useNetworksToChoose(network: Network, managed: ManagementNetwork[]) {
  const api = useSettingsApi();
  const offers = useQuery(partQuery(api, "rangeOffers")).data?.offers ?? [];
  const heard = useQuery(partQuery(api, "suggestions")).data?.open ?? [];
  const read = useQuery(partQuery(api, "switches")).data ?? [];
  const places = [
    ...network.ranges.map(({ settings, space }) => ({ cidr: settings.cidr, space, from: "" })),
    ...offers.filter((o) => !o.dismissed).map(({ settings, space, router }) => ({ cidr: settings.cidr, space, from: router.name })),
  ].filter(({ cidr, space }, i, all) => !cidr.includes(":") && all.findIndex((p) => p.cidr === cidr && p.space.id === space.id) === i && !managed.some((m) => m.space.id === space.id && m.settings.cidr === cidr));
  return places
    .map((p) => {
      const known = new Set([
        ...read.filter((s) => s.space.id === p.space.id).map((s) => s.settings.address),
        ...heard.filter((s) => !s.settings.spaceId || s.settings.spaceId === p.space.id).flatMap((s) => s.addresses),
      ]);
      return { ...p, count: [...known].filter((ip) => inNetwork(ip, p.cidr)).length };
    })
    .sort((a, b) => b.count - a.count);
}

type Place = ReturnType<typeof useNetworksToChoose>[number];
const another = "another";
const mostPlaces = 6;

interface NameProps {
  network: Network;
  eyes: Eye[];
  logins: Login[];
  managed: ManagementNetwork[];
}

/** The first two steps, which are saved together. */
function Name({ network, eyes, logins, managed }: NameProps) {
  const [where, setWhere] = useState<{ cidr: string; spaceId: string }>();
  const steps = useNextStep(where ? "login" : "where");
  const titles = titlesOf(useReadsGear());
  return (
    <Steps ref={steps}>
      <Step number={1} title={titles[0]} state={where ? "done" : "now"}>
        {where ? (
          <p>
            <span className="mono">{visible(where.cidr)}</span>{" "}
            <button className="word" type="button" onClick={() => setWhere(undefined)}>
              Change it
            </button>
          </p>
        ) : (
          <Where network={network} managed={managed} next={setWhere} />
        )}
      </Step>
      <Step number={2} title={titles[1]} state={where ? "now" : "later"}>
        {where && <WhichLogin where={where} network={network} eyes={eyes} logins={logins} />}
      </Step>
      <Step number={3} title={titles[2]} state="later" />
    </Steps>
  );
}

function Where({ network, managed, next }: { network: Network; managed: ManagementNetwork[]; next(where: { cidr: string; spaceId: string }): void }) {
  const places = useNetworksToChoose(network, managed);
  const shown = places.slice(0, mostPlaces);
  const [chosen, setChosen] = useState<string>();
  const id = useId();
  const keyOf = (p: Place) => `${p.space.id} ${p.cidr}`;
  const option = (value: string, label: ReactNode, hint: ReactNode) => (
    <div className="choices__option" key={value}>
      <input id={`${id}-${value}`} type="radio" name="place" value={value} checked={chosen === value} onChange={() => setChosen(value)} aria-describedby={`${id}-${value}-hint`} required />
      <label htmlFor={`${id}-${value}`}>{label}</label>
      <small id={`${id}-${value}-hint`}>{hint}</small>
    </div>
  );
  return (
    <>
      <p>The network where you open their settings. Often it's one of its own, and at home it's mostly the one that everything is in.</p>
      <div className="panel">
        <Form
          action="Choose this network"
          busyAction="Choosing it…"
          submit={async (field) => {
            const place = places.find((p) => keyOf(p) === chosen);
            if (place) return next({ cidr: place.cidr, spaceId: place.space.id });
            const cidr = field("cidr").trim();
            // The rest is for the server. But it only gets the network after the login, which would be there for nothing.
            const [first = "", length = ""] = cidr.split("/");
            if (!isAddress(first) || !/^\d+$/.test(length) || Number(length) < 16 || Number(length) > 32) throw new Mistake("Enter an IPv4 network with at most 65,536 addresses, such as 192.0.2.0/24.", "cidr");
            next({ cidr, spaceId: "" });
          }}
        >
          <fieldset className="field choices places">
            <legend>Network</legend>
            {shown.map((p) =>
              option(
                keyOf(p),
                <>
                  <span className="mono">{visible(p.cidr)}</span>
                  {network.spaces.length > 1 && <> in <Untrusted text={p.space.name} name /></>}
                </>,
                <>
                  {p.count > 0 ? `${counted(p.count, "switch, router or access point", "switches, routers or access points")} known there` : "No network gear known there yet"}
                  {p.from && <>. Your router <Untrusted text={p.from} name /> knows this network, and nobody looks at it yet</>}
                </>,
              ),
            )}
            {option(another, "Another one", places.length > shown.length ? `Such as one of the ${places.length - shown.length} others that you scan` : "One that Panoptes doesn't look at yet")}
          </fieldset>
          {chosen === another && <CodeField label="Its addresses" name="cidr" placeholder="192.0.2.0/24" list={`${id}-more`} autoFocus required />}
          <datalist id={`${id}-more`}>
            {[...new Set(places.slice(mostPlaces).map((p) => p.cidr))].map((cidr) => (
              <option key={cidr} value={visible(cidr)} />
            ))}
          </datalist>
        </Form>
      </div>
    </>
  );
}

const fresh = "fresh";

function WhichLogin({ where, network, eyes, logins }: { where: { cidr: string; spaceId: string }; network: Network; eyes: Eye[]; logins: Login[] }) {
  const usable = logins.filter((l) => l.access.version === "v2c" || l.access.priv !== "none");
  const [loginId, setLoginId] = useState(usable.length === 0 ? fresh : usable.length === 1 ? usable[0]!.id : "");
  const [eyeIds, setEyeIds] = useState(eyes.length === 1 ? [eyes[0]!.id] : []);
  const credentials = useCredentials({ isNew: true, many: true, forNetwork: true });
  const create = useChange((api, settings: ManagementNetworkSettings) => api.createManagementNetwork(settings));
  const reads = useReadsGear();
  const createLogin = useChange((api, name: string, access: SnmpCredentials) => api.createLogin(name, access));
  const navigate = useNavigate();
  const id = useId();
  return (
    <div className="panel">
      <Form
        action="Look for gear there"
        busyAction="Telling the eye…"
        submit={async (field) => {
          let login = loginId;
          if (login === fresh) {
            login = (await createLogin(field("login").trim(), credentials.read(field))).id;
            // If only the network is refused, the login is there already, and mustn't be made twice.
            setLoginId(login);
          }
          const one = await create({ cidr: where.cidr, spaceId: where.spaceId, siteId: field("site"), loginIds: [login], eyeIds });
          void navigate(findPath(one), { replace: true, state: { moved: true } });
        }}
      >
        {usable.length > 0 && (
          <fieldset className="field choices">
            <legend>Login</legend>
            {[...usable.map((l) => ({ value: l.id, name: <Untrusted text={l.name} name />, hint: l.switches.length > 0 ? `${counted(l.switches.length, "device")} ${l.switches.length === 1 ? "takes" : "take"} it` : "Not used yet", old: l.access.version === "v2c" })), { value: fresh, name: "A new one", hint: "You enter the same one on each device", old: false }].map(({ value, name, hint, old }) => (
              <div className="choices__option" key={value}>
                <input id={`${id}-${value}`} type="radio" name="which" value={value} checked={loginId === value} onChange={() => setLoginId(value)} aria-describedby={`${id}-${value}-hint`} required />
                <label htmlFor={`${id}-${value}`}>{name}</label>
                <small id={`${id}-${value}-hint`}>{hint}{old && ". SNMPv2c, which isn't encrypted"}</small>
              </div>
            ))}
          </fieldset>
        )}
        {loginId === fresh && (
          <>
            {credentials.whatItIs}
            <TextField label="What to call it here" name="login" placeholder="Office switches" maxLength={100} required />
            {credentials.fields}
          </>
        )}
        {eyes.length > 1 && <Checks label="Who may send it" name="eyes" options={eyes.map((eye) => ({ value: eye.id, label: `${visible(eye.name)} at ${visible(eye.site.name)}` }))} hint={`Choose an eye that reaches this network.${reads ? " It has the login from the last step on." : ""}`} value={eyeIds} onChange={setEyeIds} />}
        <input type="hidden" name="site" value={network.sites.length === 1 ? network.sites[0]!.id : ""} />
        <p>
          The eye then asks every address in <span className="mono">{visible(where.cidr)}</span> once a day whether it takes SNMPv3. That's one packet each, without the login. {reads && askedSooner} Excluded addresses aren't asked.
        </p>
      </Form>
    </div>
  );
}
