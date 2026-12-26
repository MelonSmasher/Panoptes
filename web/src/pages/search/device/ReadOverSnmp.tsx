import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { whenWords } from "../../../parts/dates";
import { Form } from "../../../parts/Form";
import { usePanels, type Action } from "../../../parts/Panels";
import { capital, every } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { eyesQuery, partQuery, singleQuery, useChange, useSettingsApi } from "../../settings/data/source";
import type { SingleEnd, SingleEnding, SingleKind, SingleReading, SingleTarget } from "../../settings/data/types";
import { singleDevicesShown } from "../../settings/single/shown";
import { useSearchApi } from "../data/context";
import { deviceQuery } from "../data/queries";
import type { Binding, Device } from "../data/types";
import { shortTime } from "../parts/Ago";
import { NoStandard, ReadForm, useAfterwards } from "./ReadForm";
import { about, couldBe, kindOf, placesOf } from "./single";
import "../../../parts/section.css"; // for the panel
import "./snmp.css";

type Say = (what: string) => void;

/**
 * Has administrators read a printer, a battery backup or a storage box over SNMP, and says how that goes. It's the first
 * thing about a device that is one, and the last about one that could be.
 */
export function useReadOverSnmp(device: Device): { first: ReactNode; last: ReactNode } {
  const admin = useSession().session.role === "admin";
  const shown = singleDevicesShown && admin && !device.polled;
  const { data } = useQuery({ ...singleQuery(useSettingsApi(), device.id), enabled: shown });
  const [said, say] = useState("");
  if (!shown || !data) return { first: null, last: null };
  const { reading, ended } = data;
  const kind = reading?.kind ?? ended?.kind ?? kindOf(device.kind.type);
  if (!kind) return { first: said && <Said what={said} />, last: couldBe(device.kind.type) && device.bindings.some((b) => !b.to) && <Offer device={device} say={say} /> };
  const has = (device.readings?.length ?? 0) > 0;
  // What people want there is the toner. How it gets there is for whoever wants to change that.
  if (reading && has && isCalm(device, reading)) {
    return {
      first: said && <Said what={said} />,
      last: (
        <details className="more snmp">
          <summary>How it's read</summary>
          <div className="snmp">
            <HowItGoes device={device} reading={reading} say={say} />
          </div>
        </details>
      ),
    };
  }
  return {
    first: (
      <section className="snmp" aria-labelledby={has ? undefined : "readings"} aria-label={has ? "How it's read" : undefined}>
        {!has && <h2 id="readings">{about[kind].title}</h2>}
        {said && <Said what={said} />}
        {reading ? <HowItGoes device={device} reading={reading} say={say} /> : ended ? <Ended device={device} ended={ended} say={say} /> : <Offer device={device} kind={kind} say={say} />}
      </section>
    ),
    last: null,
  };
}

/** What has just been done. The button for it may be gone, so this has the focus. */
function Said({ what }: { what: string }) {
  const status = useRef<HTMLParagraphElement>(null);
  useEffect(() => status.current?.focus(), [what]);
  return (
    <p ref={status} className="section__done" role="status" tabIndex={-1}>
      <Untrusted text={what} />
    </p>
  );
}

function Offer({ device, kind, say }: { device: Device; kind?: SingleKind; say: Say }) {
  const { buttons, panel } = usePanels([{ name: "Read it over SNMP", panel: (close) => <ReadForm device={device} kind={kind} close={close} say={say} /> }], "", null, kind ? "button" : undefined);
  return (
    <div className={kind ? "snmp__offer" : "snmp snmp__offer snmp__perhaps"}>
      <p>{kind ? about[kind].see : "Is it a printer, a battery backup or a storage box?"}</p>
      <p>{buttons}</p>
      {panel}
    </div>
  );
}

const noAnswer = "Couldn’t read";

const isAt = ({ bindings }: Device, { address, space }: SingleReading) => bindings.some((b) => !b.to && b.ip === address && b.space.id === space.id);
const isSilent = ({ readings = [] }: Device) => readings.length > 0 && readings.every((r) => r.stale || r.value === noAnswer);
const lacksStandard = ({ readings = [] }: Device, { kind }: SingleReading) => kind === "ups" && readings.some((r) => r.object === "poll");

/** Whether there's nothing that anybody has to do about it. */
const isCalm = (device: Device, reading: SingleReading) =>
  !reading.refused && !reading.waits && !reading.stopped && !reading.eyeOffline && !reading.otherSince && !reading.refusedSince && isAt(device, reading) && !isSilent(device) && !lacksStandard(device, reading);

function HowItGoes({ device, reading, say }: { device: Device; reading: SingleReading; say: Say }) {
  const { kind, eye, login, address, port, space, refused, refusedSince, refusedWhy, otherSince, waits, waitsHelp, stopped, eyeOffline } = reading;
  const { minutes, it } = about[kind];
  const has = (device.readings?.length ?? 0) > 0;
  // The first one can be there any minute.
  useQuery({ ...deviceQuery(useSearchApi(), device.id), refetchInterval: 20_000, enabled: !has && !refused });
  const open = device.bindings.filter((b) => !b.to);
  const here = isAt(device, reading);
  const elsewhere = here ? undefined : (open.find((b) => !b.contested && b.space.id === space.id) ?? open.find((b) => !b.contested));

  return (
    <>
      {refused ? (
        <div className="snmp__trouble" role="status">
          <p className="entry__alarm">{capital(it)} refuses the login.</p>
          <Because why={refusedWhy} />
          <p>
            Change <Untrusted text={login.name} name /> under <Link to="/settings/snmp-logins">SNMP logins</Link>, or choose another login here.
          </p>
        </div>
      ) : elsewhere ? (
        <Moved device={device} reading={reading} to={elsewhere} say={say} />
      ) : waits ? (
        <div className="snmp__trouble" role="status">
          <p className="entry__alarm">The login is kept back.</p>
          <p>
            <Untrusted text={capital(waits)} />. {waitsHelp && <Untrusted text={`${waitsHelp}.`} />}
          </p>
        </div>
      ) : eyeOffline ? (
        <div className="snmp__trouble" role="status">
          <p className="entry__alarm">
            <Untrusted text={eye.name} /> is offline, since {shortTime(eyeOffline)}.
          </p>
          {stopped && (
            <p>
              The last that it said about this device: <Untrusted text={stopped} />.
            </p>
          )}
          <p>
            <Link to={`/settings/eyes/${encodeURIComponent(eye.id)}`}>Look at the eye</Link>
          </p>
        </div>
      ) : otherSince ? (
        <Another device={device} reading={reading} since={otherSince} say={say} />
      ) : refusedSince ? (
        <div className="snmp__trouble" role="status">
          <p className="entry__alarm">{has ? `${capital(it)} has refused the login since ${shortTime(refusedSince)}.` : `${capital(it)} hasn't let Panoptes in yet.`}</p>
          <Because why={refusedWhy} />
          <p>If that stays so for an hour, nobody asks it any more.</p>
        </div>
      ) : stopped ? (
        <div className="snmp__trouble" role="status">
          <p className="entry__alarm">
            <Untrusted text={eye.name} /> has stopped reading it.
          </p>
          <p>
            <Untrusted text={capital(stopped)} />.
          </p>
        </div>
      ) : !here ? (
        <p>
          It isn't at <span className="mono">{address}</span> at the moment.
        </p>
      ) : isSilent(device) ? (
        <div className="snmp__trouble">
          <p>
            <strong>It doesn't answer at the moment.</strong>{" "}
            {kind === "printer" ? "It may be asleep." : "Look whether SNMP is still on there."}
          </p>
        </div>
      ) : !has ? (
        <p role="status">The first reading can take 15 minutes.</p>
      ) : (
        lacksStandard(device, reading) && <NoStandard said />
      )}
      <p className="quiet">
        {refused || waits || stopped || eyeOffline || otherSince || elsewhere ? `Was read ${every(minutes)}` : has ? `Read ${every(minutes)}` : "It's read"} by <Untrusted text={eye.name} />
        {port !== 161 && ` at port ${port}`}, with the login <Untrusted text={login.name} name />.
      </p>
      <Actions device={device} reading={reading} say={say} />
    </>
  );
}

/** What the eye said about it. */
const Because = ({ why }: { why: string }) =>
  why && (
    <p>
      <Untrusted text={capital(why)} />.
    </p>
  );

/** With SNMPv3, the login only goes to the engine that has answered before. Whether another one is still the same device, only people can say. */
function Another({ device, reading: { kind, port, login, address, space, eye }, since, say }: { device: Device; reading: SingleReading; since: Date; say: Say }) {
  const save = useChange((api, target: SingleTarget) => api.saveSingle(target));
  const refresh = useAfterwards(device.id);
  const { buttons, panel } = usePanels(
    [
      {
        name: "It's the same device, read it anew",
        run: async () => {
          const warnings = await save({ deviceId: device.id, kind, port, loginId: login.id, address, spaceId: space.id, eyeId: eye.id });
          await refresh();
          say(["It's read anew from now on.", ...warnings].join(" "));
        },
      },
    ],
    "",
    null,
    "button",
  );
  return (
    <div className="snmp__trouble">
      <p className="entry__alarm">What answers there has had another SNMP identity since {shortTime(since)}.</p>
      <p>
        It was reset, has a new network card, or is another device, so it doesn't get the login.
      </p>
      <p>{buttons}</p>
      {panel}
    </div>
  );
}

/** Each with what somebody can do about it. The device's address now is said by itself, if it has one. */
const ends: Record<SingleEnd, string> = {
  address_taken: "Another device has its address now, so it isn't read any more.",
  other_mac: "The device at its address has another MAC address now, so it isn't read any more.",
  contested: "Two devices use its address, so it isn't read any more. Give one of them another address first.",
  eye: "Its eye was shut out or has new keys, so it isn't read any more.",
  switch: "It, or one of its addresses, is among the network gear now, so it isn't read like this any more.",
  changed: "It was made one with another device, or parted from one, so it isn't read any more.",
  other_device: "Another device answered in its place, so it isn't read any more.",
  login: "Its login was deleted, so it isn't read any more.",
};

/** It was read, and nobody has stopped that. So it says what happened, and doesn't just begin anew. */
function Ended({ device, ended: { kind, address, why, at }, say }: { device: Device; ended: SingleEnding; say: Say }) {
  const leave = useChange((api) => api.stopSingle(device.id));
  const now = device.bindings.find((b) => !b.to && !b.contested);
  const moved = now && now.ip !== address;
  const { buttons, panel } = usePanels(
    [
      // Also if it's among the network gear: that can be over, and the server says so if it isn't.
      { name: moved ? "Read it at its new address" : "Read it again", panel: (close: () => void) => <ReadForm device={device} kind={kind} close={close} say={say} /> },
      {
        name: "Don't read it",
        run: async () => {
          await leave();
          say("Nobody reads it over SNMP.");
        },
      },
    ],
    "",
    null,
    "button",
  );
  return (
    <div className="snmp__offer snmp__trouble">
      <p className="entry__alarm">{why ? ends[why] : "It isn't read any more."}</p>
      <p>
        That was {whenWords(at)}, at <span className="mono">{address}</span>.{" "}
        {moved ? (
          <>
            It's at <span className="mono">{now.ip}</span> now.
          </>
        ) : (
          !now && "Nobody knows its new address yet."
        )}
      </p>
      <div className="form__buttons">{buttons}</div>
      {panel}
    </div>
  );
}

function Actions({ device, reading, say }: { device: Device; reading: SingleReading; say: Say }) {
  const actions: Action[] = [
    { name: "Change how it's read", panel: (close) => <ReadForm device={device} kind={reading.kind} saved={reading} close={close} say={say} /> },
    { name: "Stop reading it", panel: (close) => <Stop device={device} reading={reading} close={close} say={say} /> },
  ];
  const { buttons, panel } = usePanels(actions);
  return (
    <>
      <div className="snmp__actions">{buttons}</div>
      {panel}
    </>
  );
}

function Stop({ device, reading: { kind, login }, close, say }: { device: Device; reading: SingleReading; close: () => void; say: Say }) {
  const stop = useChange((api) => api.stopSingle(device.id));
  const refresh = useAfterwards(device.id);
  return (
    <Form
      action="Stop reading it"
      busyAction="Stopping…"
      danger
      cancel="Keep reading it"
      onCancel={close}
      submit={async () => {
        await stop();
        await refresh();
        close();
        say("Nobody reads it over SNMP any more.");
      }}
    >
      <p>
        {about[kind].goes} The login <Untrusted text={login.name} name /> stays, for other devices.
      </p>
    </Form>
  );
}

/** The login only goes where an administrator has sent it. Whether that's the same device, only they can say. */
function Moved({ device, reading, to, say }: { device: Device; reading: SingleReading; to: Binding; say: Say }) {
  const api = useSettingsApi();
  const { data: network } = useQuery(partQuery(api, "network"));
  const { data: eyes } = useQuery(eyesQuery(api));
  const { data: logins } = useQuery(partQuery(api, "singleLogins"));
  const save = useChange((api, target: SingleTarget) => api.saveSingle(target));
  const refresh = useAfterwards(device.id);
  const places = network && eyes && placesOf(device, network, eyes).filter((p) => p.address === to.ip && p.space.id === to.space.id);
  const place = places?.find((p) => p.eye.id === reading.eye.id) ?? places?.[0];
  const unchecked = place && !place.near && logins?.find((l) => l.id === reading.login.id)?.access.version === "v2c";
  const { buttons, panel } = usePanels(
    place
      ? [
          {
            name: "Yes, read it there",
            run: async () => {
              const warnings = await save({ deviceId: device.id, kind: reading.kind, port: reading.port, loginId: reading.login.id, address: place.address, spaceId: place.space.id, eyeId: place.eye.id });
              await refresh();
              say([`It's read at ${place.address} from now on.`, ...warnings].join(" "));
            },
          },
        ]
      : [],
    "",
    null,
    "button",
  );
  return (
    <div className="snmp__trouble">
      <h3>Is this still it?</h3>
      <p>
        It was read at <span className="mono">{reading.address}</span>, and came to <span className="mono">{to.ip}</span> {whenWords(to.from)}.
      </p>
      {places && !place && (
        <p>
          No eye has that address in one of its ranges. <Link to="/settings/ranges/add">Add a range</Link> first.
        </p>
      )}
      {unchecked && (
        <p>
          <Untrusted text={place.eye.name} /> can't check who has the address before it asks. Whoever does gets the community string.
        </p>
      )}
      {place && <p>{buttons}</p>}
      {panel}
    </div>
  );
}
