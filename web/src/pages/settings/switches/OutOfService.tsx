import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useKeptOptions } from "../../../parts/Kept";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, forHowLong } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { eyesQuery, partQuery, switchesQuery, useChange, useSettingsApi } from "../data/source";
import type { Switch } from "../data/types";
import { Loaded } from "../parts";
import { Front } from "./Front";
import { AskIfSame, samePath } from "./SameSwitch";
import "./outofservice.css";

const place = "/settings/switches/out-of-service";

/** Under the list of those that are read, as long as there's one. */
export function OutOfServiceLink() {
  const n = useQuery(partQuery(useSettingsApi(), "outOfService")).data?.length ?? 0;
  if (n === 0) return null;
  return (
    <p className="outlink">
      <Link to={place}>{n === 1 ? "1 more is out of service" : `${n} more are out of service`}</Link>
    </p>
  );
}

/** Gear that isn't in use any more, what's left of it, and the way back. */
export function OutOfService() {
  return (
    <Section
      title="Out of service"
      intro={
        <>
          <p>This gear is off the map, but its history, notes and login are saved.</p>
          <p>
            <Link to="/settings/switches">Back to the gear in use</Link>
          </p>
        </>
      }
    >
      <Loaded query={partQuery(useSettingsApi(), "outOfService")} what="what's out of service">
        {(all) =>
          all.length > 0 ? (
            <Entries>
              {all.map((one) => (
                <OutEntry key={one.id} one={one} />
              ))}
            </Entries>
          ) : (
            <Notice title="Nothing is out of service">
              <p>When you unplug a switch for good, choose "Take out of service" next to it.</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function OutEntry({ one }: { one: Switch }) {
  const { settings, deviceId, site, outSince } = one;
  const keep = useChange((api) => api.takeOutOfService(one.id));
  const done = useDone();
  return (
    <Entry
      name={settings.name}
      title={deviceId ? <Link to={`/device/${encodeURIComponent(deviceId)}`}><Untrusted text={settings.name} /></Link> : undefined}
      picture={<Front one={one} />}
      actions={[
        { name: "Bring it back", panel: (close) => <BringBack one={one} close={close} /> },
        ...(one.retiredAfterDays ? [{ name: "Keep it out", run: async () => { await keep(); done(`${settings.name} stays out of service.`); } }] : []),
        { name: "Delete", panel: (close) => <DeleteSwitch one={one} close={close} /> },
      ]}
    >
      <p>
        {outSince && <>Out of service for <Ago date={outSince} words={forHowLong(outSince)} /></>}
        {one.retiredAfterDays ? `, after ${one.retiredAfterDays} days without a sign` : ""}
      </p>
      {one.replacedBy && (
        <p>
          <Link to={`/settings/switches/edit/${encodeURIComponent(one.replacedBy.id)}`}><Untrusted text={one.replacedBy.name} name /></Link> now uses its address.
        </p>
      )}
      {one.retiredAfterDays && one.message ? <p>{one.message}</p> : null}
      <p>
        It was at <Pivot filter="ip" value={settings.address} />
        {settings.port !== 161 && `, port ${settings.port}`}, at <Pivot filter="site" value={site.name} />
      </p>
      {deviceId ? <AskIfSame one={one} always /> : <p>It was never read.</p>}
    </Entry>
  );
}

/** Whoever has its name or its address now is in the way. */
function useInTheWay({ settings, space }: Switch) {
  const all = useQuery(switchesQuery(useSettingsApi())).data ?? [];
  return all.find((s) => s.settings.name.toLowerCase() === settings.name.toLowerCase() || (s.space.id === space.id && s.settings.address === settings.address));
}

function BringBack({ one, close }: { one: Switch; close: () => void }) {
  const bring = useChange((api, eyeId: string) => api.bringBack(one.id, eyeId));
  const eyes = useKeptOptions(useQuery(eyesQuery(useSettingsApi())).data?.filter((eye) => eye.state !== "revoked") ?? []);
  const other = useInTheWay(one);
  const done = useDone();
  const { name, address } = one.settings;
  if (other) {
    const same = other.settings.address === address && other.space.id === one.space.id;
    return (
      <div className="stack">
        <p>
          <strong>
            <Untrusted text={other.settings.name} name /> has its {same ? "address" : "name"} now.
          </strong>
        </p>
        <ul className="ways">
          {one.deviceId && other.deviceId && (
            <li>
              If they're the same device, <Link to={samePath(one, other)}>make them one</Link>.
            </li>
          )}
          <li>
            If they're two, give the other one {same ? "its new address" : "another name"} or take it out of service, under <Link to="/settings/switches">Network gear</Link>.
          </li>
        </ul>
        <div className="form__buttons">
          <button className="button button--quiet" type="button" onClick={close} autoFocus>
            Close
          </button>
        </div>
      </div>
    );
  }
  return (
    <Form
      action="Bring it back"
      busyAction="Bringing it back…"
      onCancel={close}
      submit={async (field) => {
        const { poller, settings } = await bring(field("eye"));
        done(poller ? `${settings.name} is back in service.` : `${settings.name} is back in service. Nobody reads it until you choose an eye.`, { name: "Look at it", to: "/settings/switches" });
        close();
      }}
    >
      <p>
        {one.access ? (
          <>
            An eye sends its login to <span className="mono">{visible(address)}</span> again, so make sure that {visible(name)} still has that address.
          </>
        ) : (
          "It has no login, so nobody can read it until you enter one."
        )}
      </p>
      <SelectField label="Read by" name="eye" defaultValue="">
        <option value="">The eye that read it before</option>
        {eyes.map((eye) => (
          <option key={eye.id} value={eye.id}>
            {visible(eye.name)}, at {visible(eye.site.name)}
          </option>
        ))}
      </SelectField>
    </Form>
  );
}

export function TakeOut({ one, close }: { one: Switch; close: () => void }) {
  const take = useChange((api) => api.takeOutOfService(one.id));
  const done = useDone();
  return (
    <Form
      action="Take it out of service"
      busyAction="Taking it out…"
      onCancel={close}
      submit={async () => {
        await take();
        done(`${one.settings.name} is out of service.`, { name: "See what's out of service", to: place });
        close();
      }}
    >
      <p>No eye reads it any more, but its history, notes and login stay, so you can bring it back.</p>
    </Form>
  );
}

export function DeleteSwitch({ one, close }: { one: Switch; close: () => void }) {
  const remove = useChange((api, id: string) => api.deleteSwitch(id));
  const done = useDone();
  // One that others may take as well isn't deleted with it. Without any, there's nothing to say.
  const shared = one.access?.login;
  const stays = shared && <> The login <Untrusted text={shared.name} name /> stays.</>;
  const own = one.access !== undefined && !shared;
  return (
    <Form
      action="Delete it"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(one.id);
        done(`Deleted ${one.settings.name}.`);
        close();
      }}
    >
      <p>{own ? "Its login is deleted with it, and it can't be brought back." : "It can't be brought back."}{stays}</p>
      <p>Its network leaves it alone until somebody ticks it again.</p>
    </Form>
  );
}
