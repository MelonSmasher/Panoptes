import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { CheckField, Checks, Choice, Choices, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Table } from "../../../parts/Table";
import { explainFailure } from "../../../parts/useSubmit";
import { capital, counted, every } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { countQuery, parseQuery } from "../../search/data/queries";
import type { SavedSearch } from "../../search/data/types";
import { previewQuery, useMonitorApi } from "../data/source";
import type { Channel, Ignored, RuleMatch, RuleSettings } from "../data/types";
import { isIgnored, placeOf, readPlace } from "./address";
import { presets, readingSearch, type ReadingSearch } from "./readings";
import "./rules.css";

const reading = /^\s*(power|runtime|ink|toner|volume):/i;
const overdue = /^\s*snmp:stale$/i;
function existingMatches(query: string) {
  if (/^\s*power:/i.test(query)) return "The rule alerts if the next reading still shows battery power.";
  if (reading.test(query)) return "The rule alerts if the next two readings still match.";
  if (overdue.test(query)) return "The rule alerts about devices that are still overdue when it checks.";
  return "The first check records matches without sending alerts.";
}

const usualRepeats = [1, 6, 24, 72, 168, 720];
const usualRepeat = 24;

interface Props {
  action: string;
  busyAction: string;
  /** The shared searches available alongside the reading choices. */
  searches: SavedSearch[];
  /** What the rule is now. Not set for a new one. */
  settings?: RuleSettings;
  /** Which search to start with. */
  searchId?: string;
  readings?: boolean;
  preset?: string | null;
  /** Offers to choose who's told, if there's anywhere to send alerts. */
  channels?: Channel[];
  onCancel(): void;
  save(settings: RuleSettings, channelIds: string[], draft?: ReadingSearch): Promise<unknown>;
}

/** What a rule consists of, with what it would match right now. */
export function RuleForm({ action, busyAction, searches, settings, searchId, readings, preset, channels, onCancel, save }: Props) {
  const [search, setSearch] = useState(settings?.searchId ?? searches.find((s) => s.id === searchId)?.id ?? searches[0]?.id ?? "");
  const first = readings && presets.find((p) => p.value === preset);
  const [choice, choose] = useState(first ? first.value : readings && !searchId && !settings ? "power" : "search");
  const [limit, setLimit] = useState(first ? String(first.limit) : "");
  const [supply, setSupply] = useState("Toner");
  const draft = readings ? readingSearch(choice, limit, supply) : undefined;
  const [name, setName] = useState(settings?.name);
  const [mode, setMode] = useState(settings?.mode ?? "new");
  const [repeat, setRepeat] = useState(settings?.repeatHours || usualRepeat);
  const [ignored, setIgnored] = useState(settings?.ignored ?? []);
  const [selected, setTold] = useState<string[]>();
  const told = selected ?? (draft && channels?.length === 1 ? [channels[0]!.id] : []);
  const target = choice === "supply" ? "printers" : choice === "volume" ? "storage boxes" : choice === "stale" ? "devices with readings" : "battery backups";
  const valid = !["runtime", "supply", "volume"].includes(choice) || (/^[1-9]\d*$/.test(limit) && Number(limit) <= (choice === "runtime" ? 4294967295 : 100));
  const preview = useQuery({ ...countQuery(useSearchApi(), { query: draft?.query ?? "", facets: [] }), enabled: !!draft && valid });
  /** The preview still has a place until it's back with what's left, so somebody can ask twice. */
  const ignore = (one: Ignored) => setIgnored((all) => (isIgnored(all, one) ? all : [...all, one]));
  const chosen = searches.find((s) => s.id === search)?.settings;
  const searchName = draft?.name ?? chosen?.name ?? "";
  const query = draft?.query ?? chosen?.query ?? "";
  const again = reading.test(query) ? "Two normal readings let it alert again"
    : overdue.test(query) ? "A new reading lets it alert again"
    : "Something that's gone for less than a day isn't new when it's back";
  const repeats = [...new Set([...usualRepeats, settings?.repeatHours || usualRepeat])].sort((a, b) => a - b);
  const frequency = (
    <>
      <Choice
        label="How often to alert"
        name="mode"
        value={mode}
        onChange={(next) => setMode(next as RuleSettings["mode"])}
        options={[
          { value: "new", label: "Once, when something starts to match", hint: again },
          { value: "every_time", label: "Again and again, for as long as it matches", hint: "For what somebody has to do something about" },
        ]}
      />
      {mode === "every_time" && (
        <SelectField label="How often about the same thing" name="repeat" value={String(repeat)} onChange={(event) => setRepeat(Number(event.target.value))}>
          {repeats.map((hours) => (
            <option key={hours} value={hours}>
              {capital(every(hours * 60))}
            </option>
          ))}
        </SelectField>
      )}
    </>
  );
  return (
    <Form
      action={action}
      disabled={!!draft && !valid}
      busyAction={busyAction}
      onCancel={onCancel}
      submit={(field) => {
        const enabled = settings ? field("enabled") === "on" : true;
        const repeatHours = Number(field("repeat")) || usualRepeat;
        return save({ name: (name ?? searchName).trim(), searchId: search, mode, repeatHours, enabled, ignored }, told, draft);
      }}
    >
      {settings && (
        <CheckField label="Turned on" name="enabled" defaultChecked={settings.enabled} hint="Turning it on again starts over with what matches then." />
      )}
      {readings && (
        <Choices
          type="radio"
          label="Alert when"
          name="watch"
          chosen={[choice]}
          options={searches.length ? [...presets, { value: "search", label: "A saved search finds a match" }] : presets}
          onChange={(next) => {
            choose(next);
            setLimit(String(presets.find((p) => p.value === next)?.limit ?? ""));
          }}
        />
      )}
      {draft && choice === "supply" && (
        <Choice label="Supply" name="supply" value={supply} onChange={setSupply}
          options={["Toner", "Ink"].map((value) => ({ value, label: value }))} />
      )}
      {draft && ["runtime", "supply", "volume"].includes(choice) && (
        <TextField
          label={choice === "runtime" ? "Alert below this many minutes left" : choice === "volume" ? "Alert at this percent full" : "Alert below this percent left"}
          name="limit" type="number" min={1} max={choice === "runtime" ? 4294967295 : 100}
          value={limit} onChange={(e) => setLimit(e.target.value)} required
        />
      )}
      {draft ? (
        <>
        {first && <p>This watches all your {target}.</p>}
        <p>{choice === "power"
          ? "The first reading on battery triggers an alert, even if power comes back before the alert goes out."
          : choice === "stale" ? "Alert after five missed readings, at least 10 minutes since the last one. For printers, a full day of regular readings makes the next gap new."
          : "Two readings in a row trigger an alert."}</p>
        {valid && (
          <p role="status">
            {preview.error || preview.data?.parsed.errors.length ? "Couldn't check what matches. You can still add the rule." : !preview.data ? "Looking for what matches…" : (
              <>
                <strong>{preview.data.devices === 0 ? "No device matches now" : preview.data.devices === 1 ? "1 device matches now" : `${counted(preview.data.devices, "device")} match now`}</strong>
                {ignored.length > 0 && " before ignored addresses are excluded"}.
                {preview.data.devices > 0 && ` ${existingMatches(query)}`}
              </>
            )}
          </p>
        )}
        </>
      ) : (
        <SelectField label="Search" name="search" value={search} onChange={(event) => setSearch(event.target.value)}>
          {searches.map(({ id, settings: { name } }) => (
            <option key={id} value={id}>
              {visible(name)}
            </option>
          ))}
        </SelectField>
      )}
      <TextField
        label="Name"
        name="name"
        value={name ?? searchName}
        onChange={(event) => setName(event.target.value)}
        hint="It's what the alerts are called."
        maxLength={100}
        required
      />
      <details>
        <summary>How often to alert: {mode === "every_time" ? every(repeat * 60) : "once"}</summary>
        {frequency}
      </details>
      {!draft && <Preview searchId={search} query={chosen?.query ?? ""} ignored={ignored} onIgnore={ignore} />}
      {draft ? (
        <details>
          <summary>Ignore addresses{ignored.length > 0 && ` (${ignored.length})`}</summary>
          <IgnoreList ignored={ignored} onChange={setIgnored} />
        </details>
      ) : <IgnoreList ignored={ignored} onChange={setIgnored} />}
      {draft && channels?.length === 0 && (
        <p>Nobody will get a message yet. <Link to="/monitor/channels/add">Add a channel</Link></p>
      )}
      {channels && channels.length > 0 && (
        <Checks
          label="Who's told"
          name="told"
          value={told}
          onChange={setTold}
          options={channels.map(({ id, settings: { name } }) => ({ value: id, label: <Untrusted text={name} /> }))}
          hint="Without anybody, matches only show up under Events. The alerts page has more to choose from."
        />
      )}
    </Form>
  );
}

const shownExamples = 10;

/** What the rule would match now, to see whether the search is the right one. */
function Preview({ searchId, query, ignored, onIgnore }: { searchId: string; query: string; ignored: Ignored[]; onIgnore(one: Ignored): void }) {
  const { data, error, isPlaceholderData } = useQuery(previewQuery(useMonitorApi(), searchId, ignored));
  const { data: parsed } = useQuery(parseQuery(useSearchApi(), query));
  const bareWords = parsed?.alternatives.some((way) => way.device.some((term) => term.filter === "" && !term.text.startsWith("-")));
  if (error) {
    return (
      <p className="form__error" role="alert">
        <Untrusted text={explainFailure(error).message} />
      </p>
    );
  }
  if (!data) return <p role="status">Looking for what matches…</p>;
  const { services, matches, ignored: left, examples, incomplete } = data;
  const what = counted(matches, services ? "service" : "device");
  const shown = examples.slice(0, shownExamples);
  return (
    <section className={isPlaceholderData ? "preview preview--stale" : "preview"} aria-label="What matches now" aria-busy={isPlaceholderData}>
      <p role="status">
        <strong>{matches === 0 ? `No ${services ? "service" : "device"} matches now` : `${what} ${matches === 1 ? "matches" : "match"} now`}</strong>
        {left > 0 && `, and ${left.toLocaleString("en")} more ${left === 1 ? "is" : "are"} ignored`}.
        {matches > 0 && ` ${existingMatches(query)}`}
      </p>
      {!services && bareWords && (
        <p>
          Words are also looked for in what devices are called, so this rule is about devices. To hear about each service that says them, write <code>service.text:</code> in front of them in the search.
        </p>
      )}
      <Incomplete devices={incomplete} />
      {shown.length > 0 && (
        <Table label="What matches now" columns={["Device", "Where", "Ignore"]}>
          {shown.map((match) => (
            <Match key={`${match.device.id} ${match.space?.id} ${match.ip} ${match.service?.port} ${match.service?.transport} ${match.service?.protocol}`} match={match} onIgnore={onIgnore} />
          ))}
        </Table>
      )}
      {matches > shown.length && <p className="entry__aside">And {(matches - shown.length).toLocaleString("en")} more</p>}
    </section>
  );
}

function Match({ match: { device, ip, space, service }, onIgnore }: { match: RuleMatch; onIgnore(one: Ignored): void }) {
  const port = service?.port ?? 0;
  const place = ip && placeOf({ ip, port, space });
  return (
    <tr>
      <th scope="row">
        <Link to={`/device/${encodeURIComponent(device.id)}`} target="_blank" rel="noopener">
          <Untrusted text={device.name || ip || device.id} />
        </Link>
      </th>
      <td>
        {place}
        {service?.protocol && (
          <span className="entry__aside">
            {" "}
            <Untrusted text={service.protocol} />
          </span>
        )}
      </td>
      <td className="preview__ignore">
        {ip && (
          <button className="button button--quiet" type="button" onClick={() => onIgnore({ ip, port, space, note: "" })}>
            Ignore <span className="visually-hidden">{place}</span>
          </button>
        )}
      </td>
    </tr>
  );
}

/** Says that a search can't see everything, which takes thousands of services on one device. */
export function Incomplete({ devices }: { devices: number }) {
  if (devices === 0) return null;
  return (
    <p className="entry__alarm">
      It may miss something: {counted(devices, "device")} {devices === 1 ? "has" : "have"} more services than a search can see.
    </p>
  );
}

const mostIgnored = 1000;

/** What the rule leaves alone, and why. */
function IgnoreList({ ignored, onChange }: { ignored: Ignored[]; onChange(ignored: Ignored[]): void }) {
  const [draft, setDraft] = useState("");
  const [mistake, setMistake] = useState("");
  function add() {
    const place = readPlace(draft);
    const problem = !place
      ? "That isn't an address, or one with a port, such as 192.0.2.10:22."
      : isIgnored(ignored, place)
        ? `${placeOf(place)} is ignored already.`
        : ignored.length >= mostIgnored
          ? `A rule can ignore up to ${mostIgnored.toLocaleString("en")} places.`
          : "";
    setMistake(problem);
    if (problem) return;
    onChange([...ignored, { ...place!, note: "" }]);
    setDraft("");
  }
  return (
    <fieldset className="ignored">
      <legend>Ignored</legend>
      {ignored.length > 0 && (
        <ul>
          {ignored.map((one) => {
            const place = placeOf(one);
            return (
              <li key={place}>
                <span className="ignored__place">
                  {place}
                  {one.port === 0 && <span className="entry__aside"> on every port</span>}
                </span>
                <input
                  className="input"
                  aria-label={`Why ${place} is ignored`}
                  placeholder="Why"
                  maxLength={200}
                  value={one.note}
                  onChange={(event) => onChange(ignored.map((i) => (i === one ? { ...one, note: event.target.value } : i)))}
                />
                <button className="button button--quiet" type="button" onClick={() => onChange(ignored.filter((i) => i !== one))}>
                  Remove <span className="visually-hidden">{place}</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
      <div className="field__with">
        <input
          className="input input--code"
          aria-label="Address to ignore, with or without a port"
          placeholder="192.0.2.10:22"
          spellCheck={false}
          autoCapitalize="off"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key !== "Enter") return;
            event.preventDefault(); // it would save the rule
            add();
          }}
        />
        <button className="button button--quiet" type="button" disabled={!draft.trim()} onClick={add}>
          Ignore it
        </button>
      </div>
      <p className="entry__aside">An address that's typed in is ignored in every address space, and one from the list above only in its own.</p>
      {mistake && (
        <p className="entry__alarm" role="alert">
          {mistake}
        </p>
      )}
    </fieldset>
  );
}
