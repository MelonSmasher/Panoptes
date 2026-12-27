import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";
import { useParams } from "react-router";
import { describeError, isChanged, isGone } from "../../../api/errors";
import { refreshed } from "../../../api/refreshed";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { Gone, useKept } from "../../../parts/Kept";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { deviceQuery, filtersQuery, systemsQuery } from "../data/queries";
import type { Device, DeviceChanges, DeviceEdits } from "../data/types";
import { kindName } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { proxies } from "../parts/reverseProxy";
import { hypervisors } from "../parts/virtual";

/** What people say about the device. Whoever may change it can do so in place. */
export function Edits({ device }: { device: Device }) {
  const { id } = useParams();
  // Key by the address bar ID so a background merge doesn't remount an open form.
  return mayEdit(useSession().session) ? <Editable key={id ?? device.id} device={device} /> : <Noted device={device} />;
}

/** Whether anybody has said anything about it. */
const isNoted = ({ edits: { name, tags, notes, known } }: Device) => name !== "" || tags.length > 0 || notes !== "" || known;

/** The way to what people say about it, where that's below everything that the device says. */
export function ToNotes({ device }: { device: Device }) {
  const editor = mayEdit(useSession().session);
  if (!editor && !isNoted(device)) return null;
  return (
    <p className="overview__tonotes">
      <a className="word" href="#notes">
        Notes and tags
      </a>
    </p>
  );
}

/** What somebody has said about it, without a word about what nobody has. */
function Noted({ device }: { device: Device }) {
  const { name, tags, notes, known } = device.edits;
  if (!isNoted(device)) return null;
  return (
    <section className="edits" id="notes" aria-labelledby="edits-title">
      <h2 id="edits-title">Notes on it</h2>
      {known && <p>It belongs here.</p>}
      {name && (
        <div className="edits__field">
          <h3>Name</h3>
          <p>
            <Untrusted text={name} />
          </p>
        </div>
      )}
      {tags.length > 0 && (
        <div className="edits__tags">
          <h3>Tags</h3>
          <ul>
            {tags.map((tag) => (
              <li className="tag" key={tag}>
                <Pivot filter="tag" value={tag} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {notes && (
        <div className="edits__field">
          <h3>Notes</h3>
          <p>
            <Untrusted text={notes} multiline />
          </p>
        </div>
      )}
    </section>
  );
}

/** Saves what somebody says about it, wherever on its page that is. */
export function useSaving(device: Device) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const { id } = useParams();
  return {
    mutationFn: (changes: DeviceChanges) => api.update(device.id, changes),
    onSuccess: (updated: Device) => {
      queries.setQueryData(deviceQuery(api, device.id).queryKey, updated);
      if (id && id !== device.id) queries.setQueryData(deviceQuery(api, id).queryKey, updated);
      for (const key of ["search", "count", "timeline", "document"]) void queries.invalidateQueries({ queryKey: [key] });
    },
    // Refresh so pressing Cancel and Edit opens the other person's version.
    onError: (err: Error) => (isChanged(err) ? refreshed(queries.invalidateQueries({ queryKey: ["device"] })) : undefined),
  };
}

function Editable({ device }: { device: Device }) {
  const change = useMutation(useSaving(device));
  const api = useSearchApi();
  const queries = useQueryClient();
  const { name, tags, notes, known, type, maker, model, system, virtual, reverseProxy, revision } = device.edits;
  /** For what's chosen with one click. Whoever does that has seen what's on the page right now. */
  const choose = (changes: DeviceChanges) =>
    change.mutate({ ...changes, revision }, { onError: (err) => isChanged(err) && void queries.invalidateQueries({ queryKey: deviceQuery(api, device.id).queryKey }) });
  /** An older server knows nothing about adding and removing, and would only say that it's done. */
  const changeTags = (one: TagChange, { addTags = [], removeTags = [] } = one) =>
    change.mutateAsync(revision ? one : { tags: [...tags.filter((t) => !removeTags.includes(t)), ...addTags] });
  /** For what takes a while to write. seen is what was there at the start. */
  const write = (field: TextEdit): Writes => ({
    revision,
    save: (value, seen) => change.mutateAsync({ [field]: value, revision: seen }),
    now: async () => {
      const { edits } = await api.device(device.id);
      return { value: edits[field], revision: edits.revision };
    },
  });
  const theirs = change.error && isChanged(change.error) ? Object.keys(change.variables ?? {}).some((f) => texts.includes(f as TextEdit)) ? "written" : "chosen" : undefined;
  // It stays as it was once somebody has chosen a type, or the fields would close under their hands.
  const [unknown] = useState(device.kind.type === "");
  return (
    <section className="edits" id="notes" aria-labelledby="edits-title">
      <h2 id="edits-title">Notes on it</h2>
      <label className="edits__known">
        <input
          type="checkbox"
          checked={known}
          disabled={change.isPending}
          onChange={(event) => choose({ known: event.target.checked })}
        />
        It belongs here
      </label>
      <EditableText label="Name" value={name} empty="Uses the name it reports" writes={write("name")} />
      <Tags tags={tags} busy={change.isPending} onChange={changeTags} />
      <EditableText label="Notes" value={notes} empty="None yet" long writes={write("notes")} />
      {/* It's all above already, and seldom wrong. If nobody knows what it is, somebody here may. */}
      <details className="edits__correct" open={unknown}>
        <summary>Correct what it is</summary>
        <div>
          <EditableText label="Made by" value={maker} empty={rules} most={64} writes={write("maker")} />
          <EditableText label="Model" value={model} empty={rules} most={64} writes={write("model")} />
          <KindChoice type={type} busy={change.isPending} onChange={(next) => choose({ type: next })} />
          <SystemChoice system={system} busy={change.isPending} onChange={(next) => choose({ system: next })} />
          <VirtualChoice virtual={virtual} busy={change.isPending} onChange={(next) => choose({ virtual: next })} />
          <ProxyChoice proxy={reverseProxy} busy={change.isPending} onChange={(next) => choose({ reverseProxy: next })} />
        </div>
      </details>
      {theirs === "chosen" && (
        <p role="alert" className="edits__error">
          This has changed since you opened it. It shows what's there now. Choose again if yours is right.
        </p>
      )}
      {change.error && !theirs && (
        <p role="alert" className="edits__error">
          That wasn't saved. {describeError(change.error).title}. {visible(describeError(change.error).detail)}
        </p>
      )}
    </section>
  );
}

const rules = "What Panoptes finds";

const texts = ["name", "notes", "maker", "model"] as const;
type TextEdit = (typeof texts)[number];

/** How a text is saved. */
interface Writes {
  /** What the device's edits are right now. */
  revision: DeviceEdits["revision"];
  save(value: string, seen: DeviceEdits["revision"]): Promise<unknown>;
  /** Fetches what's there now. */
  now(): Promise<{ value: string; revision: DeviceEdits["revision"] }>;
}

interface EditableProps {
  label: string;
  value: string;
  /** What to show when there's no value. */
  empty: string;
  long?: boolean;
  /** How many characters it can have. */
  most?: number;
  writes: Writes;
}

function EditableText({ label, value, empty, long = false, most, writes }: EditableProps) {
  // What was there when somebody began to write, and what they've been shown since.
  const [first, setFirst] = useState(value);
  const [seen, setSeen] = useState<{ revision: DeviceEdits["revision"]; theirs?: string }>();
  const id = useId();
  const [mode, setMode] = useState<"initial" | "editing" | "closed">("initial");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const gone = useKept(mode === "editing");

  if (mode !== "editing") {
    return (
      <div className="edits__field">
        <h3>{label}</h3>
        <p className={value ? undefined : "edits__empty"}>
          {value ? <Untrusted text={value} multiline={long} /> : empty}
        </p>
        <button className="button button--quiet" type="button" autoFocus={mode === "closed"} onClick={() => {
            setFirst(value);
            setSeen({ revision: writes.revision });
            setFailed("");
            setMode("editing");
          }}>
          Edit <span className="visually-hidden">{label.toLowerCase()}</span>
        </button>
      </div>
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = String(new FormData(event.currentTarget).get("value")).trim();
    setBusy(true);
    setFailed("");
    try {
      await writes.save(next, seen?.revision);
      setMode("closed");
    } catch (err) {
      // The section says what went wrong, but for this. The form stays, so that nothing typed is lost.
      if (isChanged(err)) await writes.now().then((now) => setSeen({ revision: now.revision, theirs: now.value }), (why) =>
        setFailed(isGone(why) ? "That wasn't saved, because the device is gone." : "That wasn't saved, because it has changed since you opened it. What it says now couldn't be fetched. Try again in a moment."),
      );
    } finally {
      setBusy(false);
    }
  }

  const field = { id, name: "value", className: "input", defaultValue: first, autoFocus: true };
  return (
    <form
      className="edits__form"
      onSubmit={submit}
      onKeyDown={(event) => event.key === "Escape" && setMode("closed")}
    >
      <label htmlFor={id}>{label}</label>
      {long ? <textarea {...field} rows={5} maxLength={10_000} /> : <input {...field} maxLength={most ?? 200} />}
      {seen?.theirs !== undefined && (
        <div className="form__changed" role="alert">
          <p>This has changed since you opened it.</p>
          <dl>
            <div>
              <dt>{label}</dt>
              <dd>{seen.theirs ? <Untrusted text={seen.theirs} multiline={long} /> : empty}</dd>
            </div>
          </dl>
        </div>
      )}
      {gone && !busy && seen?.theirs === undefined && <Gone />}
      {failed && (
        <p role="alert" className="edits__error">
          {failed}
        </p>
      )}
      <div className="form__buttons">
        <button className="button" type="submit" disabled={busy}>
          {busy ? "Saving…" : seen?.theirs !== undefined ? "Save mine anyway" : "Save"}
        </button>
        <button className="button button--quiet" type="button" onClick={() => setMode("closed")}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Lets a user say what kind of device it is, which counts over what the rules say. */
function KindChoice({ type, busy, onChange }: { type: string; busy: boolean; onChange(type: string): void }) {
  const id = useId();
  const { data: filters } = useQuery(filtersQuery(useSearchApi()));
  const known = filters?.find((f) => f.name === "device.type")?.values ?? [];
  if (known.length === 0) return null; // the server doesn't have it yet
  return (
    <div className="edits__form">
      <label htmlFor={id}>Type</label>
      <select id={id} className="input" value={type} disabled={busy} onChange={(event) => onChange(event.target.value)}>
        <option value="">{rules}</option>
        {known.map((t) => (
          <option key={t} value={t}>
            {visible(kindName(t))}
          </option>
        ))}
      </select>
    </div>
  );
}

function SystemChoice({ system, busy, onChange }: { system: string; busy: boolean; onChange(system: string): void }) {
  const id = useId();
  const { data: systems = [] } = useQuery(systemsQuery(useSearchApi()));
  if (systems.length === 0) return null; // as above
  return (
    <div className="edits__form">
      <label htmlFor={id}>System</label>
      <select id={id} className="input" value={system} disabled={busy} onChange={(event) => onChange(event.target.value)}>
        <option value="">{rules}</option>
        {systems.map(({ key, name }) => (
          <option key={key} value={key}>
            {visible(name)}
          </option>
        ))}
      </select>
    </div>
  );
}

function VirtualChoice({ virtual, busy, onChange }: { virtual: string; busy: boolean; onChange(virtual: string): void }) {
  const id = useId();
  const { data: filters } = useQuery(filtersQuery(useSearchApi()));
  const known = (filters?.find((f) => f.name === "virtual")?.values ?? []).filter((v) => v !== "yes" && v !== "no");
  if (known.length === 0) return null; // as above
  return (
    <div className="edits__form">
      <label htmlFor={id}>Virtual machine</label>
      <select id={id} className="input" value={virtual} disabled={busy} onChange={(event) => onChange(event.target.value)}>
        <option value="">{rules}</option>
        <option value="no">No</option>
        {known.map((v) => (
          <option key={v} value={v}>
            On {visible(hypervisors[v] ?? v)}
          </option>
        ))}
        <option value="other">Yes, but not known on what</option>
      </select>
    </div>
  );
}

function ProxyChoice({ proxy, busy, onChange }: { proxy: string; busy: boolean; onChange(proxy: string): void }) {
  const id = useId();
  const { data: filters } = useQuery(filtersQuery(useSearchApi()));
  const known = (filters?.find((f) => f.name === "reverse_proxy")?.values ?? []).filter((v) => v !== "yes" && v !== "no");
  if (known.length === 0) return null; // as above
  return (
    <div className="edits__form">
      <label htmlFor={id}>Reverse proxy</label>
      <select id={id} className="input" value={proxy} disabled={busy} onChange={(event) => onChange(event.target.value)}>
        <option value="">{rules}</option>
        <option value="no">No</option>
        {known.map((v) => (
          <option key={v} value={v}>
            With {visible(proxies[v] ?? v)}
          </option>
        ))}
        <option value="other">Yes, with something else</option>
      </select>
    </div>
  );
}

interface TagChange {
  addTags?: string[];
  removeTags?: string[];
}

function Tags({ tags, busy, onChange }: { tags: string[]; busy: boolean; onChange(change: TagChange): Promise<Device> }) {
  const [draft, setDraft] = useState("");
  const [failed, setFailed] = useState<"added" | "removed">();
  const gone = useKept(draft !== "");
  const has = (all: string[], tag: string) => all.some((t) => t.toLowerCase() === tag.toLowerCase());

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const tag = draft.trim();
    if (!tag) return;
    setFailed(undefined);
    try {
      // An older server doesn't know about adding, and answers as if it had been done.
      if (has(tags, tag) || has((await onChange({ addTags: [tag] })).edits.tags, tag)) setDraft("");
      else setFailed("added");
    } catch {
      // As above.
    }
  }

  async function remove(tag: string) {
    setFailed(undefined);
    try {
      // An older server ignores remove_tags and returns the tag still there.
      if (has((await onChange({ removeTags: [tag] })).edits.tags, tag)) setFailed("removed");
    } catch {
      // As above.
    }
  }

  return (
    <div className="edits__tags">
      <h3>Tags</h3>
      {tags.length > 0 && (
        <ul>
          {tags.map((tag) => (
            <li className="tag" key={tag}>
              <Pivot filter="tag" value={tag} />
              <button
                type="button"
                disabled={busy}
                aria-label={`Take the tag ${visible(tag)} off`}
                onClick={() => void remove(tag)}
              >
                ×
              </button>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={add}>
        <input
          className="input"
          aria-label="New tag"
          placeholder="Add a tag"
          maxLength={100}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
        />
        <button className="button button--quiet" type="submit" disabled={busy || !draft.trim()}>
          Add
        </button>
      </form>
      {gone && <Gone />}
      {failed && (
        <p role="alert" className="edits__error">
          The tag wasn't {failed}. Load the page again, and then try once more.
        </p>
      )}
    </div>
  );
}
