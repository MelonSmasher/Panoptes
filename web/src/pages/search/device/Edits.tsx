import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type FormEvent } from "react";
import { describeError } from "../../../api/errors";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { deviceQuery, filtersQuery, systemsQuery } from "../data/queries";
import type { Device, DeviceChanges } from "../data/types";
import { kindName } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { proxies } from "../parts/reverseProxy";
import { hypervisors } from "../parts/virtual";

/** What people say about the device. Whoever may change it can do so in place. */
export function Edits({ device }: { device: Device }) {
  return mayEdit(useSession().session) ? <Editable key={device.id} device={device} /> : <Noted device={device} />;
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
  return {
    mutationFn: (changes: DeviceChanges) => api.update(device.id, changes),
    onSuccess: (updated: Device) => {
      queries.setQueryData(deviceQuery(api, device.id).queryKey, updated);
      for (const key of ["search", "count", "timeline", "document"]) void queries.invalidateQueries({ queryKey: [key] });
    },
  };
}

function Editable({ device }: { device: Device }) {
  const change = useMutation(useSaving(device));
  const save = (changes: DeviceChanges) => change.mutateAsync(changes);
  // It stays as it was once somebody has chosen a type, or the fields would close under their hands.
  const [unknown] = useState(device.kind.type === "");
  const { name, tags, notes, known, type, maker, model, system, virtual, reverseProxy } = device.edits;
  return (
    <section className="edits" id="notes" aria-labelledby="edits-title">
      <h2 id="edits-title">Notes on it</h2>
      <label className="edits__known">
        <input
          type="checkbox"
          checked={known}
          disabled={change.isPending}
          onChange={(event) => change.mutate({ known: event.target.checked })}
        />
        It belongs here
      </label>
      <EditableText label="Name" value={name} empty="Uses the name it reports" onSave={(next) => save({ name: next })} />
      <Tags tags={tags} busy={change.isPending} onSave={(next) => save({ tags: next })} />
      <EditableText label="Notes" value={notes} empty="None yet" long onSave={(next) => save({ notes: next })} />
      {/* It's all above already, and seldom wrong. If nobody knows what it is, somebody here may. */}
      <details className="edits__correct" open={unknown}>
        <summary>Correct what it is</summary>
        <div>
          <EditableText label="Made by" value={maker} empty={rules} most={64} onSave={(next) => save({ maker: next })} />
          <EditableText label="Model" value={model} empty={rules} most={64} onSave={(next) => save({ model: next })} />
          <KindChoice type={type} busy={change.isPending} onChange={(next) => change.mutate({ type: next })} />
          <SystemChoice system={system} busy={change.isPending} onChange={(next) => change.mutate({ system: next })} />
          <VirtualChoice virtual={virtual} busy={change.isPending} onChange={(next) => change.mutate({ virtual: next })} />
          <ProxyChoice proxy={reverseProxy} busy={change.isPending} onChange={(next) => change.mutate({ reverseProxy: next })} />
        </div>
      </details>
      {change.error && (
        <p role="alert" className="edits__error">
          That wasn't saved. {describeError(change.error).title}. {visible(describeError(change.error).detail)}
        </p>
      )}
    </section>
  );
}

const rules = "What Panoptes finds";

interface EditableProps {
  label: string;
  value: string;
  /** What to show when there's no value. */
  empty: string;
  long?: boolean;
  /** How many characters it can have. */
  most?: number;
  onSave(value: string): Promise<unknown>;
}

function EditableText({ label, value, empty, long = false, most, onSave }: EditableProps) {
  const id = useId();
  const [mode, setMode] = useState<"initial" | "editing" | "closed">("initial");
  const [busy, setBusy] = useState(false);

  if (mode !== "editing") {
    return (
      <div className="edits__field">
        <h3>{label}</h3>
        <p className={value ? undefined : "edits__empty"}>
          {value ? <Untrusted text={value} multiline={long} /> : empty}
        </p>
        <button className="button button--quiet" type="button" autoFocus={mode === "closed"} onClick={() => setMode("editing")}>
          Edit <span className="visually-hidden">{label.toLowerCase()}</span>
        </button>
      </div>
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = String(new FormData(event.currentTarget).get("value")).trim();
    setBusy(true);
    try {
      await onSave(next);
      setMode("closed");
    } catch {
      // The section says what went wrong. The form stays, so that nothing typed is lost.
    } finally {
      setBusy(false);
    }
  }

  const field = { id, name: "value", className: "input", defaultValue: value, autoFocus: true };
  return (
    <form
      className="edits__form"
      onSubmit={submit}
      onKeyDown={(event) => event.key === "Escape" && setMode("closed")}
    >
      <label htmlFor={id}>{label}</label>
      {long ? <textarea {...field} rows={5} maxLength={10_000} /> : <input {...field} maxLength={most ?? 200} />}
      <div className="form__buttons">
        <button className="button" type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save"}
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

function Tags({ tags, busy, onSave }: { tags: string[]; busy: boolean; onSave(tags: string[]): Promise<unknown> }) {
  const [draft, setDraft] = useState("");

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const tag = draft.trim();
    if (!tag) return;
    try {
      if (!tags.some((t) => t.toLowerCase() === tag.toLowerCase())) await onSave([...tags, tag]);
      setDraft("");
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
                onClick={() => void onSave(tags.filter((t) => t !== tag)).catch(() => {})}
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
    </div>
  );
}
