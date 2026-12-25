import { useContext, useEffect, useId, useRef, useState, type FormEvent, type RefObject } from "react";
import { useSession } from "../../../auth/SessionGate";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { mostAtOnce } from "../data/many";
import { pageSize } from "../data/queries";
import type { Hit } from "../data/types";
import { nameOf } from "../parts/names";
import { Chosen, type Choosing } from "./useChoosing";
import "./choosing.css";

/** The box on a result while somebody is choosing some. */
export function Box({ hit }: { hit: Hit }) {
  const chosen = useContext(Chosen);
  if (!chosen) return null;
  return (
    <label className="box">
      <input type="checkbox" checked={chosen.has(hit.id)} disabled={chosen.full && !chosen.has(hit.id)} onChange={() => chosen.toggle(hit.id)} />
      <span className="visually-hidden">Choose {visible(nameOf(hit))}</span>
    </label>
  );
}

interface BarProps {
  choosing: Choosing;
  hits: Hit[];
  /** How many devices the search finds. */
  devices: number;
  /** Tags that there are, to choose from. */
  tags: string[];
  /** Where the focus goes back to. */
  start: RefObject<HTMLButtonElement | null>;
}

/** What to do with what's chosen, at the bottom of the window. Afterwards it says what was done. */
export function ChoosingBar({ choosing, hits, devices, tags, start }: BarProps) {
  const { on, done, error, count, busy, ids } = choosing;
  const [tagging, setTagging] = useState<"add" | "remove">();
  const tagButton = useRef<HTMLButtonElement | null>(null);
  const bar = useRef<HTMLDivElement>(null);
  const shown = on || done !== undefined;
  if (tagging && !on) setTagging(undefined); // that's done

  function close() {
    setTagging(undefined);
    if (on) choosing.stop();
    else choosing.close();
    start.current?.focus();
  }

  // Escape leaves the field first, and then choosing. In the search field it's for the suggestions.
  useEffect(() => {
    if (!shown) return;
    const press = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented || (event.target instanceof Element && event.target.closest(".querybar, dialog"))) return;
      if (tagging) setTagging(undefined);
      else close();
    };
    document.addEventListener("keydown", press);
    return () => document.removeEventListener("keydown", press);
  });

  // Keep More open and return to the same tag action on Back or Escape.
  useEffect(() => {
    if (tagging) return;
    if (on) tagButton.current?.focus();
    tagButton.current = null;
  }, [on, tagging]);

  // The button that was pressed can be gone. Nobody should have to look for what came of it.
  useEffect(() => {
    if (!busy && shown && document.activeElement === document.body) bar.current?.focus();
  }, [busy, shown, on, tagging]);

  if (!shown) return null;
  const none = count === 0;
  // Nobody sees those, and they're changed as well.
  const outside = count - hits.filter((hit) => ids?.has(hit.id)).length;
  return (
    <div ref={bar} className="choosing" role="region" aria-label="What's chosen" tabIndex={-1}>
      {on ? (
        <>
          <p className="choosing__count loud" role="status">
            {count.toLocaleString("en")} chosen{outside > 0 && <span className="choosing__outside"><span className="visually-hidden">, </span>{outside.toLocaleString("en")} outside this page</span>}
          </p>
          <Further choosing={choosing} hits={hits} devices={devices} />
          <Actions choosing={choosing} disabled={busy || none} hidden={!!tagging} onTag={(what, button) => {
            tagButton.current = button;
            setTagging(what);
          }} />
          {tagging && (
            <TagForm
              key={tagging}
              adding={tagging === "add"}
              tags={tags}
              busy={busy || none}
              onCancel={() => setTagging(undefined)}
              onSubmit={(tag) => void choosing.change(tagging === "add" ? { addTag: tag } : { removeTag: tag })}
            />
          )}
        </>
      ) : (
        <div className="choosing__done" role="status">
          {done?.text.map((line, i) => (
            <p key={i} className={i === 0 ? "choosing__first" : undefined}>
              <Untrusted text={line} />
            </p>
          ))}
        </div>
      )}
      {error && (
        <p className="choosing__error" role="alert">
          <Untrusted text={error} />
        </p>
      )}
      <div className="choosing__end">
        {!on && done?.batch && (
          <button className="word" type="button" disabled={busy} onClick={() => void choosing.undo(done.batch!)}>
            Undo
          </button>
        )}
        {!on && done?.batch && <span className="choosing__while">for a minute</span>}
        <button className="word" type="button" onClick={close}>
          {on ? "Cancel" : "Close"}
        </button>
      </div>
    </div>
  );
}

/** One step further each time: first what's on this page, and then what the search finds besides. */
function Further({ choosing: { busy, ids, count, whole, page, all }, hits, devices }: { choosing: Choosing; hits: Hit[]; devices: number }) {
  const missing = hits.filter((hit) => !ids?.has(hit.id)).length;
  const limit = `Up to ${mostAtOnce.toLocaleString("en")} can be changed at once`;
  if (missing > 0) {
    if (count + missing > mostAtOnce) return <span className="choosing__further">{limit}</span>;
    return (
      <button className="word choosing__further" type="button" disabled={busy} onClick={() => page(hits)}>
        All {hits.length.toLocaleString("en")} on this page
      </button>
    );
  }
  if (whole || devices <= hits.length) return null;
  if (devices > mostAtOnce) return <span className="choosing__further">The search finds {devices.toLocaleString("en")}. {limit}.</span>;
  return (
    <button className="word choosing__further" type="button" disabled={busy} onClick={() => void all()}>
      All {devices.toLocaleString("en")} that the search finds
    </button>
  );
}

function Actions({ choosing, disabled, hidden, onTag }: { choosing: Choosing; disabled: boolean; hidden: boolean; onTag(what: "add" | "remove", button: HTMLButtonElement): void }) {
  // On a phone, there's only room for the first two.
  const [more, setMore] = useState(false);
  const admin = useSession().session.role === "admin";
  // If there are more than anybody sees at once, the buttons say so.
  const many = choosing.count > pageSize ? choosing.count.toLocaleString("en") : "";
  return (
    <div hidden={hidden} className={more ? "choosing__do choosing__do--open" : "choosing__do"} role="group" aria-label="What to do with them">
      <button className="word" type="button" disabled={disabled} onClick={(event) => onTag("add", event.currentTarget)}>
        Add a tag{many && ` to ${many}`}
      </button>
      <button className="word choosing__later" type="button" disabled={disabled} onClick={(event) => onTag("remove", event.currentTarget)}>
        Take a tag off{many && ` ${many}`}
      </button>
      <button className="word" type="button" disabled={disabled} onClick={() => void choosing.change({ known: true })}>
        {many ? `${many} belong here` : "Belongs here"}
      </button>
      <button className="word choosing__later" type="button" disabled={disabled} onClick={() => void choosing.change({ known: false })}>
        {many ? `${many} don't belong here` : "Doesn't belong here"}
      </button>
      {admin && (
        <>
          <button className="word choosing__later" type="button" disabled={disabled} onClick={() => void choosing.change({ whose: "company" })}>
            {many ? `${many} are the company's` : "The company's"}
          </button>
          <button className="word choosing__later" type="button" disabled={disabled} onClick={() => void choosing.change({ whose: "personal" })}>
            {many ? `${many} are personal` : "Personal"}
          </button>
          <button className="word choosing__later" type="button" disabled={disabled} onClick={() => void choosing.change({ whose: "unknown" })}>
            {many ? `Leave whose ${many} are to the sign-ins` : "Leave whose it is to the sign-ins"}
          </button>
        </>
      )}
      <button className="word choosing__later" type="button" disabled={disabled} onClick={choosing.clear}>
        Clear
      </button>
      <button className="word choosing__more" type="button" aria-expanded={more} onClick={() => setMore(!more)}>
        {more ? "Less" : "More"}
      </button>
    </div>
  );
}

function TagForm({ adding, tags, busy, onSubmit, onCancel }: { adding: boolean; tags: string[]; busy: boolean; onSubmit(tag: string): void; onCancel(): void }) {
  const id = useId();
  const [tag, setTag] = useState("");
  function submit(event: FormEvent) {
    event.preventDefault();
    if (tag.trim()) onSubmit(tag.trim());
  }
  return (
    <form className="choosing__tag" onSubmit={submit}>
      <label htmlFor={id}>{adding ? "Tag to add" : "Tag to take off"}</label>
      <input id={id} className="input" list={`${id}-tags`} maxLength={100} autoComplete="off" autoFocus value={tag} onChange={(event) => setTag(event.target.value)} />
      <datalist id={`${id}-tags`}>
        {tags.map((one) => (
          <option key={one} value={one} label={visible(one)} />
        ))}
      </datalist>
      <button className="word" type="submit" disabled={busy || !tag.trim()}>
        {adding ? "Add it" : "Take it off"}
      </button>
      <button className="word" type="button" onClick={onCancel}>
        Back
      </button>
    </form>
  );
}
