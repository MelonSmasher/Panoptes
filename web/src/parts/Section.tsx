import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useTitle } from "../shell/useTitle";
import { Untrusted } from "../text/Untrusted";
import { useKeptItems } from "./Kept";
import { Menu } from "./Menu";
import { usePanels, type Action } from "./Panels";
import "./form.css";
import "./section.css";

/** Says what has just been done, and can lead to what usually comes next. */
type Say = (message: string, next?: { name: string; to: string }) => void;

const Done = createContext<Say>(() => {});

/** Gives a function that says, at the top of the section, what has just been done. */
export function useDone() {
  return useContext(Done);
}

/** Headings go one level deeper in a part of a section. */
const Inside = createContext(false);

interface SectionProps {
  title: string;
  /** What goes before the title, such as an eye that shows how things are. */
  mark?: ReactNode;
  /** What this is for, in a sentence or two. */
  intro?: ReactNode;
  /** Adds something to the list: here, or on a page of its own. */
  add?: Action | { name: string; to: string };
  /** Opens the panel for adding something from the start. */
  adding?: boolean;
  children: ReactNode;
}

/** A page of the settings, with its heading. */
export function Section({ title, mark, intro, add, adding = false, children }: SectionProps) {
  const [done, setDone] = useState<Parameters<Say>>([""]);
  const status = useRef<HTMLParagraphElement>(null);
  const { buttons, panel } = usePanels(add && !("to" in add) ? [add] : [], "", adding && add ? add.name : null);
  useTitle(title);
  const say = useCallback<Say>((...message) => {
    setDone(message);
    // The button that had the focus may be gone, along with what it was about.
    setTimeout(() => {
      if (document.activeElement === document.body) status.current?.focus();
    });
  }, []);
  const [message, next] = done;
  return (
    <Done value={say}>
      <section className="section">
        <Menu />
        <header className="section__head bleed">
          <h1>
            {mark}
            <Untrusted text={title} />
          </h1>
          {add && (
            <div className="section__add">
              {"to" in add ? (
                <Link className="button button--quiet" to={add.to}>
                  {add.name}
                </Link>
              ) : (
                buttons
              )}
            </div>
          )}
          {intro && <div className="section__intro">{intro}</div>}
        </header>
        <div className="section__body">
          {panel}
          <p ref={status} className="section__done" role="status" tabIndex={-1}>
            <Untrusted text={message} />
            {next && (
              <>
                {" "}
                <Link to={next.to}>{next.name}</Link>
              </>
            )}
          </p>
          {children}
        </div>
      </section>
    </Done>
  );
}

/** A second list or table on the same page. */
export function Part({ title, intro, add, adding = false, children }: Pick<SectionProps, "title" | "intro" | "add" | "adding" | "children">) {
  const id = useId();
  const { buttons, panel } = usePanels(add && !("to" in add) ? [add] : [], "", adding && add ? add.name : null);
  return (
    <section className="section section--part" aria-labelledby={id}>
      <header className="section__head">
        <h2 id={id}>{title}</h2>
        {add && (
          <div className="section__add">
            {"to" in add ? (
              <Link className="button button--quiet" to={add.to}>
                {add.name}
              </Link>
            ) : (
              buttons
            )}
          </div>
        )}
        {intro && <div className="section__intro">{intro}</div>}
      </header>
      {panel}
      <Inside value>{children}</Inside>
    </section>
  );
}

interface EntryProps {
  /** What it's called, as plain text. */
  name: string;
  /** How the name appears. By default, as text that may be hostile. */
  title?: ReactNode;
  mark?: ReactNode;
  /** A box to tick, before the name. It isn't a part of the heading, or its label would be read with the name. */
  tick?: ReactNode;
  /** A picture of it, above what there is to say. */
  picture?: ReactNode;
  children: ReactNode;
  actions?: Action[];
  /** The name of the action whose panel is open from the start. */
  startWith?: string;
  /** Set for something that's no longer in use. */
  past?: boolean;
  /** Set for the one that a link is about, to go there. */
  here?: boolean;
}

/** A list of things. One that has a form open stays until that's closed, even if somebody has deleted it. */
export function Entries({ empty = null, children }: { /** What to show if there's nothing in it. */ empty?: ReactNode; children: ReactNode }) {
  const items = useKeptItems(children);
  return items.length > 0 ? <ul className="entries">{items}</ul> : empty;
}

/** One thing in a list, with what can be done to it. */
export function Entry({ name, title, mark, tick, picture, children, actions = [], startWith, past = false, here = false }: EntryProps) {
  const self = useRef<HTMLLIElement>(null);
  useEffect(() => {
    if (here) self.current?.focus(); // which brings it into view
  }, [here]);
  const { buttons, panel } = usePanels(actions, name, startWith);
  const Heading = useContext(Inside) ? "h3" : "h2";
  const heading = (
    <Heading className="entry__name">
      {mark}
      <span>{title ?? <Untrusted text={name} name />}</span>
    </Heading>
  );
  return (
    <li ref={self} tabIndex={here ? -1 : undefined} className={past ? "entry entry--past" : "entry"}>
      {tick ? (
        <div className="entry__ticked">
          {tick}
          {heading}
        </div>
      ) : (
        heading
      )}
      <div className="entry__facts">
        {picture}
        {children}
      </div>
      {actions.length > 0 && <div className="entry__actions">{buttons}</div>}
      {panel}
    </li>
  );
}
