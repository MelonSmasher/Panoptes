import { useQueries } from "@tanstack/react-query";
import { peopleQuery, useWhose } from "../../../api/whose";
import { useSession } from "../../../auth/SessionGate";
import { PersonLink } from "../../../parts/PersonLink";
import type { Hit, ParsedQuery } from "../data/types";
import { tokenize, unquote } from "../query/tokens";

/** How many people are named. */
const most = 5;

/** The names that a query may be about: what it asks for with person:, or words that are all there is. */
export function namesIn(query: string, parsed: ParsedQuery): string[] {
  const terms = parsed.alternatives.flatMap((way) => way.device).filter((t) => t.filter === "person" && !t.text.startsWith("-"));
  const asked = terms.flatMap(({ text }) => tokenize(text).filter((t) => t.kind === "value").map((t) => unquote(text.slice(t.start, t.end))));
  if (asked.length > 0) return [...new Set(asked)];
  const text = unquote(query.trim());
  return /^[\p{L}\p{M}\p{Nd}_.@\\'’ -]{2,}$/u.test(text) && /\p{L}/u.test(text) ? [text] : [];
}

/** Leads to the pages of those who have a name that somebody searched for. */
export function People({ query, parsed }: { query: string; parsed: ParsedQuery }) {
  const api = useWhose();
  const asked = namesIn(query, parsed);
  // Each is a question to the server, and there can be hundreds.
  const names = asked.slice(0, most);
  const enabled = useSession().session.role === "admin";
  const found = useQueries({ queries: names.map((name) => ({ ...peopleQuery(api, name), enabled })) });
  // Each name that was asked for gets its turn before any of them has a second one.
  const lists = found.map(({ data = [] }) => data);
  const turns = Array.from({ length: Math.max(0, ...lists.map((l) => l.length)) }, (_, i) => lists.flatMap((l) => l[i] ?? [])).flat();
  const all = turns.filter((one, i) => turns.findIndex((o) => o.name === one.name) === i);
  if (all.length === 0) return null;
  return (
    <p className="results__people">
      {all.length === 1 ? "Person: " : "People: "}
      {all.slice(0, most).map((one, i) => (
        <span key={one.name}>
          {i > 0 && ", "}
          <PersonLink {...one} />
        </span>
      ))}
      {(all.length > most || asked.length > most) && ` and ${asked.length > most || lists.some((l) => l.length >= 20) ? "more" : `${all.length - most} more`}`}
    </p>
  );
}

const names = { company: "The company's", personal: "Personal", unknown: "" };

/** Whether there's anything to say about that. That nobody knows, or that it's too early to say, isn't. */
export const knowsWhose = ({ person, ownership, use }: Pick<Hit, "person" | "ownership" | "use">): boolean =>
  Boolean(person || (ownership && names[ownership]) || use === "shared" || use === "adapter");

/** Whose a result is and who has it, as far as that's known. */
export function WhoseIs({ hit: { person, personFullName, ownership, use } }: { hit: Pick<Hit, "person" | "personFullName" | "ownership" | "use"> }) {
  const is = ownership ? names[ownership] : "";
  const who = person ? <PersonLink name={person} fullName={personFullName} /> : use === "shared" ? "shared" : use === "adapter" ? "an adapter that several computers use" : null;
  if (!is && !who) return null;
  return (
    <>
      {is}
      {is && who && ", "}
      {who}
    </>
  );
}

/** Whether a query asks for that, so that even one line has to say it. */
export const asksWhose = (parsed: ParsedQuery): boolean => parsed.alternatives.some((way) => way.device.some((t) => ["person", "person.id", "department", "ownership", "use"].includes(t.filter)));
