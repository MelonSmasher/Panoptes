import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useSignIns, type SignIn } from "../../../api/networkSignIns";
import { dayOf, useWhose, type ByHand, type Ownership, type Whose as Answer } from "../../../api/whose";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { usePanels } from "../../../parts/Panels";
import { PersonLink } from "../../../parts/PersonLink";
import { useSettled } from "../../../parts/useSettled";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At } from "../parts/Ago";
import "../../../parts/section.css"; // for the panel

/** After this many days, an answer says as of when it is. */
const old = 14;

/** What's known of whose a device is, and who has signed in on it. All of it is for administrators, as the sign-ins are. */
function useBoth(id: string) {
  const [api, signIns] = [useWhose(), useSignIns()];
  const admin = useSession().session.role === "admin";
  const whose = useQuery({ queryKey: ["network-signins", "whose", id], queryFn: ({ signal }) => api.device(id, signal), enabled: admin, refetchInterval: 60_000 });
  const people = useQuery({ queryKey: ["network-signins", "device", id], queryFn: ({ signal }) => signIns.device(id, signal), enabled: admin, refetchInterval: 60_000 });
  const { data } = whose;
  // Printers, cameras and the like have none of this, unless somebody has signed in or has said something.
  const nothing = data?.use === "" && data.ownership === "unknown" && !data.person && !data.computer && !data.namesake && !data.countsFrom && people.data?.entries.length === 0;
  return { admin, whose, people, nothing };
}

/** What the line at the top of the page says about it, or null. */
export function useWhoseInShort(id: string): ReactNode {
  const { whose: { data }, people, nothing } = useBoth(id);
  return !data || !people.data || nothing ? null : <Summary whose={data} />;
}

/** Why that's so, who has signed in on it, and saying it by hand. */
export function Whose({ id }: { id: string }) {
  const api = useWhose();
  const cache = useQueryClient();
  const heading = useId();
  const { admin, whose, people, nothing } = useBoth(id);
  const { data } = whose;
  const { buttons, panel } = usePanels(
    data
      ? [
          {
            name: data.ownershipByHand || data.personByHand ? "Change whose it is" : "Say whose it is",
            panel: (close) => (
              <Say
                now={data}
                close={close}
                save={async (said) => {
                  await api.set([id], said);
                  await cache.invalidateQueries({ queryKey: ["network-signins"] });
                  for (const key of ["device", "timeline"]) void cache.invalidateQueries({ queryKey: [key] });
                }}
              />
            ),
          },
        ]
      : [],
  );
  if (!admin) return null;
  if (whose.error || people.error) {
    return (
      <p className="whose">
        Couldn't read whose it is.{" "}
        <button className="link" type="button" onClick={() => void Promise.all([whose.refetch(), people.refetch()])}>
          Try again
        </button>
      </p>
    );
  }
  if (!data || !people.data) return null;
  const { entries: all, reportsMissing, gap } = people.data;
  const [last, ...others] = all.filter((e) => e.kind === "person");
  const hint = all.find((e) => e.kind === "hint" || e.kind === "uncertain");
  return (
    <section className="whose" aria-labelledby={heading}>
      <h2 id={heading} className={nothing ? "visually-hidden" : undefined}>
        Whose it is
      </h2>
      {!nothing && (
        <div className="whose__words">
          <Why whose={data} />
          {reportsMissing && <p>Newer sign-ins may be missing, because a sign-in server has stopped reporting.</p>}
          {last && (
            <p>
              Last signed in: <Account entry={last} leftOut={data.leftOut} />
            </p>
          )}
          {others.length > 0 && (
            <details>
              <summary>Who else signed in ({others.length})</summary>
              <ul>
                {others.map((e, i) => (
                  <li key={i}>
                    <Account entry={e} leftOut={data.leftOut} />
                  </li>
                ))}
              </ul>
            </details>
          )}
          {hint?.kind === "uncertain" && (
            <p>
              It may be the computer <Untrusted text={hint.account} />: something signed in under that name <Ago date={hint.last} />, and the sign-in server couldn't say whether that's a computer's account.
            </p>
          )}
          {hint?.kind === "hint" && (
            <p>
              Calls itself <Untrusted text={hint.account} />, but the server refused that <Ago date={hint.last} />.
            </p>
          )}
          {data.namesake && (
            <p>
              It has the name of the computer that signs in on{" "}
              <Link to={`/device/${data.namesake.id}`}>
                <Untrusted text={data.namesake.name || "another device"} />
              </Link>
              . They may be one: a laptop has an address for its cable and another for Wi-Fi.
            </p>
          )}
          {all.length > 0 && gap && (
            <p className="quiet">
              Sign-ins from <At date={gap.since} /> to <At date={gap.until} /> may be missing, because there's a gap in a server's log.
            </p>
          )}
        </div>
      )}
      <div className="whose__buttons">{buttons}</div>
      {panel}
    </section>
  );
}

/** Whose it is and who has it, in one short line. How sure that is comes further down the page. */
function Summary({ whose }: { whose: Answer }) {
  const { ownership, person, personByHand, use, computers, maybeSetUpAgain } = whose;
  const who = <PersonLink name={person} />;
  const several = `${computers} computers use`;
  if (person && ownership === "personal") return <>Personal, {who}'s.</>;
  let rest: ReactNode = "";
  if (person) rest = personByHand ? <>{who} has it</> : <>mainly used by {who}</>;
  else if (use === "adapter") rest = maybeSetUpAgain ? `set up again, or an adapter that ${several}` : `an adapter that ${several}`;
  else if (use === "shared") rest = "and several people use it";
  if (ownership === "company") return <>The company's{rest && ", "}{rest}.</>;
  if (ownership === "personal") return <>Personal{rest && ", "}{rest}.</>;
  if (person) return personByHand ? <>{who} has it.</> : <>Mainly used by {who}.</>;
  if (use === "shared") return "Several people use it.";
  if (use === "adapter") return maybeSetUpAgain ? `It was set up again, or it's an adapter that ${several}.` : `It's an adapter that ${several}.`;
  return whose.workingOut ? "Whose it is is being worked out." : "Nobody knows yet whose it is.";
}

/** On how many days somebody signed in, or why nobody is named. */
function HowSure({ whose }: { whose: Answer }): ReactNode {
  const { person, personByHand, use, personDays, days, computers, maybeSetUpAgain } = whose;
  const some = days === 1 ? "is 1 day" : `are ${days} days`;
  if (person && personByHand) return null;
  if (use === "adapter") {
    return maybeSetUpAgain
      ? "A second computer signed in on it within the last two weeks. If the first one doesn't come back, it was only set up again."
      : `${computers} computers sign in on it in turn, as on an adapter or a dock. So nobody can tell who had it when.`;
  }
  // It takes 5 days to become the main user. With fewer than that, it's from before a long break.
  if (person && use === "main" && days < 5) return <><Untrusted text={person} /> used it before a long break. Since then, there {some} with a sign-in.</>;
  if (person && use === "early") return <><Untrusted text={person} /> was the first to sign in on it. There {some} with a sign-in so far.</>;
  if (person) return <><Untrusted text={person} /> signed in on {personDays} of the last {days} days with a sign-in.</>;
  if (use === "shared") return `On the last ${days} days with a sign-in, nobody was there much more than the others.`;
  if (use === "early") return `It's too early to say who mainly uses it: there ${some} with a sign-in so far, and it takes 5.`;
  if (whose.countsFrom && use === "") return "It's too early to say who mainly uses it: there's no day with a sign-in that counts so far, and it takes 5.";
  if (whose.workingOut && use === "") return "Panoptes is going through the sign-ins for the first time. That takes a few minutes.";
  return null;
}

function Why({ whose }: { whose: Answer }) {
  const { ownership, ownershipByHand, personByHand, use, days, computer, computerDay, computersUnanswered, lastDay, countsFrom, notStored, gapUntil } = whose;
  const parts: ReactNode[] = [];
  if (ownershipByHand) parts.push(<>{by(ownershipByHand)} whose it is.</>);
  else if (use === "adapter" && ownership === "company") parts.push("Computers signed in on it with their own accounts, and only the company's computers are in the domain.");
  else if (computer && ownership === "company") parts.push(<>The computer {short(computer)} signed in with its own account{computerDay && <>, last {dayOf(computerDay)}</>}, and only the company's computers are in the domain.</>);
  else if (computer && computersUnanswered) {
    parts.push(
      <>
        The computer {short(computer)} signed in with its own account. Whether that makes it the company's, <Link to="/settings/whose">nobody has said yet</Link>.
      </>,
    );
  } else if (computer) parts.push(<>The computer {short(computer)} signed in with its own account, and other people's computers are in the domain, too.</>);
  else if (ownership === "personal") parts.push(`Everybody who signed in on ${days === 1 ? "the last day" : `the last ${days} days`} with a sign-in came through a policy that's only for personal devices.`);
  if (notStored && !ownershipByHand) parts.push(<>Some sign-ins, the last one {dayOf(notStored)}, weren't stored, so it can't be said for sure that it's personal.</>);
  if (gapUntil && !ownershipByHand && days < 5) {
    const more = 5 - days;
    parts.push(<>The log of a sign-in server had a gap that ended {dayOf(gapUntil)}. It takes at least {more} more {more === 1 ? "day" : "days"} with a sign-in through a personal policy to call this device personal.</>);
  }
  const sure = HowSure({ whose });
  if (sure) parts.push(sure);
  // Once there are enough new days, it makes no difference any more.
  if (countsFrom && days < 5 && use !== "adapter") parts.push(<>Sign-ins before {dayOf(countsFrom).replace(/^on /, "")} are missing here, so they don't count. A sign-in server was deleted then, or another device had the same MAC address until then.</>);
  if (personByHand && (!ownershipByHand || personByHand.at.getTime() !== ownershipByHand.at.getTime())) parts.push(<>{by(personByHand)} who has it.</>);
  if (lastDay && Date.now() - lastDay.getTime() > old * 86_400_000) parts.push(<>That's from the last sign-in, {dayOf(lastDay)}.</>);
  if (parts.length === 0) return null;
  return (
    <p>
      {parts.map((part, i) => (
        <span key={i}>{i > 0 && " "}{part}</span>
      ))}
    </p>
  );
}

const by = ({ by, at }: ByHand) => (
  <>
    <Untrusted text={by || "Somebody"} /> said <Ago date={at} />
  </>
);

/** A computer's account without its domain and the dollar sign, as people know it. */
const short = (account: string) => <Untrusted text={account.replace(/^.*[\\/]/, "").replace(/\$$/, "")} />;

function Account({ entry: { account, last, days }, leftOut }: { entry: SignIn; leftOut: string[] }) {
  const today = last.toDateString() === new Date().toDateString();
  return (
    <>
      <PersonLink name={account} />, <Ago date={last} words={today ? "today" : dayWords(last)} />
      <span className="quiet">, on {days} of the last 90 days</span>
      {leftOut.includes(account) && <span className="quiet">. It doesn't count: that account is left out.</span>}
    </>
  );
}

function Say({ now, close, save }: { now: Answer; close(): void; save(said: { ownership?: Ownership; person?: string }): Promise<void> }) {
  const api = useWhose();
  const id = useId();
  const [typed, setTyped] = useState("");
  const search = useSettled(typed.trim(), 300);
  const { data: people = [] } = useQuery({ queryKey: ["network-signins", "people", search], queryFn: ({ signal }) => api.people(search, signal) });
  const owned = now.ownershipByHand ? now.ownership : "unknown";
  const person = now.personByHand ? now.person : "";
  return (
    <Form
      action="Save"
      busyAction="Saving…"
      onCancel={close}
      submit={async (field) => {
        const said = { ownership: field("ownership") as Ownership, person: field("person").trim() };
        await save({ ...(said.ownership !== owned && { ownership: said.ownership }), ...(said.person !== person && { person: said.person }), ...(said.ownership === owned && said.person === person && { person }) });
        close();
      }}
    >
      <SelectField label="This device is" name="ownership" defaultValue={owned}>
        <option value="unknown">Whatever the sign-ins say</option>
        <option value="company">The company's</option>
        <option value="personal">Personal</option>
      </SelectField>
      <div className="field">
        <label htmlFor={id}>Who has it</label>
        <input id={id} className="input" name="person" defaultValue={person} list={`${id}-people`} maxLength={200} autoComplete="off" onChange={(event) => setTyped(event.target.value)} aria-describedby={`${id}-hint`} />
        <datalist id={`${id}-people`}>
          {people.map((one) => (
            <option key={one} value={one} label={visible(one)} />
          ))}
        </datalist>
        <small id={`${id}-hint`}>An account that has signed in, or any name. Empty leaves it to the sign-ins.</small>
      </div>
    </Form>
  );
}
