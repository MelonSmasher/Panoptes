import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useSignIns, type SignIn } from "../../../api/networkSignIns";
import { isChanged } from "../../../api/errors";
import { refreshed } from "../../../api/refreshed";
import { dayOf, useWhose, type ByHand, type Ownership, type Whose as Answer } from "../../../api/whose";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Keep, useForms, useSteady } from "../../../parts/Kept";
import { usePanels } from "../../../parts/Panels";
import { PersonLink } from "../../../parts/PersonLink";
import { useOpened } from "../../../parts/useOpened";
import { useSettled } from "../../../parts/useSettled";
import { Mistake } from "../../../parts/useSubmit";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At } from "../parts/Ago";
import "../../../parts/section.css"; // for the panel

/** After this many days, an answer says as of when it is. */
const old = 14;

/** With this many days that have a sign-in, it's settled who mainly uses it. */
const enoughDays = 5;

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

/** Whether there's nothing to say about whose it is, or nobody who may know. False until that's clear. */
export function useNobodys(id: string): boolean {
  const { admin, nothing } = useBoth(id);
  return !admin || nothing;
}

/** Why that's so, who has signed in on it, and saying it by hand. */
export function Whose({ id }: { id: string }) {
  const api = useWhose();
  const cache = useQueryClient();
  const heading = useId();
  const { admin, whose, people, nothing } = useBoth(id);
  const { data } = whose;
  // The panel goes by the button's name, and somebody else can be the first to say it.
  const [forms, onForms] = useForms();
  const name = useSteady(data?.ownershipByHand || data?.personByHand ? "Change whose it is" : "Say whose it is", forms);
  const { buttons, panel } = usePanels(
    data
      ? [
          {
            name,
            panel: (close) => (
              <Say
                id={id}
                now={data}
                close={close}
                save={async (said, revision) => {
                  if ((await api.set([id], said, revision)).leftAlone) throw new Mistake("This device is hidden or gone, so nothing was saved.");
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
  if ((whose.error || people.error) && forms === 0) {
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
  // The main user is mostly the last one, too. Then one line says both.
  const once = last !== undefined && last.account === data.person && byDays(data);
  // A sign-in that's missing only matters if it could be newer than the last one, or if nobody can say yet who mainly uses it. And on a
  // printer, there's none to miss.
  const signsIn = last !== undefined || data.person !== "";
  const undecided = !data.personByHand && data.use !== "adapter" && data.use !== "shared" && !(data.person && data.days >= enoughDays);
  const stopped = signsIn && reportsMissing && last?.last.toDateString() !== new Date().toDateString();
  const lost = signsIn && gap && (undecided || !last || gap.until > last.last) ? gap : undefined;
  return (
    <section className="whose" aria-labelledby={heading}>
      <h2 id={heading} className={nothing ? "visually-hidden" : undefined}>
        Whose it is
      </h2>
      {!nothing && (
        <dl className="facts whose__facts">
          {last && (
            <Fact name={once ? "Main user" : "Last sign-in"}>
              <Account entry={last} leftOut={data.leftOut} />
            </Fact>
          )}
          {others.length > 0 && (
            <Fact name="Others">
              <details>
                <summary>{others.length === 1 ? "Show it" : `Show all ${others.length}`}</summary>
                <ul>
                  {others.map((e, i) => (
                    <li key={i}>
                      <Account entry={e} leftOut={data.leftOut} />
                    </li>
                  ))}
                </ul>
              </details>
            </Fact>
          )}
          {hint?.kind === "uncertain" && (
            <Fact name="Maybe">
              <Untrusted text={hint.account} />, a computer that signed in under that name <Ago date={hint.last} />
            </Fact>
          )}
          {hint?.kind === "hint" && (
            <Fact name="Calls itself">
              <Untrusted text={hint.account} />, which the server refused <Ago date={hint.last} />
            </Fact>
          )}
          {data.namesake && (
            <Fact name="Same name">
              <Link to={`/device/${data.namesake.id}`}>
                <Untrusted text={data.namesake.name || "Another device"} />
              </Link>
              , which may be the same one
            </Fact>
          )}
          {(stopped || lost) && (
            <Fact name="Possible gaps">
              {stopped && <p>Newer sign-ins, because a sign-in server has stopped reporting</p>}
              {lost && (
                <p>
                  Sign-ins from <At date={lost.since} /> to <At date={lost.until} />
                </p>
              )}
            </Fact>
          )}
          <Why whose={data} counted={once} />
        </dl>
      )}
      {nothing ? (
        <dl className="facts whose__facts">
          <Fact name="Whose it is">
            <span className="whose__none">Not known {buttons}</span>
          </Fact>
        </dl>
      ) : (
        <div className="whose__buttons">{buttons}</div>
      )}
      <Keep onForms={onForms} gone={false}>{panel}</Keep>
    </section>
  );
}

const Fact = ({ name, children }: { name: string; children: ReactNode }) => (
  <>
    <dt>{name}</dt>
    <dd>{children}</dd>
  </>
);

/** Whose it is and who has it, in one short line. How sure that is comes further down the page. */
function Summary({ whose }: { whose: Answer }) {
  const { ownership, person, personFullName, personByHand, use, computers, maybeSetUpAgain } = whose;
  const who = <PersonLink name={person} fullName={personFullName} />;
  const several = `${computers} computers use`;
  if (person && ownership === "personal") return personFullName ? <>Personal, {who}.</> : <>Personal, {who}'s.</>;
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

/** Whether somebody is the main user because of the days on which they signed in. */
const byDays = ({ person, personByHand, use, days }: Answer): boolean => person !== "" && !personByHand && use !== "adapter" && use !== "early" && !(use === "main" && days < 5);

/** On how many days somebody signed in, or why nobody is named. */
function HowSure({ whose }: { whose: Answer }): ReactNode {
  const { person: account, personFullName, personByHand, use, personDays, days, maybeSetUpAgain } = whose;
  const person = personFullName || account;
  if (person && personByHand) return null;
  if (use === "adapter") {
    return maybeSetUpAgain
      ? "A second computer signed in on it within the last two weeks."
      : null;
  }
  // It takes 5 days to become the main user. With fewer than that, it's from before a long break.
  if (person && use === "main" && days < 5) return <><Untrusted text={person} /> used it before a long break.</>;
  if (person && use === "early") return <><Untrusted text={person} /> was the first to sign in on it.</>;
  if (person) return <><Untrusted text={person} /> signed in on {personDays} of the last {days} days with a sign-in.</>;
  if (use === "shared") return "Nobody signed in much more often than the others.";
  if (use === "early") return `It's too early to say who mainly uses it, with ${days} of 5 days that have a sign-in.`;
  if (whose.countsFrom && use === "") return "It's too early to say who mainly uses it.";
  if (whose.workingOut && use === "") return "It's still being worked out.";
  return null;
}

/** counted: the days on which the main user signed in are said somewhere else. */
function Why({ whose, counted }: { whose: Answer; counted: boolean }) {
  const { ownership, ownershipByHand, personByHand, use, days, computer, computerDay, computersUnanswered, lastDay, countsFrom, notStored, gapUntil } = whose;
  const parts: ReactNode[] = [];
  if (ownershipByHand) parts.push(<>{by(ownershipByHand)} whose it is.</>);
  else if (use === "adapter" && ownership === "company") parts.push("The company's computers signed in on it with their own accounts.");
  else if (computer && ownership === "company") parts.push(<>The computer {short(computer)} from the company's domain signed in{computerDay && <>, last {dayOf(computerDay)}</>}.</>);
  else if (computer && computersUnanswered) {
    parts.push(
      <>
        The computer {short(computer)} signed in with its own account. <Link to="/settings/whose">Say whether that makes it the company's</Link>
      </>,
    );
  } else if (computer) parts.push(<>The computer {short(computer)} signed in, but other people's computers are in the domain, too.</>);
  else if (ownership === "personal") parts.push("Everybody signed in through a policy that's only for personal devices.");
  if (notStored && !ownershipByHand) parts.push(<>Some sign-ins weren't stored, the last one {dayOf(notStored)}.</>);
  if (gapUntil && !ownershipByHand && days < 5) parts.push(<>The log of a sign-in server had a gap that ended {dayOf(gapUntil)}.</>);
  const sure = counted ? null : HowSure({ whose });
  if (sure) parts.push(sure);
  // Once there are enough new days, it makes no difference any more.
  if (countsFrom && days < 5 && use !== "adapter") parts.push(<>Sign-ins before {dayOf(countsFrom).replace(/^on /, "")} don't count.</>);
  if (personByHand && (!ownershipByHand || personByHand.at.getTime() !== ownershipByHand.at.getTime())) parts.push(<>{by(personByHand)} who has it.</>);
  if (lastDay && Date.now() - lastDay.getTime() > old * 86_400_000) parts.push(<>That's from the last sign-in, {dayOf(lastDay)}.</>);
  if (parts.length === 0) return null;
  return (
    <dd className="facts__said">
      <details>
        <summary>Why</summary>
        {parts.map((part, i) => (
          <p key={i}>{part}</p>
        ))}
      </details>
    </dd>
  );
}

const by = ({ by, at }: ByHand) => (
  <>
    <Untrusted text={by || "Somebody"} /> said <Ago date={at} />
  </>
);

/** A computer's account without its domain and the dollar sign, as people know it. */
const short = (account: string) => <Untrusted text={account.replace(/^.*[\\/]/, "").replace(/\$$/, "")} />;

function Account({ entry: { account, fullName, last, days }, leftOut }: { entry: SignIn; leftOut: string[] }) {
  const today = last.toDateString() === new Date().toDateString();
  return (
    <>
      <PersonLink name={account} fullName={fullName} />, <Ago date={last} words={today ? "today" : dayWords(last)} />
      <span className="quiet">, on {days} of the last 90 days{leftOut.includes(account) && ", left out"}</span>
    </>
  );
}

/** What people have said, without what the sign-ins say. */
const byHandOf = ({ ownership, ownershipByHand, person, personByHand }: Answer) => ({ owned: ownershipByHand ? ownership : ("unknown" as const), person: personByHand ? person : "" });
const ownershipWords: Record<Ownership, string> = { unknown: "Whatever the sign-ins say", company: "The company's", personal: "Personal" };

function Say({ id: device, now, close, save }: { id: string; now: Answer; close(): void; save(said: { ownership?: Ownership; person?: string }, revision?: string): Promise<void> }) {
  const api = useWhose();
  const cache = useQueryClient();
  const opened = useOpened(now, () => api.device(device), (whose) => {
    const { owned, person } = byHandOf(whose);
    return [{ label: "This device is", value: ownershipWords[owned] }, { label: "Who has it", value: person || "Whoever the sign-ins say" }];
  });
  const id = useId();
  const [typed, setTyped] = useState("");
  const search = useSettled(typed.trim(), 300);
  const { data: people = [] } = useQuery({ queryKey: ["network-signins", "people", search], queryFn: ({ signal }) => api.people(search, signal) });
  const first = byHandOf(opened.first);
  return (
    <Form
      action="Save"
      busyAction="Saving…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        const { owned, person } = byHandOf(opened.shown());
        const said = { ownership: field("ownership") as Ownership, person: field("person").trim() };
        await save({ ...(said.ownership !== owned && { ownership: said.ownership }), ...(said.person !== person && { person: said.person }), ...(said.ownership === owned && said.person === person && { person }) }, opened.revision()).catch(async (err: unknown) => {
          if (isChanged(err)) await refreshed(cache.invalidateQueries({ queryKey: ["network-signins", "whose", device] }));
          throw err;
        });
        close();
      }}
    >
      <SelectField label="This device is" name="ownership" defaultValue={first.owned}>
        {(Object.keys(ownershipWords) as Ownership[]).map((value) => (
          <option key={value} value={value}>
            {ownershipWords[value]}
          </option>
        ))}
      </SelectField>
      <div className="field">
        <label htmlFor={id}>Who has it</label>
        <input id={id} className="input" name="person" defaultValue={first.person} list={`${id}-people`} maxLength={200} autoComplete="off" onChange={(event) => setTyped(event.target.value)} aria-describedby={`${id}-hint`} />
        <datalist id={`${id}-people`}>
          {people.map((one) => (
            <option key={one.name} value={one.name} label={visible(one.fullName ? `${one.fullName} (${one.name})` : one.name)} />
          ))}
        </datalist>
        <small id={`${id}-hint`}>Empty leaves it to the sign-ins.</small>
      </div>
    </Form>
  );
}
